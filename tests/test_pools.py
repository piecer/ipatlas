"""Administrator pool lifecycle using the real approval endpoints in a private database."""
import os
import unittest
from contextlib import contextmanager
from uuid import UUID, uuid4

from tests.test_live_read import Client

AREA = '10.10.0.0/16'


@contextmanager
def sandbox():
    import psycopg

    from ops import local, recovery
    from ops.seed import seed
    from projections.worker import refresh

    with local.private_engine(), local.private_postgres() as config:
        recovery._private_container(config)
        local.install(config)
        os.environ.update(config)
        with psycopg.connect() as db:
            seed(db)
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            refresh(db, now)
        yield config


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class PoolHistory(Client):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops.http_test import serve

        cls.enterClassContext(sandbox())
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.access_grant SET actions='{read,request}' WHERE group_id='managers'")
            db.execute('''INSERT INTO ipam.change_request(change_id,requester,request_key,payload,
                            original_departments,diff_hash,affected_count,requested_at,expires_at)
                          SELECT lpad(to_hex(i),32,'0')::uuid, CASE WHEN i=22 THEN 'peer' ELSE 'manager' END,
                                 gen_random_uuid(),jsonb_build_object('action','POOL_HOLD','cidr','10.10.128.0/24',
                                 'vrf',CASE WHEN i=23 THEN 'lab' ELSE 'core' END,'policy_version',1,
                                 'ticket','IP-'||i,'reason','대역 신청'),'{}',repeat('0',64),0,
                                 '2024-01-01Z','2024-01-01 00:15Z' FROM generate_series(1,23) i''')
        cls.url = cls.enterClassContext(serve())

    def test_pages_preserve_visibility_and_ties(self):
        for role, top in (('manager', 21), ('approver', 22)):
            params = {'vrf': 'core'}
            seen = []
            for _ in range(2):
                full = self.call('pools', params, role=role)
                page = self.call('pools', dict(params, view='history'), role=role)
                self.assertEqual('history', page.pop('view'))
                del page['as_of']
                self.assertEqual({k: full[k] for k in ('vrf', 'scope', 'departments', 'policy_version',
                                                       'history', 'next_before')}, page)
                seen.extend(UUID(r['change_id']).int for r in page['history'])
                params['before'] = page['next_before']
            self.assertIsNone(params['before'])
            self.assertEqual(list(range(top, 0, -1)), seen)
        for hidden in (22, 23):
            page = self.call('pools', {'vrf': 'core', 'view': 'history', 'before': str(UUID(int=hidden))})
            self.assertEqual(([], None), (page['history'], page['next_before']))

    def test_view_does_not_expand_access_or_allow_demand(self):
        params = {'vrf': 'core', 'view': 'history'}
        for role in ('access', 'security', 'soc', 'viewer'):
            self.call('pools', params, role=role, status=(403, 404))
        for extra in ({'view': 'full'}, {'view': ''}, {'view': 'History'}, {'demand': 1}, {'root': AREA},
                      {'before': 'abc'}, {'before': str(UUID(int=255)).upper()}, {'extra': 'value'}):
            self.call('pools', params | extra, status=422)
        self.call('pools', [*params.items(), ('view', 'history')], status=422)
        self.assertIn('pools', self.call('pools', {'vrf': 'core', 'before': str(UUID(int=2)), 'demand': 1}))

    def test_full_and_history_share_snapshot_without_capacity_queries(self):
        import psycopg

        from api.pools import report
        from auth.policy import resolve

        reads = []

        class Capture(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                reads.append(query)
                return super().execute(query, params, **kwargs)

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            actor = resolve(db, 'manager')
            db.execute("INSERT INTO ipam.pool VALUES ('core','10.10.128.0/17','서비스망')")
            db.execute("UPDATE ipam.change_request SET requested_at=now()-interval '1 minute', expires_at=now()")
            for count, bits in ((1, 17), (256, 25), (512, 26)):
                db.execute("DELETE FROM ipam.pool_leaf WHERE vrf='core'")
                db.execute('''INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                              SELECT vrf,cidr,network(set_masklen(cidr::inet+i*%s,%s)),'FREE'
                              FROM ipam.pool CROSS JOIN generate_series(0,%s) i''', (32768 // count, bits, count - 1))
                full = report(db, actor, {'vrf': 'core'})
                self.assertEqual(count, len(full['pools'][0]['leaves']))
                db.cursor_factory = Capture
                reads.clear()
                page = report(db, actor, {'vrf': 'core', 'view': 'history'})
                db.cursor_factory = psycopg.Cursor
                self.assertEqual(3, len(reads))
                self.assertNotRegex(' '.join(reads), r'ipam\.(pool|address|allocation|prefix)')
                self.assertEqual({'EXPIRED'}, {item['status'] for item in page['history']})
                self.assertEqual({**{k: v for k, v in full.items() if k not in
                                      ('pools', 'legacy', 'recommendation', 'demand')}, 'view': 'history'}, page)

    def test_history_rechecks_policy_directory_and_hidden_extra_row(self):
        import psycopg

        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            actor = resolve(db, 'manager')
            params = {'vrf': 'core', 'view': 'history'}
            with db.transaction(force_rollback=True):
                db.execute('''UPDATE ipam.change_request SET payload=payload ||
                             '{"action":"POOL_MOVE","from_department":"DEV","destination":"10.11.0.0/24"}'::jsonb
                             WHERE change_id=%s''', (UUID(int=1),))
                with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                    report(db, actor, params)
            with db.transaction(force_rollback=True):
                db.execute("UPDATE ipam.policy_history SET valid_to=now() WHERE vrf='core'")
                with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                    report(db, actor, params)
            db.execute("INSERT INTO ipam.department SELECT 'D'||i, '팀'||i FROM generate_series(1,250) i")
            db.execute("""INSERT INTO ipam.department_history(code,name,valid_from)
                          SELECT code,name,now() FROM ipam.department WHERE code ~ '^D[0-9]'""")
            with self.assertRaisesRegex(Problem, 'POOL_LIMIT'):
                report(db, actor, params)
            db.execute("UPDATE ipam.department_history SET valid_to=now() WHERE code='DEV'")
            page = report(db, actor, params)
            self.assertEqual(256, len(page['departments']))
            self.assertNotIn('DEV', [d['code'] for d in page['departments']])
            db.execute("UPDATE ipam.access_grant SET department_code='DEV' WHERE group_id='managers'")
            with self.assertRaisesRegex(Problem, 'NOT_FOUND'):
                report(db, resolve(db, 'manager'), dict(params, before=page['next_before']))


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class Pools(Client):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        cls.config = cls.enterClassContext(sandbox())
        cls.url = cls.enterClassContext(serve(writes=True))

    def report(self, vrf='core', **kwargs):
        return self.call('pools', {'vrf': vrf, **kwargs})

    def body(self, action, cidr, vrf='core', **kwargs):
        return {'vrf': vrf, 'action': 'POOL_' + action, 'cidr': cidr,
                'policy_version': self.report(vrf)['policy_version'], 'ticket': 'IP-500',
                'reason': '신규 서비스', **kwargs}

    def submit(self, body, key=None, status=202):
        return self.call('changes', headers={'Idempotency-Key': key or str(uuid4())}, body=body, status=status)

    def approve(self, pending, role='approver', status=200):
        return self.call('changes/' + pending['change_id'] + '/approve', role=role, status=status,
                         route='changes/{id}/approve', body={'diff_hash': pending['diff_hash']})

    def apply(self, body):
        preview = self.call('changes/preview', body=body)
        key = str(uuid4())
        pending = self.submit(body, key)
        self.assertEqual(preview['diff_hash'], pending['diff_hash'])
        self.assertEqual(pending, self.submit(body, key))
        review = self.call('changes/' + pending['change_id'], role='approver', route='changes/{id}')
        self.assertEqual(review['status'], 'PENDING')
        self.approve(pending, 'manager', 403)
        applied = self.approve(pending)
        self.assertEqual(applied['status'], 'APPLIED')
        self.assertEqual(applied, self.approve(pending))
        self.assertEqual(applied, self.submit(body, key))
        return applied

    def test_read_and_validation(self):
        self.assertEqual(['core', 'lab'], self.call('session')['pool_vrfs'])
        self.assertNotIn('pool_vrfs', self.call('session', role='soc'))
        for role, vrf in [('security', 'core'), ('viewer', 'lab'), ('soc', 'core'), ('access', 'core')]:
            self.call('pools', {'vrf': vrf}, role=role, status=(403, 404))
        for extra in [{'demand': '0'}, {'demand': '65535'}, {'after': 'x'}, {'group_by': 'department'},
                      {'root': AREA}, {'root': '10.10.0.1/24', 'demand': '1'}, {'root': '10.10.0.0/25', 'demand': '1'}]:
            self.call('pools', {'vrf': 'core', **extra}, status=422)
        self.call('pools', {'vrf': 'other'}, status=404)
        body = self.body('REGISTER', '10.10.64.0/18', name='등록')
        for change in [{'cidr': '10.10.0.0/15'}, {'cidr': '10.10.64.1/18'}, {'cidr': '::/16'},
                       {'name': ' '}, {'name': 'x' * 61}, {'department_code': 'DEV'}, {'policy_version': True}]:
            self.call('changes/preview', body={**body, **change}, status=422)
        self.call('changes/preview', body={**body, 'cidr': '10.11.0.0/16'}, status=404)

    def test_atomicity_and_scope(self):
        from dataclasses import replace

        import psycopg

        import workflow
        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db:
            try:
                manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
                body = self.body('REGISTER', '10.10.192.0/20', 'lab', name='원자성')
                # Even a former full-network grant cannot supply a missing management scope.
                unscoped = replace(manager, vrf_scopes=())
                with self.assertRaisesRegex(Problem, 'NOT_FOUND'):
                    report(db, unscoped, {'vrf': 'lab'})
                with self.assertRaisesRegex(workflow.ChangeError, 'NOT_FOUND'):
                    workflow.preview(db, unscoped, body)
                pending = workflow.submit(db, manager, body, str(uuid4()))
                db.execute('''CREATE FUNCTION pg_temp.reject_event() RETURNS trigger
                              LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$''')
                db.execute('''CREATE TRIGGER reject_event BEFORE INSERT ON ipam.outbox
                              FOR EACH ROW EXECUTE FUNCTION pg_temp.reject_event()''')
                with self.assertRaisesRegex(workflow.ChangeError, 'WRITE_FAILED'):
                    workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
                self.assertEqual((0,), db.execute('''SELECT count(*) FROM ipam.pool
                    WHERE vrf='lab' AND cidr='10.10.192.0/20' ''').fetchone())
                db.execute("""UPDATE ipam.access_grant SET department_code='DEV'
                              WHERE group_id='managers' AND vrf='lab'""")
                with self.assertRaisesRegex(workflow.ChangeError, 'REQUESTER_REVOKED'):
                    workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
                with self.assertRaisesRegex(workflow.ChangeError, 'NOT_FOUND'):
                    workflow.preview(db, resolve(db, 'manager'), body)
            finally:
                db.rollback()

    def test_out_of_scope_pool_is_not_a_source_of_capacity(self):
        import psycopg

        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            actor = resolve(db, 'manager')
            db.execute("INSERT INTO ipam.pool VALUES ('lab','10.11.0.0/16','범위 밖')")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                          VALUES ('lab','10.11.0.0/16','10.11.0.0/16','FREE')""")
            params = {'vrf': 'lab', 'demand': '65534'}
            with self.subTest('selected'), self.assertRaisesRegex(Problem, 'NOT_FOUND'):
                report(db, actor, dict(params, root='10.11.0.0/16'))
            with self.subTest('ledger'), self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                report(db, actor, params)

    def test_configured_scope_protects_only_local_legacy_blocks(self):
        import psycopg

        vrf, scope = 'east', '172.23.0.0/16'
        db = self.enterContext(psycopg.connect(autocommit=True))
        db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES
                      ('east','172.23.0.0/16'), ('west','172.23.0.0/16')""")
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('east',1,now())")
        db.execute("""INSERT INTO ipam.address(vrf,ip) VALUES
                      ('east','172.23.0.7'), ('west','172.23.1.1'), ('east','10.10.8.1')""")
        db.execute("""INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                      SELECT id,now() FROM ipam.address WHERE vrf IN ('east','west')""")
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                      VALUES ('east','172.23.255.255/32','LAB',now()+interval '1 day')""")
        self.call('pools', {'vrf': vrf}, status=404)
        self.assertNotIn(vrf, self.call('session')['vrfs'])
        self.addCleanup(db.execute, "DELETE FROM ipam.access_grant WHERE vrf='east'")
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions) VALUES
                      ('managers','east','172.23.0.0/16','DEV','{read,request}'),
                      ('managers','east','172.23.0.0/17',NULL,'{read,request}'),
                      ('managers','east','172.23.128.0/17',NULL,'{read,request}')""")
        self.assertNotIn(vrf, self.call('session')['pool_vrfs'])
        self.call('pools', {'vrf': vrf}, status=404)
        self.call('pools', {'vrf': vrf, 'view': 'history'}, status=404)
        register = {'action': 'POOL_REGISTER', 'vrf': vrf, 'cidr': scope, 'policy_version': 1,
                    'ticket': 'IP-501', 'reason': '신규 관리망', 'name': '동부'}
        self.submit(register, status=404)
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
                      ('managers','east','172.23.0.0/16','{read,request,approve}'),
                      ('approvers','east','172.23.0.0/16','{read,approve}')""")
        session = self.call('session')
        self.assertEqual(scope, session['vrf_scopes'][vrf])
        self.assertIn(vrf, session['pool_vrfs'])
        self.assertNotIn('west', session['vrfs'])
        self.call('pools', {'vrf': 'west'}, status=404)
        self.submit(dict(register, cidr=AREA), status=404)
        self.submit(dict(register, vrf='core'), status=404)
        before = self.report(vrf)
        self.assertEqual(scope, before['scope'])
        self.assertEqual([('172.23.0.0/24', 1), ('172.23.255.0/24', 0)],
                         [(l['cidr'], l['registered']) for l in before['legacy']])
        self.apply(register)
        data = self.report(vrf, root=scope, demand=2)
        self.assertEqual([], data['legacy'])
        root, = data['pools']
        self.assertEqual(before['legacy'], [l for l in root['leaves'] if l['state'] == 'LEGACY'])
        for target in ('172.23.0.0/32', '172.23.255.0/32'):
            self.submit(self.body('ALLOCATE', target, vrf, department_code='DEV'), status=409)
        src, dst = '172.23.1.0/31', '172.23.2.0/31'
        self.assertEqual({'root': scope, 'cidr': src, 'usable': 2}, data['recommendation'])
        self.apply(self.body('ALLOCATE', src, vrf, department_code='DEV'))
        move = self.body('MOVE', src, vrf, from_department='DEV', destination=dst)
        self.submit(dict(move, destination='172.24.0.0/31'), status=404)
        self.submit(dict(move, destination='172.23.2.1/31'), status=422)
        self.apply(move)
        applied = self.report(vrf)
        self.assertEqual(move, applied['history'][0]['payload'])
        page = self.report(vrf, view='history')
        self.assertEqual((scope, applied['policy_version'], applied['history']),
                         (page['scope'], page['policy_version'], page['history']))
        leaf, = [l for l in applied['pools'][0]['leaves'] if l['state'] == 'DELEGATED']
        self.assertEqual((dst, 'DEV', 2), (leaf['cidr'], leaf['department_code'], leaf['registered']))
        rows = self.call('addresses', {'vrf': vrf, 'cidr': dst})['items']
        self.assertEqual(['172.23.2.0', '172.23.2.1'], [r['ip'] for r in rows])

    def test_approval_rechecks_exact_grant_on_configured_network(self):
        import psycopg

        import workflow
        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve
        from workflow.pools import legacy

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('north','255.255.0.0/16')")
            db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('north',1,now())")
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES ('north','255.255.255.255/32','LAB',now()+interval '1 day')""")
            db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
                          ('managers','north','255.255.0.0/16','{read,request}'),
                          ('approvers','north','255.255.0.0/16','{read,approve}')""")
            manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
            (now,), = db.execute('SELECT now()').fetchall()
            with self.subTest('missing'), self.assertRaisesRegex(workflow.ChangeError, 'NOT_FOUND'):
                legacy(db, 'missing', now)
            with self.subTest('last /24'):
                self.assertEqual({'255.255.255.0/24'}, {str(n) for n in legacy(db, 'north', now)})
            body = {'action': 'POOL_REGISTER', 'vrf': 'north', 'cidr': '255.255.255.0/24',
                    'policy_version': 1, 'ticket': 'IP-502', 'reason': '경계', 'name': '북부'}
            pending = workflow.submit(db, manager, body, str(uuid4()))
            db.execute("""UPDATE ipam.access_grant SET department_code='DEV'
                          WHERE vrf='north' AND group_id='managers'""")
            with self.assertRaisesRegex(Problem, 'NOT_FOUND'):
                report(db, resolve(db, 'manager'), {'vrf': 'north'})
            with self.assertRaisesRegex(workflow.ChangeError, 'REQUESTER_REVOKED'):
                workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
            self.assertEqual([], db.execute("SELECT cidr FROM ipam.pool WHERE vrf='north'").fetchall())

    def test_new_legacy_delegation_protects_whole_24_after_registration(self):
        import psycopg

        import workflow
        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        vrf, root = 'lab', '10.10.128.0/23'
        src, dst = '10.10.128.0/31', '10.10.129.0/31'
        self.apply(self.body('REGISTER', root, vrf, name='추가 위임'))
        self.apply(self.body('ALLOCATE', src, vrf, department_code='DEV'))
        move = self.submit(self.body('MOVE', src, vrf, from_department='DEV', destination=dst))
        allocate = self.body('ALLOCATE', '10.10.129.2/32', vrf, department_code='QA')
        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("""UPDATE ipam.change_request SET payload=jsonb_set(payload,'{destination}',
                          to_jsonb('10.11.129.0/31'::text)) WHERE change_id=%s""", (move['change_id'],))
            with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                report(db, resolve(db, 'approver'), {'vrf': vrf})
        with psycopg.connect() as db, db.transaction(force_rollback=True):
            manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
            # A separate scheduled delegation arrived while the move was pending.
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES ('lab','10.10.129.255/32','LAB',now()+interval '1 day')""")
            workflow.preview(db, manager, dict(allocate, cidr='10.10.128.2/32'))
            with self.subTest('ledger'), self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                report(db, manager, {'vrf': vrf, 'root': root, 'demand': '254'})
            with self.subTest('allocate'), self.assertRaisesRegex(workflow.ChangeError, 'POOL_CONFLICT'):
                workflow.preview(db, manager, allocate)
            with self.subTest('move'), self.assertRaisesRegex(workflow.ChangeError, 'POOL_CONFLICT'):
                workflow.approve(db, reviewer, move['change_id'], move['diff_hash'])
        self.approve(move)
        rows = self.call('addresses', {'vrf': vrf, 'cidr': dst})['items']
        self.assertEqual(['FREE', 'FREE'], [row['allocation'] for row in rows])

    def test_recommendation_respects_vrf_leaf_limit_even_for_selected_root(self):
        import psycopg

        import workflow
        from api.pools import report
        from auth.policy import resolve, seed_grants

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('edge','10.10.0.0/16')")
            db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('edge',1,now())")
            seed_grants(db, ('edge',))
            actor = resolve(db, 'manager')
            # Two roots, each fully split into /31s. Only exact fits remain possible.
            db.execute("""INSERT INTO ipam.pool VALUES ('edge','10.10.0.0/23','A'), ('edge','10.10.2.0/23','B')""")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf, root, cidr, state)
                          SELECT vrf,cidr,network(set_masklen(cidr::inet + i,31)),'FREE'
                          FROM ipam.pool CROSS JOIN generate_series(0,510,2) i WHERE vrf='edge'""")
            params = {'vrf': 'edge', 'root': '10.10.2.0/23'}
            body = {'action': 'POOL_ALLOCATE', 'vrf': 'edge', 'policy_version': 1,
                    'department_code': 'DEV', 'ticket': 'IP-512', 'reason': '구간 한도'}
            exact = report(db, actor, dict(params, demand='2'))['recommendation']
            self.assertEqual('10.10.2.0/31', exact['cidr'])
            workflow.preview(db, actor, dict(body, cidr=exact['cidr']))
            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_LIMIT'):
                workflow.preview(db, actor, dict(body, cidr='10.10.2.0/32'))
            self.assertIsNone(report(db, actor, dict(params, demand='1'))['recommendation'])
            # Merge two siblings in the other root. One split now lands exactly on 512.
            db.execute("""DELETE FROM ipam.pool_leaf WHERE vrf='edge' AND cidr <<= '10.10.0.0/30'""")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                          VALUES ('edge','10.10.0.0/23','10.10.0.0/30','FREE')""")
            last = report(db, actor, dict(params, demand='1'))['recommendation']
            self.assertEqual('10.10.2.0/32', last['cidr'])
            workflow.preview(db, actor, dict(body, cidr=last['cidr']))

    def test_register_and_allocate_500(self):
        report = self.report(demand=500)
        self.assertEqual([], report['pools'])
        self.assertEqual(256, report['legacy'][0]['registered'])
        self.assertIsNone(report['recommendation'])
        self.apply(self.body('REGISTER', AREA, name='본사'))
        result = self.report(demand=500)
        root, = result['pools']
        self.assertEqual('본사', root['name'])
        self.assertEqual([], result['legacy'])
        self.assertEqual(['10.10.10.0/24'], [r['cidr'] for r in root['leaves'] if r['state'] == 'LEGACY'])
        best = result['recommendation']
        self.assertEqual(510, best['usable'])
        self.assertTrue(best['cidr'].endswith('/23'))
        self.submit(self.body('REGISTER', '10.10.16.0/20', name='중복'), status=409)
        self.submit(self.body('ALLOCATE', '10.10.10.0/24', department_code='DEV'), status=409)
        self.apply(self.body('ALLOCATE', best['cidr'], department_code='DEV'))
        after = self.report()
        leaf, = [r for r in after['pools'][0]['leaves'] if r['state'] == 'DELEGATED']
        self.assertEqual(('DEV', 512, 0, 2), tuple(leaf[k] for k in ('department_code', 'registered', 'assigned', 'blocked')))
        self.assertEqual('POOL_ALLOCATE', after['history'][0]['payload']['action'])
        self.assertEqual('APPLIED', after['history'][0]['status'])
        self.assertNotIn(AREA, [p['cidr'] for p in self.report('lab')['pools']])
        first = self.call('addresses', {'vrf': 'core', 'cidr': best['cidr']})['items'][1]
        self.assertEqual('DEV', first['managing_department_code'])
        old = self.call('addresses', {'vrf': 'core', 'ip': '10.10.10.1'})['items'][0]
        self.assertEqual('IDC', old['managing_department_code'])
        self.assertNotIn('pool_managed', old)
        self.assertTrue(self.call('addresses', {'vrf': 'core', 'ip': first['ip']})['items'][0]['pool_managed'])
        self.check_host_assignment(first, best['cidr'])

    def check_host_assignment(self, first, cidr):
        import psycopg

        from projections.worker import refresh

        payload = {'action': 'ASSIGN', 'ip': first['ip'], 'vrf': 'core', 'purpose': '서비스',
                   'ticket': 'NET-12', 'reason': '테스트', 'department_code': 'DEV',
                   'address_version': first['address_version'], 'policy_version': first['policy_version']}
        self.assertEqual('COVERAGE_GAP', self.submit(payload, status=409)['code'])
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                          VALUES ('host-scope','TEST','core',%s,300)""", (cidr,))
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('host-scope',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        self.assertEqual('POOL_OWNER', self.submit({**payload, 'department_code': 'QA'}, status=409)['code'])
        pending = self.submit(self.body('RECLAIM', cidr, from_department='DEV'))
        self.apply(payload)
        self.assertEqual('POOL_IN_USE', self.approve(pending, status=409)['code'])
        leaf, = [r for r in self.report()['pools'][0]['leaves'] if r['state'] == 'DELEGATED']
        self.assertEqual(1, leaf['assigned'])
        with psycopg.connect() as db:
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            refresh(db, now)
        result = self.call('dashboard', {'vrf': 'core', 'cidr': AREA})
        self.assertEqual(256 + 512, result['total'])
        self.assertEqual(1, sum(g['count'] for g in result['blocks'] if g['allocation'] == 'ASSIGNED'
                                and g['key'] != '10.10.10.0/24'))

    def test_expired_department_cannot_receive_a_moved_block(self):
        import psycopg

        vrf, root = 'lab', '10.10.96.0/24'
        src, dest = '10.10.96.0/26', '10.10.96.64/26'
        with psycopg.connect() as db:
            db.execute("INSERT INTO ipam.department VALUES ('OLD','이전 조직')")
            db.execute("INSERT INTO ipam.department_history(code,name,valid_from) VALUES ('OLD','이전 조직',now())")
        self.apply(self.body('REGISTER', root, vrf, name='조직 변경'))
        self.apply(self.body('ALLOCATE', src, vrf, department_code='OLD'))
        move = self.body('MOVE', src, vrf, from_department='OLD', destination=dest)
        pending = self.submit(move)
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.department_history SET valid_to=now() WHERE code='OLD'")
        self.approve(pending, status=404)
        self.call('changes/preview', body=move, status=404)
        self.submit(move, status=404)
        data = self.report(vrf)
        self.assertEqual(move['policy_version'], data['policy_version'])
        self.assertNotIn('OLD', [d['code'] for d in data['departments']])
        pool, = [r for r in data['pools'] if r['cidr'] == root]
        self.assertEqual([src], [l['cidr'] for l in pool['leaves'] if l['department_code'] == 'OLD'])
        self.assertEqual([], self.call('addresses', {'vrf': vrf, 'cidr': dest})['items'])
        self.apply(self.body('TRANSFER', src, vrf, from_department='OLD', department_code='DEV'))
        self.assertEqual('DEV', self.call('addresses', {'vrf': vrf, 'cidr': src})['items'][1]['managing_department_code'])

    def test_lifecycle_and_conflicts(self):
        import psycopg

        vrf = 'lab'
        root, left, right = '10.10.64.0/20', '10.10.64.0/21', '10.10.72.0/21'
        src, dst = '10.10.64.0/26', '10.10.72.0/26'

        def body(action, cidr, **fields):
            return self.body(action, cidr, vrf, **fields)

        self.apply(body('REGISTER', root, name='연구소'))
        self.apply(body('SPLIT', root))
        pool, = [r for r in self.report(vrf)['pools'] if r['cidr'] == root]
        self.assertEqual([left, right], [item['cidr'] for item in pool['leaves']])
        self.apply(body('HOLD', left))
        self.submit(body('MERGE', root), status=409)
        self.assertEqual(right, self.report(vrf, demand=2000)['recommendation']['cidr'])
        self.apply(body('UNHOLD', left))
        self.apply(body('MERGE', root))
        stale = self.submit(body('ALLOCATE', src, department_code='LAB'))
        self.apply(body('ALLOCATE', src, department_code='DEV'))
        self.approve(stale, status=409)
        self.submit({'vrf': vrf, 'action': 'DELEGATE', 'cidr': src, 'policy_version': self.report(vrf)['policy_version'],
                     'department_code': 'LAB', 'reason': '우회', 'ticket': 'IP-500'}, status=409)
        self.apply(body('TRANSFER', src, from_department='DEV', department_code='LAB'))
        self.apply(body('MOVE', src, from_department='LAB', destination=dst))
        self.assertEqual([], self.call('addresses', {'vrf': vrf, 'cidr': src})['items'])
        rows = self.call('addresses', {'vrf': vrf, 'cidr': dst})['items']
        self.assertEqual(64, len(rows))
        self.assertEqual('LAB', rows[1]['managing_department_code'])
        self.assertEqual('BLOCKED', rows[-1]['allocation'])
        self.submit(body('RECLAIM', dst, from_department='DEV'), status=409)
        reclaim = self.submit(body('RECLAIM', dst, from_department='LAB'))
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.allocation(address_id,state,valid_from)
                          SELECT id,'RESERVED',now()+interval '1 hour' FROM ipam.address
                          WHERE vrf='lab' AND ip='10.10.72.1'""")
        self.approve(reclaim, status=409)
        with psycopg.connect() as db:
            db.execute("""DELETE FROM ipam.allocation USING ipam.address a WHERE a.id=address_id
                          AND a.vrf='lab' AND a.ip='10.10.72.1' AND state='RESERVED'""")
        self.approve(reclaim)
        self.apply(body('ALLOCATE', dst, department_code='QA'))
        self.assertEqual('QA', self.call('addresses', {'vrf': vrf, 'cidr': dst})['items'][1]['managing_department_code'])
        with psycopg.connect() as db:
            self.assertEqual((2,), db.execute("""SELECT count(*) FROM ipam.address_lifecycle c JOIN ipam.address a
                ON a.id=c.address_id WHERE a.vrf='lab' AND a.ip='10.10.72.1'""").fetchone())
            self.assertEqual((0,), db.execute("""SELECT count(*) FROM ipam.change_request c LEFT JOIN ipam.outbox o
                ON o.audit_id=c.audit_id WHERE c.approved_at IS NOT NULL AND o.audit_id IS NULL""").fetchone())
