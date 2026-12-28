"""Administrator pool lifecycle using the real approval endpoints in a private database."""
import os
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network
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

    def test_approval_only_access_to_own_history_is_limited_to_in_scope_pools(self):
        import psycopg

        import workflow
        from auth.policy import resolve
        from tests.test_live_read import CORE

        row = self.call('addresses', {**CORE, 'allocation': 'FREE', 'activity': 'QUIET'})['items'][-1]
        body = {'action': 'ASSIGN', 'vrf': 'core', 'ip': row['ip'], 'address_version': row['address_version'],
                'policy_version': row['policy_version'], 'department_code': 'DEV', 'purpose': '시험',
                'ticket': 'IP-508', 'reason': '주소 신청'}
        with psycopg.connect() as db, db.transaction(force_rollback=True):
            address = workflow.submit(db, resolve(db, 'manager'), body, str(uuid4()))
            db.execute("UPDATE ipam.access_grant SET actions='{read,approve}' WHERE group_id='managers'")
            actor = resolve(db, 'manager')
            self.assertNotIn('request', actor.actions)
            self.assertEqual(address, workflow.get_change(db, resolve(db, 'approver'), address['change_id']))
            with self.assertRaisesRegex(workflow.ChangeError, 'NOT_FOUND'):
                workflow.get_change(db, actor, address['change_id'])

            change_id = str(UUID(int=1))
            self.assertEqual('POOL_HOLD', workflow.get_change(db, actor, change_id)['payload']['action'])
            db.execute('''UPDATE ipam.change_request SET payload=payload ||
                          '{"action":"POOL_MOVE","from_department":"DEV","destination":"10.11.0.0/24"}'::jsonb
                          WHERE change_id=%s''', (change_id,))
            with self.assertRaisesRegex(workflow.ChangeError, 'NOT_FOUND'):
                workflow.get_change(db, actor, change_id)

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
                      {'root': AREA}, {'root': '10.10.0.1/24', 'demand': '1'}, {'root': '10.10.0.0/33', 'demand': '1'}]:
            self.call('pools', {'vrf': 'core', **extra}, status=422)
        self.call('pools', {'vrf': 'core', 'root': '10.10.0.0/25', 'demand': '1'}, status=404)
        self.call('pools', {'vrf': 'other'}, status=404)
        body = self.body('REGISTER', '10.10.64.0/18', name='등록')
        for change in [{'cidr': '10.10.0.1/15'}, {'cidr': '10.10.64.1/18'}, {'cidr': '::/16'},
                       {'name': ' '}, {'name': 'x' * 61}, {'department_code': 'DEV'}, {'policy_version': True}]:
            self.call('changes/preview', body={**body, **change}, status=422)
        for cidr in ('10.11.0.0/16', '10.10.0.0/15', '0.0.0.0/0'):
            self.call('changes/preview', body=dict(body, cidr=cidr), status=(403, 404))

    @staticmethod
    def configure(db, vrf, scope):
        db.execute('INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)', (vrf, scope))
        db.execute('INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,1,now())', (vrf,))
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
                      ('managers',%s,%s,'{read,request,approve}'), ('approvers',%s,%s,'{read,approve}')""",
                   (vrf, scope, vrf, scope))

    def test_own_pool_history_after_expansion_and_approval_regrant(self):
        import psycopg

        db = self.enterContext(psycopg.connect(autocommit=True))
        self.addCleanup(db.execute, "DELETE FROM ipam.access_grant WHERE vrf IN ('widen','sibling')")
        self.configure(db, 'widen', AREA)
        db.execute("UPDATE ipam.access_grant SET actions='{read,request}' WHERE vrf='widen'")
        body = self.body('REGISTER', '10.10.128.0/24', 'widen', name='확장 전')
        pending = self.submit(body)
        path = 'changes/' + pending['change_id']
        self.assertEqual(pending, self.call(path, route='changes/{id}'))
        self.call(path, role='approver', route='changes/{id}', status=404)

        with db.transaction():
            db.execute("SET LOCAL ipam.expand_vrf='yes'")
            db.execute("UPDATE ipam.vrf SET management_cidr='10.10.0.0/15' WHERE vrf='widen'")
        # Neither the same /15 in another VRF nor approval over the old /16 suffices.
        self.configure(db, 'sibling', '10.10.0.0/15')
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                      VALUES ('managers','widen','10.10.0.0/16','{read,approve}')""")
        self.call(path, route='changes/{id}', status=404)
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                      VALUES ('managers','widen','10.10.0.0/15','{read,approve}')""")
        page = self.report('widen', view='history')
        self.assertEqual('10.10.0.0/15', page['scope'])
        self.assertEqual([pending['change_id']], [item['change_id'] for item in page['history']])
        self.assertEqual(pending, self.call(path, route='changes/{id}'))
        self.assertEqual('SELF_APPROVAL', self.approve(pending, 'manager', 403)['code'])
        self.submit(body, status=404)

        db.execute("""UPDATE ipam.access_grant SET department_code='DEV'
                      WHERE vrf='widen' AND cidr='10.10.0.0/15'""")
        self.call('pools', {'vrf': 'widen', 'view': 'history'}, status=404)
        self.call(path, route='changes/{id}', status=404)

    def test_every_ipv4_prefix_uses_normal_request_and_approval(self):
        import psycopg

        import workflow
        from auth.policy import resolve

        with psycopg.connect() as db:
            for bits in range(33):
                net = IPv4Network(f'255.255.255.255/{bits}', strict=False)
                with self.subTest(net=net), db.transaction(force_rollback=True):
                    self.configure(db, 'span', str(net))
                    manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
                    body = {'action': 'POOL_REGISTER', 'vrf': 'span', 'cidr': str(net), 'name': '관리망',
                            'policy_version': 1, 'ticket': 'IP-503', 'reason': '정렬 범위'}
                    pending = workflow.submit(db, manager, body, str(uuid4()))
                    self.assertEqual(('PENDING', 1 << (32 - bits)), (pending['status'], pending['affected_count']))
                    self.assertEqual([], db.execute("SELECT cidr FROM ipam.pool WHERE vrf='span'").fetchall())
                    result = workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
                    self.assertEqual(('APPLIED', net.num_addresses), (result['status'], result['affected_count']))
                    self.assertEqual([(net, net, 'FREE')], db.execute(
                        "SELECT root,cidr,state FROM ipam.pool_leaf WHERE vrf='span'").fetchall())
                    self.assertEqual((0,), db.execute("SELECT count(*) FROM ipam.address WHERE vrf='span'").fetchone())
                    self.assertEqual((net.num_addresses, str(net)), db.execute('''
                        SELECT (a.after_data->>'affected_count')::bigint,o.event->>'affected_cidr'
                        FROM ipam.audit a JOIN ipam.outbox o ON o.audit_id=a.id WHERE a.id=%s
                    ''', (result['audit_id'],)).fetchone())

    def test_sparse_http_lifecycle_and_single_host_root(self):
        import psycopg

        db = self.enterContext(psycopg.connect(autocommit=True))
        self.addCleanup(db.execute, "DELETE FROM ipam.access_grant WHERE vrf IN ('world','single')")
        for vrf, cidr in (('world', '0.0.0.0/0'), ('single', '255.255.255.255/32')):
            self.configure(db, vrf, cidr)
            result = self.apply(self.body('REGISTER', cidr, vrf, name='상위'))
            self.assertEqual(IPv4Network(cidr).num_addresses, result['affected_count'])
            fit = self.report(vrf, root=cidr, demand=1)['recommendation']
            self.assertEqual((cidr, 1), (fit['root'], fit['usable']))
        whole, half = '0.0.0.0/0', '128.0.0.0/1'
        for action, block in [('SPLIT', whole), ('HOLD', half), ('UNHOLD', half), ('MERGE', whole)]:
            applied = self.apply(self.body(action, block, 'world'))
            self.assertEqual(IPv4Network(block).num_addresses, applied['affected_count'])
        self.assertEqual('0.0.0.0/16', self.report('world', root=whole, demand=65534)['recommendation']['cidr'])
        self.submit(self.body('ALLOCATE', '0.0.0.0/15', 'world', department_code='DEV'), status=422)
        self.assertEqual((0,), db.execute("SELECT count(*) FROM ipam.address WHERE vrf='world'").fetchone())
        self.apply(self.body('ALLOCATE', '255.255.255.255/32', 'single', department_code='DEV'))
        leaf, = self.report('single')['pools'][0]['leaves']
        self.assertEqual(('DELEGATED', 1, 0), (leaf['state'], leaf['registered'], leaf['blocked']))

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

    def test_approval_rejects_missing_sibling_in_target_root(self):
        import psycopg

        import workflow
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            root, left, right = '192.0.2.0/24', '192.0.2.0/25', '192.0.2.128/25'
            self.configure(db, 'partition', root)
            manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
            body = {'vrf': 'partition', 'cidr': root, 'ticket': 'IP-509', 'reason': '분할 검증'}
            for change in (dict(body, action='POOL_REGISTER', policy_version=1, name='대역'),
                           dict(body, action='POOL_SPLIT', policy_version=2)):
                pending = workflow.submit(db, manager, change, str(uuid4()))
                workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
            hold = dict(body, action='POOL_HOLD', policy_version=3, cidr=left)
            pending = workflow.submit(db, manager, hold, str(uuid4()))
            self.assertEqual(1, db.execute("DELETE FROM ipam.pool_leaf WHERE vrf='partition' AND cidr=%s",
                                           (right,)).rowcount)
            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_CONFLICT') as refused:
                workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
            self.assertEqual(409, refused.exception.status)
            self.assertEqual([(IPv4Network(left), 'FREE')], db.execute(
                "SELECT cidr,state FROM ipam.pool_leaf WHERE vrf='partition'").fetchall())
            self.assertEqual([(3,)], db.execute(
                "SELECT version FROM ipam.policy_history WHERE vrf='partition' AND valid_to IS NULL").fetchall())
            self.assertEqual(pending, workflow.get_change(db, reviewer, pending['change_id']))

    def delegated_host(self, db):
        self.configure(db, 'owned', '192.0.2.5/32')
        db.execute("INSERT INTO ipam.pool VALUES ('owned','192.0.2.5/32','단일 주소')")
        db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state,department_code)
                      SELECT vrf,cidr,cidr,'DELEGATED','DEV' FROM ipam.pool WHERE vrf='owned'""")
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                      SELECT vrf,cidr,department_code,now()-interval '1 day' FROM ipam.pool_leaf WHERE vrf='owned'""")
        db.execute("""INSERT INTO ipam.address(vrf,ip,pool_root)
                      SELECT vrf,cidr,cidr FROM ipam.pool WHERE vrf='owned'""")
        db.execute("""INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                      SELECT id,now() FROM ipam.address WHERE vrf='owned'""")

    def historical_host(self, db):
        import psycopg

        at = datetime(2024, 1, 1, tzinfo=UTC)

        # Pin only snapshot's clock read. Inventory and ownership still run
        # their real SQL with PostgreSQL's unmodified statement clock.
        class SnapshotClock(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                if query == 'SELECT clock_timestamp()':
                    return super().execute('SELECT %s::timestamptz', (at,), **kwargs)
                return super().execute(query, params, **kwargs)

        self.delegated_host(db)
        before = at - timedelta(days=1)
        db.execute("UPDATE ipam.policy_history SET valid_from=%s WHERE vrf='owned'", (before,))
        db.execute("UPDATE ipam.prefix SET valid_from=%s WHERE vrf='owned'", (before,))
        db.execute("""UPDATE ipam.address_lifecycle c SET valid_from=%s FROM ipam.address a
                      WHERE c.address_id=a.id AND a.vrf='owned'""", (at,))
        db.cursor_factory = SnapshotClock
        return at

    def test_delegate_checks_missing_leaf_at_snapshot(self):
        import psycopg

        import workflow
        from auth.policy import resolve
        from workflow import pools

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            at = self.historical_host(db)
            manager = resolve(db, 'manager')
            body = {'action': 'DELEGATE', 'vrf': 'owned', 'cidr': '192.0.2.5/32', 'department_code': 'QA',
                    'policy_version': 1, 'ticket': 'IP-511', 'reason': '위임 시점 확인'}
            self.assertEqual(1, db.execute("DELETE FROM ipam.pool_leaf WHERE vrf='owned'").rowcount)
            end = at + timedelta(microseconds=1)
            self.assertEqual((at, end), db.execute("""
                UPDATE ipam.address_lifecycle c SET valid_to=%s FROM ipam.address a
                WHERE c.address_id=a.id AND a.vrf='owned' RETURNING c.valid_from,c.valid_to
            """, (end,)).fetchone())
            (now,), = db.execute('SELECT statement_timestamp()').fetchall()
            self.assertLess(end, now)
            key = str(uuid4())
            with self.assertRaisesRegex(workflow.ChangeError, '^POOL_OWNER$') as refused:
                workflow.submit(db, manager, body, key)
            self.assertEqual(409, refused.exception.status)
            self.assertIsNone(db.execute('SELECT FROM ipam.change_request WHERE request_key=%s', (key,)).fetchone())

            # Inactive hosts fail snapshot history before planning. Probe the
            # ownership query alone immediately outside the lifetime.
            for outside in (at - timedelta(microseconds=1), end):
                with self.subTest(outside=outside):
                    pools.check_owner(db, body, IPv4Network(body['cidr']), outside)

            # A genuine legacy address at the same instant remains delegable.
            db.execute("UPDATE ipam.address SET pool_root=NULL WHERE vrf='owned'")
            pending = workflow.submit(db, manager, body, key)
            self.assertEqual(('PENDING', workflow.stamp(at), 1),
                             (pending['status'], pending['as_of'], pending['affected_count']))

    def test_ordinary_changes_check_prefix_at_snapshot(self):
        import psycopg

        import workflow
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            at = self.historical_host(db)
            tick = timedelta(microseconds=1)
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                          VALUES ('owned-scope','TEST','owned','192.0.2.5/32')""")
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('owned-scope',%s,%s,%s,'COMPLETE','OK')""", (at - timedelta(days=31), at, at))
            manager = resolve(db, 'manager')
            assign = {'action': 'ASSIGN', 'vrf': 'owned', 'ip': '192.0.2.5', 'address_version': 0,
                      'department_code': 'DEV', 'purpose': '시험', 'policy_version': 1,
                      'ticket': 'IP-513', 'reason': '위임 경계 확인'}
            reserve = dict(assign, action='RESERVE', valid_to=workflow.stamp(at + timedelta(days=1)))
            for start, end, active in ((at, at + tick, True), (at - tick, at, False), (at + tick, None, False)):
                self.assertEqual(1, db.execute("""UPDATE ipam.prefix SET valid_from=%s,valid_to=%s
                                                 WHERE vrf='owned'""", (start, end)).rowcount)
                for body in (assign, reserve):
                    with self.subTest(action=body['action'], start=start, end=end), db.transaction(force_rollback=True):
                        if active:
                            pending = workflow.submit(db, manager, body, str(uuid4()))
                            self.assertEqual(('PENDING', workflow.stamp(at)), (pending['status'], pending['as_of']))
                        else:
                            with self.assertRaisesRegex(workflow.ChangeError, '^POOL_OWNER$') as refused:
                                workflow.submit(db, manager, body, str(uuid4()))
                            self.assertEqual(409, refused.exception.status)

    def test_ordinary_changes_require_complete_pool_ownership(self):
        import psycopg

        import workflow
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            self.delegated_host(db)
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                          VALUES ('owned-scope','TEST','owned','192.0.2.5/32',300)""")
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('owned-scope',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
            manager = resolve(db, 'manager')
            common = {'vrf': 'owned', 'policy_version': 1, 'ticket': 'IP-510', 'reason': '소유 확인'}
            delegate = dict(common, action='DELEGATE', cidr='192.0.2.5/32', department_code='QA')
            assign = dict(common, action='ASSIGN', ip='192.0.2.5', address_version=0,
                          department_code='DEV', purpose='시험')
            reserve = dict(assign, action='RESERVE', valid_to='2099-01-01T00:00:00Z')
            for body in (assign, reserve):
                self.assertEqual('PREVIEW', workflow.preview(db, manager, body)['status'])
            for fault in ("DELETE FROM ipam.pool_leaf WHERE vrf='owned'",
                          "UPDATE ipam.address SET pool_root=NULL WHERE vrf='owned'",
                          "DELETE FROM ipam.prefix WHERE vrf='owned'"):
                with db.transaction(force_rollback=True):
                    self.assertEqual(1, db.execute(fault).rowcount)
                    for body in (delegate, assign, reserve):
                        with self.subTest(fault=fault, action=body['action']):
                            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_OWNER') as refused:
                                workflow.submit(db, manager, body, str(uuid4()))
                            self.assertEqual(409, refused.exception.status)
            db.execute("UPDATE ipam.address SET pool_root=NULL WHERE vrf='owned'")
            db.execute("UPDATE ipam.pool_leaf SET state='LEGACY',department_code=NULL WHERE vrf='owned'")
            for body in (delegate, assign, reserve):
                self.assertEqual('PREVIEW', workflow.preview(db, manager, body)['status'])

    def test_capacity_requires_current_delegation_and_host_ownership(self):
        import psycopg

        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            self.delegated_host(db)
            manager = resolve(db, 'manager')
            params = {'vrf': 'owned', 'demand': '1'}
            # Neither an inherited owner nor the same delegation in another VRF suffices.
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) VALUES
                          ('owned','192.0.0.0/15','DEV',now()), ('lab','192.0.2.5/32','DEV',now())""")
            leaf, = report(db, manager, params)['pools'][0]['leaves']
            self.assertEqual(('DEV', 1), (leaf['department_code'], leaf['registered']))
            for fault in ("DELETE FROM ipam.prefix WHERE vrf='owned' AND network='192.0.2.5/32'",
                          "UPDATE ipam.prefix SET valid_to=now() WHERE vrf='owned' AND network='192.0.2.5/32'",
                          ("UPDATE ipam.prefix SET valid_from=now()+interval '1 day' "
                           "WHERE vrf='owned' AND network='192.0.2.5/32'"),
                          "UPDATE ipam.prefix SET department_code='QA' WHERE vrf='owned' AND network='192.0.2.5/32'",
                          "UPDATE ipam.address SET pool_root=NULL WHERE vrf='owned'",
                          "UPDATE ipam.pool_leaf SET state='LEGACY',department_code=NULL WHERE vrf='owned'"):
                with self.subTest(fault=fault), db.transaction(force_rollback=True):
                    self.assertEqual(1, db.execute(fault).rowcount)
                    self.assertEqual('history', report(db, manager, {'vrf': 'owned', 'view': 'history'})['view'])
                    with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE') as refused:
                        report(db, manager, params)
                    self.assertEqual(409, refused.exception.status)

    def test_out_of_scope_pool_is_not_a_source_of_capacity(self):
        import psycopg

        import workflow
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
            # A target can be in scope while its enclosing root is not.
            self.configure(db, 'narrow', '192.0.2.128/25')
            db.execute("INSERT INTO ipam.pool VALUES ('narrow','192.0.2.0/24','범위 밖')")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                          VALUES ('narrow','192.0.2.0/24','192.0.2.0/24','FREE')""")
            body = {'action': 'POOL_HOLD', 'vrf': 'narrow', 'cidr': '192.0.2.128/25',
                    'policy_version': 1, 'ticket': 'IP-507', 'reason': '범위 확인'}
            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_CONFLICT'):
                workflow.preview(db, resolve(db, 'manager'), body)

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

    def test_legacy_protection_at_world_end_and_inside_narrow_scopes(self):
        import psycopg

        import workflow
        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            self.configure(db, 'wide', '0.0.0.0/0')
            self.configure(db, 'tiny', '192.0.2.252/30')
            self.configure(db, 'host', '192.0.2.255/32')
            db.execute("""INSERT INTO ipam.address(vrf,ip) VALUES ('wide','0.0.0.1'),
                          ('tiny','192.0.2.254'), ('host','192.0.2.254')""")
            db.execute("""INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                          SELECT id,now() FROM ipam.address WHERE vrf IN ('wide','tiny','host')""")
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) VALUES
                          ('wide','255.255.255.255/32','LAB',now()+interval '1 day'),
                          ('host','192.0.0.0/16','DEV',now())""")
            actor = resolve(db, 'manager')
            body = {'action': 'POOL_REGISTER', 'vrf': 'wide', 'name': '끝 구간',
                    'policy_version': 1, 'ticket': 'IP-504', 'reason': '보호'}
            for vrf, expected in [('wide', [('0.0.0.0/24', 1), ('255.255.255.0/24', 0)]),
                                  ('tiny', [('192.0.2.252/30', 1)]), ('host', [('192.0.2.255/32', 0)])]:
                data = report(db, actor, {'vrf': vrf})
                self.assertEqual(expected, [(row['cidr'], row['registered']) for row in data['legacy']])
                workflow.preview(db, actor, dict(body, vrf=vrf, cidr=data['scope']))
            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_CONFLICT'):
                workflow.preview(db, actor, dict(body, cidr='255.255.255.0/32'))
            # A later import must also invalidate a smaller, previously free root.
            db.execute("INSERT INTO ipam.pool VALUES ('wide','255.255.254.0/32','단일')")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                          VALUES ('wide','255.255.254.0/32','255.255.254.0/32','FREE')""")
            fit = report(db, actor, {'vrf': 'wide', 'demand': '1'})['recommendation']
            self.assertEqual('255.255.254.0/32', fit['cidr'])
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('wide','255.255.254.255')")
            with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                report(db, actor, {'vrf': 'wide', 'demand': '1'})

    def test_local_delegations_and_imports_never_truncate_legacy(self):
        import psycopg

        import workflow
        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            self.configure(db, 'region', '10.0.0.0/8')
            actor = resolve(db, 'manager')
            params = {'vrf': 'region'}
            body = {'action': 'POOL_REGISTER', 'vrf': 'region', 'cidr': '10.0.0.0/8', 'name': '광역',
                    'policy_version': 1, 'ticket': 'IP-505', 'reason': '보호 한도'}
            db.execute("""INSERT INTO ipam.address(vrf,ip) SELECT 'region','10.0.0.0'::inet + i*256
                          FROM generate_series(0,255) i""")
            self.assertEqual(256, len(report(db, actor, params)['legacy']))
            workflow.preview(db, actor, body)
            for extra in ("INSERT INTO ipam.address(vrf,ip) VALUES ('region','10.255.255.255')",
                          "INSERT INTO ipam.prefix VALUES ('region','10.192.0.0/10','DEV',now(),NULL)"):
                with self.subTest(extra=extra), db.transaction(force_rollback=True):
                    db.execute(extra)
                    with self.assertRaisesRegex(Problem, 'POOL_LIMIT'):
                        report(db, actor, params)
                    with self.assertRaisesRegex(workflow.ChangeError, 'POOL_LIMIT'):
                        workflow.submit(db, actor, body, str(uuid4()))

    def test_root_limit_blocks_257th_registration_and_incomplete_read(self):
        import psycopg

        import workflow
        from api.inputs import Problem
        from api.pools import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            self.configure(db, 'many', '192.0.0.0/16')
            manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
            db.execute("""INSERT INTO ipam.pool SELECT 'many',network('192.0.0.0'::inet+i),'구간'
                          FROM generate_series(0,254) i""")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                          SELECT vrf,cidr,cidr,'FREE' FROM ipam.pool WHERE vrf='many'""")
            body = {'action': 'POOL_REGISTER', 'vrf': 'many', 'cidr': '192.0.1.0/32', 'name': '초과',
                    'policy_version': 1, 'ticket': 'IP-506', 'reason': '등록 한도'}
            pending = workflow.submit(db, manager, body, str(uuid4()))
            db.execute("INSERT INTO ipam.pool VALUES ('many','192.0.0.255/32','마지막')")
            db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                          VALUES ('many','192.0.0.255/32','192.0.0.255/32','FREE')""")
            self.assertEqual(256, len(report(db, manager, {'vrf': 'many'})['pools']))
            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_LIMIT'):
                workflow.approve(db, reviewer, pending['change_id'], pending['diff_hash'])
            with self.assertRaisesRegex(workflow.ChangeError, 'POOL_LIMIT'):
                workflow.submit(db, manager, body, str(uuid4()))
            self.assertEqual((256,), db.execute("SELECT count(*) FROM ipam.pool WHERE vrf='many'").fetchone())
            db.execute("INSERT INTO ipam.pool VALUES ('many','192.0.1.0/32','범위 초과')")
            with self.assertRaisesRegex(Problem, 'POOL_LIMIT'):
                report(db, manager, {'vrf': 'many'})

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
        from api.inputs import Problem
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
            with db.transaction(force_rollback=True):
                db.execute("INSERT INTO ipam.pool VALUES ('edge','10.10.4.0/32','C')")
                db.execute("""INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                              VALUES ('edge','10.10.4.0/32','10.10.4.0/32','FREE')""")
                with self.assertRaisesRegex(Problem, 'POOL_LIMIT'):
                    report(db, actor, dict(params, demand='2'))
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
