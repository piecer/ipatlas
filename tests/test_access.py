"""Policy administration against migrated, isolated PostgreSQL, never an external directory."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import unittest
from time import monotonic, sleep
from uuid import uuid4

from tests.test_live_read import CORE, LIVE, Client, SeededHTTP


@unittest.skipUnless(LIVE, 'requires synthetic access seed')
class AccessPolicy(unittest.TestCase):
    def setUp(self):
        import psycopg
        self.db = psycopg.connect()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

    def test_seeded_groups_and_inherited_permissions(self):
        from auth import authenticate
        self.assertTrue(self.db.execute("SELECT to_regclass('ipam.access_group')").fetchone()[0])
        from auth.policy import resolve
        for subject in ('manager', 'approver', 'soc', 'security', 'viewer'):
            current = resolve(self.db, subject)
            self.assertEqual(replace(current, revision=1), authenticate('Bearer demo-' + subject))
            self.assertNotIn('manage_access', current.actions)
        manager = resolve(self.db, 'manager')
        self.assertEqual(['managers'], [g.id for g in manager.groups])
        self.assertEqual({'operations', 'managers'}, {g.group_id for g in manager.grants})
        self.assertEqual({'manage_access'}, resolve(self.db, 'access').actions)
        self.assertIsNone(resolve(self.db, 'nobody'))

    def _use_scoped_reader(self):
        self.db.execute('CREATE ROLE scoped_reader')
        self.db.execute('GRANT USAGE ON SCHEMA ipam TO scoped_reader')
        self.db.execute('GRANT SELECT ON ALL TABLES IN SCHEMA ipam TO scoped_reader')
        self.db.execute('GRANT UPDATE(revision) ON ipam.access_state TO scoped_reader')
        self.db.execute('ALTER TABLE ipam.vrf ENABLE ROW LEVEL SECURITY')
        self.db.execute('SET LOCAL ROLE scoped_reader')

    def test_pool_capacity_requires_an_unfiltered_ledger_even_at_approval(self):
        from functools import partial

        import psycopg

        import workflow
        from api.pools import report
        from auth.policy import resolve

        db = self.db
        manager, reviewer = resolve(db, 'manager'), resolve(db, 'approver')
        params = {'vrf': 'lab'}
        body = {'action': 'POOL_REGISTER', 'vrf': 'lab', 'cidr': '10.10.192.128/25', 'name': '지점',
                'policy_version': report(db, manager, params)['policy_version'], 'reason': '신규 등록', 'ticket': 'LAB-01'}
        pending = workflow.submit(db, manager, body, str(uuid4()))
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('lab','10.10.192.1')")
        with self.assertRaisesRegex(workflow.ChangeError, 'POOL_CONFLICT'):
            workflow.preview(db, manager, body)
        db.execute('CREATE ROLE pool_reader')
        db.execute('GRANT USAGE ON SCHEMA ipam TO pool_reader')
        db.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ipam TO pool_reader')
        db.execute('GRANT USAGE ON ALL SEQUENCES IN SCHEMA ipam TO pool_reader')
        db.execute('ALTER TABLE ipam.address ENABLE ROW LEVEL SECURITY')
        db.execute('SET LOCAL ROLE pool_reader')
        db.execute('SET LOCAL row_security = on')
        self.assertEqual(db.execute("SELECT row_security_active('ipam.address')").fetchone(), (True,))
        operations = [partial(report, db, manager, params), partial(workflow.preview, db, manager, body),
                      partial(workflow.submit, db, manager, body, str(uuid4())),
                      partial(workflow.approve, db, reviewer, pending['change_id'], pending['diff_hash'])]
        for operation in operations:
            with self.subTest(operation=operation.func.__name__), db.transaction(force_rollback=True):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege) as denied:
                    operation()
                self.assertIn('row-level security', denied.exception.diag.message_primary or '')
        db.execute('RESET ROLE')
        self.assertEqual(db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s',
                                    (pending['change_id'],)).fetchone(), (None,))
        self.assertIsNone(db.execute("SELECT 1 FROM ipam.pool WHERE vrf='lab' AND cidr=%s", (body['cidr'],)).fetchone())

    def test_catalog_rejects_hidden_vrf_without_grants(self):
        from api.access import catalog
        from api.inputs import Problem
        from auth.policy import resolve
        from tests.vrf_fixture import insert_vrf

        with self.db.transaction(force_rollback=True):
            insert_vrf(self.db, 'ungranted', '172.20.0.0/16')
            full = catalog(self.db, False)
            self.assertIn('ungranted', full['vrfs'])
            self.assertFalse(any(g['vrf'] == 'ungranted' for g in full['grants']))
            self.db.execute("CREATE POLICY partial ON ipam.vrf FOR SELECT USING (vrf <> 'ungranted')")
            self._use_scoped_reader()
            self.assertIsNone(self.db.execute("SELECT 1 FROM ipam.vrf WHERE vrf='ungranted'").fetchone())
            self.assertEqual(resolve(self.db, 'security').vrfs, ('core',))
            with self.assertRaises(Problem) as error:
                catalog(self.db, False)
            self.assertEqual((503, 'UNAVAILABLE'), (error.exception.status, error.exception.code))

    def test_unreadable_network_never_leaves_effective_grants(self):
        from api.access import catalog
        from api.inputs import Problem
        from auth.policy import resolve

        with self.db.transaction(force_rollback=True):
            self.db.execute("CREATE POLICY partial ON ipam.vrf FOR SELECT USING (vrf='core')")
            self._use_scoped_reader()
            self.assertEqual(resolve(self.db, 'security').vrfs, ('core',))
            with self.subTest('actor'), self.assertRaisesRegex(RuntimeError, 'management scope'):
                resolve(self.db, 'manager')
            with self.subTest('directory'), self.assertRaisesRegex(Problem, 'UNAVAILABLE'):
                catalog(self.db, True)

    def test_invalid_grant_cannot_escape_the_vrf_through_the_catalog(self):
        from api.access import catalog
        from api.inputs import Problem
        from auth.policy import resolve

        with self.db.transaction(force_rollback=True):
            self.db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                               VALUES ('managers','core','172.20.0.0/16','{read,request}')""")
            with self.assertRaisesRegex(RuntimeError, 'management scope'):
                resolve(self.db, 'manager')
            with self.assertRaisesRegex(Problem, 'UNAVAILABLE'):
                catalog(self.db, True)

    def test_policy_limits_fail_closed_even_for_invalid_direct_sql(self):
        import psycopg
        from auth.policy import resolve
        from api.access import catalog
        from api.inputs import Problem
        with psycopg.connect(autocommit=True) as other, self.assertRaises(RuntimeError):
            resolve(other, 'manager')
        with self.db.transaction(force_rollback=True):
            self.db.execute("""INSERT INTO ipam.access_group(id,name)
                               SELECT 'overflow'||i, 'group' FROM generate_series(1,65) AS i""")
            with self.assertRaisesRegex(RuntimeError, 'policy size'):
                resolve(self.db, 'manager')
            with self.assertRaises(Problem) as error:
                catalog(self.db, True)
            self.assertEqual('POLICY_LIMIT', error.exception.code)
        with self.db.transaction(force_rollback=True):
            self.db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                               SELECT 'managers','core',('10.10.50.0'::inet + i)::cidr,ARRAY['read']
                               FROM generate_series(1,129) AS i""")
            with self.assertRaisesRegex(RuntimeError, 'grant count'):
                resolve(self.db, 'manager')
        with self.db.transaction(force_rollback=True):
            self.db.execute("UPDATE ipam.access_group SET parent_id='managers' WHERE id='operations'")
            with self.assertRaisesRegex(ValueError, 'hierarchy'):
                resolve(self.db, 'manager')


@unittest.skipUnless(LIVE, 'requires synthetic access seed')
class AccessHTTP(SeededHTTP):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        super().setUpClass()
        cls.url = cls.enterClassContext(serve(writes=True))

    def setUp(self):
        self.policy = self.call('access', role='access')

    def edit(self, op, status=200, **fields):
        payload = {'revision': self.policy['revision'], 'reason': '권한 시험', 'op': op, **fields}
        data = self.call('access', role='access', body=payload, status=status)
        if status == 200:
            self.assertEqual(self.policy['revision'] + 1, data['revision'])
            self.assertEqual((op, 'access', '권한 시험'), tuple(data['audit'][0][k] for k in ('op', 'actor', 'reason')))
            self.policy = data
        return data

    def group(self, gid, parent=None):
        self.edit('create_group', id=gid, name=gid, parent_id=parent)

    def user(self, subject, groups, *, update=False, enabled=True):
        self.edit('update_user' if update else 'create_user', subject=subject, name=subject,
                  groups=groups, enabled=enabled)

    def grant(self, gid, actions=('read',), *, vrf='core', cidr=CORE['cidr'], code=None):
        data = self.edit('add_grant', group_id=gid, vrf=vrf, cidr=cidr,
                         department_code=code, actions=list(actions))
        return max(g['id'] for g in data['grants'])

    def test_access_is_separate_and_read_only_is_enforced(self):
        from ops.http_test import serve
        self.assertTrue(self.policy['write_enabled'])
        self.edit('create_vrf', status=403, vrf='not-demo')
        self.edit('create_department', status=403, code='NOP', name='시험')
        self.assertEqual(['manage_access'], self.call('session', role='access')['actions'])
        self.call('addresses', CORE, role='access', status=403)
        for role in ('manager', 'viewer', 'soc', 'security', 'approver'):
            self.call('access', role=role, status=403, headers={'X-Group': 'access-admin'})
            self.call('access', role=role, body={}, status=403)
            self.call('access/history', role=role, status=403)
        self.call('access/history', role='auditor', status=403)
        self.call('access/history', role=None, status=401)
        self.call('access', role=None, status=401)
        self.call('access', role='not-registered', status=401)
        self.call('access', role='access', args={'vrf': 'core'}, status=422)
        with serve() as url:
            client = Client()
            client.url = url
            self.assertFalse(client.call('access', role='access')['write_enabled'])
            client.call('access/history', role='access')
            client.call('access', role='access', body={}, status=403)

    def test_history_boundaries_and_filters(self):
        import psycopg

        def history(**params):
            return self.call('access/history', params, role='access')

        for before in ('', '0', '01', '-2', '1.5', '9007199254740992', '1' * 127):
            self.call('access/history', {'before': before}, role='access', status=422)
        for bad in ({'actor': 'access'}, {'op': 'purge_user'}, {'target': '%'}, {'target': 'A' * 65},
                    {'op': 'create_group', 'target': 'A' * 33}, {'op': 'create_department', 'target': 'BAD.CODE'},
                    [('target', 'x'), ('target', 'x')]):
            self.call('access/history', bad, role='access', status=422)
        self.assertEqual([], history(before='1')['items'])
        group = 'history-team'
        self.group(group)
        revisions = []
        for i in range(21):
            self.edit('update_group', id=group, name=f'조직 {i}', parent_id=None)
            revisions.append(self.policy['revision'])
            if i == 10:
                self.group('history-team-2')
        query = {'op': 'update_group', 'target': group}
        first = history(**query)
        self.assertEqual(revisions[:0:-1], [r['revision'] for r in first['items']])
        self.assertEqual(revisions[1], first['next_before'])
        self.edit('update_group', id=group, name='바뀐 이름', parent_id='operations')
        second = history(**query, before=first['next_before'])
        self.assertEqual(self.policy['revision'], second['revision'])
        self.assertIsNone(second['next_before'])
        self.assertEqual([revisions[0]], [r['revision'] for r in second['items']])
        self.assertEqual([], history(target=group.upper())['items'])
        self.assertEqual('create_group', history(target=group, before=revisions[0])['items'][0]['op'])
        self.assertEqual('history-team-2', history(op='create_group')['items'][0]['target'])
        with psycopg.connect() as db:
            ids = db.execute('''SELECT request_id::text FROM ipam.access_audit
                WHERE target=%s AND op='update_group' AND revision<=%s ORDER BY revision DESC''',
                (group, revisions[-1])).fetchall()
        self.assertEqual(ids, [(r['request_id'],) for r in first['items'] + second['items']])
        latest = history(**query)['items'][0]
        self.assertEqual(('조직 20', None), (latest['before']['name'], latest['before']['parent_id']))
        self.assertEqual(('바뀐 이름', 'operations'), (latest['after']['name'], latest['after']['parent_id']))

    def test_history_keeps_original_values_after_removal(self):
        self.group('historic')
        self.user('historic-user', ['historic'])
        rule = self.grant('historic', ['read', 'history'], code='SEC')
        self.edit('revoke_grant', id=rule)
        self.user('historic-user', [], update=True, enabled=False)
        self.edit('delete_group', id='historic')
        result = self.call('access/history', role='access')
        removed, updated, revoked, added, created, original = result['items'][:6]
        self.assertEqual(original['after'], removed['before'])
        self.assertIsNone(removed['after'])
        self.assertEqual(created['after'], updated['before'])
        self.assertEqual(['historic'], updated['before']['groups'])
        self.assertEqual([], updated['after']['groups'])
        self.assertFalse(updated['after']['enabled'])
        self.assertEqual('SEC', revoked['before']['department_code'])
        self.assertEqual(added['after'], revoked['before'])
        self.assertEqual([revoked, added], self.call('access/history', {'target': str(rule)}, role='access')['items'])

    def test_history_projects_only_saved_public_fields(self):
        import psycopg

        self.group('audit-fields')
        revision = self.policy['revision']
        with psycopg.connect(autocommit=True) as db:
            (original,), = db.execute('SELECT after_data FROM ipam.access_audit WHERE revision=%s', (revision,)).fetchall()
            try:
                for patch in ({'unrelated': {'metadata': 1}}, {'name': {'bad': 'nested'}}, {'id': 'another'},
                              {'name': '긴' * 61}, {'protected': True}, {'parent_id': 'BAD ID'}):
                    db.execute('UPDATE ipam.access_audit SET after_data=%s WHERE revision=%s',
                               (psycopg.types.json.Jsonb(original | patch), revision))
                    if 'unrelated' in patch:
                        page = self.call('access/history', role='access')
                        self.assertEqual(original, page['items'][0]['after'])
                    else:
                        self.assertEqual('UNAVAILABLE', self.call('access/history', role='access', status=503)['code'])
            finally:
                db.execute('UPDATE ipam.access_audit SET after_data=%s WHERE revision=%s',
                           (psycopg.types.json.Jsonb(original), revision))

    def test_group_move_revoke_and_deactivate(self):
        self.group('ac-team', 'observers')
        self.group('ac-desk', 'ac-team')
        self.user('ac-test', ['ac-desk', 'observers'])
        info = self.call('session', role='ac-test')
        self.assertEqual(['lab'], info['vrfs'])
        self.assertEqual(['observers'], [g['group_id'] for g in info['grants']])
        self.assertEqual({'ac-desk', 'observers'}, {g['id'] for g in info['groups']})
        self.edit('update_group', id='ac-team', name='운영', parent_id='security-team')
        self.assertEqual(['core', 'lab'], self.call('session', role='ac-test')['vrfs'])
        self.user('ac-test', [], update=True)
        self.assertEqual([], self.call('session', role='ac-test')['actions'])
        self.call('addresses', CORE, role='ac-test', status=403)
        self.user('ac-test', ['ac-desk'], update=True, enabled=False)
        self.call('session', role='ac-test', status=401)
        self.user('ac-test', ['ac-desk'], update=True)
        self.assertEqual(['core'], self.call('session', role='ac-test')['vrfs'])

    def test_user_and_membership_changes_must_both_persist(self):
        import psycopg

        self.user('member-change', ['observers'])
        change = {'subject': 'member-change', 'name': '이동', 'enabled': True, 'groups': ['security-team', 'operations']}
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_member() RETURNS trigger LANGUAGE plpgsql
                          AS $$ BEGIN RETURN NULL; END $$''')
            try:
                db.execute('''CREATE TRIGGER skip_member BEFORE INSERT ON ipam.access_member
                              FOR EACH ROW WHEN (NEW.subject='member-change' AND NEW.group_id='security-team')
                              EXECUTE FUNCTION ipam.skip_member()''')
                db.execute('''CREATE TRIGGER skip_user BEFORE UPDATE ON ipam.access_user
                              FOR EACH ROW WHEN (NEW.subject='member-change' AND NOT NEW.enabled)
                              EXECUTE FUNCTION ipam.skip_member()''')
                for edit in (change, dict(change, enabled=False, groups=[])):
                    self.assertEqual('WRITE_FAILED', self.edit('update_user', 503, **edit)['code'])
                current = self.call('access', role='access')
                for key in ('users', 'revision', 'audit'):
                    self.assertEqual(self.policy[key], current[key])
            finally:
                db.execute('DROP TRIGGER IF EXISTS skip_member ON ipam.access_member')
                db.execute('DROP TRIGGER IF EXISTS skip_user ON ipam.access_user')
                db.execute('DROP FUNCTION ipam.skip_member()')
        self.edit('update_user', **change)
        self.assertEqual({'operations', 'security-team'},
                         {g['id'] for g in self.call('session', role='member-change')['groups']})

    def test_rules_do_not_form_cartesian_products_or_double_count(self):
        self.group('partial', 'security-team')
        self.grant('partial', cidr='10.10.10.128/25')
        self.grant('partial', cidr='10.10.10.192/26', code='BIZ')
        self.user('dual', ['partial', 'observers'])
        rows = self.call('addresses', CORE, role='dual')['items']
        expected = ['10.10.10.2'] + [f'10.10.10.{i}' for i in range(128, 256)]
        self.assertEqual(expected, [r['ip'] for r in rows])
        self.assertIsNone(rows[0]['managing_department_code'])
        self.assertEqual('BIZ', rows[1]['managing_department_code'])
        self.call('addresses', {'vrf': 'core', 'ip': '10.10.10.3'}, role='dual', status=404)
        for dimension in ('block', 'total', 'using', 'managing', 'department'):
            stats = self.call('rollups', {**CORE, 'group_by': dimension}, role='dual')
            self.assertEqual(len(expected), stats['total'])
            self.assertNotIn('IDC', str(stats))
        self.assertEqual(128, self.call('rollups', {'vrf': 'lab'}, role='dual')['total'])
        end = datetime.now(UTC)
        interval = {'from': (end - timedelta(days=1)).isoformat(), 'to': end.isoformat()}
        self.call('history', {'vrf': 'lab', 'ip': '10.10.10.128', **interval}, role='dual', status=404)
        self.call('addresses', {**CORE, 'as_of': interval['from'], 'vrf': 'lab'}, role='dual', status=404)
        past = self.call('addresses', {**CORE, 'as_of': interval['from']}, role='dual')
        self.assertEqual(['10.10.10.2'], [r['ip'] for r in past['items']])
        self.assertNotIn('IDC', str(past))
        self.assertEqual([], self.call('addresses', {**CORE, 'department_code': 'IDC'}, role='dual')['items'])
        query = {**CORE, 'limit': 2}
        page = self.call('addresses', query, role='dual')
        self.assertEqual(expected[:2], [r['ip'] for r in page['items']])
        more = {**query, 'cursor': page['next_cursor']}
        self.assertEqual(expected[2:4], [r['ip'] for r in self.call('addresses', more, role='dual')['items']])
        self.user('dual', ['security-team'], update=True)
        self.call('addresses', more, role='dual', status=409)
        self.assertEqual(1, self.call('rollups', CORE, role='dual')['total'])

    def test_revoked_requester_cannot_be_approved_or_replayed(self):
        self.group('writers')
        rule = self.grant('writers', ['read', 'request'], cidr='10.10.10.0/25')
        self.grant('writers', vrf='lab')
        self.grant('writers', cidr='10.10.10.128/25')
        self.user('writer', ['writers'])
        payload = dict(action='ASSIGN', vrf='core', ip='10.10.10.8', department_code='DEV', address_version=0,
                       policy_version=1, ticket='ACL-1', reason='권한 시험', purpose='test')
        self.call('changes/preview', body={**payload, 'vrf': 'lab'}, role='writer', status=404)
        delegate = {**CORE, 'action': 'DELEGATE', 'department_code': 'DEV', 'policy_version': 1,
                    'reason': '범위 밖', 'ticket': 'ACL-2'}
        self.call('changes/preview', body=delegate, role='writer', status=404)
        key = {'Idempotency-Key': str(uuid4())}
        stale = {**key, 'X-Access-Revision': str(self.policy['revision'] - 1)}
        denied = self.call('changes', body=payload, role='writer', status=409, headers=stale)
        self.assertEqual('POLICY_STALE', denied['code'])
        change = self.call('changes', body=payload, role='writer', status=202, headers=key)
        path = 'changes/' + change['change_id']
        route = 'changes/{id}'
        self.edit('revoke_grant', id=rule)
        self.call('changes', body=payload, role='writer', status=403, headers=key)
        self.call(path, role='writer', route=route, status=403)
        response = self.call(path + '/approve', role='approver', route=route + '/approve', status=409,
                             body={'diff_hash': change['diff_hash']})
        self.assertEqual('REQUESTER_REVOKED', response['code'])
        self.user('writer', ['managers'], update=True, enabled=False)
        self.call('session', role='writer', status=401)
        self.call(path + '/approve', role='approver', route=route + '/approve', status=409,
                  body={'diff_hash': change['diff_hash']})
        self.edit('delete_user', subject='writer')
        self.call('changes', body=payload, role='writer', status=401, headers=key)
        denied = self.call(path + '/approve', role='approver', route=route + '/approve', status=409,
                           body={'diff_hash': change['diff_hash']})
        self.assertEqual('REQUESTER_REVOKED', denied['code'])
        pending = self.call(path, role='approver', route=route)
        self.assertEqual(pending['requester'], 'writer')
        self.assertIsNone(pending['audit_id'])
        self.assertEqual('FREE', self.call('addresses', {'vrf': 'core', 'ip': payload['ip']})['items'][0]['allocation'])

    def test_concurrent_edit_stale_revision_and_atomic_audit(self):
        import psycopg
        revision = self.policy['revision']

        def run(i):
            return self.call('access', role='access', status=(200, 409), body={
                'revision': revision, 'op': 'create_group', 'id': f'race{i}', 'parent_id': None,
                'reason': '동시 편집', 'name': 'race'})
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, [0, 1]))
        self.assertEqual(['POLICY_STALE'], [d['code'] for d in results if 'code' in d])
        events = self.call('access/history', role='access')['items']
        self.assertEqual([revision + 1], [r['revision'] for r in events if r['revision'] > revision])
        with psycopg.connect() as db:
            self.assertEqual((1,), db.execute("SELECT count(*) FROM ipam.access_group WHERE id IN ('race0','race1')").fetchone())
            self.assertEqual([(None, 'race')], db.execute("""SELECT before_data, after_data->>'name'
                         FROM ipam.access_audit WHERE revision=%s""", (revision + 1,)).fetchall())
            db.execute('''CREATE FUNCTION ipam.block_access_audit() RETURNS trigger LANGUAGE plpgsql
                          AS $$ BEGIN RETURN NULL; END $$;
                          CREATE TRIGGER block_access_audit BEFORE INSERT ON ipam.access_audit
                          FOR EACH ROW EXECUTE FUNCTION ipam.block_access_audit()''')
        try:
            self.policy = self.call('access', role='access')
            result = self.edit('create_group', 503, id='unaudited', name='오류', parent_id=None)
            self.assertEqual('AUDIT_UNAVAILABLE', result['code'])
            current = self.call('access', role='access')
            for field in ('groups', 'audit', 'revision'):
                self.assertEqual(current[field], self.policy[field])
            self.assertEqual(events, self.call('access/history', role='access')['items'])
        finally:
            with psycopg.connect() as db:
                db.execute('DROP TRIGGER block_access_audit ON ipam.access_audit; DROP FUNCTION ipam.block_access_audit()')

    def test_read_waiting_for_revocation_rechecks_new_snapshot(self):
        import psycopg
        from auth.policy import resolve
        from api.access import update

        self.user('revoking', ['observers'])
        target = {'vrf': 'lab', 'ip': '10.10.10.128'}
        self.call('addresses', target, role='revoking')
        with ThreadPoolExecutor(max_workers=1) as pool, psycopg.connect() as db:
            actor = resolve(db, 'access', edit=True)
            update(db, actor, {'op': 'update_user', 'subject': 'revoking', 'name': '회수',
                               'enabled': False, 'groups': ['observers'], 'reason': '회수 시험',
                               'revision': actor.revision}, uuid4())
            reading = pool.submit(self.call, 'addresses', target, role='revoking', status=401)
            deadline = monotonic() + 2
            while not db.execute('''SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
                                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                self.assertLess(monotonic(), deadline, 'reader never reached policy lock')
                db.execute('SELECT pg_stat_clear_snapshot()')
                sleep(0.01)
            db.commit()
            self.assertEqual('UNAUTHENTICATED', reading.result(timeout=5)['code'])

    def test_strict_mutations_depth_protection_and_empty_delete(self):
        last = None
        for i in range(8):
            self.group(f'tier{i}', last)
            last = f'tier{i}'
        self.edit('create_group', 422, id='one-more', parent_id=last, name='too deep')
        for parent in (last, 'tier0', 'operations', 'missing'):
            self.edit('update_group', 422, id='tier0', name='moved', parent_id=parent)
        self.edit('delete_group', 409, id='tier0')
        self.edit('delete_group', id=last)
        self.edit('delete_group', 404, id=last)
        self.edit('create_group', 409, id='tier0', parent_id=None, name='duplicate')
        self.edit('update_group', 409, id='tier0', parent_id=None, name='tier0')
        self.edit('delete_group', 403, id='access-admin')
        self.edit('create_group', 403, id='bypass', name='bad', parent_id='access-admin')
        self.edit('update_user', 403, subject='access', name='bad', enabled=False, groups=[])
        default = dict(subject='bad', name='bad', enabled=True, groups=['managers'])
        self.edit('create_user', 403, **{**default, 'groups': ['access-admin']})
        for change in ({'groups': ['missing']}, {'groups': ['managers'] * 2}, {'enabled': 1}, {'revision': True},
                       {'subject': ' bad'}, {'reason': '  '}, {'name': '\0'}, {'actions': ['approve']}):
            self.edit('create_user', 422, **{**default, **change})
        grant = dict(group_id='tier1', department_code=None, actions=['read'], **CORE)
        for change in ({'vrf': 'hidden'}, {'cidr': '10.10.1.1/24'}, {'cidr': '0.0.0.0/0'}, {'cidr': '10.20.0.0/16'},
                       {'actions': ['approve']}, {'actions': ['read'] * 2}, {'department_code': 'missing'},
                       {'actions': ['read', 'manage_access']}, {'group_id': 'missing'}):
            self.edit('add_grant', 422, **{**grant, **change})
        self.edit('add_grant', 403, **{**grant, 'group_id': 'access-admin'})
        self.edit('add_grant', **grant)
        self.edit('add_grant', 409, **grant)
        self.edit('revoke_grant', 422, id=True)
