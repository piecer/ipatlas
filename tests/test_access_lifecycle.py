"""Administrator lifecycle through the real HTTPS account profile and a private DB."""
import ssl
import unittest
from contextlib import closing
from secrets import token_urlsafe

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Lifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops import accounts

        cls.enterClassContext(private_db())
        tls = cls.enterClassContext(tls_material())
        cls.context = ssl.create_default_context(cafile=str(tls[0]))
        cls.secret = token_urlsafe(24)
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, cls.secret)
        cls.base = cls.enterClassContext(server(tls=tls))
        cls.readonly = cls.enterClassContext(server(tls=tls, writes=False))

    def client(self, base=None):
        return self.enterContext(closing(Browser(base or self.base, verify=self.context)))

    def setUp(self):
        self.admin = self.client()
        self.admin.login('access', self.secret)
        self.state = self.admin.api('access')

    def edit(self, op, status=200, **fields):
        payload = {'revision': self.state['revision'], 'op': op, 'reason': '조직 변경', **fields}
        data = self.admin.api('access', payload, status)
        if status == 200:
            self.assertEqual(self.state['revision'] + 1, data['revision'])
            self.assertEqual(data['audit'][0]['op'], op)
            self.state = data
        else:
            self.assertEqual(self.state['revision'], self.admin.api('access')['revision'])
        return data

    def group(self, name, parent=None):
        self.edit('create_group', id=name, name=name, parent_id=parent)

    def account(self, subject, groups):
        self.edit('create_user', subject=subject, name=subject, enabled=True, groups=groups)
        user = self.client()
        temporary, password = token_urlsafe(24), token_urlsafe(24)
        self.admin.api('auth/admin/reset', {'subject': subject, 'password': temporary})
        user.login(subject, temporary)
        user.api('auth/password', {'current_password': temporary, 'new_password': password})
        user.login(subject, password)
        return user, password

    def history(self, op, target):
        from contracts.check_v2 import validate

        data = self.admin.api(f'access/history?op={op}&target={target}')
        validate('/api/v2/access/history', 'get', 200, data)
        self.assertEqual(1, len(data['items']))
        event, = data['items']
        self.assertEqual((event['op'], event['target'], event['reason'], event['actor']),
                         (op, str(target), '조직 변경', 'access'))
        return event

    def test_delete_vrf_preserves_policy_history_and_rejects_reuse(self):
        from io import BytesIO

        import psycopg

        from auth import management_scope
        from contracts.check_v2 import validate
        from importers.ledger import import_csv

        ordinary, _ = self.account('reader-vrf', [])
        self.edit('create_vrf', vrf='typo', scope='192.0.2.7/32')
        self.edit('expand_vrf', vrf='typo', scope='192.0.2.0/24', policy_version=1)
        before = self.state
        target = {'vrf': 'typo', 'scope': '192.0.2.0/24', 'policy_version': 2}
        body = dict(target, op='delete_vrf', revision=before['revision'], reason='오등록')
        readonly = self.client(self.readonly)
        readonly.login('access', self.secret)
        readonly.api('access', body, 403)
        ordinary.api('access', body, 403)
        for key, value in [('scope', '192.0.2.1/24'), ('policy_version', True), ('force', True)]:
            self.edit('delete_vrf', 422, **(target | {key: value}))
        for key, value, code in [('scope', '192.0.2.7/32', 'VERSION_CONFLICT'), ('policy_version', 1, 'VERSION_CONFLICT'),
                                 ('revision', before['revision'] - 1, 'POLICY_STALE')]:
            self.assertEqual(self.edit('delete_vrf', 409, **(target | {key: value}))['code'], code)
        self.edit('delete_vrf', **target)
        validate('/api/v2/access', 'post', 200, self.state)
        for state in (self.state, self.admin.api('access')):
            self.assertEqual(state['vrfs'], [v for v in before['vrfs'] if v != 'typo'])
            self.assertEqual(state['grants'], before['grants'])
            for key in ('vrf_scopes', 'pool_versions'):
                self.assertNotIn('typo', state[key])
        event = self.history('delete_vrf', 'typo')
        self.assertEqual((event['before'], event['after']), (target, None))
        self.assertEqual(self.history('expand_vrf', 'typo')['after'], target)
        self.edit('delete_vrf', 404, **target)
        self.assertEqual(self.edit('create_vrf', 409, vrf='typo', scope='192.0.2.0/24')['code'], 'RETIRED_ID')
        with psycopg.connect() as db:
            self.assertIsNone(management_scope(db, 'typo'))
            rows = db.execute('''SELECT version,valid_from,valid_to,deleted_at FROM ipam.policy_history
                JOIN ipam.vrf USING(vrf) WHERE vrf='typo' ORDER BY version''').fetchall()
            self.assertEqual([r[0] for r in rows], [1, 2])
            self.assertEqual(rows[0][2], rows[1][1])
            self.assertIsNotNone(rows[1][3])
            self.assertEqual(rows[1][2], rows[1][3])
            self.assertEqual(db.execute('SELECT action FROM ipam.login_audit WHERE request_id=%s',
                                        (event['request_id'],)).fetchall(), [('access',)])
            source = b'vrf,ip,allocation,department_code\ntypo,192.0.2.7,FREE,\n'
            report = import_csv(db, BytesIO(source), as_of=rows[1][1], apply=True)
            self.assertEqual(report['quarantine'], [{'line': 2, 'reason': 'UNKNOWN_VRF'}])
            self.assertEqual(db.execute("SELECT id FROM ipam.address WHERE vrf='typo'").fetchall(), [])

    def test_delete_vrf_rejects_references_without_removing_them(self):
        import psycopg

        self.group('network-view')
        scope = '192.0.2.0/24'
        for vrf in ('net-grant', 'net-pool', 'net-addr', 'net-source', 'net-request', 'net-export', 'net-prefix'):
            with self.subTest(vrf=vrf):
                self.edit('create_vrf', vrf=vrf, scope=scope)
                if vrf == 'net-grant':
                    self.edit('add_grant', vrf=vrf, cidr=scope, department_code=None, group_id='network-view',
                              actions=['read'])
                elif vrf == 'net-pool':
                    self.edit('create_pool', vrf=vrf, cidr=scope, name='기존 상위 대역', policy_version=1, ticket='T1')
                elif vrf == 'net-addr':
                    with psycopg.connect() as db:
                        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('net-addr','192.0.2.7')")
                elif vrf == 'net-source':
                    with psycopg.connect() as db:
                        db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                                      VALUES ('scope-a','flow','net-source','192.0.2.0/24')''')
                elif vrf == 'net-request':
                    with psycopg.connect() as db:
                        db.execute('''INSERT INTO ipam.change_request(requester,request_key,payload,original_departments,
                                      diff_hash,affected_count,requested_at,expires_at)
                            VALUES ('requester',gen_random_uuid(),'{"vrf":"net-request","action":"POOL_REGISTER"}',
                                    '{}',repeat('a',64),1,now(),now()+interval '15 minutes')''')
                elif vrf == 'net-export':
                    with psycopg.connect() as db:
                        db.execute('''INSERT INTO ipam.export_job(owner,request_key,request_id,policy_revision,vrf,cidr,reason)
                            VALUES ('access',gen_random_uuid(),gen_random_uuid(),1,'net-export','192.0.2.0/24','기존 작업')''')
                else:
                    self.edit('create_department', code='VRF-D', name='기존 담당')
                    with psycopg.connect() as db:
                        db.execute('''INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                                      VALUES ('net-prefix','192.0.2.0/25','VRF-D',now())''')
                before = self.state
                denied = self.edit('delete_vrf', 409, vrf=vrf, scope=scope, policy_version=before['pool_versions'][vrf])
                self.assertEqual(denied['code'], 'VRF_IN_USE')
                state = self.admin.api('access')
                for key in ('grants', 'vrfs', 'pool_versions', 'audit'):
                    self.assertEqual(before[key], state[key])

    def test_delete_vrf_waits_for_address_import_and_rolls_back_on_audit_failure(self):
        from concurrent.futures import ThreadPoolExecutor
        from time import monotonic, sleep

        import psycopg

        scope = '192.0.2.0/24'
        self.edit('create_vrf', vrf='empty-1', scope=scope)
        target = {'vrf': 'empty-1', 'scope': scope, 'policy_version': 1}
        with ThreadPoolExecutor(1) as pool, psycopg.connect() as db:
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('empty-1','192.0.2.7')")
            deletion = pool.submit(self.edit, 'delete_vrf', 409, **target)
            deadline = monotonic() + 2
            while not db.execute('''SELECT 1 FROM pg_locks WHERE relation='ipam.address'::regclass
                                    AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                if deletion.done():
                    deletion.result()
                    self.fail('deletion did not wait for address insertion')
                self.assertLess(monotonic(), deadline)
                sleep(.01)
            db.commit()
            self.assertEqual(deletion.result()['code'], 'VRF_IN_USE')
        self.edit('create_vrf', vrf='empty-2', scope=scope)
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_retirement() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RETURN NULL; END $$;
                CREATE TRIGGER skip_retirement BEFORE INSERT ON ipam.access_audit
                FOR EACH ROW WHEN (NEW.op='delete_vrf') EXECUTE FUNCTION ipam.skip_retirement()''')
            try:
                self.assertEqual(self.edit('delete_vrf', 503, **dict(target, vrf='empty-2'))['code'], 'AUDIT_UNAVAILABLE')
                self.assertEqual(db.execute('''SELECT deleted_at,valid_to FROM ipam.vrf JOIN ipam.policy_history USING(vrf)
                                   WHERE vrf='empty-2' ''').fetchall(), [(None, None)])
            finally:
                db.execute('DROP TRIGGER skip_retirement ON ipam.access_audit; DROP FUNCTION ipam.skip_retirement()')

    def test_delete_vrf_fails_closed_on_missing_policy_or_suppressed_write(self):
        from ipaddress import IPv4Network

        import psycopg

        from api.inputs import Problem
        from api.vrf_lifecycle import retire

        scope = '192.0.2.7/32'
        self.edit('create_vrf', vrf='held', scope=scope)
        with psycopg.connect() as db:
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            with self.assertRaises(Problem) as failure:
                retire(db, 'held', IPv4Network(scope), 1)
            self.assertEqual(failure.exception.code, 'UNSAFE_TRANSACTION')
            db.rollback()
            with self.assertRaises(Problem) as failure:
                retire(db, 'missing', IPv4Network(scope), 1)
            self.assertEqual(failure.exception.code, 'NOT_FOUND')
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_vrf_update() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RETURN NULL; END $$;
                CREATE TRIGGER skip_vrf_update BEFORE UPDATE ON ipam.vrf FOR EACH ROW
                WHEN (NEW.vrf='held') EXECUTE FUNCTION ipam.skip_vrf_update()''')
            try:
                self.assertEqual(self.edit('delete_vrf', 503, vrf='held', scope=scope, policy_version=1)['code'],
                                 'WRITE_FAILED')
                self.assertEqual(db.execute("SELECT valid_to FROM ipam.policy_history WHERE vrf='held'").fetchall(),
                                 [(None,)])
            finally:
                db.execute('DROP TRIGGER skip_vrf_update ON ipam.vrf; DROP FUNCTION ipam.skip_vrf_update()')
            db.execute("UPDATE ipam.policy_history SET valid_to=clock_timestamp() WHERE vrf='held'")
            self.assertEqual(self.edit('delete_vrf', 409, vrf='held', scope=scope, policy_version=1)['code'],
                             'HISTORY_INCOMPLETE')
            self.assertIn('held', self.admin.api('access')['vrfs'])

    def test_delete_user_removes_memberships_credentials_and_access_not_history(self):
        import psycopg

        self.group('archive')
        user, password = self.account('alumni', ['archive'])
        before = next(row for row in self.state['users'] if row['subject'] == 'alumni')
        deletion = {'op': 'delete_user', 'subject': 'alumni', 'reason': '삭제', 'revision': self.state['revision']}
        readonly = self.client(self.readonly)
        readonly.login('access', self.secret)
        readonly.api('access', deletion, status=403)
        user.api('access', deletion, status=403)
        self.edit('delete_user', 403, subject='access')
        self.edit('delete_user', 422, subject='alumni', force=True)
        self.edit('delete_user', 409, subject='alumni', revision=deletion['revision'] - 1)
        self.assertEqual('alumni', user.api('session')['subject'])
        self.edit('delete_user', subject='alumni')
        for state in [self.state, self.admin.api('access')]:
            for field in ['users', 'logins']:
                self.assertNotIn('alumni', [row['subject'] for row in state[field]])
        user.api('session', status=401)
        self.client().login('alumni', password, status=401)
        self.admin.api('auth/admin/reset', {'subject': 'alumni', 'password': token_urlsafe(24)}, status=404)
        self.admin.api('auth/admin/revoke', {'subject': 'alumni'}, status=404)
        self.edit('delete_user', 404, subject='alumni')
        self.edit('update_user', 404, **before)
        self.assertEqual('RETIRED_ID', self.edit('create_user', 409, **before)['code'])
        event = self.history('delete_user', 'alumni')
        self.assertEqual((event['before'], event['after']), (before, None))
        self.assertEqual(self.history('create_user', 'alumni')['after'], before)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT enabled, deleted_at IS NOT NULL,
                EXISTS(SELECT FROM ipam.access_member WHERE subject=u.subject),
                EXISTS(SELECT FROM ipam.login_user WHERE subject=u.subject),
                EXISTS(SELECT FROM ipam.login_session WHERE subject=u.subject)
                FROM ipam.access_user u WHERE subject='alumni' ''').fetchall(), [(False, True, False, False, False)])
            self.assertEqual(db.execute('''SELECT action, target FROM ipam.login_audit WHERE request_id=%s''',
                                        (event['request_id'],)).fetchall(), [('access', 'alumni')])
        self.edit('delete_group', id='archive')

    def test_dissolve_detaches_only_the_selected_group_and_fences_affected_sessions(self):
        self.group('keep')
        self.group('cut', 'keep')
        self.group('branch', 'cut')
        self.group('leaf', 'branch')
        self.edit('create_vrf', vrf='east', scope='10.1.0.0/16')
        for group in ['keep', 'cut', 'branch']:
            self.edit('add_grant', group_id=group, vrf='east', cidr='10.1.0.0/16',
                      actions=['read'], department_code=None)
        member, member_pw = self.account('direct', ['keep', 'cut'])
        child, child_pw = self.account('inherited', ['leaf'])
        sibling, _ = self.account('unrelated', ['keep'])
        self.edit('create_user', subject='inactive', groups=['cut'], enabled=False, name='비활성')
        self.assertEqual(3, len(child.api('session')['grants']))
        self.assertEqual('GROUP_IN_USE', self.edit('delete_group', 409, id='cut')['code'])
        self.edit('dissolve_group', 403, id='access-admin')
        self.edit('dissolve_group', 422, id='cut', parent_id='keep')
        self.edit('dissolve_group', 409, id='cut', revision=self.state['revision'] - 1)
        cut = next(g for g in self.state['groups'] if g['id'] == 'cut')
        rule = next(g for g in self.state['grants'] if g['group_id'] == 'cut')
        self.edit('dissolve_group', id='cut')
        for user in [member, child]:
            user.api('session', status=401)
        self.assertEqual('unrelated', sibling.api('session')['subject'])
        for client, subject, password, group in [(member, 'direct', member_pw, 'keep'),
                                                 (child, 'inherited', child_pw, 'branch')]:
            client.login(subject, password)
            self.assertEqual([group], [g['group_id'] for g in client.api('session')['grants']])
        state = self.admin.api('access')
        tree = {g['id']: g['parent_id'] for g in state['groups']}
        self.assertNotIn('cut', tree)
        self.assertIsNone(tree['branch'])
        self.assertEqual('branch', tree['leaf'])
        self.assertNotIn('cut', {g['group_id'] for g in state['grants']})
        self.assertEqual([], next(u for u in state['users'] if u['subject'] == 'inactive')['groups'])
        self.edit('dissolve_group', 404, id='cut')
        self.group('cut')
        event = self.history('dissolve_group', 'cut')
        self.assertEqual(event['before'], {**cut, 'children': ['branch'], 'members': ['direct', 'inactive'],
                                           'grants': [rule]})
        self.assertIsNone(event['after'])

    def test_edit_rule_in_place_and_reject_duplicate_or_different_owner(self):
        self.group('operators')
        self.group('indirect', 'operators')
        self.edit('create_vrf', vrf='south', scope='172.16.0.0/12')
        self.edit('create_department', code='TECH', name='개발')
        draft = {'vrf': 'south', 'cidr': '172.18.0.0/16', 'department_code': None, 'actions': ['read']}
        self.edit('add_grant', group_id='operators', **draft)
        saved = self.state['grants'][-1]
        self.edit('add_grant', group_id='operators', **(draft | {'cidr': '172.19.0.0/16'}))
        person, password = self.account('indirectuser', ['indirect'])
        draft['id'] = saved['id']
        self.assertEqual('NO_CHANGE', self.edit('update_grant', 409, **draft)['code'])
        self.assertEqual('ALREADY_EXISTS', self.edit('update_grant', 409,
                                                    **(draft | {'cidr': '172.19.0.0/16'}))['code'])
        for bad in [{'id': True}, {'group_id': 'indirect'}, {'actions': ['approve']}, {'actions': ['read', 'read']},
                    {'cidr': '192.0.2.0/24'}, {'department_code': 'not-a-team'}]:
            self.edit('update_grant', 422, **(draft | bad))
        person.api('session')
        new = draft | {'department_code': 'TECH', 'cidr': '172.18.7.7/32', 'actions': ['history', 'read']}
        self.edit('update_grant', **new)
        person.api('session', status=401)
        person.login('indirectuser', password)
        self.assertEqual('TECH', person.api('session')['grants'][0]['department_code'])
        event = self.history('update_grant', saved['id'])
        self.assertEqual(event['before'], saved)
        self.assertEqual(event['after'], {**new, 'group_id': 'operators'})
        self.edit('revoke_grant', id=saved['id'])
        self.edit('update_grant', 404, **new)

    def test_department_rename_retire_and_reuse_boundaries(self):
        self.group('team')
        self.edit('create_vrf', vrf='west', scope='10.12.0.0/16')
        self.edit('create_department', code='SUB', name='시범')
        self.edit('update_department', code='SUB', name='시범 변경')
        grant = {'group_id': 'team', 'vrf': 'west', 'cidr': '10.12.0.0/16', 'actions': ['read']}
        self.edit('add_grant', **grant, department_code=None)
        self.edit('add_grant', **grant, department_code='SUB')
        self.assertEqual('DEPARTMENT_IN_USE', self.edit('delete_department', 409, code='SUB')['code'])
        self.edit('revoke_grant', id=self.state['grants'][-1]['id'])
        self.edit('delete_department', code='SUB')
        self.assertNotIn('SUB', [d['code'] for d in self.admin.api('access')['departments']])
        self.assertEqual([None], [g['department_code'] for g in self.state['grants'] if g['group_id'] == 'team'])
        self.edit('add_grant', 422, **grant, department_code='SUB')
        self.edit('delete_department', 404, code='SUB')
        self.edit('update_department', 404, code='SUB', name='복구')
        self.assertEqual('RETIRED_ID', self.edit('create_department', 409, code='SUB', name='재등록')['code'])
        event = self.history('update_department', 'SUB')
        self.assertEqual(event['before'], {'code': 'SUB', 'name': '시범'})
        self.assertEqual(event['after'], {'code': 'SUB', 'name': '시범 변경'})
        removed = self.history('delete_department', 'SUB')
        self.assertEqual(removed['before'], event['after'])
        self.assertIsNone(removed['after'])

    def test_imported_departments_keep_their_full_keys_and_names_in_history(self):
        from io import BytesIO

        import psycopg

        from contracts.check_v2 import validate
        from importers.directory import _read

        long_code, long_name = '7.:' + 'a' * 61, '가' * 128
        source = f'code,name,parent_code\nQA.1,{long_name},\n{long_code},{long_name},\n'
        # Model an existing directory without enabling the disposable importer on an account DB.
        with psycopg.connect() as db:
            for code, (name, _) in _read(BytesIO(source.encode())).items():
                db.execute('INSERT INTO ipam.department(code,name) VALUES (%s,%s)', (code, name))
                db.execute('INSERT INTO ipam.department_history(code,name,valid_from) VALUES (%s,%s,now())',
                           (code, name))
        state = self.admin.api('access')
        self.edit('create_department', 422, code='QA.2', name='신규')
        self.edit('update_department', 422, code='QA.1', name='가' * 61)
        self.edit('update_department', code='QA.1', name='정리')
        validate('/api/v2/access', 'get', 200, state)
        validate('/api/v2/access', 'post', 200, self.state)
        self.assertEqual(self.history('update_department', 'QA.1')['before']['name'], long_name)
        for code, name in [('QA.1', '정리'), (long_code, long_name)]:
            self.edit('delete_department', code=code)
            saved = self.history('delete_department', code)
            self.assertEqual(saved['before'], {'code': code, 'name': name})
            self.assertEqual(self.admin.api('access/history?target=' + code)['items'][0], saved)

    def test_failed_account_audit_keeps_user_and_every_group_link(self):
        import psycopg

        self.group('audit-parent')
        self.group('audit-child', 'audit-parent')
        self.edit('create_vrf', vrf='fault', scope='192.0.2.0/24')
        self.edit('add_grant', group_id='audit-parent', vrf='fault', cidr='192.0.2.0/24',
                  department_code=None, actions=['read'])
        user, _ = self.account('continuing', ['audit-parent', 'audit-child'])
        original = self.admin.api('access')
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.suppress_record() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$;
                          CREATE TRIGGER suppress_record BEFORE INSERT ON ipam.login_audit
                          FOR EACH ROW WHEN (NEW.action='access') EXECUTE FUNCTION ipam.suppress_record()''')
            try:
                self.edit('delete_user', 503, subject='continuing')
                self.edit('dissolve_group', 503, id='audit-parent')
                self.assertEqual(user.api('session')['vrfs'], ['fault'])
                restored = self.admin.api('access')
                for field in ['users', 'logins', 'groups', 'grants', 'audit', 'revision']:
                    self.assertEqual(original[field], restored[field])
            finally:
                db.execute('DROP TRIGGER suppress_record ON ipam.login_audit; DROP FUNCTION ipam.suppress_record()')

    def test_group_history_projects_only_saved_public_fields(self):
        import psycopg
        from psycopg.types.json import Jsonb

        self.group('history-row')
        self.edit('create_vrf', vrf='record', scope='192.0.2.0/24')
        self.edit('add_grant', group_id='history-row', vrf='record', cidr='192.0.2.0/24',
                  department_code=None, actions=['read'])
        self.edit('dissolve_group', id='history-row')
        before = self.history('dissolve_group', 'history-row')['before']
        rule, = before['grants']
        with psycopg.connect(autocommit=True) as db:
            def replace(snapshot):
                db.execute('UPDATE ipam.access_audit SET before_data=%s WHERE revision=%s',
                           (Jsonb(snapshot), self.state['revision']))
            try:
                replace(before | {'extra': 'private', 'grants': [rule | {'extra': 'private'}]})
                self.assertEqual(before, self.history('dissolve_group', 'history-row')['before'])
                for corrupt in [{'members': ['access']}, {'children': ['history-row']}, {'grants': [rule, rule]},
                                {'grants': [rule | {'group_id': 'other'}]}]:
                    replace(before | corrupt)
                    self.assertEqual('UNAVAILABLE', self.admin.api('access/history', status=503)['code'])
            finally:
                replace(before)

    def test_racing_user_update_and_retirement_has_only_one_winner(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        other = self.client()
        other.login('access', self.secret)
        create = {'subject': 'racing', 'name': '최초', 'enabled': False, 'groups': []}
        self.edit('create_user', **create)
        revision = self.state['revision']
        ready = Barrier(2, timeout=10)

        def submit(client, payload):
            ready.wait()
            response = client.client.post('/api/v2/access', headers=client.headers,
                                          json=payload | {'revision': revision, 'reason': '동일 버전 확인'})
            return response.status_code, response.json()

        with ThreadPoolExecutor(max_workers=2) as pool:
            move = pool.submit(submit, self.admin, create | {'op': 'update_user', 'name': '수정'})
            remove = pool.submit(submit, other, {'op': 'delete_user', 'subject': 'racing'})
            results = dict([move.result(timeout=12), remove.result(timeout=12)])
        self.assertEqual(set(results), {200, 409})
        self.assertEqual(results[409]['code'], 'POLICY_STALE')
        current = self.admin.api('access')
        self.assertEqual(current['revision'], revision + 1)
        self.assertEqual(current['users'], results[200]['users'])

    def test_session_receipt_and_directory_must_agree_on_the_removed_group(self):
        import psycopg

        self.group('damaged')
        person, _ = self.account('linked', ['damaged'])
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.truncate_members() RETURNS trigger LANGUAGE plpgsql AS $$
                          BEGIN NEW.before_data=jsonb_set(NEW.before_data,'{members}','[]'::jsonb); RETURN NEW; END $$;
                          CREATE TRIGGER truncate_members BEFORE INSERT ON ipam.access_audit
                          FOR EACH ROW WHEN (NEW.op='dissolve_group') EXECUTE FUNCTION ipam.truncate_members()''')
            try:
                self.edit('dissolve_group', 503, id='damaged')
                self.assertEqual(['damaged'], [g['id'] for g in person.api('session')['groups']])
            finally:
                db.execute('DROP TRIGGER truncate_members ON ipam.access_audit; DROP FUNCTION ipam.truncate_members()')

    def test_account_preflight_refuses_a_missing_retirement_column(self):
        import psycopg

        from ops import accounts

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute('ALTER TABLE ipam.department RENAME COLUMN deleted_at TO missing_column')
            with self.assertRaises(psycopg.errors.UndefinedColumn):
                accounts.ready(db)
        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute('ALTER TABLE ipam.vrf RENAME COLUMN deleted_at TO missing_column')
            with self.assertRaises(psycopg.errors.UndefinedColumn):
                accounts.ready(db)
