"""Start from a freshly bootstrapped account database, not a directory fixture."""
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from secrets import token_urlsafe
from threading import Barrier
from uuid import uuid4

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Setup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops import accounts
        cls.enterClassContext(private_db())
        cls.tls = cls.enterClassContext(tls_material())
        cls.context = ssl.create_default_context(cafile=str(cls.tls[0]))
        cls.secret = token_urlsafe(24)
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, cls.secret)
        cls.base = cls.enterClassContext(server(tls=cls.tls))

    def admin(self):
        user = self.enterContext(closing(Browser(self.base, verify=self.context)))
        user.login('access', self.secret)
        return user

    def pool_draft(self, admin, vrf):
        state = admin.api('access', {'op': 'create_vrf', 'vrf': vrf, 'scope': '172.20.0.0/16',
                                     'reason': '구축', 'revision': admin.api('access')['revision']})
        self.assertEqual(1, state.get('pool_versions', {}).get(vrf))
        return {'op': 'create_pool', 'revision': state['revision'], 'vrf': vrf,
                'policy_version': state['pool_versions'][vrf], 'cidr': '172.20.32.0/20',
                'name': '본사 개발망', 'ticket': 'HQ-201', 'reason': '최초 구축'}

    def test_direct_pool_is_audited_without_approval_or_address_rights(self):
        import psycopg

        from contracts.check_v2 import validate, validate_request

        admin = self.admin()
        vrf = 'direct'
        body = self.pool_draft(admin, vrf)
        result = admin.api('access', body)
        validate_request('/api/v2/access', body)
        validate('/api/v2/access', 'post', 200, result)
        expected = {k: body[k] for k in ('vrf', 'cidr', 'name', 'ticket')} | {'policy_version': 2}
        self.assertEqual(result['registered_pool'], expected)
        self.assertEqual(result['revision'], body['revision'] + 1)
        state = admin.api('access')
        self.assertEqual(state['pool_versions'][vrf], 2)
        self.assertNotIn('registered_pool', state)
        self.assertEqual(state['grants'], result['grants'])
        self.assertEqual(admin.api('session')['actions'], ['manage_access'])
        admin.api('pools?vrf=direct', status=403)
        history = admin.api('access/history?op=create_pool&target=direct')
        validate('/api/v2/access/history', 'get', 200, history)
        event, = history['items']
        self.assertEqual((event['before'], event['after'], event['actor'], event['reason']),
                         (None, expected, 'access', body['reason']))
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT p.cidr::text,p.name,l.cidr::text,l.state,l.department_code
                FROM ipam.pool p JOIN ipam.pool_leaf l ON l.vrf=p.vrf AND l.root=p.cidr
                WHERE p.vrf=%s''', (vrf,)).fetchall(), [(body['cidr'], body['name'], body['cidr'], 'FREE', None)])
            self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.address WHERE vrf=%(v)s),
                (SELECT count(*) FROM ipam.prefix WHERE vrf=%(v)s),
                (SELECT count(*) FROM ipam.change_request WHERE payload->>'vrf'=%(v)s)''', {'v': vrf}).fetchone(),
                             (0, 0, 0))
            row, = db.execute('''SELECT a.actor,a.version,a.after_data,o.event,l.action FROM ipam.audit a
                JOIN ipam.outbox o ON o.audit_id=a.id JOIN ipam.login_audit l ON l.request_id::text=o.event->>'trace_id'
                JOIN ipam.policy_history p ON p.vrf=a.policy_vrf AND p.version=a.version AND p.valid_from=a.changed_at
                WHERE a.policy_vrf=%s''', (vrf,)).fetchall()
            actor, version, after, envelope, action = row
            self.assertEqual((actor, version, action), ('access', 2, 'access'))
            self.assertEqual((after['action'], after['ticket'], after['request_id']),
                             ('POOL_REGISTER', body['ticket'], event['request_id']))
            self.assertEqual(after['mode'], 'ADMIN_DIRECT')
            self.assertEqual(envelope['trace_id'], event['request_id'])
            self.assertNotIn('approver', after)
            self.assertNotIn('requester', after)
            self.assertEqual((envelope['subject_type'], envelope['subject_id'], envelope['affected_cidr']),
                             ('policy', vrf, body['cidr']))

    def test_pool_registration_requires_current_versions_and_canonical_scope(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate_request

        admin = self.admin()
        body = self.pool_draft(admin, 'bounds')
        for change in ({'action': 'POOL_ALLOCATE'}, {'department_code': 'QA'}, {'scope': '172.21.0.0/16'},
                       {'cidr': '172.20.1.0/20'}, {'cidr': '172.20.0.0/25'}, {'cidr': '172.20.0.0/15'},
                       {'cidr': '172.20.00.0/16'}, {'cidr': '::/16'}, {'cidr': None}, {'name': '가' * 61},
                       {'ticket': ''}, {'ticket': 'a' * 101}, {'policy_version': True}, {'policy_version': 2**53 - 1}):
            with self.subTest(change=change):
                with self.assertRaises(ValidationError):
                    validate_request('/api/v2/access', body | change)
                admin.api('access', body | change, 422)
        for change in ({'vrf': 'absent'}, {'cidr': '172.21.0.0/16'}, {'name': ' 팀'}, {'ticket': 'a\nb'}):
            admin.api('access', body | change, 422)
        with server(writes=False, tls=self.tls) as url, closing(Browser(url, verify=self.context)) as reader:
            reader.login('access', self.secret)
            reader.api('access', body, 403)
        self.assertEqual(403, admin.client.post('/api/v2/access', json=body, headers={'Origin': self.base}).status_code)
        saved = admin.api('access', body)
        self.assertEqual('POLICY_STALE', admin.api('access', body, 409)['code'])
        body['revision'] = saved['revision']
        self.assertEqual('VERSION_CONFLICT', admin.api('access', body, 409)['code'])
        body['policy_version'] = 2
        for cidr in (body['cidr'], '172.20.0.0/16', '172.20.47.0/24'):
            self.assertEqual('POOL_OVERLAP', admin.api('access', body | {'cidr': cidr}, 409)['code'])
        self.assertEqual(saved['revision'], admin.api('access')['revision'])
        self.assertEqual(3, admin.api('access', body | {'cidr': '172.20.48.0/24'})['pool_versions']['bounds'])

    def test_direct_registration_protects_legacy_and_serializes_edits(self):
        import psycopg

        first, second = self.admin(), self.admin()
        body = self.pool_draft(first, 'legacy')
        with psycopg.connect() as db:
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('legacy','172.20.32.36')")
        gate = Barrier(2)

        def save(client):
            gate.wait(timeout=5)
            return client.client.post('/api/v2/access', headers=client.headers, json=body)

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(save, [first, second]))
        self.assertEqual([200, 409], sorted(r.status_code for r in replies))
        with psycopg.connect() as db:
            self.assertEqual(db.execute("""SELECT cidr::text FROM ipam.pool_leaf WHERE vrf='legacy'
                              AND state='LEGACY'""").fetchall(), [('172.20.32.0/24',)])
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.audit WHERE policy_vrf='legacy'").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT pool_root FROM ipam.address WHERE vrf='legacy'").fetchall(), [(None,)])

    def test_direct_pool_write_failures_roll_back_both_policies(self):
        import psycopg
        from psycopg import sql

        admin = self.admin()
        body = self.pool_draft(admin, 'atomic')
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_direct() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$''')
            try:
                for table, code in [('policy_history', 'WRITE_FAILED'), ('pool_leaf', 'WRITE_FAILED'),
                                    ('audit', 'WRITE_FAILED'), ('outbox', 'WRITE_FAILED'),
                                    ('access_audit', 'AUDIT_UNAVAILABLE'), ('login_audit', 'UNAVAILABLE')]:
                    with self.subTest(table=table):
                        target = sql.Identifier('ipam', table)
                        db.execute(sql.SQL('CREATE TRIGGER blocked BEFORE INSERT ON {} FOR EACH ROW '
                                           'EXECUTE FUNCTION ipam.skip_direct()').format(target))
                        try:
                            self.assertEqual(code, admin.api('access', body, 503)['code'])
                        finally:
                            db.execute(sql.SQL('DROP TRIGGER blocked ON {}').format(target))
                        state = admin.api('access')
                        self.assertEqual((body['revision'], 1), (state['revision'], state['pool_versions']['atomic']))
                        self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.pool WHERE vrf='atomic'),
                            (SELECT count(*) FROM ipam.audit WHERE policy_vrf='atomic'),
                            (SELECT count(*) FROM ipam.access_audit WHERE target='atomic' AND op='create_pool')
                            ''').fetchone(), (0, 0, 0))
            finally:
                db.execute('DROP FUNCTION ipam.skip_direct()')

    def test_department_history_and_duplicate_guard(self):
        import psycopg

        from contracts.check_v2 import validate
        admin = self.admin()
        snapshot = admin.api('access')
        body = {'op': 'create_department', 'code': 'QA-7', 'name': '본사 검증팀',
                'revision': snapshot['revision'], 'reason': '신규 조직'}
        result = admin.api('access', body)
        validate('/api/v2/access', 'post', 200, result)
        self.assertIn({'code': body['code'], 'name': body['name']}, result['departments'])
        self.assertEqual(result['grants'], snapshot['grants'])
        self.assertEqual(result['audit'][0]['target'], 'QA-7')
        duplicate = {**body, 'revision': result['revision'], 'name': '다른 팀'}
        self.assertEqual('ALREADY_EXISTS', admin.api('access', duplicate, 409)['code'])
        history = admin.api('access/history?target=QA-7')
        validate('/api/v2/access/history', 'get', 200, history)
        self.assertEqual([{'code': 'QA-7', 'name': '본사 검증팀'}], [r['after'] for r in history['items']])
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT name,valid_to FROM ipam.department_history
                WHERE code='QA-7' AND valid_from <= clock_timestamp()''').fetchall(), [(body['name'], None)])

    def test_closed_inputs_and_readonly_boundary(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate_request
        admin = self.admin()
        revision = admin.api('access')['revision']
        common = {'revision': revision, 'reason': '등록 시험'}
        vrf = {**common, 'op': 'create_vrf', 'vrf': 'north-1', 'scope': '172.20.0.0/16'}
        dept = {**common, 'op': 'create_department', 'code': 'D_01', 'name': '개발팀'}
        for valid in (vrf, dept):
            validate_request('/api/v2/access', valid)
        for bad in ({k: v for k, v in vrf.items() if k != 'scope'}, {**vrf, 'scope': '172.20.0.0/15'},
                    {**vrf, 'scope': None}, {**vrf, 'scope': '172.20.0.0/17'},
                    {**vrf, 'vrf': 'UPPER'}, {**vrf, 'vrf': 'new\n'}, {**vrf, 'vrf': 'x' * 33},
                    {**vrf, 'policy_version': 0}, {**dept, 'name': ''}, {**dept, 'code': '-'},
                    {**dept, 'code': 'a/b'}, {**dept, 'code': '0'}, {**dept, 'code': None},
                    {**dept, 'parent_code': 'OPS'}, {**dept, 'revision': True}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_request('/api/v2/access', bad)
                admin.api('access', bad, 422)
        for bad in ({**vrf, 'reason': '  '}, {**dept, 'name': ' QA '}, {**dept, 'name': '팀\t이름'},
                    *({**vrf, 'scope': s} for s in ('172.20.1.0/16', '172.20.0.0/016', '::/16', '172.20.0.0/16 ', 16))):
            self.assertEqual(admin.api('access', bad, 422)['code'], 'INVALID_INPUT')
        with server(writes=False, tls=self.tls) as url, closing(Browser(url, verify=self.context)) as reader:
            reader.login('access', self.secret)
            for valid in (vrf, dept):
                reader.api('access', valid, 403)
        self.assertEqual(admin.api('access')['revision'], revision)

    def test_new_networks_bound_grants_and_leave_the_directory_admin_unprivileged(self):
        from contracts.check_v2 import validate

        admin = self.admin()
        state = admin.api('access')

        def save(op, status=200, **fields):
            nonlocal state
            reply = admin.api('access', dict(op=op, revision=state['revision'], reason='범위 확인', **fields), status)
            if status == 200:
                validate('/api/v2/access', 'post', 200, reply)
                state = reply
            else:
                self.assertEqual(state['revision'], admin.api('access')['revision'])

        save('create_group', id='net-readers', name='대역 조회', parent_id=None)
        save('create_vrf', vrf='delta', scope='172.20.0.0/16')
        save('create_vrf', vrf='omega', scope='10.10.0.0/16')
        grant = {'group_id': 'net-readers', 'actions': ['read', 'history'], 'department_code': None}
        for vrf, cidr in [('delta', '10.10.0.0/16'), ('omega', '172.20.0.0/16'),
                          ('delta', '172.19.255.255/32'), ('delta', '172.21.0.0/32')]:
            save('add_grant', 422, vrf=vrf, cidr=cidr, **grant)
        save('add_grant', vrf='delta', cidr='172.20.255.255/32', **grant)
        self.assertEqual(admin.api('session')['vrf_scopes'], {})
        saved = admin.api('access/history?op=add_grant')['items'][0]['after']
        self.assertEqual((saved['vrf'], saved['cidr']), ('delta', '172.20.255.255/32'))

    def test_policy_writer_serializes_competing_registrations(self):
        first, second = self.admin(), self.admin()
        revision = first.api('access')['revision']
        gate = Barrier(2)

        def register(client, name):
            gate.wait(timeout=5)
            return client.client.post('/api/v2/access', headers=client.headers,
                                      json={'revision': revision, 'reason': '공동 작업', 'op': 'create_vrf',
                                            'vrf': name, 'scope': '10.10.0.0/16'})

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(register, [first, second], ['zone-a', 'zone-b']))
        self.assertEqual(sorted(reply.status_code for reply in replies), [200, 409])
        self.assertEqual(next(r for r in replies if r.status_code == 409).json()['code'], 'POLICY_STALE')
        snapshot = first.api('access')
        self.assertEqual(snapshot['revision'], revision + 1)
        self.assertEqual(len({'zone-a', 'zone-b'} & set(snapshot['vrfs'])), 1)

    def test_registration_at_catalog_limits(self):
        import psycopg

        from api.access import update
        from api.inputs import Problem
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            actor = resolve(db, 'access', edit=True)
            db.execute('''INSERT INTO ipam.vrf(vrf,management_cidr) SELECT 'fill-'||i,'10.10.0.0/16' FROM
                          generate_series(1, 127 - (SELECT count(*) FROM ipam.vrf)) AS i''')
            db.execute('''INSERT INTO ipam.department(code,name) SELECT 'FILL-'||i, '테스트' FROM
                          generate_series(1, 255 - (SELECT count(*) FROM ipam.department)) AS i''')
            for body, field, key, cap in [({'op': 'create_vrf', 'vrf': 'v' * 32, 'scope': '10.10.0.0/16'}, 'vrf', 'vrfs', 128),
                                          ({'op': 'create_department', 'code': 'D' * 32, 'name': '가' * 60},
                                           'code', 'departments', 256)]:
                body.update(reason='등록 한도', revision=actor.revision)
                result = update(db, actor, body, str(uuid4()), setup=True)
                self.assertEqual(len(result[key]), cap)
                actor = resolve(db, 'access', edit=True)
                with self.assertRaises(Problem) as problem:
                    update(db, actor, {**body, field: 'overflow', 'revision': actor.revision}, str(uuid4()), setup=True)
                self.assertEqual(problem.exception.code, 'POLICY_LIMIT')
                self.assertEqual(resolve(db, 'access').revision, actor.revision)

    def test_history_failure_rolls_back_registration(self):
        import psycopg

        admin = self.admin()
        revision = admin.api('access')['revision']
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_history() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$''')
            try:
                db.execute('''CREATE TRIGGER skip_vrf BEFORE INSERT ON ipam.policy_history
                              FOR EACH ROW EXECUTE FUNCTION ipam.skip_history()''')
                db.execute('''CREATE TRIGGER skip_dept BEFORE INSERT ON ipam.department_history
                              FOR EACH ROW EXECUTE FUNCTION ipam.skip_history()''')
                for body in ({'op': 'create_vrf', 'vrf': 'no-history', 'scope': '172.20.0.0/16'},
                             {'op': 'create_department', 'code': 'NOHISTORY', 'name': '미저장'}):
                    failure = admin.api('access', {**body, 'revision': revision, 'reason': '이력 오류'}, 503)
                    self.assertEqual(failure['code'], 'WRITE_FAILED')
                self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.vrf WHERE vrf='no-history'),
                        (SELECT count(*) FROM ipam.department WHERE code='NOHISTORY')''').fetchone(), (0, 0))
                self.assertEqual(admin.api('access')['revision'], revision)
            finally:
                db.execute('DROP TRIGGER IF EXISTS skip_vrf ON ipam.policy_history')
                db.execute('DROP TRIGGER IF EXISTS skip_dept ON ipam.department_history')
                db.execute('DROP FUNCTION ipam.skip_history()')

    def test_audit_failure_rolls_back_catalog_and_history(self):
        import psycopg
        from psycopg import sql

        admin = self.admin()
        revision = admin.api('access')['revision']
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_setup() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$''')
            try:
                for table, code in [('access_audit', 'AUDIT_UNAVAILABLE'), ('login_audit', 'UNAVAILABLE')]:
                    with self.subTest(table=table):
                        target = sql.Identifier('ipam', table)
                        db.execute(sql.SQL('''CREATE TRIGGER skip_setup BEFORE INSERT ON {}
                            FOR EACH ROW EXECUTE FUNCTION ipam.skip_setup()''').format(target))
                        try:
                            for body in ({'op': 'create_vrf', 'vrf': 'not-saved', 'scope': '172.20.0.0/16'},
                                         {'op': 'create_department', 'code': 'NOSAVE', 'name': '미저장'}):
                                failure = admin.api('access', {**body, 'revision': revision, 'reason': '감사 오류'}, 503)
                                self.assertEqual(failure['code'], code)
                        finally:
                            db.execute(sql.SQL('DROP TRIGGER skip_setup ON {}').format(target))
                        self.assertEqual(db.execute('''SELECT
                            (SELECT count(*) FROM ipam.vrf WHERE vrf='not-saved'),
                            (SELECT count(*) FROM ipam.policy_history WHERE vrf='not-saved'),
                            (SELECT count(*) FROM ipam.department WHERE code='NOSAVE'),
                            (SELECT count(*) FROM ipam.department_history WHERE code='NOSAVE'),
                            (SELECT count(*) FROM ipam.access_audit WHERE target IN ('not-saved','NOSAVE'))
                            ''').fetchone(), (0, 0, 0, 0, 0))
                        self.assertEqual(admin.api('access')['revision'], revision)
            finally:
                db.execute('DROP FUNCTION ipam.skip_setup()')

    def test_vrf_initializes_policy_without_granting_inventory_access(self):
        import psycopg

        from contracts.check_v2 import validate
        admin = self.admin()
        initial = admin.api('access')
        payload = {'op': 'create_vrf', 'vrf': 'west-hq', 'scope': '172.20.0.0/16',
                   'reason': '본사 신규 망', 'revision': initial['revision']}
        result = admin.api('access', payload)
        self.assertEqual(result['vrf_scopes'], {**initial['vrf_scopes'], 'west-hq': payload['scope']})
        validate('/api/v2/access', 'post', 200, result)
        self.assertIn('west-hq', result['vrfs'])
        history = admin.api('access/history?target=west-hq')
        validate('/api/v2/access/history', 'get', 200, history)
        self.assertEqual({'vrf': 'west-hq', 'policy_version': 1, 'scope': payload['scope']}, history['items'][0]['after'])
        self.assertEqual(result['revision'], initial['revision'] + 1)
        self.assertEqual(result['grants'], initial['grants'])
        self.assertEqual(admin.api('session')['vrfs'], [])
        self.assertEqual(admin.api('session')['vrf_scopes'], {})
        admin.api('pools?vrf=west-hq', status=403)
        self.assertEqual(admin.api('access', payload, 409)['code'], 'POLICY_STALE')
        self.assertEqual(admin.api('access', {**payload, 'revision': result['revision']}, 409)['code'], 'ALREADY_EXISTS')
        self.assertEqual(result['revision'], admin.api('access')['revision'])
        with psycopg.connect() as db:
            self.assertEqual(db.execute("SELECT management_cidr::text FROM ipam.vrf WHERE vrf='west-hq'").fetchone(),
                             ('172.20.0.0/16',))
            self.assertEqual(db.execute("SELECT version,valid_to FROM ipam.policy_history WHERE vrf='west-hq'").fetchall(),
                             [(1, None)])
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.address WHERE vrf='west-hq'").fetchone(), (0,))
            self.assertEqual(db.execute('''SELECT a.target,a.actor,a.reason,l.action FROM ipam.access_audit a
                JOIN ipam.login_audit l USING(request_id) WHERE a.target='west-hq' ''').fetchall(),
                             [('west-hq', 'access', payload['reason'], 'access')])
