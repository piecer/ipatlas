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
        vrf = {**common, 'op': 'create_vrf', 'vrf': 'north-1'}
        dept = {**common, 'op': 'create_department', 'code': 'D_01', 'name': '개발팀'}
        for valid in (vrf, dept):
            validate_request('/api/v2/access', valid)
        for bad in ({**vrf, 'vrf': 'UPPER'}, {**vrf, 'vrf': 'new\n'}, {**vrf, 'vrf': 'x' * 33},
                    {**vrf, 'policy_version': 0}, {**dept, 'name': ''}, {**dept, 'code': '-'},
                    {**dept, 'code': 'a/b'}, {**dept, 'code': '0'}, {**dept, 'code': None},
                    {**dept, 'parent_code': 'OPS'}, {**dept, 'revision': True}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_request('/api/v2/access', bad)
                admin.api('access', bad, 422)
        for bad in ({**vrf, 'reason': '  '}, {**dept, 'name': ' QA '}, {**dept, 'name': '팀\t이름'}):
            self.assertEqual(admin.api('access', bad, 422)['code'], 'INVALID_INPUT')
        with server(writes=False, tls=self.tls) as url, closing(Browser(url, verify=self.context)) as reader:
            reader.login('access', self.secret)
            for valid in (vrf, dept):
                reader.api('access', valid, 403)
        self.assertEqual(admin.api('access')['revision'], revision)

    def test_policy_writer_serializes_competing_registrations(self):
        first, second = self.admin(), self.admin()
        revision = first.api('access')['revision']
        gate = Barrier(2)

        def register(client, name):
            gate.wait(timeout=5)
            return client.client.post('/api/v2/access', headers=client.headers,
                                      json={'revision': revision, 'reason': '공동 작업', 'op': 'create_vrf', 'vrf': name})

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
            db.execute('''INSERT INTO ipam.vrf(vrf) SELECT 'fill-'||i FROM
                          generate_series(1, 127 - (SELECT count(*) FROM ipam.vrf)) AS i''')
            db.execute('''INSERT INTO ipam.department(code,name) SELECT 'FILL-'||i, '테스트' FROM
                          generate_series(1, 255 - (SELECT count(*) FROM ipam.department)) AS i''')
            for body, field, key, cap in [({'op': 'create_vrf', 'vrf': 'v' * 32}, 'vrf', 'vrfs', 128),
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
                for body in ({'op': 'create_vrf', 'vrf': 'no-history'},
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
                            for body in ({'op': 'create_vrf', 'vrf': 'not-saved'},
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
        payload = {'op': 'create_vrf', 'vrf': 'west-hq', 'reason': '본사 신규 망', 'revision': initial['revision']}
        result = admin.api('access', payload)
        validate('/api/v2/access', 'post', 200, result)
        self.assertIn('west-hq', result['vrfs'])
        history = admin.api('access/history?target=west-hq')
        validate('/api/v2/access/history', 'get', 200, history)
        self.assertEqual({'vrf': 'west-hq', 'policy_version': 1}, history['items'][0]['after'])
        self.assertEqual(result['revision'], initial['revision'] + 1)
        self.assertEqual(result['grants'], initial['grants'])
        self.assertEqual(admin.api('session')['vrfs'], [])
        admin.api('pools?vrf=west-hq', status=403)
        self.assertEqual(admin.api('access', payload, 409)['code'], 'POLICY_STALE')
        self.assertEqual(admin.api('access', {**payload, 'revision': result['revision']}, 409)['code'], 'ALREADY_EXISTS')
        self.assertEqual(result['revision'], admin.api('access')['revision'])
        with psycopg.connect() as db:
            self.assertEqual(db.execute("SELECT version,valid_to FROM ipam.policy_history WHERE vrf='west-hq'").fetchall(),
                             [(1, None)])
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.address WHERE vrf='west-hq'").fetchone(), (0,))
            self.assertEqual(db.execute('''SELECT a.target,a.actor,a.reason,l.action FROM ipam.access_audit a
                JOIN ipam.login_audit l USING(request_id) WHERE a.target='west-hq' ''').fetchall(),
                             [('west-hq', 'access', payload['reason'], 'access')])
