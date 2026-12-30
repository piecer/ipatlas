"""Account boundary tests: isolated PostgreSQL, loopback HTTP and generated test-only inputs."""
import os
import unittest
from contextlib import closing, contextmanager
from secrets import token_urlsafe
from uuid import uuid4

DOCKER = os.getenv('IPATLAS_TEST_DOCKER') == 'yes'


@contextmanager
def private_db(*, synthetic=False):
    from ops import local, recovery

    with local.private_engine(), local.private_postgres() as config:
        recovery._private_container(config)
        os.environ.update(config)
        local.install(config)
        if synthetic:
            import psycopg

            from ops.seed import seed
            with psycopg.connect() as db:
                seed(db)
        else:
            os.environ.pop('IPAM_DISPOSABLE')
        yield config


class Transport(unittest.TestCase):
    def test_closed_contract(self):
        from jsonschema.exceptions import ValidationError

        from contracts.check_v2 import SPEC, validate, validate_request

        path = '/api/v2/auth/login'
        self.assertIn(path, list(SPEC['paths']))
        self.assertIn({'sessionCookie': []}, SPEC['security'])
        self.assertEqual([], SPEC['paths'][path]['post']['security'])
        validate_request(path, {'username': 'reader', 'password': token_urlsafe(24)})
        with self.assertRaises(ValidationError):
            validate_request(path, {'username': 'reader', 'password': 'a', 'role': 'admin'})
        with self.assertRaises(ValidationError):
            validate('/api/v2/auth/me', 'get', 200, {'password': 'redacted'})

    def test_origin_profile(self):
        from api.signin import Origin

        for bad in ('http://portal.local', 'http://127.0.0.1:18769', 'https://host/', 'https://user@host',
                    'https://host:bad', 'https://host:0', 'https://host?a=1', 'https://host:443', 'https://host#x'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Origin(bad)
        with self.assertRaises(ValueError):
            Origin('http://192.0.2.1:8080', local=True)
        self.assertEqual(443, Origin('https://atlas.example').port)
        self.assertEqual(18769, Origin('http://127.0.0.1:18769', local=True).port)

    def test_no_mixed_modes(self):
        from api.live import create_app
        from api.signin import Origin

        for settings in ({'pilot': 'soc'}, {'shared_cursors': object()}):
            with self.assertRaises(ValueError):
                create_app(accounts=Origin('https://portal.example'), **settings)


@contextmanager
def server(*, writes=True, tls=None, single_operator=False, probe_dir=None):
    import socket
    import threading
    from time import monotonic, sleep

    import uvicorn

    from api.live import create_app
    from api.signin import Origin

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        base = ('https' if tls else 'http') + '://127.0.0.1:' + str(sock.getsockname()[1])
        app = create_app(writes=writes, accounts=Origin(base, local=not tls), single_operator=single_operator,
                         probe_dir=probe_dir)
        service = uvicorn.Server(uvicorn.Config(app, access_log=False, proxy_headers=False, log_level='warning',
                                                ws='none', timeout_graceful_shutdown=5,
                                                ssl_certfile=str(tls[0]) if tls else None,
                                                ssl_keyfile=str(tls[1]) if tls else None))
        thread = threading.Thread(target=service.run, kwargs={'sockets': [sock]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 12
            while not service.started:
                if not thread.is_alive() or monotonic() >= deadline:
                    raise RuntimeError('account service failed to start')
                sleep(.02)
            yield base
        finally:
            service.should_exit = True
            thread.join(12)
            if thread.is_alive():
                raise RuntimeError('account service failed to stop')


class Browser:
    def __init__(self, base, **options):
        import httpx

        self.base = base
        self.client = httpx.Client(base_url=base, trust_env=False, timeout=10, **options)
        self.headers = {'Origin': base}

    def close(self):
        self.client.close()

    def api(self, path, payload=None, status=200):
        from contracts.check_v2 import validate
        route = '/api/v2/' + path
        method = 'get' if payload is None else 'post'
        reply = self.client.request(method, route, json=payload, headers=self.headers)
        if reply.status_code != status:
            raise AssertionError((path, reply.status_code, status, reply.json().get('code')))
        assert reply.headers['Cache-Control'] == 'no-store'
        value = reply.json()
        if path.startswith('auth/') and '?' not in path:
            validate(route, method, status, value)
        if value.get('csrf_token'):
            self.headers['X-CSRF-Token'] = value['csrf_token']
        return value

    def login(self, username, password, status=200):
        self.api('auth/csrf')
        return self.api('auth/login', {'username': username, 'password': password}, status)


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class AccountHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops import accounts
        cls.enterClassContext(private_db(synthetic=True))
        cls.secret = token_urlsafe(25)
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            accounts.bootstrap(db, cls.secret, local=True)
        cls.url = cls.enterClassContext(server())

    def client(self, url=None):
        user = Browser(url or self.url)
        self.addCleanup(user.close)
        return user

    def admin(self):
        client = self.client()
        me = client.login('access', self.secret)
        self.assertTrue(me['admin'])
        return client

    def enroll(self, subject, groups=None):
        admin = self.admin()
        password = token_urlsafe(26)
        if groups:
            admin.api('access', {'op': 'create_user', 'revision': admin.api('access')['revision'], 'subject': subject,
                                 'groups': groups, 'name': '신규 사용자', 'enabled': True, 'reason': '입사'})
        admin.api('auth/admin/reset', {'subject': subject, 'password': password})
        return admin, password

    def test_receipt_module_follows_the_authenticated_portal(self):
        from pathlib import Path

        user = self.client()
        module = '/change_receipt.js'
        self.assertEqual(user.client.get(module).status_code, 401)
        user.login('access', self.secret)
        response = user.client.get(module)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertIn('javascript', response.headers['Content-Type'])
        self.assertEqual(response.content, (Path(__file__).resolve().parents[1] / 'portal' / module[1:]).read_bytes())
        self.assertIn("from './change_receipt.js'", user.client.get('/live.js').text)
        user.api('auth/logout', {})
        self.assertEqual(user.client.get(module).status_code, 401)

    def test_login_boundary_and_logout(self):
        user = self.client()
        self.assertNotIn('id="actor"', user.client.get('/').text)
        for path in ('session', 'access', 'pools', 'addresses', 'history', 'rollups', 'dashboard', 'audit',
                     'exports', 'export-audit', 'pilot/status', 'changes/' + str(uuid4())):
            self.assertEqual(401, user.client.get('/api/v2/' + path).status_code, path)
        for path in ('access', 'changes/preview', 'changes', 'exports', 'changes/' + str(uuid4()) + '/approve'):
            self.assertEqual(401, user.client.post('/api/v2/' + path, json={}, headers=user.headers).status_code)
        self.assertEqual(401, user.client.get('/live.js').status_code)
        self.assertEqual(403, user.client.get('/api/v2/session', headers={'Authorization': 'Bearer demo-access'}).status_code)
        self.assertEqual(403, user.client.get('/api/v2/session', headers={'Host': 'forbidden.test'}).status_code)
        user.api('auth/csrf')
        payload = {'username': 'access', 'password': self.secret}
        for headers in ({}, {'Origin': self.url}, {**user.headers, 'Origin': 'https://foreign.example'}):
            response = user.client.post('/api/v2/auth/login', json=payload, headers=headers)
            self.assertEqual(403, response.status_code)
        self.assertEqual('INVALID_CREDENTIALS', user.login('nonexistent', token_urlsafe(20), 401)['code'])
        self.assertEqual('INVALID_CREDENTIALS', user.login('access', token_urlsafe(20), 401)['code'])
        me = user.login('access', self.secret)
        self.assertFalse(me['must_change'])
        self.assertEqual('access', user.api('session')['subject'])
        self.assertNotIn('체험 사용자', user.client.get('/').text)
        user.api('addresses?vrf=core&ip=10.10.10.1', status=403)
        self.assertEqual(403, user.client.post('/api/v2/access', json={}, headers={'Origin': self.url}).status_code)
        self.assertEqual(403, user.client.post('/api/v2/auth/logout', json={}, headers={'Origin': self.url}).status_code)
        cookie = user.client.cookies.get('ipatlas_' + self.url.rsplit(':', 1)[1])
        self.assertTrue(bool(cookie))
        user.api('auth/logout', {})
        replay = {'Cookie': 'ipatlas_' + self.url.rsplit(':', 1)[1] + '=' + cookie}
        self.assertEqual(401, user.client.get('/api/v2/auth/me', headers=replay).status_code)

    def test_another_login_tab_does_not_invalidate_a_fresh_challenge(self):
        from unittest.mock import patch

        user = self.client()
        with patch('api.signin.time', return_value=10000):
            user.api('auth/csrf')
        with patch('api.signin.time', return_value=10239):
            other = user.client.get('/api/v2/auth/csrf')
        self.assertEqual(200, other.status_code)
        self.assertNotIn('set-cookie', other.headers)
        data = {'username': 'access', 'password': self.secret}
        with patch('api.signin.time', return_value=10300):
            self.assertEqual('INVALID_CSRF', user.api('auth/login', data, 403)['code'])
        user.api('auth/csrf')
        second = user.client.get('/api/v2/auth/csrf')
        self.assertTrue(user.api('auth/login', data)['admin'])
        user.api('auth/logout', {})
        user.headers['X-CSRF-Token'] = second.json()['csrf_token']
        self.assertEqual('INVALID_CSRF', user.api('auth/login', data, 403)['code'])

    def test_directory_login_status_tracks_issuance_expiry_and_disabling(self):
        import psycopg
        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        admin, first, second = self.admin(), self.client(), self.client()
        account = {'subject': 'helpdesk', 'groups': ['observers'], 'name': '헬프데스크', 'reason': '발급 확인'}

        def status(state, count, edit=None):
            data = admin.api('access', edit)
            self.assertIn('logins', data.keys())
            method = 'post' if edit else 'get'
            validate('/api/v2/access', method, 200, data)
            items = {item['subject']: item for item in data['logins']}
            self.assertEqual(len(items), len(data['logins']))
            self.assertEqual(set(items), {u['subject'] for u in data['users']} - {'access'})
            row = items['helpdesk']
            self.assertEqual(set(row), {'subject', 'state', 'active_sessions', 'last_login_at'})
            self.assertEqual((state, count), (row['state'], row['active_sessions']))
            return row

        create = dict(account, enabled=True, op='create_user', revision=admin.api('access')['revision'])
        fresh = status('UNISSUED', 0, create)
        self.assertIsNone(fresh['last_login_at'])
        snapshot = admin.api('access')
        for bad in ({'subject': 'access'}, {'state': 'other'}, {'active_sessions': -1}, {'active_sessions': 11},
                    {'session_id': str(uuid4())}, {'last_login_at': 'never'}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                validate('/api/v2/access', 'get', 200, {**snapshot, 'logins': [{**fresh, **bad}]})
        temp, changed = token_urlsafe(26), token_urlsafe(26)
        admin.api('auth/admin/reset', {'subject': 'helpdesk', 'password': temp})
        first.login('helpdesk', changed, 401)
        self.assertIsNone(status('TEMPORARY', 0)['last_login_at'])
        first.login('helpdesk', temp)
        self.assertIsNotNone(status('TEMPORARY', 1)['last_login_at'])
        first.api('auth/password', {'current_password': temp, 'new_password': changed})
        status('SET', 0)
        first.login('helpdesk', changed)
        second.login('helpdesk', changed)
        latest = status('SET', 2)['last_login_at']
        second.api('access', status=403)
        with psycopg.connect() as db:
            db.execute('''UPDATE ipam.login_session SET issued_at=now()-interval '1 hour',
                          last_seen=now()-interval '1 hour', idle_at=now()-interval '1 minute'
                          WHERE id=(SELECT id FROM ipam.login_session WHERE subject='helpdesk' LIMIT 1)''')
        status('SET', 1)
        disable = dict(account, enabled=False, op='update_user', revision=admin.api('access')['revision'])
        self.assertEqual(status('SET', 0, disable)['last_login_at'], latest)
        self.assertEqual(status('SET', 0)['last_login_at'], latest)

    def test_first_change_scope_and_forced_revocation(self):
        admin, temp = self.enroll('north', ['observers'])
        viewer = self.client()
        self.assertTrue(viewer.login('north', temp)['must_change'])
        self.assertEqual(403, viewer.client.get('/change_receipt.js').status_code)
        for path in ('session', 'access', 'addresses?vrf=lab&ip=10.10.10.132', 'auth/activity', 'auth/sessions'):
            self.assertEqual('PASSWORD_CHANGE_REQUIRED', viewer.api(path, status=403)['code'])
        viewer.api('auth/admin/reset', {'subject': 'access', 'password': temp}, 403)
        viewer.api('auth/password', {'current_password': temp, 'new_password': temp}, 422)
        viewer.api('auth/password', {'current_password': temp, 'new_password': 'short'}, 422)
        password = token_urlsafe(28)
        viewer.api('auth/password', {'current_password': token_urlsafe(27), 'new_password': password}, 403)
        viewer.api('auth/password', {'current_password': temp, 'new_password': password})
        viewer.api('auth/me', status=401)
        viewer.login('north', temp, 401)
        self.assertFalse(viewer.login('north', password)['must_change'])
        self.assertEqual(['lab'], viewer.api('session')['vrfs'])
        viewer.api('addresses?vrf=core&ip=10.10.10.132', status=404)
        self.assertEqual(128, len(viewer.api('addresses?vrf=lab&cidr=10.10.10.0/24')['items']))
        viewer.api('access', status=403)
        viewer.api('auth/admin/revoke', {'subject': 'access'}, 403)
        admin.api('auth/admin/reset', {'subject': 'access', 'password': temp}, 403)
        admin.api('auth/admin/reset', {'subject': 'north', 'password': token_urlsafe(25)})
        viewer.api('session', status=401)
        admin.api('access', {'op': 'update_user', 'revision': admin.api('access')['revision'], 'subject': 'north',
                             'groups': [], 'name': '신규 사용자', 'enabled': False, 'reason': '퇴사'})
        viewer.login('north', password, 401)
        admin.api('auth/admin/reset', {'subject': 'north', 'password': temp}, 404)

    def test_both_sessions_and_independent_cookies(self):
        admin, temp = self.enroll('manager')
        first, second = self.client(), self.client()
        first.login('manager', temp)
        password = token_urlsafe(23)
        first.api('auth/password', {'current_password': temp, 'new_password': password})
        first.login('manager', password)
        second.login('manager', password)
        csrf = 'X-CSRF-Token'
        self.assertFalse(first.headers[csrf] == second.headers[csrf])
        self.assertEqual(403, second.client.post('/api/v2/auth/logout', json={}, headers=first.headers).status_code)
        sessions = first.api('auth/sessions')['sessions']
        self.assertEqual(2, len(sessions))
        other, = [s for s in sessions if not s['current']]
        admin.api('auth/revoke', {'session_id': other['session_id']}, 404)
        first.api('auth/revoke', {'session_id': other['session_id']})
        second.api('auth/me', status=401)
        first.api('pools?vrf=core')
        first.api('auth/revoke', {'session_id': str(uuid4())}, 404)
        first.api('auth/revoke', {'session_id': 'bad'}, 422)
        own = first.api('auth/activity')['events']
        self.assertTrue(all('manager' in (r['target'], r['actor']) for r in own))
        self.assertTrue(any(r['action'] == 'revoke' for r in own))
        self.assertTrue(all(s not in str(own) for s in (temp, password, first.headers[csrf])))
        admin.api('auth/admin/revoke', {'subject': 'manager'})
        first.api('session', status=401)
        first.login('manager', password)
        admin.api('access', {'op': 'update_user', 'revision': admin.api('access')['revision'], 'subject': 'manager',
                             'groups': ['observers'], 'name': '이동', 'enabled': True, 'reason': '부서 변경'})
        first.api('session', status=401)
        first.login('manager', password)
        self.assertEqual(['lab'], first.api('session')['vrfs'])

    def test_group_edits_revoke_inherited_sessions_not_unrelated_users(self):
        admin = self.admin()
        affected, unaffected = self.client(), self.client()
        for client, subject, group in ((affected, 'shiftlead', 'managers'), (unaffected, 'labguest', 'observers')):
            _, temp = self.enroll(subject, [group])
            password = token_urlsafe(24)
            client.login(subject, temp)
            client.api('auth/password', {'current_password': temp, 'new_password': password})
            client.login(subject, password)
        policy = admin.api('access')
        grant = next(item for item in policy['grants'] if item['group_id'] == 'operations' and item['vrf'] == 'core')
        admin.api('access', {'op': 'revoke_grant', 'id': grant['id'], 'revision': policy['revision'], 'reason': '인계'})
        affected.api('session', status=401)
        self.assertEqual('labguest', unaffected.api('session')['subject'])
        self.assertEqual('access', admin.api('session')['subject'])

    def test_idle_expiry_and_no_implicit_refresh(self):
        import psycopg

        user = self.admin()
        initial = user.api('auth/me')
        self.assertEqual(initial['idle_at'], user.api('auth/me')['idle_at'])
        changed = user.api('auth/touch', {})
        self.assertEqual(initial['expires_at'], changed['expires_at'])
        self.assertNotEqual(initial['idle_at'], changed['idle_at'])
        key, = [s['session_id'] for s in user.api('auth/sessions')['sessions'] if s['current']]
        with psycopg.connect() as db:
            db.execute("""UPDATE ipam.login_session SET issued_at=now()-interval '2 hours',
                       last_seen=now()-interval '30 minutes', idle_at=now() WHERE id=%s""", (key,))
        user.api('auth/touch', {}, 401)
        user.api('session', status=401)
        user.login('access', self.secret)
        key, = [s['session_id'] for s in user.api('auth/sessions')['sessions'] if s['current']]
        with psycopg.connect() as db:
            db.execute("""UPDATE ipam.login_session SET issued_at=now()-interval '12 hours',
                       last_seen=now()-interval '1 minute', idle_at=now(), expires_at=now() WHERE id=%s""", (key,))
        user.api('session', status=401)

    def test_admin_reset_cannot_race_an_inflight_verification(self):
        self.assert_login_cancelled('reset', {'password': token_urlsafe(25)})

    def test_admin_revocation_cancels_an_inflight_verification(self):
        self.assert_login_cancelled('revoke', {})

    def assert_login_cancelled(self, action, payload):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from unittest.mock import patch

        from auth import passwords
        admin, temp = self.enroll('approver')
        user = self.client()
        entered, release = Event(), Event()
        verify = passwords.verify

        def pause(encoded, password):
            ok = verify(encoded, password)
            entered.set()
            if not release.wait(8):
                raise TimeoutError
            return ok

        with patch('auth.passwords.verify', pause), ThreadPoolExecutor(1) as worker:
            future = worker.submit(user.login, 'approver', temp, 401)
            try:
                self.assertTrue(entered.wait(6))
                admin.api('access')
                admin.api('auth/admin/' + action, {'subject': 'approver', **payload})
            finally:
                release.set()
            self.assertEqual('INVALID_CREDENTIALS', future.result()['code'])
        user.api('auth/me', status=401)

    def test_password_policy_precedes_verification_and_busy_attempt_is_finalized(self):
        from unittest.mock import patch

        import psycopg

        from api.inputs import Problem
        admin = self.admin()
        with psycopg.connect() as db:
            def pending():
                return db.execute('SELECT count(*) FROM ipam.login_attempt WHERE pending').fetchone()

            before = pending()
            with patch('auth.passwords.verify', side_effect=Problem(429, 'AUTH_BUSY')) as verify:
                admin.api('auth/password', {'current_password': self.secret, 'new_password': 'short'}, 422)
                verify.assert_not_called()
                admin.api('auth/password', {'current_password': self.secret, 'new_password': token_urlsafe(24)}, 429)
            self.assertEqual(before, pending())
        recent = admin.api('auth/activity')['events'][0]
        self.assertEqual(('password', 'limited'), (recent['action'], recent['outcome']))

    def test_audit_failure_and_account_lockout(self):
        import psycopg

        admin, password = self.enroll('viewer')
        with psycopg.connect() as db:
            db.execute("""CREATE FUNCTION ipam.suppress_auth() RETURNS trigger LANGUAGE plpgsql AS $$
                          BEGIN IF NEW.action IN ('login','reset') THEN RETURN NULL; END IF; RETURN NEW; END $$""")
            db.execute('''CREATE TRIGGER suppress_auth BEFORE INSERT ON ipam.login_audit
                          FOR EACH ROW EXECUTE FUNCTION ipam.suppress_auth()''')
        viewer = self.client()
        try:
            viewer.login('viewer', password, 503)
            admin.api('auth/admin/reset', {'subject': 'viewer', 'password': token_urlsafe(24)}, 503)
            with psycopg.connect() as db:
                count = db.execute("SELECT count(*) FROM ipam.login_session WHERE subject='viewer'").fetchone()
                self.assertEqual((0,), count)
        finally:
            with psycopg.connect() as db:
                db.execute('DROP TRIGGER suppress_auth ON ipam.login_audit')
        viewer.login('viewer', password)
        viewer.api('auth/logout', {})
        for _ in range(10):
            viewer.login('no-such-user', token_urlsafe(21), 401)
        self.assertEqual('RATE_LIMITED', viewer.login('no-such-user', token_urlsafe(21), 429)['code'])
        self.assertTrue(any(r['outcome'] == 'limited' for r in admin.api('auth/activity')['events']))

    def test_read_only_still_supports_password_hygiene(self):
        with server(writes=False) as url, closing(Browser(url)) as user:
            user.login('access', self.secret)
            self.assertFalse(user.api('session')['write_enabled'])
            self.assertTrue(user.api('access')['logins'])
            user.api('auth/admin/reset', {'subject': 'security', 'password': token_urlsafe(21)}, 403)
            user.api('auth/admin/revoke', {'subject': 'security'}, 403)
            user.api('access', {}, 403)
            user.api('auth/logout', {})


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Installation(unittest.TestCase):
    def test_explicit_install_is_atomic_and_no_default_password(self):
        import psycopg

        with private_db():
            with psycopg.connect() as db:
                self.assertEqual((None,), db.execute("SELECT to_regclass('ipam.login_user')").fetchone())
            from ops import accounts
            with psycopg.connect() as db:
                accounts.install(db)
                self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.login_user').fetchone())
                with self.assertRaises(RuntimeError):
                    accounts.ready(db)
                db.execute('''CREATE FUNCTION pg_temp.audit_failure() RETURNS trigger LANGUAGE plpgsql
                              AS $$ BEGIN RETURN NULL; END $$''')
                db.execute('''CREATE TRIGGER no_receipt BEFORE INSERT ON ipam.login_audit
                              FOR EACH ROW EXECUTE FUNCTION pg_temp.audit_failure()''')
                with self.assertRaisesRegex(RuntimeError, 'audit'):
                    accounts.bootstrap(db, token_urlsafe(24))
                self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.login_user').fetchone())
                db.execute('DROP TRIGGER no_receipt ON ipam.login_audit')
                accounts.bootstrap(db, token_urlsafe(24))
                accounts.ready(db)
                self.assertEqual([('access', False)], db.execute('SELECT subject,must_change FROM ipam.login_user').fetchall())
                with self.assertRaises(RuntimeError):
                    accounts.bootstrap(db, token_urlsafe(24))
                with self.assertRaises(RuntimeError):
                    accounts.install(db)

    def test_synthetic_and_operational_modes_do_not_mix(self):
        import asyncio

        import psycopg

        from api.live import create_app
        from ops import accounts

        async def downgrade():
            app = create_app(writes=True)
            async with app.router.lifespan_context(app):
                self.fail('account database accepted demo identities')

        with private_db(synthetic=True), psycopg.connect() as db:
            with self.assertRaises(RuntimeError):
                accounts.install(db)
            accounts.install(db, local=True)
            accounts.bootstrap(db, token_urlsafe(24), local=True)
            accounts.ready(db, local=True)
            with self.assertRaises(RuntimeError):
                accounts.ready(db)
            db.commit()
            with self.assertRaisesRegex(RuntimeError, 'cannot use demo identities'):
                asyncio.run(downgrade())
