"""Offline Chromium checks of the real public assets; no server or accounts."""
import os
import secrets
import tempfile
import unittest
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'
ORIGIN = 'https://atlas.invalid'
ROOT = ORIGIN + '/?vrf=lab&cidr=192.0.2.0%2F24'
AUTH = ORIGIN + '/api/v2/auth/'
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'"


class LoginView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        home = tempfile.TemporaryDirectory()
        cls.addClassCleanup(home.cleanup)
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = pw.chromium.launch(
            executable_path=os.getenv('IPATLAS_CHROMIUM'),
            env=dict(os.environ, HOME=home.name, XDG_CONFIG_HOME=home.name, XDG_CACHE_HOME=home.name),
            args=['--host-resolver-rules=MAP * ~NOTFOUND'])
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.username = 'u_' + secrets.token_hex(5) + '-1'
        self.password = ' ' + secrets.token_urlsafe(17) + ' '
        self.token = secrets.token_urlsafe()
        self.csrf = {'as_of': '2026-01-02T00:00:00Z', 'csrf_token': self.token}
        self.signed = dict(self.csrf, csrf_token=secrets.token_urlsafe(), must_change=True,
                           subject=self.username, name=self.username, admin=False,
                           expires_at='2026-01-02T08:00:00Z', idle_at='2026-01-02T01:00:00Z')
        self.anonymous = (401, {'code': 'UNAUTHENTICATED'})
        self.ok = (200, {'as_of': self.csrf['as_of'], 'ok': True})

    def open_page(self, *replies, javascript=True, script='load', observe=False, clock=False, peer=None):
        self.assertTrue((PORTAL / 'login.html').is_file(), 'missing public login document')
        if javascript and script != 'block':
            self.assertTrue((PORTAL / 'login.js').is_file(), 'missing login controller')
        responses = iter(replies)
        if peer is None:
            self.held = []
            self.issues = []
            self.calls = []
            self.documents = 0
            context = self.browser.new_context(offline=True, java_script_enabled=javascript, service_workers='block')
            self.addCleanup(context.close)
        else:
            context = peer.context
        page = context.new_page()
        page.on('pageerror', lambda _: self.issues.append('script error'))
        def check_console(event):
            private = (self.username, self.password, self.token, self.signed['csrf_token'])
            if event.type in ('log', 'info', 'debug') or any(value in event.text for value in private):
                self.issues.append('script output')

        page.on('console', check_console)
        page.set_default_timeout(2500)
        if clock:
            page.clock.install()
        if observe:
            page.add_init_script('''
                const send = window.fetch;
                window.fetchPolicy = [];
                window.fetch = (url, options) => {
                    fetchPolicy.push([options.credentials, options.cache, options.redirect]);
                    return send(url, options);
                };
            ''')

        documents = 0

        def intercept(route):
            nonlocal documents
            req = route.request
            if req.url == ROOT and req.method == 'GET':
                documents += 1
                self.documents += 1
                if documents > 1:
                    return route.fulfill(content_type='text/html', body='<main id="portal"></main>')
                return route.fulfill(path=PORTAL / 'login.html', content_type='text/html; charset=utf-8',
                                     headers={'Content-Security-Policy': CSP})
            if req.url in (ORIGIN + '/login.js', ORIGIN + '/login.css') and req.method == 'GET':
                if req.url.endswith('.js'):
                    if script == 'block':
                        return route.abort()
                    if script == 'hold':
                        self.held.append(route)
                        return
                return route.fulfill(path=PORTAL / req.url.rsplit('/', 1)[1])
            if req.url.startswith(AUTH) and req.resource_type == 'fetch':
                action = req.url[len(AUTH):]
                if action in ('me', 'csrf', 'login', 'password', 'logout'):
                    self.calls.append(action)
                    if (req.headers.get('accept') != 'application/json' or
                            (action in ('me', 'csrf') and (req.method != 'GET' or req.post_data is not None or
                                                          'x-csrf-token' in req.headers))):
                        self.issues.append('invalid API request')
                    reply = next(responses, 'unplanned')
                    if reply is None:
                        self.held.append(route)
                        return
                    if reply != 'unplanned':
                        return route.fulfill(status=reply[0], json=reply[1])
            self.issues.append('unexpected navigation or request')
            route.abort()

        page.route('**/*', intercept)
        page.goto(ROOT, wait_until='commit' if script == 'hold' else 'load')
        return page

    def post(self, req, token, **body):
        self.assertEqual(req.method, 'POST')
        self.assertEqual(req.headers['content-type'], 'application/json')
        self.assertTrue(req.headers.get('x-csrf-token') == token)
        self.assertTrue(req.post_data_json == body)

    def login(self, page):
        expect(page.locator('#login-submit')).to_be_enabled()
        page.locator('#login-username').fill(self.username)
        page.locator('#login-password').fill(self.password)

    def test_readiness_login_and_query_reload(self):
        page = self.open_page(None, None, None, observe=True)
        self.inert(page)
        self.assertEqual(self.calls, ['me'])
        with page.expect_request(AUTH + 'csrf'):
            self.held.pop().fulfill(status=401, json=self.anonymous[1])
        self.inert(page)
        self.assertEqual(self.calls, ['me', 'csrf'])
        self.held.pop().fulfill(json=self.csrf)
        self.login(page)
        with page.expect_request(AUTH + 'login') as login:
            page.locator('#login-password').press('Enter')
        self.inert(page)
        self.post(login.value, self.token, username=self.username, password=self.password)
        self.assertEqual(self.calls, ['me', 'csrf', 'login'])
        self.assertEqual(page.evaluate('fetchPolicy'), [['same-origin', 'no-store', 'error']] * 3)
        self.assertTrue(page.evaluate('!sessionStorage.length && !localStorage.length && !document.cookie'))
        self.held.pop().fulfill(json=dict(self.signed, must_change=False))
        expect(page.locator('#portal')).to_be_attached()
        self.assertEqual(page.url, ROOT)
        self.assertEqual(self.documents, 2)
        self.assertFalse(self.issues)

    def test_fresh_tabs_serialize_csrf_through_body_read(self):
        first = self.open_page(None, None)
        first.evaluate('''() => {
            const read = Response.prototype.json;
            Response.prototype.json = async function() {
                if (this.url.endsWith('/csrf')) await new Promise(r => { window.readCsrf = r; });
                return read.call(this);
            };
        }''')
        with first.expect_request(AUTH + 'csrf'):
            self.held.pop().fulfill(status=401, json=self.anonymous[1])
        second = self.open_page(self.anonymous, (200, self.csrf), peer=first, observe=True)
        # Wait for either contention or an actual overlapping fetch, not a sleep.
        second.wait_for_function('async () => fetchPolicy.length > 1 || (await navigator.locks.query()).pending.length')
        self.assertEqual(second.evaluate('fetchPolicy.length'), 1)
        self.held.pop().fulfill(json=self.csrf)
        first.wait_for_function('typeof readCsrf === "function"')
        self.assertEqual(first.evaluate('async () => (await navigator.locks.query()).pending.length'), 1)
        self.assertEqual(self.calls, ['me', 'csrf', 'me'])
        with second.expect_request(AUTH + 'csrf'):
            first.evaluate('readCsrf()')
        for page in (first, second):
            expect(page.locator('#login-submit')).to_be_enabled()
        self.assertEqual(self.calls, ['me', 'csrf', 'me', 'csrf'])
        self.assertFalse(self.issues)

    def test_csrf_lock_wait_aborts_without_fetch(self):
        page = self.open_page(None, self.anonymous, (200, self.csrf), clock=True)
        page.evaluate('''() => new Promise(ready => {
            navigator.locks.request('ipatlas-login-csrf', () => new Promise(release => {
                window.unlock = release;
                ready();
            }));
        })''')
        self.held.pop().fulfill(status=401, json=self.anonymous[1])
        page.wait_for_function('async () => (await navigator.locks.query()).pending.length === 1')
        page.clock.fast_forward(30000)
        expect(page.locator('#login-status')).to_contain_text('시간')
        self.assertEqual(self.calls, ['me'])
        page.evaluate('unlock()')
        page.get_by_role('button', name='다시 시도').click()
        expect(page.locator('#login-submit')).to_be_enabled()
        self.assertEqual(self.calls, ['me', 'me', 'csrf'])
        self.assertFalse(self.issues)

    def test_csrf_without_web_locks(self):
        page = self.open_page(self.anonymous, (200, self.csrf), script='hold')
        page.locator('#login-submit').wait_for()
        page.evaluate('Object.defineProperty(navigator, "locks", {value: undefined})')
        self.held.pop().fulfill(path=PORTAL / 'login.js')
        expect(page.locator('#login-submit')).to_be_enabled()
        self.assertEqual(self.calls, ['me', 'csrf'])
        self.assertFalse(self.issues)

    def new_password(self, page, value):
        page.locator('#change-current').fill(self.password)
        page.locator('#change-new').fill(value)
        page.locator('#change-confirm').fill(value)

    def test_first_login_requires_change_and_fresh_login(self):
        fresh = dict(self.csrf, csrf_token=secrets.token_urlsafe())
        page = self.open_page(self.anonymous, (200, self.csrf), (200, self.signed), None,
                              (200, fresh), (200, dict(self.signed, must_change=False)))
        self.login(page)
        page.locator('#login-submit').click()
        expect(page.locator('#change-current')).to_be_focused()
        expect(page.locator('#login-form')).to_be_hidden()
        expect(page.locator('#login-password')).to_have_value('')
        expect(page.get_by_role('heading', name='비밀번호 변경')).to_be_visible()
        value = ' ' + secrets.token_hex(6) + '한글🌏 '
        self.new_password(page, value)
        with page.expect_request(AUTH + 'password') as change:
            page.locator('#change-confirm').press('Enter')
        self.post(change.value, self.signed['csrf_token'], current_password=self.password, new_password=value)
        self.inert(page, 'change')
        self.held.pop().fulfill(json=self.ok[1])
        expect(page.locator('#login-username')).to_be_focused()
        expect(page.locator('#login-status')).to_contain_text('다시 로그인')
        expect(page.locator('#change-form')).to_be_hidden()
        self.assertTrue(page.evaluate('Array.from(document.querySelectorAll("input")).every(e => !e.value)'))
        page.locator('#login-username').fill(self.username)
        page.locator('#login-password').fill(value)
        with page.expect_request(AUTH + 'login') as again:
            page.locator('#login-submit').click()
        self.post(again.value, fresh['csrf_token'], username=self.username, password=value)
        expect(page.locator('#portal')).to_be_attached()
        self.assertEqual(self.calls, ['me', 'csrf', 'login', 'password', 'csrf', 'login'])
        self.assertFalse(self.issues)

    def test_resume_change_logout_and_failed_refresh(self):
        page = self.open_page((200, self.signed), self.ok, (503, {'message': self.password}),
                              self.anonymous, (200, self.csrf))
        expect(page.locator('#change-current')).to_be_enabled()
        self.new_password(page, secrets.token_hex(8))
        with page.expect_request(AUTH + 'logout') as logout:
            page.get_by_role('button', name='로그아웃').click()
        self.post(logout.value, self.signed['csrf_token'])
        retry = page.get_by_role('button', name='다시 시도')
        expect(retry).to_be_enabled()
        self.assertEqual(page.locator('fieldset[disabled]').count(), 2)
        self.assertTrue(page.evaluate('Array.from(document.querySelectorAll("input")).every(e => !e.value)'))
        self.assertFalse(self.password in page.content())
        retry.click()
        expect(page.locator('#login-submit')).to_be_enabled()
        expect(page.locator('#change-submit')).to_be_disabled()
        expect(retry).to_be_hidden()
        self.assertEqual(self.calls, ['me', 'logout', 'csrf', 'me', 'csrf'])
        self.assertFalse(self.issues)

    def test_id_and_credential_refusal(self):
        denied = (401, {'code': 'INVALID_CREDENTIALS', 'message': self.password})
        page = self.open_page(self.anonymous, (200, self.csrf), denied)
        self.login(page)
        user = page.locator('#login-username')
        for invalid in ('3' + self.username, self.username.upper(), self.username + ' ', 'a' + secrets.token_hex(16)):
            user.fill(invalid)
            page.locator('#login-submit').click()
            self.assertTrue(user.evaluate('e => e === document.activeElement && e.ariaInvalid === "true"'))
            self.assertEqual(self.calls, ['me', 'csrf'])
        user.fill(self.username)
        page.locator('#login-submit').click()
        expect(page.locator('#login-status')).to_contain_text('아이디 또는 비밀번호')
        expect(page.locator('#login-password')).to_be_focused()
        self.assertFalse(page.locator('#login-password').input_value())
        self.assertFalse(self.password in page.content())
        self.assertEqual(self.calls, ['me', 'csrf', 'login'])
        self.assertFalse(self.issues)

    def test_change_validation_and_unicode_boundaries(self):
        page = self.open_page((200, self.signed), (403, {'code': 'WRONG_PASSWORD', 'message': self.password}),
                              (422, {'code': 'PASSWORD_POLICY', 'message': self.password}))
        page.set_viewport_size({'width': 320, 'height': 700})
        expect(page.locator('#change-submit')).to_be_enabled()
        expect(page.get_by_text('첫 로그인 시', exact=False)).to_be_visible()
        symbol = secrets.choice('🌠🚀🌐')
        for invalid in (symbol * 11, ' ' * 12, self.password, symbol * 129):
            self.new_password(page, invalid)
            page.locator('#change-submit').click()
            self.assertEqual(page.evaluate('document.activeElement.id'), 'change-new')
            self.assertTrue(page.locator('#login-status').evaluate('''e => {
                const b = e.getBoundingClientRect();
                return b.top >= 0 && b.bottom <= innerHeight && e.textContent.includes('12~128');
            }'''), 'password policy feedback must be visible next to the form')
            self.assertEqual(self.calls, ['me'])
        self.new_password(page, symbol * 12)
        page.locator('#change-confirm').fill(symbol * 12 + ' ')
        page.locator('#change-submit').click()
        self.assertEqual(page.evaluate('document.activeElement.id'), 'change-confirm')
        expect(page.locator('#login-status')).to_contain_text('일치하지 않습니다')
        self.assertEqual(self.calls, ['me'])
        for length, hint in ((12, '현재 비밀번호'), (128, '12~128자')):
            self.new_password(page, symbol * length)
            with page.expect_request(AUTH + 'password') as change:
                page.locator('#change-submit').click()
            self.post(change.value, self.signed['csrf_token'], current_password=self.password,
                      new_password=symbol * length)
            expect(page.locator('#login-status')).to_contain_text(hint)
            expect(page.locator('#change-submit')).to_be_enabled()
            self.assertTrue(page.evaluate('Array.from(document.querySelectorAll("input")).every(e => !e.value)'))
            self.assertFalse(self.password in page.content())
        self.assertEqual(self.calls, ['me', 'password', 'password'])
        self.assertFalse(self.issues)

    def test_timeout_aborts_request_and_retry_checks_session(self):
        page = self.open_page(None, (200, dict(self.signed, must_change=False)), clock=True)
        self.inert(page)
        self.assertEqual(self.calls, ['me'])
        with page.expect_event('requestfailed', predicate=lambda req: req.url == AUTH + 'me'):
            page.clock.fast_forward(30000)
        expect(page.locator('#login-status')).to_contain_text('시간')
        page.get_by_role('button', name='다시 시도').click()
        expect(page.locator('#portal')).to_be_attached()
        self.assertEqual(self.calls, ['me', 'me'])
        self.assertEqual(page.url, ROOT)
        self.assertFalse(self.issues)

    def test_invalid_csrf_and_expiry_recheck_without_post_replay(self):
        page = self.open_page(self.anonymous, (200, self.csrf), (403, {'code': 'INVALID_CSRF'}),
                              (200, self.signed), self.anonymous, self.anonymous, (200, self.csrf))
        self.login(page)
        page.locator('#login-submit').click()
        expect(page.locator('#change-current')).to_be_enabled(timeout=2000)
        expect(page.locator('#login-status')).to_contain_text('다시')
        self.new_password(page, secrets.token_hex(8))
        page.locator('#change-submit').click()
        expect(page.locator('#login-submit')).to_be_enabled()
        expect(page.locator('#login-status')).to_contain_text('다시')
        self.assertEqual(self.calls, ['me', 'csrf', 'login', 'me', 'password', 'me', 'csrf'])
        self.assertTrue(page.evaluate('Array.from(document.querySelectorAll("input")).every(e => !e.value)'))
        self.assertFalse(self.issues)

    def test_change_expiry_clears_credentials_before_session_probe_returns(self):
        session = dict(self.signed, idle_at='2026-01-02T00:00:10Z')
        page = self.open_page((200, session), None, (200, self.csrf), clock=True)
        expect(page.locator('#change-current')).to_be_enabled()
        self.new_password(page, secrets.token_hex(8))
        page.clock.fast_forward(11000)
        expect(page.locator('#change-submit')).to_be_disabled(timeout=1500)
        self.assertTrue(page.evaluate('Array.from(document.querySelectorAll("input")).every(e => !e.value)'))
        self.held.pop().fulfill(status=401, json=self.anonymous[1])
        expect(page.locator('#login-submit')).to_be_enabled()
        self.assertEqual(self.calls, ['me', 'me', 'csrf'])
        self.assertFalse(self.issues)

    def test_change_on_return_preserves_only_same_session(self):
        other = dict(self.signed, subject='other', csrf_token=secrets.token_urlsafe())
        page = self.open_page((200, self.signed), (200, self.signed), (200, other))
        expect(page.locator('#change-current')).to_be_enabled()
        self.new_password(page, secrets.token_hex(8))
        for same in (True, False):
            with page.expect_response(AUTH + 'me', timeout=1500):
                page.evaluate('document.dispatchEvent(new Event("visibilitychange"))')
            expect(page.locator('#change-submit')).to_be_enabled()
            self.assertEqual(page.evaluate('Boolean(document.getElementById("change-current").value)'), same)
        self.assertEqual(self.calls, ['me', 'me', 'me'])
        self.assertFalse(self.issues)

    def test_logout_notice_invalidates_pending_change_recheck(self):
        page = self.open_page((200, self.signed), None, None, (200, self.csrf))
        expect(page.locator('#change-current')).to_be_enabled()
        self.new_password(page, secrets.token_hex(8))
        with page.expect_request(AUTH + 'me'):
            page.evaluate('document.dispatchEvent(new Event("visibilitychange"))')
        expect(page.locator('#change-submit')).to_be_disabled()
        stale = self.held.pop()
        # The observer subscribes after the controller, so delivery is a barrier
        # for the reset even while the pre-logout response is still held.
        with page.expect_request(AUTH + 'me'):
            page.evaluate('''() => new Promise(resolve => {
                const sender = new BroadcastChannel('ipatlas-session');
                const observer = new BroadcastChannel('ipatlas-session');
                observer.onmessage = () => { sender.close(); observer.close(); resolve(); };
                sender.postMessage('recheck');
            })''')
            self.assertTrue(page.evaluate('Array.from(document.querySelectorAll("input")).every(e => !e.value)'))
            with page.expect_event('requestfinished', predicate=lambda req: req == stale.request):
                stale.fulfill(json=self.signed)
        self.inert(page, 'change')
        self.held.pop().fulfill(status=401, json=self.anonymous[1])
        expect(page.locator('#login-submit')).to_be_enabled()
        expect(page.locator('#change-form')).to_be_hidden()
        self.assertEqual(self.calls, ['me', 'me', 'me', 'csrf'])
        self.assertFalse(self.issues)

    def test_unusable_responses_block_writes_and_allow_recovery(self):
        page = self.open_page((200, dict(self.signed, must_change='false')), self.anonymous,
                              (200, {'csrf_token': ' '}), self.anonymous, (200, self.csrf),
                              (429, {'message': self.password}), (503, {'message': self.password}),
                              (200, self.signed), (200, {'ok': False}))
        retry = page.get_by_role('button', name='다시 시도')
        for _ in range(2):
            expect(retry).to_be_enabled(timeout=2000)
            self.assertEqual(page.locator('fieldset[disabled]').count(), 2)
            retry.click()
        for hint in ('많', '잠시 후'):
            self.login(page)
            page.locator('#login-submit').click()
            expect(page.locator('#login-status')).to_contain_text(hint, timeout=2000)
            self.assertFalse(self.password in page.content())
            self.assertFalse(page.locator('#login-password').input_value())
        retry.click()
        page.get_by_role('button', name='로그아웃').click()
        expect(retry).to_be_enabled()
        self.assertEqual(page.locator('fieldset[disabled]').count(), 2)
        self.assertEqual(self.calls, ['me', 'me', 'csrf', 'me', 'csrf', 'login', 'login', 'me', 'logout'])
        self.assertFalse(self.issues)

    def test_korean_split_screen_and_narrow_reflow(self):
        for change in (False, True):
            replies = [(200, self.signed)] if change else [self.anonymous, (200, self.csrf)]
            page = self.open_page(*replies)
            expect(page.locator('#change-submit' if change else '#login-submit')).to_be_enabled()
            self.assertEqual(page.locator('html').get_attribute('lang'), 'ko')
            self.assertEqual(page.locator('link[rel=stylesheet][href="/login.css"]').count(), 1)
            self.assertIn('IPAtlas', page.locator('main').aria_snapshot())
            self.assertEqual(page.locator('.brand svg').evaluate('el=>getComputedStyle(el).borderRadius'), '10px')
            submit = page.locator('#change-submit' if change else '#login-submit')
            self.assertEqual(submit.evaluate('el=>getComputedStyle(el).backgroundColor'), 'rgb(0, 111, 102)')
            self.assertIn('비밀번호 변경' if change else '로그인', page.locator('h1').inner_text())
            art = page.locator('header svg').filter(has_text='192.0.2.0/24')
            expect(art).to_be_visible()
            self.assertIn('192.0.2.64/26', art.text_content())
            self.assertGreater(art.bounding_box()['width'], 300)
            panel = page.locator('section')
            header = page.locator('header')
            self.assertLessEqual(header.bounding_box()['width'], panel.bounding_box()['x'])
            self.assertLessEqual(page.evaluate('document.documentElement.scrollHeight'), page.viewport_size['height'])
            for width in (820, 768, 390, 320):
                page.set_viewport_size({'width': width, 'height': 700})
                if width == 320:
                    page.evaluate("document.documentElement.style.fontSize = '200%'")
                    self.assertTrue(page.evaluate('''() => {
                        const [brand, art] = [...document.querySelectorAll('header strong, header > svg')]
                            .map(e => e.getBoundingClientRect());
                        return !art.width || brand.right <= art.left;
                    }'''), 'art must not overlap enlarged wordmark')
                self.assertTrue(page.evaluate('''() => document.documentElement.scrollWidth <= innerWidth &&
                    Array.from(document.querySelectorAll('button:enabled,input:enabled')).every(e => {
                        const b = e.getBoundingClientRect();
                        return b.left >= 0 && b.right <= innerWidth && b.height >= 44 && b.width >= 160;
                    })'''))
            self.assertLessEqual(header.bounding_box()['height'], panel.bounding_box()['y'])
            self.assertFalse(self.issues)
            page.close()

    def inert(self, page, form='login'):
        self.assertEqual(page.locator('fieldset[disabled]').count(), 2)
        self.assertEqual(page.locator('input:enabled, button:enabled').count(), 0)
        self.assertEqual(page.locator('button:not([disabled])').count(), 0)
        field = '#login-password' if form == 'login' else '#change-confirm'
        for selector in (field, f'#{form}-submit'):
            box = page.locator(selector).bounding_box()
            page.mouse.click(box['x'] + box['width'] / 2, box['y'] + box['height'] / 2)
            page.keyboard.press('Enter')
        self.assertEqual(page.url, ROOT)
        self.assertEqual(self.documents, 1)
        self.assertFalse(self.issues)

    def test_delayed_script_and_submit_handler(self):
        page = self.open_page(None, (200, self.csrf), (200, self.signed), script='hold')
        page.locator('#login-submit').wait_for()
        self.inert(page)
        self.assertFalse(self.calls)
        with page.expect_request(AUTH + 'me'):
            self.held.pop().fulfill(path=PORTAL / 'login.js')
        self.inert(page)
        page.evaluate('document.forms[0].requestSubmit()')
        self.assertEqual(self.calls, ['me'])
        self.held.pop().fulfill(status=401, json=self.anonymous[1])
        self.login(page)
        page.locator('#login-submit').click()
        expect(page.locator('#change-current')).to_be_enabled()
        self.assertEqual(self.calls, ['me', 'csrf', 'login'])
        self.assertFalse(self.issues)

    def test_timed_out_login_never_replays_credentials(self):
        page = self.open_page(self.anonymous, (200, self.csrf), None, (200, self.signed), clock=True)
        self.login(page)
        with page.expect_request(AUTH + 'login'):
            page.locator('#login-submit').click()
        with page.expect_event('requestfailed', predicate=lambda req: req.url == AUTH + 'login'):
            page.clock.fast_forward(30000)
        expect(page.locator('#login-status')).to_contain_text('시간')
        self.assertFalse(page.locator('#login-password').input_value())
        page.get_by_role('button', name='다시 시도').click()
        expect(page.locator('#change-current')).to_be_enabled()
        self.assertEqual(self.calls, ['me', 'csrf', 'login', 'me'])
        self.assertFalse(self.issues)

    def test_inert_without_script(self):
        for javascript in (False, True):
            with self.subTest(javascript=javascript):
                page = self.open_page(javascript=javascript, script='block')
                self.inert(page)
                self.assertEqual(page.locator('form').count(), 2)
                for action in ('login', 'password'):
                    form = page.locator(f'form[method=post][action="/api/v2/auth/{action}"]')
                    self.assertEqual(form.locator('fieldset[disabled] button[type=submit][disabled]').count(), 1)
                for field, purpose in [('login-username', 'username'), ('login-password', 'current-password'),
                                       ('change-current', 'current-password'), ('change-new', 'new-password'),
                                       ('change-confirm', 'new-password')]:
                    self.assertEqual(page.locator(f'label[for="{field}"]').count(), 1)
                    control = page.locator('#' + field)
                    self.assertEqual(control.get_attribute('autocomplete'), purpose)
                    if purpose != 'username':
                        self.assertEqual(control.get_attribute('type'), 'password')
                self.assertEqual(page.locator('script:not([src="/login.js"]), style, [style]').count(), 0)
                self.assertEqual(page.locator('#login-status[role=status]').count(), 1)
                self.assertFalse(self.calls)


if __name__ == '__main__':
    unittest.main(verbosity=2)
