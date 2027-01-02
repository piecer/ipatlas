"""Offline Chromium tests of the account module with deferred parent callbacks."""
import os
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'
ORIGIN = 'https://atlas.invalid'
NOW = '2026-12-17T16:00:00.000000Z'
OK = {'ok': True, 'as_of': NOW}
CURRENT = '0bfcff44-0000-4000-9000-000000000001'
OTHER = '0bfcff45-0000-4000-9000-000000000002'
SESSIONS = {'as_of': NOW, 'sessions': [
    {'session_id': sid, 'current': sid == CURRENT, 'issued_at': '2026-12-17T12:00:00Z',
     'last_seen': NOW, 'idle_at': '2026-12-17T17:00:00Z', 'expires_at': '2026-12-18T09:00:00Z'}
    for sid in (CURRENT, OTHER)
]}
ACTIVITY = {'as_of': NOW, 'events': [
    {'at': NOW, 'actor': '<b>operator</b>' if i else None, 'target': 'target' if i else None,
     'action': action, 'outcome': ('success', 'denied', 'limited')[i % 3],
     'request_id': f'dd5a5c86-6332-45b0-b9d2-{i:012d}'}
    for i, action in enumerate(['login', 'logout', 'password', 'reset', 'revoke', 'revoke_all', 'bootstrap',
                                'access', 'denied', 'constructor'])
]}


class AccountView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        cls.addClassCleanup(cls.browser.close)

    def mount(self, admin=False, writes=False, name='관제 <b>담당자</b>', ready=True):
        p = self.browser.new_page(offline=True, service_workers='block', viewport={'width': 1280, 'height': 800})
        self.addCleanup(p.close)
        p.set_default_timeout(2000)
        unexpected = []
        self.addCleanup(self.assertEqual, unexpected, [])
        p.on('pageerror', lambda error: unexpected.append(error.name))
        p.on('request', lambda req: unexpected.append(req.method) if not req.url.startswith('blob:') else None)
        p.on('console', lambda msg: unexpected.append(msg.type) if msg.type in ('log', 'error', 'warning') else None)
        p.set_content('''<!doctype html><html lang="ko"><header><div class="bar wrap">
            <div class="account"><span>접근 권한</span><div id="mount"></div></div></div></header>
            <button id="manage">사용자 관리</button></html>''')
        for css in ['live.css', 'account.css']:
            p.add_style_tag(path=PORTAL / css)
        module = PORTAL / 'account.js'
        p.evaluate('''async ({source, me, writes, ready}) => {
            const url = URL.createObjectURL(new Blob([source], {type: 'text/javascript'}));
            const {mountAccount} = await import(url);
            URL.revokeObjectURL(url);
            window.calls = [];
            window.pending = [];
            window.ended = 0;
            // Record only non-secret arguments and checks against synthetic input.
            const request = (...args) => new Promise((resolve, reject) => {
                const [path, data] = args;
                const {password, current_password, new_password, ...rest} = data || {};
                calls.push([path, args.length, rest, Object.keys(data || {}).sort(),
                    current_password === 'x'.repeat(12), (new_password ?? password) === window.expected]);
                pending.push({resolve, reject});
            });
            window.principal = me;
            window.adminUser = mountAccount(document.querySelector('#mount'), {
                me, writes, request: ready ? request : undefined, end: () => ++ended,
            });
            document.querySelector('#manage').onclick = () => adminUser('target');
        }''', {'source': module.read_text(encoding='utf-8'), 'writes': writes, 'ready': ready,
               'me': {'subject': 'operator', 'name': name, 'admin': admin, 'must_change': False,
                      'as_of': NOW, 'expires_at': '2026-12-18T09:00:00Z', 'idle_at': '2026-12-17T17:00:00Z'}})
        self.assertEqual(p.evaluate('typeof adminUser'), 'function')
        self.p = p
        self.dialog = p.locator('#account-dialog')
        return p

    def settle(self, result=OK, *, error=False, index=-1):
        self.p.evaluate('([i, method, value]) => pending.at(i)[method](value)',
                        [index, 'reject' if error else 'resolve', result])

    def fill_password(self, value, confirmation=None):
        self.p.evaluate('value => { window.expected = value; }', value)
        fields = self.dialog.locator('input[type=password]')
        if fields.count() == 3:
            fields.first.fill('x' * 12)
        fields.nth(-2).fill(value)
        fields.last.fill(value if confirmation is None else confirmation)
        return fields

    def test_self_password_with_read_only_admin_operations(self):
        p = self.mount()
        self.assertEqual(p.locator('#account-open').inner_text(), '관제 <b>담당자</b>')
        self.assertEqual(p.locator('#account-open b').count(), 0)
        self.assertTrue(p.locator('#account-logout').is_visible())
        p.locator('#account-open').click()
        self.assertEqual(p.get_by_role('dialog', name='내 계정').count(), 1)
        self.assertTrue(p.locator('body > dialog:modal').is_visible())
        self.assertEqual(self.dialog.locator('form').get_attribute('method'), 'post')
        self.assertTrue(p.get_by_label('현재 비밀번호', exact=True).is_visible())
        fields = self.fill_password(' ' + '가' * 10 + ' ')
        fields.last.press('Enter')
        self.assertEqual(p.evaluate('calls'), [['password', 2, {}, ['current_password', 'new_password'], True, True]])
        self.assertTrue(fields.first.is_disabled())
        p.evaluate('document.querySelector("form").requestSubmit()')
        self.assertEqual(p.evaluate('calls.length'), 1)
        self.assertEqual(p.evaluate('ended'), 0)
        self.settle()
        self.assertEqual(p.evaluate('ended'), 1)
        self.assertFalse(self.dialog.is_visible())
        self.assertEqual(p.url, 'about:blank')

    def test_password_policy_and_failure_cleanup(self):
        p = self.mount(admin=True)
        p.locator('#account-open').click()
        submit = self.dialog.get_by_role('button', name='비밀번호 변경', exact=True)
        for value, confirmation, message in [
            ('🧪' * 11, None, '12'), ('가' * 129, None, '128'), ('　' * 12, None, '공백'),
            ('x' * 12, None, '현재'), ('가' * 12, '나' * 12, '일치'),
        ]:
            self.fill_password(value, confirmation)
            submit.click()
            self.assertEqual(p.evaluate('calls.length'), 0)
            self.assertIn(message, self.dialog.get_by_role('status').inner_text())
        for code, message in [('WRONG_PASSWORD', '현재 비밀번호'), ('PASSWORD_POLICY', '비밀번호 정책')]:
            fields = self.fill_password('🧪' * 128)
            submit.click()
            self.assertTrue(submit.is_disabled())
            self.settle({'code': code, 'message': 'DO-NOT-ECHO'}, error=True)
            self.assertIn(message, self.dialog.get_by_role('status').inner_text())
            self.assertNotIn('DO-NOT-ECHO', self.dialog.inner_text())
            self.assertTrue(fields.evaluate_all('inputs => inputs.every(input => !input.value)'))
            self.assertTrue(p.evaluate('calls.at(-1).at(-1)'))
        self.assertEqual(p.evaluate('[calls.length, ended]'), [2, 0])
        self.fill_password('가' * 12)
        p.evaluate('window.previous = [...document.querySelectorAll("input")]')
        p.keyboard.press('Escape')
        self.assertTrue(p.evaluate('previous.every(input => !input.value)'))
        self.assertEqual(p.evaluate('document.activeElement.id'), 'account-open')

    def test_logout_single_flight_and_failure(self):
        p = self.mount()
        logout = p.locator('#account-logout')
        logout.click()
        self.assertTrue(logout.is_disabled())
        self.assertEqual(p.evaluate('calls[0].slice(0, 4)'), ['logout', 2, {}, []])
        self.settle({'status': 503, 'message': 'DO-NOT-ECHO'}, error=True)
        self.assertIn('잠시', p.get_by_role('status').inner_text())
        self.assertNotIn('DO-NOT-ECHO', p.locator('body').inner_text())
        self.assertEqual(p.evaluate('[calls.length, ended]'), [1, 0])
        logout.click()
        self.settle()
        self.assertEqual(p.evaluate('[calls.length, ended]'), [2, 1])

    def test_admin_requires_permission_and_other_target(self):
        for admin, writes in [(False, True), (True, False), (True, True)]:
            p = self.mount(admin, writes)
            for subject in (['operator', '', None, ' operator '] if admin and writes else ['target']):
                p.evaluate('subject => adminUser(subject)', subject)
                self.assertFalse(self.dialog.is_visible())
                self.assertEqual(p.locator('#account-reset-password').count(), 0)
            self.assertEqual(p.evaluate('calls.length'), 0)

    def test_no_credentials_without_parent_handler(self):
        p = self.mount(True, True, ready=False)
        self.assertTrue(p.locator('#account-open').is_disabled())
        self.assertTrue(p.locator('#account-logout').is_disabled())
        p.locator('#manage').click()
        self.assertFalse(self.dialog.is_visible())
        self.assertEqual(p.locator('input').count(), 0)

    def test_permission_lost_before_admin_submission(self):
        p = self.mount(True, True)
        p.locator('#manage').click()
        self.fill_password('임' * 12)
        p.evaluate('principal.admin = false')
        p.locator('#account-reset-submit').click()
        self.assertEqual(p.evaluate('calls.length'), 0)
        self.assertFalse(self.dialog.is_visible())

    def test_reset_scoped_to_active_target(self):
        p = self.mount(True, True)
        p.locator('#manage').click()
        self.assertIn('target', self.dialog.inner_text())
        self.assertIn('첫 로그인', self.dialog.inner_text())
        self.assertEqual(self.dialog.locator('form').get_attribute('method'), 'post')
        self.assertTrue(p.locator('#account-reset-password').is_visible())
        self.assertTrue(p.locator('#account-reset-confirm').is_visible())
        self.fill_password('임' * 12)
        p.evaluate('''() => {
            window.oldForm = document.querySelector('form');
            adminUser('other');
        }''')
        self.assertTrue(p.evaluate('[...oldForm.elements].every(item => !item.value)'))
        # Chromium aborts requestSubmit on a detached form before reaching the handler.
        self.assertFalse(p.evaluate('''() => {
            for (const field of oldForm.querySelectorAll('input')) field.value = '가'.repeat(12);
            return oldForm.dispatchEvent(new SubmitEvent('submit', {cancelable: true}));
        }'''))
        self.assertEqual(p.evaluate('calls.length'), 0)
        self.assertEqual(p.locator('#account-reset-password').input_value(), '')
        submit = p.locator('#account-reset-submit')
        self.fill_password('짧음')
        submit.click()
        self.fill_password('임' * 12, '시' * 12)
        submit.click()
        self.assertEqual(p.evaluate('calls.length'), 0)
        fields = self.fill_password(' ' + '임' * 11)
        submit.click()
        self.assertTrue(submit.is_disabled())
        self.assertTrue(self.dialog.get_by_role('button', name='모든 세션 종료').is_disabled())
        p.evaluate('''() => { document.querySelector('form').requestSubmit(); adminUser('third'); }''')
        self.assertEqual(p.evaluate('calls'), [['admin/reset', 2, {'subject': 'other'}, ['password', 'subject'], False, True]])
        self.settle()
        self.assertTrue(fields.evaluate_all('inputs => inputs.length === 2 && inputs.every(i => !i.value)'))
        self.assertIn('설정했습니다', self.dialog.get_by_role('status').inner_text())
        self.assertEqual(p.evaluate('ended'), 0)
        self.dialog.get_by_role('button', name='닫기').click()
        self.assertEqual(p.evaluate('document.activeElement.id'), 'manage')

    def test_admin_revoke_confirm_and_no_retry(self):
        p = self.mount(True, True)
        p.locator('#manage').click()
        revoke = self.dialog.get_by_role('button', name='모든 세션 종료', exact=True)
        self.assertTrue(revoke.is_visible())
        p.once('dialog', lambda prompt: prompt.dismiss())
        revoke.click()
        self.assertEqual(p.evaluate('calls.length'), 0)
        for status, text in [(403, '권한'), (404, '찾을 수'), (409, '상태'), (429, '요청'), (503, '잠시')]:
            p.once('dialog', lambda prompt: prompt.accept())
            revoke.click()
            self.assertTrue(revoke.is_disabled())
            self.settle({'status': status, 'message': 'DO-NOT-ECHO'}, error=True)
            self.assertIn(text, self.dialog.get_by_role('status').inner_text())
            self.assertNotIn('DO-NOT-ECHO', self.dialog.inner_text())
        self.assertEqual(p.evaluate('calls.map(call => call.slice(0, 4))'),
                         [['admin/revoke', 2, {'subject': 'target'}, ['subject']]] * 5)
        p.once('dialog', lambda prompt: prompt.accept())
        revoke.click()
        self.dialog.get_by_role('button', name='닫기').click()
        self.settle()
        self.assertFalse(self.dialog.is_visible())
        self.assertEqual(p.evaluate('[calls.length, ended]'), [6, 0])
        p.evaluate('adminUser("other")')
        self.assertEqual(self.dialog.get_by_role('status').inner_text(), '')

    def view(self, label):
        button = self.dialog.get_by_role('button', name=label, exact=True)
        self.assertTrue(button.is_visible(), label)
        button.click()

    def test_session_expiry_revoke_and_end(self):
        p = self.mount()
        p.locator('#account-open').click()
        self.view('활성 세션')
        self.assertEqual(p.evaluate('calls[0].slice(0, 2)'), ['sessions', 1])
        self.assertIn('불러오는 중', self.dialog.inner_text())
        self.settle(SESSIONS)
        current = self.dialog.get_by_role('listitem').filter(has_text='현재 세션')
        for value in ['로그인', '마지막 활동', '비활동 만료', '최대 만료', '2026-12-17 21:00:00',
                      '2026-12-18 01:00:00', '2026-12-18 02:00:00', '2026-12-18 18:00:00', 'KST']:
            self.assertIn(value, current.inner_text())
        other = self.dialog.get_by_role('listitem').filter(has_text='다른 세션').get_by_role('button')
        p.once('dialog', lambda prompt: prompt.dismiss())
        other.click()
        self.assertEqual(p.evaluate('calls.length'), 1)
        p.once('dialog', lambda prompt: prompt.accept())
        other.click()
        self.assertTrue(other.is_disabled())
        self.assertEqual(p.evaluate('calls[1].slice(0, 3)'), ['revoke', 2, {'session_id': OTHER}])
        self.settle()
        self.assertEqual(p.evaluate('calls[2].slice(0, 2)'), ['sessions', 1])
        self.assertEqual(p.evaluate('ended'), 0)
        self.settle({'status': 503}, error=True)
        self.assertIn('종료했습니다', self.dialog.inner_text())
        self.assertIn('잠시', self.dialog.inner_text())
        self.assertFalse(other.is_visible())
        self.view('새로고침')
        self.settle({'as_of': NOW, 'sessions': SESSIONS['sessions'][:1]})
        p.once('dialog', lambda prompt: prompt.accept())
        current.get_by_role('button').click()
        self.assertEqual(p.evaluate('calls.at(-1).slice(0, 3)'), ['revoke', 2, {'session_id': CURRENT}])
        p.keyboard.press('Escape')
        self.settle()
        self.assertEqual(p.evaluate('[calls.length, ended]'), [5, 1])

    def test_session_read_ownership_across_reopen_and_switch(self):
        p = self.mount(True, True)
        p.locator('#account-open').click()
        fields = self.fill_password('임' * 12)
        fields.first.evaluate('el => { window.retired = el; }')
        self.view('활성 세션')
        self.assertFalse(p.evaluate('Boolean(retired.value)'))
        self.view('비밀번호')
        self.view('활성 세션')
        self.settle({'as_of': NOW, 'sessions': []})
        self.settle(SESSIONS, index=0)
        self.assertIn('활성 세션이 없습니다', self.dialog.inner_text())
        self.assertEqual(self.dialog.get_by_role('listitem').count(), 0)
        self.view('새로고침')
        p.keyboard.press('Escape')
        p.locator('#manage').click()
        self.settle({'status': 503}, error=True)
        self.assertEqual(self.dialog.get_by_role('status').inner_text(), '')
        self.assertTrue(p.locator('#account-reset-submit').is_enabled())

    def test_activity_scope_and_safe_rows(self):
        for admin, label, scope in [(False, '내 활동', '내 활동'), (True, '감사 기록', '전체 사용자')]:
            p = self.mount(admin=admin)
            p.locator('#account-open').click()
            self.view(label)
            self.assertEqual(p.evaluate('calls[0].slice(0, 2)'), ['activity', 1])
            self.settle(ACTIVITY)
            text = self.dialog.inner_text()
            for value in [scope, '최근 50건', '로그인', '로그아웃', '비밀번호 변경', '비밀번호 재설정',
                          '세션 종료', '모든 세션 종료', '초기 관리자', '접근 권한', '접근 거부', '기타',
                          '성공', '거부', '제한', '<b>operator</b>', 'target', '2026-12-18 01:00:00 KST']:
                self.assertIn(value, text)
            self.assertEqual(self.dialog.locator('b').count(), 0)
            rows = self.dialog.get_by_role('listitem').all_inner_texts()
            self.assertEqual(len(rows), len(ACTIVITY['events']))
            for event, row in zip(ACTIVITY['events'], rows):
                self.assertIn(event['request_id'], row)
            self.view('새로고침')
            self.settle({'as_of': NOW, 'events': []})
            self.assertIn('기록이 없습니다', self.dialog.inner_text())
            self.assertEqual(self.dialog.get_by_role('listitem').count(), 0)

    def test_narrow_dialog_reflow_and_keyboard(self):
        p = self.mount(True, True, name='X' * 64)
        p.set_viewport_size({'width': 320, 'height': 540})
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        p.keyboard.press('Tab')
        p.keyboard.press('Enter')
        self.assertTrue(self.dialog.is_visible())
        self.assertIn('dialog "내 계정"', self.dialog.aria_snapshot())
        self.assertEqual(p.evaluate('document.activeElement.id'), 'account-close')

        def check_geometry():
            self.assertTrue(self.dialog.evaluate('''el => {
                const box = el.getBoundingClientRect();
                const controls = el.querySelectorAll('input,button,li,dd');
                return box.left >= 0 && box.right <= innerWidth && box.height <= innerHeight &&
                    el.scrollWidth <= el.clientWidth && [...controls].every(item => {
                        const rect = item.getBoundingClientRect();
                        return rect.left >= box.left && rect.right <= box.right && rect.width > 0;
                    });
            }'''))

        check_geometry()
        self.view('활성 세션')
        self.settle(SESSIONS)
        check_geometry()
        self.view('감사 기록')
        event = {**ACTIVITY['events'][0], 'actor': 'a' * 64, 'target': 'b' * 64}
        self.settle({'as_of': NOW, 'events': [event] * 50})
        self.assertEqual(self.dialog.get_by_role('listitem').count(), 50)
        self.dialog.get_by_role('listitem').last.scroll_into_view_if_needed()
        check_geometry()
        self.assertGreaterEqual(p.locator('#account-close').bounding_box()['y'], 0)
        self.view('닫기')
        self.assertEqual(p.evaluate('document.activeElement.id'), 'account-open')
        p.evaluate('adminUser("a".repeat(32))')
        check_geometry()
        self.fill_password('임' * 12)
        p.locator('#account-reset-confirm').press('Enter')
        self.settle({'code': 'PASSWORD_POLICY'}, error=True)
        check_geometry()
        self.assertEqual(p.evaluate('calls.at(-1)[0]'), 'admin/reset')

    def test_feedback_visible_below_header_after_small_screen_submit(self):
        p = self.mount(True, True)
        p.set_viewport_size({'width': 320, 'height': 450})
        p.locator('#manage').click()
        self.fill_password('임' * 12)
        p.locator('#account-reset-submit').click()
        self.settle({'status': 409}, error=True)
        status = self.dialog.get_by_role('status').bounding_box()
        close = self.dialog.get_by_role('button', name='닫기').bounding_box()
        self.assertGreater(status['y'], close['y'] + close['height'])
        self.assertLess(status['y'] + status['height'], 450)

    def test_account_header_purpose_and_hover(self):
        p = self.mount()
        button = p.locator('#account-open')
        bg = 'el => getComputedStyle(el).backgroundColor'
        original = button.evaluate(bg)
        button.hover()
        self.assertNotEqual(button.evaluate(bg), original)
        self.assertIn('내 계정', button.aria_snapshot())

    def live_page(self, origin=ORIGIN, account=True):
        from api.signin import portal

        p = self.browser.new_page(offline=True, service_workers='block')
        self.addCleanup(p.close)
        errors = []
        self.addCleanup(self.assertEqual, errors, [])
        p.on('pageerror', lambda error: errors.append(error.name))
        p.set_default_timeout(2000)
        if account:
            p.route(lambda url: url.split('?')[0] == origin + '/',
                    lambda r: r.fulfill(content_type='text/html; charset=utf-8', body=portal(PORTAL, False)))
        else:
            p.route(origin + '/', lambda r: r.fulfill(path=PORTAL / 'live.html'))
        p.route(origin + '/*.{css,js}', lambda r: r.fulfill(path=PORTAL / r.request.url.rsplit('/', 1)[-1]))
        p.route(origin + '/api/v2/auth/{me,touch}', lambda r: r.fulfill(json={
            'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'admin': False, 'must_change': False,
            'csrf_token': '0' * 64, 'idle_at': '2026-12-17T17:00:00Z', 'expires_at': '2026-12-18T09:00:00Z'}))
        return p

    def open_map(self, items, *, flags=None, requester=True, map_time=lambda: NOW,
                 origin=ORIGIN, account=True, lab_items=None):
        p = self.live_page(origin, account)
        actions = ['read', 'history'] + (['request'] if requester else [])
        maps = {'core': items}
        if lab_items is not None:
            maps['lab'] = lab_items
        p.route(origin + '/api/v2/session', lambda r: r.fulfill(json={
            'as_of': NOW, 'subject': 'operator' if account else 'manager', 'name': '담당자', 'actions': actions, 'vrfs': list(maps),
            'vrf_scopes': {vrf: '10.10.0.0/16' for vrf in maps},
            'write_enabled': True, 'groups': [], 'grants': [{'vrf': vrf, 'cidr': '10.10.0.0/16',
                'department_code': None, 'actions': actions, 'group_name': '운영팀', 'group_id': 'ops'} for vrf in maps]}))

        def addresses(route):
            query = parse_qs(urlsplit(route.request.url).query)
            basis = query['as_of'][0] if 'as_of' in query else map_time()
            vrf = query['vrf'][0]
            data = {'as_of': basis, 'vrf': vrf, 'items': maps[vrf], 'next_cursor': None}
            if query.get('review') == ['true']:
                assert requester and 'as_of' not in query
                data['restrictions'] = flags if flags is not None else [
                    {'ip': row['ip'], 'protected': False, 'scheduled': False} for row in maps[vrf]]
            route.fulfill(json=data)

        p.route(origin + '/api/v2/addresses?*', addresses)
        p.goto(origin + '/')
        expect(p.locator('#map button:enabled')).to_have_count(len(items))
        return p

    def scoped_page(self, **scopes):
        p = self.live_page()
        actions = ['read', 'history', 'request']
        session = {'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'revision': 7, 'actions': actions,
                   'write_enabled': True, 'vrfs': list(scopes), 'vrf_scopes': scopes, 'groups': [],
                   'grants': [{'vrf': vrf, 'cidr': scope, 'department_code': None, 'actions': actions,
                               'group_name': '운영팀', 'group_id': 'ops'} for vrf, scope in scopes.items()]}
        p.route('**/api/v2/session', lambda r: r.fulfill(json=session))
        return p, session

    def test_probe_settings_require_matching_vrf_grant_and_retire_on_switch(self):
        page, session = self.scoped_page(core='10.10.0.0/16', lab='10.10.0.0/16')
        session['probe_vrfs'] = ['core']
        session['actions'] = [*session['actions'], 'manage_probes']
        session['grants'][0]['actions'] = session['actions']
        calls = []

        def settings(route):
            calls.append(route.request.url)
            route.fulfill(json={'as_of': NOW, 'vrf': 'core', 'management_cidr': '10.10.0.0/16', 'write_enabled': True,
                                'local': False, 'gateways': [], 'services': [], 'networks': ['10.10.0.0/16'],
                                'scopes': [], 'next_scope': None, 'items': [], 'history': []})

        page.route('**/api/v2/probe-settings*', settings)
        page.route('**/api/v2/rollups?*', lambda r: r.fulfill(status=503, json={'code': 'ROLLUP_NOT_READY'}))
        page.route('**/api/v2/addresses?*', lambda r: r.fulfill(status=503, json={'code': 'UNAVAILABLE'}))
        page.goto(ORIGIN + '/?vrf=core&view=probe-settings')
        expect(page.locator('#show-probe-settings')).to_be_visible(timeout=2000)
        expect(page.locator('#ps-add')).to_be_visible()
        expect(page.locator('#refresh')).to_be_hidden(timeout=1500)
        page.locator('#vrf').select_option('lab')
        expect(page.locator('#show-probe-settings')).to_be_hidden()
        expect(page.locator('#ps-add')).to_have_count(0)
        expect(page.locator('#refresh')).to_be_visible()
        page.goto(ORIGIN + '/?vrf=lab&view=probe-settings')
        expect(page.locator('#search-error')).to_contain_text('Probe')
        session['grants'][0]['department_code'] = 'SEC'
        page.goto(ORIGIN + '/?vrf=core&view=probe-settings')
        expect(page.locator('#search-error')).to_contain_text('Probe')
        self.assertEqual(calls, [ORIGIN + '/api/v2/probe-settings?vrf=core'])

    def test_probe_network_link_never_selects_the_demo_address_on_restore(self):
        from tests.portal_browser import address

        p, session = self.scoped_page(core='10.10.0.0/16')
        session['probes'] = True
        p.set_viewport_size({'width': 320, 'height': 800})
        sites = [{'id': chr(97 + i) * 32, 'name': '지' * 40, 'state': 'ready', 'local_cidr': net}
                 for i, net in enumerate(('10.10.10.0/24', '10.10.10.0/23', '10.10.10.2/32'))]
        cells = [{'site': s['id'], 'outcome': 'ok', 'reason': 'connected', 'latency_ms': 0,
                  'source_check': 'match'} for s in sites]
        p.route('**/api/v2/probes?*', lambda r: r.fulfill(json={
            'as_of': NOW, 'vrf': 'core', 'snapshot': 'fresh', 'collected_at': NOW, 'remaining_ms': 210000,
            'sites': sites, 'services': [{'ip': '10.10.10.2', 'port': 443, 'observations': cells}]}))

        def addresses(route):
            network = parse_qs(urlsplit(route.request.url).query)['cidr'][0]
            indexes = (2,) if network.endswith('/32') else (1, 2)
            route.fulfill(json={'as_of': NOW, 'vrf': 'core', 'items': [address('core', i) for i in indexes],
                                'next_cursor': None, 'restrictions': []})

        p.route('**/api/v2/addresses?*', addresses)
        p.route('**/api/v2/rollups?*', lambda r: r.fulfill(status=503, json={'code': 'ROLLUP_NOT_READY'}))
        url = ORIGIN + '/?vrf=core&view=probes'
        p.goto(url)
        panel = p.locator('.probe-locations')
        expect(panel.locator('a')).to_have_count(3)
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        with p.expect_request('**/api/v2/rollups?*') as stats:
            panel.get_by_text('10.10.10.0/23', exact=True).click()
        self.assertEqual(parse_qs(urlsplit(stats.value.url).query),
                         {'vrf': ['core'], 'cidr': ['10.10.10.0/23'], 'group_by': ['block']})
        p.goto(url)
        panel.get_by_text('10.10.10.2/32', exact=True).click()
        expect(p.locator('#ip')).to_have_text('10.10.10.2')
        p.goto(url)
        link = panel.get_by_text('10.10.10.0/24', exact=True)
        bookmark = link.evaluate('a => a.href')
        link.click()
        expect(p.locator('#ip')).to_have_text('10.10.10.1')
        p.goto(bookmark)
        expect(p.locator('#ip')).to_have_text('10.10.10.1')
        p.goto(bookmark + '&ip=10.10.10.2')
        expect(p.locator('#ip')).to_have_text('10.10.10.2')

    def test_session_requires_exact_canonical_vrf_scopes_before_any_reads(self):
        scope = '172.20.0.0/16'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/api/v2/' in r.url and '/auth/' not in r.url
             and not r.url.endswith('/session') else None)
        del session['vrf_scopes']
        p.goto(ORIGIN + '/?view=pools&vrf=core')
        expect(p.locator('#message')).to_contain_text('관리 범위')
        for bad in (None, [], {}, {'lab': scope}, {'core': scope, 'lab': scope}, {'core': [scope]},
                    {'core': '172.20.1.0/16'}, {'core': '172.20.0.0/17'}, {'core': '172.020.0.0/16'},
                    {'core': '256.20.0.0/16'}, {'core': scope + '\n'}, {'core': '10.10.0.0/16'}):
            with self.subTest(scope=bad):
                session['vrf_scopes'] = bad
                with p.expect_response('**/api/v2/session'):
                    p.locator('#refresh').click()
                expect(p.locator('#message')).to_contain_text('관리 범위')
                expect(p.locator('#vrf')).to_be_disabled()
                expect(p.locator('#views')).to_be_hidden()
                expect(p.locator('#pools')).to_be_empty()
                self.assertEqual(reads, [])

    def test_small_management_scope_never_widens_to_the_containing_block(self):
        from tests.portal_browser import address

        host, scope = '255.255.255.255', '255.255.255.255/32'
        p, _ = self.scoped_page(tiny=scope)
        reads = []

        def read(route):
            reads.append(parse_qs(urlsplit(route.request.url).query))
            row = dict(address('tiny', 255), ip=host, matched_prefix=scope)
            route.fulfill(json={'vrf': 'tiny', 'as_of': NOW, 'items': [row], 'next_cursor': None, 'restrictions': []})

        p.route('**/api/v2/addresses?*', read)
        p.goto(ORIGIN + '/')
        expect(p.locator('#scope')).to_have_text(scope)
        expect(p.locator('#map button:enabled')).to_have_count(1)
        expect(p.locator('#up')).to_be_hidden()
        for value in ['255.255.255.0/24', '0.0.0.0/0', '255.255.255.254']:
            p.locator('#query').fill(value)
            p.locator('#query').press('Enter')
            expect(p.locator('#search-error')).to_contain_text(scope)
        self.assertEqual([q.get('cidr') for q in reads], [[scope]])
        p.goto(ORIGIN + '/?vrf=tiny&ip=' + host)
        expect(p.locator('#scope')).to_have_text(scope)
        self.assertEqual(reads[-1]['cidr'], [scope])

    def wide_page(self, wide_vrf, **scopes):
        p, session = self.scoped_page(**{wide_vrf: '0.0.0.0/0'}, **scopes)
        reads = []

        def read(route):
            url = urlsplit(route.request.url)
            query = parse_qs(url.query)
            reads.append((url.path, query))
            vrf = query['vrf'][0]
            if url.path.endswith('addresses'):
                return route.fulfill(json={'vrf': vrf, 'as_of': NOW, 'items': [], 'next_cursor': None, 'restrictions': []})
            meta = {'as_of': NOW, 'vrf': vrf, 'total': 0, 'generation': 3, 'lag_seconds': 0, 'department_names': []}
            if url.path.endswith('dashboard'):
                route.fulfill(json=dict(meta, cidr=query['cidr'][0], blocks=[], departments=[], spans=[]))
            else:
                route.fulfill(json=dict(meta, groups=[], group_by=query['group_by'][0]))

        p.route('**/api/v2/{addresses,dashboard,rollups}?*', read)
        return p, session, reads

    def test_wide_management_scope_selects_any_authorized_dashboard_and_plan_window(self):
        p, _, reads = self.wide_page('wide')
        with p.expect_response('**/rollups?*') as landing:
            p.goto(ORIGIN + '/')
        self.assertEqual(parse_qs(urlsplit(landing.value.url).query),
                         {'vrf': ['wide'], 'cidr': ['0.0.0.0/0'], 'group_by': ['department']})
        reads.clear()
        p.goto(ORIGIN + '/?vrf=wide&view=dashboard&range=255.255.0.0/16')
        expect(p.locator('#dash-range')).to_have_value('255.255.0.0/16')
        self.assertLessEqual(p.locator('#dash-range option').count(), 3)
        p.locator('#query').fill('172.20.32.8')
        with p.expect_response('**/dashboard?*'):
            p.locator('#query').press('Enter')
        expect(p.locator('#dash-range')).to_have_value('172.20.0.0/16')
        p.goto(ORIGIN + '/?vrf=wide&view=plan&range=192.0.0.0/16')
        expect(p.locator('#plan-range')).to_have_value('192.0.0.0/16')
        p.locator('#query').fill('0.0.0.0/16')
        with p.expect_response('**/rollups?*'):
            p.locator('#query').press('Enter')
        expect(p.locator('#plan-range')).to_have_value('0.0.0.0/16')
        self.assertEqual([q.get('cidr') for _, q in reads],
                         [['255.255.0.0/16'], ['172.20.0.0/16'], ['192.0.0.0/16'], ['0.0.0.0/16']])

    def test_report_bookmarks_require_one_visible_vrf_when_specified(self):
        p, _, reads = self.wide_page('core')
        for view in ('dashboard', 'plan'):
            for vrf in ('west', '', 'core&vrf=west', 'core&vrf=core'):
                with self.subTest(view=view, vrf=vrf):
                    reads.clear()
                    bookmark = ORIGIN + f'/?view={view}&vrf={vrf}&range=172.20.0.0/16'
                    p.goto(bookmark)
                    expect(p.locator('#vrf option')).to_have_text(['core'])
                    self.assertEqual(reads, [])
                    self.assertEqual(p.url, bookmark)
                    expect(p.locator('#search-error')).to_contain_text('링크의 VRF')
                    expect(p.locator('#query')).to_have_value('')
                    expect(p.locator('#dashboard')).to_be_hidden()
                    expect(p.locator('#planning')).to_be_hidden()
                    expect(p.locator('#stats')).to_be_hidden()
                    expect(p.locator('#workspace')).to_be_hidden()
                    p.locator('#query').fill('192.0.0.0/16')
                    with p.expect_response('**/rollups?*'):
                        p.locator('#find button').click()
                    self.assertEqual(reads, [('/api/v2/rollups', {
                        'vrf': ['core'], 'cidr': ['192.0.0.0/16'], 'group_by': ['block']})])
                    expect(p.locator('#search-error')).to_be_empty()
                    p.go_back()
                    expect(p.locator('#search-error')).to_contain_text('링크의 VRF')
                    self.assertEqual(p.url, bookmark)
                    self.assertEqual(len(reads), 1)

    def test_wide_pool_links_and_menu_never_seed_the_demo_block(self):
        p, session, reads = self.wide_page('core')
        session['pool_vrfs'] = ['core']
        scope = '0.0.0.0/0'
        ledger = {'as_of': NOW, 'vrf': 'core', 'scope': scope, 'policy_version': 1, 'departments': [],
                  'pools': [], 'legacy': [], 'history': [], 'demand': None, 'recommendation': None, 'next_before': None}
        p.route('**/api/v2/pools?vrf=core', lambda r: r.fulfill(json=ledger))
        for entry in ('link', 'menu'):
            for view in ('map', 'dashboard'):
                with self.subTest(entry=entry, view=view):
                    if entry == 'link':
                        p.goto(ORIGIN + '/?view=pools&vrf=core')
                    else:
                        with p.expect_response('**/rollups?*'):
                            p.goto(ORIGIN + '/')
                        p.locator('#show-pools').click()
                    expect(p.locator('#pool-meta')).to_contain_text('core · ' + scope)
                    reads.clear()
                    with p.expect_response('**/api/v2/{addresses,dashboard,rollups}?*'):
                        p.locator('#show-' + view).click()
                    if view == 'map':
                        self.assertEqual(reads, [('/api/v2/rollups', {
                            'vrf': ['core'], 'cidr': [scope], 'group_by': ['department']})])
                        expect(p.locator('#query')).to_have_value(scope)
                    else:
                        self.assertEqual(reads, [('/api/v2/dashboard', {'vrf': ['core'], 'cidr': ['0.0.0.0/16']})])
                        expect(p.locator('#dash-range')).to_have_value('0.0.0.0/16')

    def pool_vrf_page(self, lab_scope):
        p, session, reads = self.wide_page('wide', lab=lab_scope)
        scopes = session['vrf_scopes']

        def ledger(route):
            vrf = parse_qs(urlsplit(route.request.url).query)['vrf'][0]
            route.fulfill(json={'as_of': NOW, 'vrf': vrf, 'scope': scopes[vrf], 'policy_version': 1,
                                'departments': [], 'pools': [], 'legacy': [], 'history': []})

        p.route('**/api/v2/pools?*', ledger)
        return p, session, reads

    def test_pool_vrf_switch_uses_the_destination_grant(self):
        p, session, reads = self.pool_vrf_page('172.20.0.0/16')
        scopes = session['vrf_scopes']
        for view in ('map', 'dashboard', 'fallback'):
            with self.subTest(view=view):
                session['pool_vrfs'] = ['lab'] if view == 'fallback' else ['lab', 'wide']
                p.goto(ORIGIN + '/?view=pools&vrf=lab')
                expect(p.locator('#pool-meta')).to_contain_text('lab · ' + scopes['lab'])
                reads.clear()
                with p.expect_response('**/api/v2/{addresses,dashboard,rollups}?*'):
                    p.locator('#vrf').select_option('wide')
                    if view != 'fallback':
                        expect(p.locator('#pool-meta')).to_contain_text('wide · ' + scopes['wide'])
                        p.locator('#show-' + view).click()
                if view == 'dashboard':
                    self.assertEqual(reads, [('/api/v2/dashboard', {'vrf': ['wide'], 'cidr': ['0.0.0.0/16']})])
                    expect(p.locator('#dash-range')).to_have_value('0.0.0.0/16')
                else:
                    self.assertEqual(reads, [('/api/v2/rollups', {
                        'vrf': ['wide'], 'cidr': [scopes['wide']], 'group_by': ['department']})])
                    expect(p.locator('#query')).to_have_value(scopes['wide'])

    def test_pool_navigation_does_not_select_demo_block_inside_narrow_grant(self):
        scope = '10.10.8.0/21'
        p, session, reads = self.pool_vrf_page(scope)
        lab = next(g for g in session['grants'] if g['vrf'] == 'lab')
        for entry in ('fallback', 'switch', 'link'):
            with self.subTest(entry=entry):
                lab['actions'] = ['read'] if entry == 'fallback' else session['actions']
                session['pool_vrfs'] = ['wide'] if entry == 'fallback' else ['wide', 'lab']
                start = 'lab' if entry == 'link' else 'wide'
                reads.clear()
                p.goto(ORIGIN + '/?view=pools&vrf=' + start)
                expect(p.locator('#pool-meta')).to_contain_text(start + ' · ' + session['vrf_scopes'][start])
                with p.expect_response('**/api/v2/{addresses,rollups}?*'):
                    if start == 'wide':
                        p.locator('#vrf').select_option('lab')
                    if entry != 'fallback':
                        expect(p.locator('#pool-meta')).to_contain_text('lab · ' + scope)
                        p.locator('#show-map').click()
                self.assertEqual(reads, [('/api/v2/rollups', {
                    'vrf': ['lab'], 'cidr': [scope], 'group_by': ['block']})])
                expect(p.locator('#query')).to_have_value(scope)
                expect(p.locator('#stats-title')).to_contain_text('lab · ' + scope)

    def test_report_vrf_switch_resets_windows_but_preserves_plan_basis(self):
        p, _, reads = self.wide_page('wide', lab='172.20.0.0/16')
        for view in ('dashboard', 'plan'):
            with self.subTest(view=view):
                with p.expect_response('**/api/v2/{dashboard,rollups}?*'):
                    p.goto(ORIGIN + f'/?view={view}&vrf=lab&range=172.20.0.0/16&basis=managing')
                reads.clear()
                with p.expect_response('**/api/v2/{dashboard,rollups}?*'):
                    p.locator('#vrf').select_option('wide')
                if view == 'plan':
                    self.assertEqual(reads, [('/api/v2/rollups', {
                        'vrf': ['wide'], 'group_by': ['managing'], 'names': ['true']})])
                    self.assertEqual(p.locator('#plan-range option').all_text_contents(), ['VRF 전체', '0.0.0.0/16'])
                else:
                    self.assertEqual(reads, [('/api/v2/dashboard', {'vrf': ['wide'], 'cidr': ['0.0.0.0/16']})])
                reads.clear()
                with p.expect_response('**/api/v2/{addresses,rollups}?*'):
                    p.locator('#show-map').click()
                self.assertEqual(reads, [('/api/v2/rollups', {
                    'vrf': ['wide'], 'cidr': ['0.0.0.0/0'], 'group_by': ['department']})])

    def test_registration_link_respects_both_ends_of_ipv4_space(self):
        for scope in ['0.0.0.0/0', '255.255.255.255/32']:
            p, session = self.scoped_page(edge=scope)
            session['pool_vrfs'] = ['edge']
            page = {'as_of': NOW, 'vrf': 'edge', 'scope': scope, 'policy_version': 1, 'departments': [],
                    'pools': [], 'legacy': [], 'history': [], 'demand': None, 'recommendation': None, 'next_before': None}
            p.route('**/api/v2/pools?vrf=edge', lambda r, *, data=page: r.fulfill(json=data))
            link = ORIGIN + '/?view=pools&vrf=edge&register='
            p.goto(link + scope)
            expect(p.locator('#pool-cidr')).to_have_value(scope)
            expect(p.locator('#pool-preview')).to_be_enabled()
            p.locator('#pool-cidr').fill('255.255.255.255/320')
            expect(p.locator('#pool-preview')).to_be_disabled()
            if scope.endswith('/32'):
                p.goto(link + '0.0.0.0/0')
                expect(p.locator('#message')).to_contain_text('등록 링크')
                expect(p.locator('#pools')).to_be_empty()

    def test_pool_link_and_editor_bind_the_selected_vrf_and_protect_legacy_blocks(self):
        from tests.pool_tree_view import leaf

        scope, target = '172.20.0.0/16', '172.20.32.0/20'
        p, session = self.scoped_page(core='10.10.0.0/16', lab=scope)
        session['pool_vrfs'] = ['core', 'lab']
        ledger = {'as_of': NOW, 'vrf': 'lab', 'scope': scope, 'policy_version': 3, 'departments': [],
                  'pools': [], 'legacy': [leaf('172.20.32.0/24', 'LEGACY', 1)], 'history': []}
        p.route('**/api/v2/pools?vrf=lab', lambda r: r.fulfill(json=ledger))
        writes = []
        p.on('request', lambda r: writes.append(r.url) if '/changes' in r.url else None)
        link = ORIGIN + '/?view=pools&vrf=lab&register='
        p.goto(link + target)
        field = p.locator('#pool-cidr')
        expect(field).to_have_value(target)
        expect(field).to_have_attribute('placeholder', '172.20.32.0/24')
        expect(p.locator('#pool-form-help')).to_contain_text('172.20.32.0/24')
        expect(p.locator('#pool-meta')).to_contain_text('lab · ' + scope)
        expect(p.locator('#pool-impact')).to_contain_text('기존 원장 256개 보호')
        for bad in ('10.10.32.0/20', '172.21.0.0/16', '172.20.33.0/20', '172.20.32.0/25'):
            field.fill(bad)
            expect(p.locator('#pool-preview')).to_be_disabled()
        field.fill(target)
        p.locator('#pool-name').fill('연구망')
        p.locator('#pool-ticket').fill('LAB-1')
        p.locator('#pool-reason').fill('연구망 등록')
        self.assertEqual(writes, [])
        p.route('**/changes/preview', lambda r: r.fulfill(json={'as_of': NOW, 'status': 'PREVIEW',
                'payload': r.request.post_data_json, 'requester': 'operator', 'affected_count': 4096, 'diff_hash': 'abc'}))
        with p.expect_request('**/changes/preview') as request:
            p.locator('#pool-preview').click()
        self.assertEqual(request.value.post_data_json, {'vrf': 'lab', 'cidr': target, 'action': 'POOL_REGISTER',
                         'policy_version': 3, 'name': '연구망', 'ticket': 'LAB-1', 'reason': '연구망 등록'})
        expect(p.locator('#submit-change')).to_be_visible()
        p.goto(link + '10.10.32.0/20')
        expect(p.locator('#message')).to_contain_text('등록 링크')
        expect(p.locator('#pools')).to_be_empty()
        self.assertEqual(writes, [ORIGIN + '/api/v2/changes/preview'])

    def test_pool_ledger_rejects_other_scope_even_if_the_snapshot_itself_is_consistent(self):
        from tests.pool_tree_view import leaf, pool

        scope, block = '172.20.0.0/16', '172.20.255.0/24'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        ledger = {'as_of': NOW, 'vrf': 'core', 'scope': scope, 'policy_version': 3, 'departments': [],
                  'pools': [], 'legacy': [], 'history': []}
        response = dict(ledger, scope='10.10.0.0/16')
        p.route('**/api/v2/pools?*', lambda r: r.fulfill(json=response))
        p.goto(ORIGIN + '/?view=pools&vrf=core')
        expect(p.locator('#message')).to_contain_text('대역 원장 응답을 확인할 수 없습니다')
        expect(p.locator('#pools')).to_be_empty()
        other = '172.21.0.0/24'
        for fault in ({'scope': None}, {'scope': [scope]}, {'vrf': 'lab'},
                      {'legacy': [leaf(other, 'LEGACY')]}, {'pools': [pool(other, '다른 망', [leaf(other, 'FREE')])]}):
            with self.subTest(fault=fault):
                response = ledger | fault
                with p.expect_response('**/api/v2/pools?*'):
                    p.locator('#refresh').click()
                expect(p.locator('#message')).to_contain_text('대역 원장 응답을 확인할 수 없습니다')
                expect(p.locator('#pools')).to_be_empty()
        response = dict(ledger, pools=[pool(block, '경계', [leaf(block, 'FREE')])])
        p.locator('#refresh').click()
        expect(p.locator('#pool-cidr')).to_have_value(block)
        expect(p.locator('#pool-tree')).to_contain_text(block)

    def test_pool_bookmark_never_selects_another_vrf_or_combines_partial_grants(self):
        scope = '172.20.0.0/16'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/pools?' in r.url else None)
        p.goto(ORIGIN + '/?view=pools&vrf=gone')
        expect(p.locator('#message')).to_contain_text('VRF')
        expect(p.locator('#pools')).to_be_empty()
        self.assertEqual(reads, [])
        rule = session['grants'][0]
        session['grants'] = [dict(rule, actions=['read']), dict(rule, cidr='172.20.0.0/32'),
                             dict(rule, department_code='IDC')]
        p.goto(ORIGIN + '/?view=pools&vrf=core')
        expect(p.locator('#message')).to_contain_text('VRF')
        expect(p.locator('#show-pools')).to_be_hidden()
        expect(p.locator('#pools')).to_be_empty()
        self.assertEqual(reads, [])

    def test_pool_history_and_suggestion_cannot_reuse_a_different_scope(self):
        from tests.pool_tree_view import leaf, pool

        scope, block = '172.20.0.0/16', '172.20.0.0/24'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        ledger = {'as_of': NOW, 'vrf': 'core', 'scope': scope, 'policy_version': 3,
                  'departments': [{'name': '개발팀', 'code': 'DEV'}], 'legacy': [],
                  'pools': [pool(block, '연구망', [leaf(block, 'FREE')])], 'history': [], 'next_before': OTHER}
        p.route('**/api/v2/pools?vrf=core', lambda r: r.fulfill(json=ledger))
        p.route('**/api/v2/pools?vrf=core&demand=*', lambda r: r.fulfill(json=dict(
            ledger, scope='10.10.0.0/16', demand=10, recommendation={'root': block, 'cidr': '172.20.0.0/28', 'usable': 14})))
        page = {k: v for k, v in ledger.items() if k not in ('legacy', 'pools')}
        p.route('**/api/v2/pools?vrf=core&view=history&*', lambda r: r.fulfill(
            json=dict(page, view='history', scope='10.10.0.0/16', next_before=None)))
        p.goto(ORIGIN + '/?view=pools&vrf=core')
        p.locator('#pool-demand').fill('10')
        p.locator('#pool-suggest').click()
        expect(p.locator('#message')).to_contain_text('대역 원장 응답')
        expect(p.locator('#pools')).to_be_empty()
        session['actions'] = session['grants'][0]['actions'] = ['read', 'approve']
        p.locator('#refresh').click()
        p.locator('#pool-older').click()
        expect(p.locator('#message')).to_contain_text('대역 원장 응답')
        expect(p.locator('#pools')).to_be_empty()

    def test_pool_history_paging_uses_only_history_and_never_revives_a_retired_view(self):
        from tests.pool_tree_view import leaf, pool

        scope, block = '172.20.0.0/16', '172.20.0.0/24'
        p, session = self.scoped_page(core=scope, lab=scope)
        session['pool_vrfs'] = ['core', 'lab']
        shared = {'as_of': NOW, 'scope': scope, 'policy_version': 3, 'departments': [], 'history': []}
        calls = []

        def read(route):
            query = urlsplit(route.request.url).query
            calls.append((route.request.method, query))
            fields = parse_qs(query)
            if 'view' in fields:
                reply = dict(shared, vrf='core', view='history', next_before=None if 'before' in fields else OTHER)
            else:
                reply = dict(shared, vrf=fields['vrf'][0], legacy=[], next_before=OTHER,
                             pools=[pool(block, '연구망', [leaf(block, 'FREE')])])
            route.fulfill(json=reply)

        p.route('**/api/v2/pools?*', read)
        p.goto(ORIGIN + '/?view=pools&vrf=core')
        p.locator('#pool-ticket').fill('IP-KEEP')
        older = p.locator('#pool-older')
        old = older.element_handle()
        older.press('Enter')
        expect(p.locator('#pool-log')).to_be_focused()
        expect(p.locator('#pool-first')).to_be_visible()
        p.locator('#pool-first').press('Enter')
        expect(older).to_be_visible()
        expect(p.locator('#pool-ticket')).to_have_value('IP-KEEP')
        p.evaluate('''() => {
            const original = window.fetch;
            window.fetch = (url, options) => {
                if (url.includes('before=')) window.pendingSignal = options.signal;
                return original(url, options);
            };
            const read = Response.prototype.json;
            Response.prototype.json = async function() {
                const body = await read.call(this);
                if (!this.url.includes('before=')) return body;
                return new Promise(resolve => { window.releaseHistory = () => resolve(body); });
            };
        }''')
        older.click()
        p.wait_for_function('typeof window.releaseHistory === "function"')
        p.locator('#vrf').select_option('lab')
        expect(p.locator('#pool-meta')).to_contain_text('lab · ' + scope)
        self.assertTrue(p.evaluate('pendingSignal.aborted'))
        p.evaluate('releaseHistory()')
        old.evaluate('button => button.click()')
        expect(p.locator('#pool-meta')).to_contain_text('lab · ' + scope)
        expect(p.locator('#pool-first')).to_be_hidden()
        self.assertEqual(calls, [('GET', q) for q in ('vrf=core', 'vrf=core&view=history&before=' + OTHER,
                         'vrf=core&view=history', 'vrf=core&view=history&before=' + OTHER, 'vrf=lab')])

    def test_pool_history_retires_a_renamed_owner_for_requester_and_approver(self):
        from tests.pool_tree_view import leaf, pool

        scope, block = '172.20.0.0/16', '172.20.0.0/24'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        shared = {'as_of': NOW, 'scope': scope, 'vrf': 'core', 'policy_version': 3, 'history': []}
        original = dict(shared, departments=[{'code': 'DEV', 'name': '개발팀'}], next_before=OTHER,
                        pools=[pool(block, '연구망', [leaf(block, 'DELEGATED', 256, code='DEV')])], legacy=[])
        page = dict(shared, view='history', departments=[{'code': 'DEV', 'name': '개발실'}], next_before=None)
        p.route('**/api/v2/pools?vrf=core', lambda r: r.fulfill(json=original))
        p.route('**/api/v2/pools?vrf=core&view=history&*', lambda r: r.fulfill(json=page))
        for action in ('request', 'approve'):
            with self.subTest(action=action):
                session['actions'] = session['grants'][0]['actions'] = ['read', action]
                p.goto(ORIGIN + '/?view=pools&vrf=core')
                expect(p.locator('#pool-tree')).to_contain_text('개발팀')
                p.locator('#pool-older').click()
                expect(p.locator('#message')).to_contain_text('배정된 부서 정보가 바뀌었습니다')
                expect(p.locator('#pools')).to_be_empty()

    def pool_ledger_race(self, fault, *, stale=False, suggest=False, hold=None):
        from tests.pool_tree_view import leaf, pool

        scope, block = '172.20.0.0/16', '172.20.0.0/24'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        ledger = {'as_of': NOW, 'vrf': 'core', 'scope': scope, 'policy_version': 3, 'departments': [],
                  'pools': [pool(block, '연구망', [leaf(block, 'FREE')])], 'legacy': [], 'history': [], 'next_before': OTHER}
        writes = []

        def change(route):
            result = {'as_of': NOW, 'requester': 'operator', 'payload': route.request.post_data_json,
                      'affected_count': 256, 'diff_hash': 'abc', 'status': 'PREVIEW'}
            if route.request.url.endswith('/changes'):
                writes.append(result['payload'])
                result.update(status='PENDING', change_id=CURRENT, expires_at='2026-12-17T16:15:00Z')
            route.fulfill(json=result, headers={'X-Approval-Remaining-Ms': '890000'})

        p.route('**/api/v2/changes{,/preview}', change)
        p.route('**/api/v2/pools?vrf=core', lambda r: r.fulfill(json=ledger))
        page = dict(ledger, demand=10, recommendation=None) if suggest else dict(
            {k: v for k, v in ledger.items() if k not in ('legacy', 'pools')}, view='history', next_before=None)
        p.route('**/api/v2/pools?vrf=core&*', lambda r: r.fulfill(
            json=page | fault,
            headers={'X-Access-Revision': '6' if stale else '7'}))
        p.goto(ORIGIN + '/?view=pools&vrf=core')
        p.locator('#pool-action').select_option('POOL_HOLD')
        p.locator('#pool-ticket').fill('NET-42')
        p.locator('#pool-reason').fill('연구망 예비 지정')
        # Hold parsed bodies, so even an aborted fetch can deliver a late completion.
        p.evaluate('''hold => {
            const read = Response.prototype.json;
            Response.prototype.json = async function() {
                const body = await read.call(this);
                const key = this.url.includes('/pools?vrf=core&') ? 'releaseLedger' :
                    hold && this.url.endsWith(hold) ? 'releaseChange' : null;
                if (!key) return body;
                return new Promise(resolve => { window[key] = () => resolve(body); });
            };
        }''', hold)
        if suggest:
            p.locator('#pool-demand').fill('10')
            p.locator('#pool-suggest').click()
        else:
            p.locator('#pool-older').click()
        p.wait_for_function('typeof window.releaseLedger === "function"')
        p.locator('#pool-preview').click()
        if hold == '/changes/preview':
            p.wait_for_function('typeof window.releaseChange === "function"')
            expect(p.locator('#diff')).to_contain_text('영향을 확인')
        else:
            expect(p.locator('#submit-change')).to_be_visible()
        return p, writes

    def test_pool_ledger_stale_reads_check_vrf_and_scope_before_preserving_drafts(self):
        for fault, suggest in [({'vrf': 'lab'}, False), ({'scope': '10.10.0.0/16', 'pools': []}, True),
                               ({'view': 'full'}, False), ({'pools': [], 'legacy': []}, False),
                               ({'next_before': 'bad'}, False), ({}, False)]:
            with self.subTest(fault=fault):
                p, writes = self.pool_ledger_race(fault, stale=True, suggest=suggest)
                p.evaluate('releaseLedger()')
                if fault:
                    expect(p.locator('#pools')).to_be_empty()
                    expect(p.locator('#message')).to_contain_text('대역 원장 응답')
                    expect(p.locator('#change')).to_be_hidden()
                else:
                    expect(p.locator('#pool-error')).to_contain_text('이전 응답')
                    expect(p.locator('#pool-ticket')).to_have_value('NET-42')
                    expect(p.locator('#submit-change')).to_be_visible()
                self.assertEqual(writes, [])

    def test_pool_ledger_retirement_cancels_ready_and_pending_previews(self):
        for fault, hold in [({'vrf': 'lab'}, None), ({'policy_version': 4}, '/changes/preview')]:
            with self.subTest(fault=fault):
                p, writes = self.pool_ledger_race(fault, hold=hold)
                p.evaluate('releaseLedger()')
                expect(p.locator('#pools')).to_be_empty()
                if hold:
                    p.evaluate('releaseChange()')
                # The shared submit control must lose its payload, not just disappear.
                p.locator('#submit-change').evaluate('button => button.click()')
                expect(p.locator('#change')).to_be_hidden()
                expect(p.locator('#diff')).to_be_empty()
                expect(p.locator('#submit-change')).to_have_js_property('hidden', True)
                self.assertEqual(writes, [])

    def test_pool_ledger_retirement_preserves_publish_and_receipt(self):
        p, writes = self.pool_ledger_race({'policy_version': 4}, stale=True, hold='/changes')
        p.locator('#submit-change').click()
        p.wait_for_function('typeof window.releaseChange === "function"')
        p.evaluate('releaseLedger()')
        expect(p.locator('#message')).to_contain_text('대역 구성이 바뀌었습니다')
        expect(p.locator('#pools')).to_be_empty()
        expect(p.locator('#change')).to_be_visible()
        expect(p.locator('#close')).to_be_disabled()
        # The automatic reload after acceptance can itself reject its new ledger.
        p.route('**/api/v2/pools?vrf=core', lambda r: r.fulfill(json={'as_of': NOW, 'vrf': 'lab'}))
        p.evaluate('releaseChange()')
        expect(p.locator('#message')).to_contain_text('대역 원장 응답')
        expect(p.locator('#receipt')).to_have_text(CURRENT)
        expect(p.locator('#approval-time')).to_be_visible()
        expect(p.locator('#close')).to_be_enabled()
        self.assertEqual([body['ticket'] for body in writes], ['NET-42'])

    def test_pool_ledger_retirement_preserves_unrelated_lookup(self):
        path = '/changes/' + OTHER
        p, writes = self.pool_ledger_race({'policy_version': 4}, hold=path)
        p.locator('#close').click()
        p.route('**/api/v2' + path, lambda r: r.fulfill(json={
            'as_of': NOW, 'requester': 'operator', 'status': 'APPLIED', 'change_id': OTHER, 'audit_id': 1,
            'affected_count': 1, 'diff_hash': 'abc', 'payload': {'action': 'ASSIGN', 'vrf': 'core', 'ip': '172.20.2.8',
                'policy_version': 3, 'address_version': 1, 'ticket': 'IP-7', 'reason': '서버', 'department_code': 'DEV'}}))
        p.locator('#review').click()
        p.locator('#change-id').fill(OTHER)
        p.locator('#lookup').click()
        p.wait_for_function('typeof window.releaseChange === "function"')
        p.evaluate('releaseLedger()')
        expect(p.locator('#pools')).to_be_empty()
        p.evaluate('releaseChange()')
        expect(p.locator('#receipt')).to_be_visible()
        expect(p.locator('#receipt')).to_have_text(OTHER)
        expect(p.locator('#diff')).to_contain_text('172.20.2.8')
        self.assertEqual(writes, [])

    def test_pool_switch_discards_delayed_recommendations_and_detached_controls(self):
        from tests.pool_tree_view import leaf, pool

        scopes = {'core': '0.0.0.0/16', 'lab': '172.20.0.0/16', 'edge': '255.255.0.0/16'}
        p, session = self.scoped_page(**scopes)
        session['pool_vrfs'] = list(scopes)
        calls = []

        def read(route):
            query = parse_qs(urlsplit(route.request.url).query)
            vrf = query['vrf'][0]
            calls.append(vrf)
            root = '172.20.254.0/23'
            data = {'as_of': NOW, 'policy_version': 3, 'vrf': vrf, 'scope': scopes[vrf], 'history': [],
                    'legacy': [], 'pools': [], 'departments': [{'name': '개발팀', 'code': 'DEV'}]}
            if vrf == 'lab':
                data['pools'] = [pool(root, '연구망', [leaf(root, 'FREE')])]
            if 'demand' in query:
                data.update(demand=500, recommendation={'root': root, 'cidr': root, 'usable': 510})
            route.fulfill(json=data)

        p.route('**/api/v2/pools?*', read)
        p.goto(ORIGIN + '/?view=pools&vrf=lab')
        p.locator('#pool-suggest').click()
        expect(p.locator('#pool-adopt')).to_be_visible()
        old = p.locator('#pool-fit').element_handle()
        p.evaluate('''() => {
            const read = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await read.call(this);
                if (!this.url.includes('demand=')) return data;
                Response.prototype.json = read;
                return new Promise(resolve => { window.releasePool = () => resolve(data); });
            };
        }''')
        p.locator('#pool-suggest').click()
        p.wait_for_function('typeof window.releasePool === "function"')
        for vrf in ('core', 'edge'):
            p.locator('#vrf').select_option(vrf)
            expect(p.locator('#pool-cidr')).to_have_value(scopes[vrf])
            expect(p.locator('#pool-preview')).to_be_enabled()
        p.evaluate('releasePool()')
        old.evaluate('form => form.dispatchEvent(new Event("submit", {cancelable: true}))')
        expect(p.locator('#pool-meta')).to_contain_text('edge · 255.255.0.0/16')
        expect(p.locator('#pool-adopt')).to_have_count(0)
        self.assertEqual(calls, ['lab', 'lab', 'lab', 'core', 'edge'])

    def test_department_suggestions_require_matching_scope_and_unrestricted_request(self):
        from tests.portal_browser import address

        scope, block = '172.20.0.0/16', '172.20.8.0/24'
        p, session = self.scoped_page(core=scope)
        session['pool_vrfs'] = ['core']
        rows = [dict(address('core', i), ip=f'172.20.8.{i}', matched_prefix=block) for i in (2, 6, 7)]
        p.route('**/api/v2/addresses?*', lambda r: r.fulfill(json={
            'as_of': NOW, 'vrf': 'core', 'items': rows, 'next_cursor': None, 'restrictions': []}))
        page = {'as_of': NOW, 'vrf': 'core', 'scope': scope, 'departments': [{'code': 'DEV', 'name': '개발팀'}]}
        p.route('**/api/v2/pools?*', lambda r: r.fulfill(json=page))
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/pools?' in r.url else None)
        p.goto(ORIGIN + '/?vrf=core&cidr=' + block)
        p.locator('[data-ip="172.20.8.6"]').click()
        p.locator('#request').click()
        options = p.locator('#targets option')
        expect(options).to_have_attribute('value', 'DEV')
        p.locator('#close').click()
        page['scope'] = '10.10.0.0/16'
        with p.expect_response('**/api/v2/pools?*'):
            p.locator('#request').click()
        expect(options).to_have_count(0)
        p.locator('#close').click()
        # Whole-VRF approval is not a whole-VRF request grant. An effective
        # department alone also cannot authorize an override's managing owner.
        session['actions'] = ['read', 'approve', 'request']
        rule = session['grants'][0]
        rule['actions'] = ['read', 'approve']
        session['grants'] += [dict(rule, actions=['read', 'request'], department_code=department, cidr=row['ip'] + '/32')
                              for row, department in zip(rows, ['SEC', 'IDC'])]
        p.locator('#refresh').click()
        p.locator('[data-ip="172.20.8.6"]').click()
        p.locator('#request').click()
        expect(options).to_have_attribute('value', 'IDC')
        p.locator('#close').click()
        for i in (2, 7):
            p.locator(f'[data-ip="172.20.8.{i}"]').click()
            expect(p.locator('#request')).to_be_hidden()
        self.assertEqual(reads, [ORIGIN + '/api/v2/pools?vrf=core'] * 2)
        p.goto(ORIGIN + '/?view=pools&vrf=core&register=' + block)
        expect(p.locator('#message')).to_contain_text('등록 링크')
        self.assertEqual(len(reads), 2)

    def test_workspace_navigation_reflows_without_resetting_the_map(self):
        from tests.portal_browser import address

        p = self.open_map([address('core', 2)])
        nav = p.locator('#views')
        expect(nav).to_be_visible()
        main = p.locator('#main')
        self.assertLessEqual(nav.bounding_box()['x'] + nav.bounding_box()['width'], main.bounding_box()['x'])
        first = nav.get_by_role('button', name='주소 탐색', exact=True)
        expect(first).to_have_attribute('aria-pressed', 'true')
        expect(first).to_have_css('background-color', 'rgb(21, 63, 69)')
        expect(p.locator('#find button')).to_have_css('background-color', 'rgb(0, 111, 102)')
        toggle = p.get_by_role('button', name='메뉴 접기', exact=True)
        expect(toggle).to_have_attribute('aria-expanded', 'true')
        queries = []
        p.on('request', lambda r: queries.append(r.method) if '/api/v2/addresses' in r.url else None)
        p.locator('#query').fill('10.10.10.45')
        width = main.bounding_box()['width']
        toggle.press('Enter')
        self.assertGreater(main.bounding_box()['width'], width)
        expect(first).to_be_visible()
        self.assertIn('IP 할당 대시보드', nav.aria_snapshot())
        expect(p.locator('#show-pools')).to_be_hidden()
        expect(p.locator('#review')).to_be_visible()
        expect(p.locator('#account-open')).to_be_visible()
        p.get_by_role('button', name='메뉴 펼치기').press('Space')
        expect(toggle).to_be_focused()
        for w in (1440, 1280, 1200, 1199, 960, 760, 390, 320):
            p.set_viewport_size({'width': w, 'height': 820})
            expect(p.locator('#map button:visible')).to_have_count(64 if w < 760 else 256)
            self.assertEqual(toggle.is_visible(), w >= 1200, w)
            if w < 1200:
                self.assertLessEqual(nav.bounding_box()['y'] + nav.bounding_box()['height'], main.bounding_box()['y'])
            self.assertTrue(p.evaluate('''() => document.documentElement.scrollWidth <= innerWidth &&
                [...document.querySelectorAll('#rail, #views, #map button, .bar, #main')].every(e =>
                  !e.clientWidth || (e.id === 'views' && getComputedStyle(e).overflowX === 'auto' ||
                  e.scrollWidth <= e.clientWidth + 1) && e.getBoundingClientRect().right <= innerWidth)'''), w)
            for button in nav.locator('button:visible').all():
                button.focus()
                self.assertTrue(button.evaluate('''el => {
                    const r = el.getBoundingClientRect(), strip = el.closest('nav').getBoundingClientRect();
                    return el.scrollWidth <= el.clientWidth + 1 && r.left >= strip.left && r.right <= strip.right;
                }'''), (w, button.inner_text()))
        expect(p.locator('#query')).to_have_value('10.10.10.45')
        expect(p.locator('#ip')).to_have_text('10.10.10.2')
        self.assertEqual(queries, [])
        # The compact layout is a single strip, not several rows pushing the map away.
        self.assertLessEqual(nav.evaluate('e => e.clientHeight'), 54)
        first.focus()
        for button in nav.locator('button:visible').all()[1:]:
            p.keyboard.press('Tab')
            expect(button).to_be_focused()
            self.assertTrue(button.evaluate('''el => {
                const r = el.getBoundingClientRect();
                return r.left >= 0 && r.right <= innerWidth;
            }'''))
        nav.get_by_role('button', name='요청 확인 · 승인').press('Enter')
        expect(p.locator('#change')).to_be_visible()
        p.keyboard.press('Escape')
        expect(p.locator('#review')).to_be_focused()
        self.assertTrue(p.locator('#review').evaluate('''el => {
            const r = el.getBoundingClientRect();
            return r.left >= 0 && r.right <= innerWidth && r.height >= 44;
        }'''))

    def test_navigation_at_fractional_zoom_boundary(self):
        from tests.portal_browser import address

        p = self.open_map([address('core', 2)])
        # 1499 physical pixels at 125%: neither <= 1199 nor >= 1200 CSS pixels.
        p.set_content('<iframe src="/" style="border:0;zoom:1.25;width:1199.2px;height:600px"></iframe>')
        frame = p.frame_locator('iframe')
        expect(frame.locator('#show-map')).to_be_visible()
        expect(frame.locator('#rail-toggle')).to_be_hidden()
        expect(frame.locator('#views')).to_have_css('overflow-x', 'auto')
        expect(frame.locator('#account-open')).to_have_css('color', 'rgb(255, 255, 255)')

    def history_snapshot(self):
        from tests.portal_browser import address

        row = address('core', 2)
        p = self.open_map([row, address('core', 3)])
        p.locator('#from').fill('2026-12-17T23:59:59')
        p.locator('#to').fill('2026-12-18T00:00:01')
        boundaries = ['2026-12-17T14:59:59Z', '2026-12-17T15:00:00Z', '2026-12-17T15:00:00.000001Z',
                      '2026-12-17T15:00:00.000002Z', '2026-12-17T15:00:01.000000Z']
        rows = [None, dict(row, covered=False, coverage_reason='STALE', activity='UNKNOWN',
                           last_seen=None, source=None, reason='COVERAGE_GAP', seen_during_assignment=False),
                dict(row, covered=False, coverage_reason='OUTAGE', last_seen=boundaries[2]),
                dict(row, last_seen=boundaries[2])]
        intervals = [{'from': boundaries[i], 'to': boundaries[i + 1], 'item': r,
                      'code': None if r else 'HISTORY_INCOMPLETE'} for i, r in enumerate(rows)]
        data = {'vrf': 'core', 'ip': row['ip'], 'as_of': NOW, 'items': intervals}
        p.route('**/api/v2/history?*', lambda route: route.fulfill(json=data))
        return p, data

    def test_history_review_separates_observed_coverage_failures_from_missing_ledger(self):
        p, data = self.history_snapshot()
        reads = []
        p.on('request', lambda r: reads.append(r.method) if '/history?' in r.url or '/addresses?' in r.url else None)
        with p.expect_response('**/history?*') as reply:
            p.get_by_role('button', name='이력 보기').press('Enter')
        self.assertEqual(parse_qs(urlsplit(reply.value.url).query), {
            'vrf': ['core'], 'ip': [data['ip']], 'from': ['2026-12-17T14:59:59Z'], 'to': ['2026-12-17T15:00:01Z']})
        history = p.locator('#timeline')
        expect(history).to_be_focused()
        self.assertIn('수집 불완전 2구간 · 그중 관측 1구간', history.inner_text())
        expect(history).to_contain_text('원장 공백 1구간')
        expect(history.locator('summary')).to_have_count(3)
        observed = history.locator('summary').nth(1)
        self.assertIn('관측 · 수집 불완전', observed.inner_text())
        self.assertIn('2026-12-18 00:00:00.000001 KST', observed.inner_text())
        self.assertIn('2026-12-18 00:00:00.000002 KST', observed.inner_text())
        expect(history.locator('button').nth(1)).to_have_accessible_name('이 시점으로 조회 · 2026-12-18 00:00:00.000001 KST', timeout=1000)
        toggle = history.get_by_role('checkbox', name='점검 구간만 보기')
        p.keyboard.press('Tab')
        expect(toggle).to_be_focused()
        p.keyboard.press('Space')
        expect(history.locator('summary:visible')).to_have_count(2)
        expect(history.get_by_role('button', name='이 시점으로 조회')).to_have_count(2)
        gap = history.locator('.notice', has_text='이력 불완전')
        expect(gap).to_be_visible()
        for target in [history.locator('summary').first, history.locator('button').first, observed]:
            p.keyboard.press('Tab')
            expect(target).to_be_focused()
        p.keyboard.press('Enter')
        expect(history.locator('details[open]')).to_contain_text('장애 구간')
        expect(history.locator('details[open]')).to_contain_text('OUTAGE')
        expect(history.locator('details[open] dd', has_text='.000001 KST')).to_have_count(1)
        expect(p.locator('#evidence')).not_to_contain_text('OUTAGE')
        p.set_viewport_size({'width': 320, 'height': 720})
        expect(gap).to_be_visible()
        self.assertTrue(history.evaluate('e => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= innerWidth'))
        p.keyboard.press('Tab')
        expect(history.locator('button').nth(1)).to_be_focused()
        p.keyboard.press('Shift+Tab')
        expect(observed).to_be_focused()
        toggle.uncheck()
        expect(history.locator('summary:visible')).to_have_count(3)
        self.assertEqual(reads, ['GET'])

    def test_history_review_requires_a_complete_partition_before_showing_any_counts(self):
        p, data = self.history_snapshot()
        submit, history = p.locator('#history button'), p.locator('#timeline')
        missing, stale, seen, healthy = data['items']
        for label, items in [
                ('empty', []), ('missing start', [stale, seen, healthy]), ('missing end', [missing, stale, seen]),
                ('one microsecond hole', [missing, stale, healthy]),
                ('overlap', [missing, stale, {**seen, 'from': stale['from']}, healthy]),
                ('zero width', [missing, stale, {**seen, 'to': seen['from']}, seen, healthy]),
                ('wrong address', [missing, stale, {**seen, 'item': dict(seen['item'], ip='10.10.10.3')}, healthy]),
                ('observed at excluded end', [missing, dict(stale, item=seen['item'].copy()), seen, healthy]),
                ('future in covered interval', [missing, stale, seen,
                    dict(healthy, item=dict(healthy['item'], last_seen='2026-12-17T15:00:00.000003Z'))]),
                ('missing observation', [missing, stale, dict(seen, item=dict(seen['item'], last_seen=None)), healthy]),
                ('ambiguous gap', [missing, stale, dict(seen, code='HISTORY_INCOMPLETE'), healthy])]:
            with self.subTest(label=label):
                data['items'] = items
                with p.expect_response('**/history?*'):
                    submit.click()
                expect(history).to_contain_text('응답을 확인하지 못했습니다', timeout=800)
                expect(history.locator('summary,button,.history-review')).to_have_count(0)
        data['items'] = [{**missing, 'to': healthy['to']}]
        submit.click()
        expect(history).to_contain_text('원장 공백 1구간')
        expect(history).to_contain_text('수집 상태 확인 불가')
        self.assertNotIn('수집 불완전 0구간', history.inner_text())
        expect(history.locator('button,input')).to_have_count(0)
        p.route('**/api/v2/history?*', lambda r: r.fulfill(status=429, json={
            'as_of': NOW, 'code': 'RANGE_TOO_DENSE', 'request_id': CURRENT}), times=1)
        submit.click()
        expect(history).to_contain_text('조회 기간을 줄여')
        expect(history).to_contain_text(CURRENT)
        expect(history.locator('.history-review')).to_have_count(0)

    def test_history_review_checks_the_inclusive_observation_window_for_the_whole_interval(self):
        from tests.portal_browser import address

        p, data = self.history_snapshot()
        missing, _, seen, healthy = data['items']
        submit, history = p.locator('#history button'), p.locator('#timeline')
        # At .000001 this observation is exactly 720 hours old. At .000002 it has expired.
        cutoff = '2026-11-17T15:00:00.000001Z'
        row = dict(address('core', 4), ip=data['ip'], covered=False, coverage_reason='OUTAGE', last_seen=cutoff)
        first = {**missing, 'to': seen['from']}
        last = dict(healthy, item=dict(row, activity='UNKNOWN', reason='COVERAGE_GAP'))
        current = dict(seen, item=row)
        data['items'] = [first, current, last]
        submit.click()
        expect(history).to_contain_text('수집 불완전 2구간 · 그중 관측 1구간')
        expect(history.locator('summary').last).to_contain_text('판정 불가')
        for label, items in [
                ('expired at start', [{**seen, 'from': missing['from'], 'to': healthy['to'],
                                       'item': dict(row, last_seen='2026-10-01T00:00:00Z')}]),
                ('expired by one tick', [first, dict(seen, item=dict(row, last_seen='2026-11-17T15:00:00Z')), last]),
                ('expires inside interval', [first, {**current, 'to': healthy['to']}]),
                ('recent but unknown', [first, dict(seen, item=last['item']), last]),
                ('uncovered but quiet', [first, current, dict(last, item=dict(last['item'], activity='QUIET'))]),
                ('late assignment', [first, dict(seen, item=dict(seen['item'], valid_from=seen['to'])), healthy]),
                ('early end', [first, seen, dict(healthy, item=dict(healthy['item'], valid_to='2026-12-17T15:00:00.999999Z'))])]:
            with self.subTest(label=label):
                data['items'] = items
                with p.expect_response('**/history?*'):
                    submit.click()
                expect(history).to_contain_text('응답을 확인하지 못했습니다', timeout=1000)
                expect(history.locator('button,summary,.history-review')).to_have_count(0)
        assigned = dict(seen['item'], valid_from=seen['from'], valid_to=seen['to'])
        released = dict(row, last_seen=assigned['last_seen'], reason='PREVIOUS_ALLOCATION')
        data['items'] = [first, dict(seen, item=assigned), dict(healthy, item=released)]
        submit.click()
        expect(history.locator('summary')).to_have_count(2)

    def test_history_review_requires_consistent_last_seen_within_one_snapshot(self):
        p, data = self.history_snapshot()
        missing, stale, seen, healthy = data['items']
        history, submit = p.locator('#timeline'), p.locator('#history button')
        previous = dict(stale['item'], last_seen='2026-11-17T15:00:00.000001Z', source='IPFIX')
        early = {**seen, 'from': missing['from'], 'to': stale['to'],
                 'item': dict(seen['item'], last_seen=missing['from'])}
        middle = dict(seen, item=None, code='HISTORY_INCOMPLETE')
        # Each interval alone has plausible timing. Their sequence is impossible.
        for label, items in [
                ('lost', [missing, stale, seen, dict(healthy, item=stale['item'])]),
                ('older', [missing, stale, seen, dict(healthy, item=previous)]),
                ('one tick older', [missing, stale, seen,
                    dict(healthy, item=dict(healthy['item'], last_seen=stale['from']))]),
                ('backdated arrival', [missing, stale, dict(seen, item=dict(seen['item'], last_seen=stale['from'])), healthy]),
                ('changed source', [missing, stale, seen, dict(healthy, item=dict(healthy['item'], source='ARP'))]),
                ('lost across gap', [early, middle, dict(healthy, item=stale['item'])])]:
            with self.subTest(label=label):
                data['items'] = items
                with p.expect_response('**/history?*'):
                    submit.click()
                expect(history).to_contain_text('응답을 확인하지 못했습니다', timeout=1000)
                expect(history.locator('summary,button,.history-review')).to_have_count(0)
        # A new observation can arrive during a ledger gap or exactly at a known boundary.
        data['items'] = [missing, stale, middle, healthy]
        submit.click()
        expect(history.locator('summary')).to_have_count(2)
        updated = dict(healthy['item'], last_seen=healthy['from'], source='ARP')
        data['items'] = [missing, stale, seen, dict(healthy, item=updated)]
        submit.click()
        expect(history.locator('summary')).to_have_count(3)

    def test_history_review_keeps_the_last_interval_accessible_and_refuses_overflow(self):
        p, data = self.history_snapshot()
        missing, stale, seen, healthy = data['items']
        history = p.locator('#timeline')
        for count in (500, 501):
            bounds = [missing['from']] + [f'2026-12-17T15:00:00.{i:06}Z' for i in range(1, count)] + [healthy['to']]
            data['items'] = [{**(healthy if i % 2 else seen), 'from': bounds[i], 'to': bounds[i + 1]}
                             for i in range(count)]
            data['items'][0] = {**stale, 'from': bounds[0], 'to': bounds[1]}
            p.locator('#history button').click()
            if count == 500:
                expect(history.locator('summary')).to_have_count(500)
                expect(history.locator('dl')).to_have_count(0)
                expect(history).to_contain_text('수집 불완전 250구간 · 그중 관측 249구간')
                history.locator('summary').last.press('Enter')
                expect(history.locator('details[open]')).to_contain_text('충족')
            else:
                expect(history).to_contain_text('응답을 확인하지 못했습니다')
                expect(history.locator('button,summary,.history-review')).to_have_count(0)

    def test_history_review_refuses_out_of_range_kst_years_without_reading(self):
        p, _ = self.history_snapshot()
        reads = []
        p.on('request', lambda req: reads.append(req.method) if '/addresses?' in req.url or '/history?' in req.url else None)
        for field, submit, message in [('to', '#history', '#timeline'), ('as-of-input', '#filters', '#search-error')]:
            with self.subTest(field=field):
                p.locator('#' + field).evaluate('''e => {
                    e.value = '10000-01-01T12:00';
                    e.dispatchEvent(new Event('input', {bubbles:true}));
                }''')
                p.locator(submit).evaluate('form => form.requestSubmit()')
                self.assertIn('연도 네 자리', p.locator(message).inner_text())
        self.assertEqual(reads, [])

    def test_history_review_preserves_the_exact_instant_until_the_time_is_edited(self):
        p, data = self.history_snapshot()
        observed = data['items'][2]
        instant = observed['from']
        reads = []

        def replay(route):
            query = parse_qs(urlsplit(route.request.url).query)
            reads.append(query)
            basis, = query['as_of']
            row = observed if basis == instant else data['items'][3]
            route.fulfill(json={'vrf': 'core', 'as_of': basis, 'items': [row['item']], 'next_cursor': None})

        p.route('**/api/v2/addresses?*', replay)
        p.locator('#history button').click()
        with p.expect_response('**/addresses?*'):
            p.locator('#timeline button').nth(1).press('Enter')
        expect(p.locator('#evidence')).to_contain_text('OUTAGE')
        expect(p.locator('#timeline')).to_be_empty()
        args = p.locator('#coverage-handoff textarea')
        expect(args).to_have_value(f'--vrf core --ip 10.10.10.2 --as-of {instant}')
        expect(p.locator('#request')).to_be_hidden()
        self.assertEqual(reads, [{'as_of': [instant], 'vrf': ['core'], 'cidr': ['10.10.10.0/24'], 'limit': ['500']}])
        caption = '과거 조회 · 2026-12-18 00:00:00.000001 KST 기준'
        with self.subTest('display'):
            self.assertEqual(p.locator('#as-of').inner_text(), caption)
        p.locator('#activity').select_option('SEEN')
        apply = p.get_by_role('button', name='필터 적용')
        with p.expect_response('**/addresses?*'):
            apply.click()
        self.assertEqual(reads[-1], dict(reads[0], activity=['SEEN']))
        self.assertEqual(parse_qs(urlsplit(p.url).query)['as_of'], [instant])
        expect(p.locator('#as-of')).to_have_text(caption)
        expect(args).to_have_value(f'--vrf core --ip 10.10.10.2 --as-of {instant}')
        expect(p.locator('#evidence')).to_contain_text('OUTAGE')
        p.locator('#as-of-input').fill('2026-12-18T00:00:01')
        with p.expect_response('**/addresses?*'):
            apply.click()
        self.assertEqual(reads[-1]['as_of'], ['2026-12-17T15:00:01Z'])
        expect(p.locator('#as-of')).to_contain_text('00:00:01 KST')
        expect(p.locator('#evidence')).not_to_contain_text('OUTAGE')
        expect(args).to_have_count(0)

    def test_history_review_rejects_a_map_one_microsecond_off_target(self):
        p, data = self.history_snapshot()
        p.locator('#history button').click()
        other = data['items'][3]
        p.route('**/api/v2/addresses?*', lambda r: r.fulfill(json={
            'vrf': 'core', 'as_of': other['from'], 'items': [other['item']], 'next_cursor': None}), times=1)
        with p.expect_response('**/addresses?*') as reply:
            p.locator('#timeline button').nth(1).click()
        self.assertEqual(parse_qs(urlsplit(reply.value.url).query)['as_of'], [data['items'][2]['from']])
        expect(p.locator('#message')).to_contain_text('응답을 확인하지 못했습니다', timeout=1000)
        expect(p.locator('#workspace')).to_be_hidden()
        expect(p.locator('#map button,#timeline button')).to_have_count(0)

    def test_history_review_checks_replay_evidence_even_with_the_right_timestamp(self):
        p, data = self.history_snapshot()
        p.locator('#history button').click()
        entry = data['items'][2]
        for when in [entry['to'], '2026-11-17T15:00:00Z']:
            with self.subTest(when=when):
                row = dict(entry['item'], last_seen=when)
                p.route('**/api/v2/addresses?*', lambda r, *, row=row: r.fulfill(json={
                    'vrf': 'core', 'as_of': entry['from'], 'items': [row], 'next_cursor': None}), times=1)
                with p.expect_response('**/addresses?*') as reply:
                    if when == entry['to']:
                        p.locator('#timeline button').nth(1).click()
                    else:
                        p.locator('#refresh').click()
                self.assertEqual(parse_qs(urlsplit(reply.value.url).query)['as_of'], [entry['from']])
                expect(p.locator('#message')).to_contain_text('응답을 확인하지 못했습니다', timeout=1000)
                expect(p.locator('#map button,#timeline button')).to_have_count(0)

    def test_history_review_retires_pending_and_rendered_periods(self):
        from tests.portal_browser import cell

        def revoke(page):
            # Refresh the session for the same address, retaining read but losing history.
            page.route('**/api/v2/session', lambda r: r.fulfill(json={
                'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'revision': 9, 'actions': ['read'],
                'vrfs': ['core'], 'vrf_scopes': {'core': '10.10.0.0/16'}, 'write_enabled': False, 'groups': [], 'grants': [{
                    'vrf': 'core', 'cidr': '10.10.0.0/16', 'department_code': None,
                    'actions': ['read'], 'group_name': '운영팀', 'group_id': 'ops'}]}))
            with page.expect_response('**/addresses?*'):
                page.locator('#refresh').click()
            expect(page.locator('#ip')).to_have_text(data['ip'])
            expect(page.locator('#history')).to_be_hidden()
            expect(page.locator('#as-of-input')).to_be_hidden()

        p, data = self.history_snapshot()
        history, submit = p.locator('#timeline'), p.locator('#history button')
        submit.click()
        link = history.locator('button').first.element_handle()
        p.locator('#from').fill('2026-12-17T23:59:58')
        self.assertEqual(history.locator('button').count(), 0)
        link.evaluate('e => e.click()')
        self.assertNotIn('as_of', parse_qs(urlsplit(p.url).query))
        for field in ('to', 'ip', 'session'):
            cell(p, 2).click()
            p.locator('#from').fill('2026-12-17T23:59:59')
            p.locator('#to').fill('2026-12-18T00:00:01')
            p.evaluate('''() => {
                const original = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await original.call(this);
                    if (!this.url.includes('/api/v2/history?')) return data;
                    Response.prototype.json = original;
                    return new Promise(resolve => { window.releaseHistory = () => resolve(data); });
                };
            }''')
            submit.click()
            p.wait_for_function('() => Boolean(window.releaseHistory)')
            expect(history).to_contain_text('불러오고')
            if field == 'to':
                p.locator('#to').fill('2026-12-18T00:00:02')
            elif field == 'ip':
                cell(p, 3).click()
                expect(p.locator('#ip')).not_to_have_text(data['ip'])
            else:
                revoke(p)
            p.evaluate('() => { releaseHistory(); delete window.releaseHistory; }')
            expect(history).to_be_empty()
            expect(history).not_to_be_focused()
        p, data = self.history_snapshot()
        p.locator('#history button').click()
        link = p.locator('#timeline button').last.element_handle()
        revoke(p)
        expect(p.locator('#timeline')).to_be_empty()
        link.evaluate('e => e.click()')
        self.assertNotIn('as_of', parse_qs(urlsplit(p.url).query))
        expect(p.locator('#ip')).to_have_text(data['ip'])

    def test_operator_handoffs_use_the_vrf_scope_without_widening_a_history_grant(self):
        from tests.portal_browser import address

        scope, block, ip = '172.20.0.0/16', '172.20.32.0/24', '172.20.32.112'
        p, session = self.scoped_page(lab=scope)
        rule = session['grants'][0]
        session['actions'] = ['read', 'history']
        session['grants'] = [dict(rule, actions=['read']), dict(rule, actions=['read', 'history'], cidr=ip + '/32'),
                             dict(rule, actions=['read', 'history'], department_code='IDC')]
        items = [dict(address('lab', i), ip=f'172.20.32.{i}', matched_prefix=block, department_code='IDC',
                      department='운영팀') for i in range(256)]
        group = {'key': block, 'allocation': 'FREE', 'activity': 'UNKNOWN', 'count': 1}
        report = {'as_of': NOW, 'vrf': 'lab', 'generation': 9, 'lag_seconds': 0, 'total': 1}
        p.route('**/api/v2/addresses?*', lambda r: r.fulfill(json={'vrf': 'lab', 'as_of': NOW, 'next_cursor': None,
                'items': [items[112]] if 'activity=' in r.request.url else items}))
        p.route('**/api/v2/dashboard?*', lambda r: r.fulfill(json=dict(report, cidr=scope, blocks=[group],
                departments=[dict(group, key='IDC')], department_names=[], spans=[])))
        p.route('**/api/v2/rollups?*', lambda r: r.fulfill(json=dict(report, group_by='block', groups=[group])))
        p.route('**/api/v2/dashboard/verification?*', lambda r: r.fulfill(json={
            'vrf': 'lab', 'cidr': ip + '/32', 'as_of': NOW, 'generation': 9, 'matched_count': 1,
            'difference_count': 0, 'history_incomplete_count': 0, 'details': []}))
        p.goto(ORIGIN + '/?vrf=lab&cidr=' + block + '&ip=' + ip)
        expect(p.locator('#ip')).to_have_text(ip)
        expect(p.locator('#coverage-handoff textarea')).to_have_value(f'--vrf lab --ip {ip} --as-of {NOW}')
        p.locator('#show-dashboard').click()
        expect(p.locator('#dash-range')).to_have_value(scope)
        expect(p.locator('#dashboard #coverage-handoff textarea')).to_have_value(f'--vrf lab --cidr {block} --as-of {NOW}')
        with p.expect_request('**/api/v2/dashboard/verification?*') as check:
            p.get_by_role('button', name='발행 시점 대조').click()
        self.assertEqual(parse_qs(urlsplit(check.value.url).query),
                         {'vrf': ['lab'], 'cidr': [ip + '/32'], 'generation': ['9']})
        expect(p.locator('#verify-handoff textarea')).to_have_value(f'--vrf lab --cidr {ip}/32 --expect-generation 9')
        p.locator('[data-team="IDC"]').click()
        p.locator('#plan-reason').select_option('coverage')
        panel = p.locator('#plan-coverage-handoff')
        panel.locator('summary').click()
        panel.locator('select').select_option(ip)
        expect(panel.locator('textarea')).to_have_value(f'--vrf lab --ip {ip} --as-of {NOW}')

    def test_coverage_handoff_copies_only_the_selected_snapshot_on_demand(self):
        from tests.portal_browser import address, cell

        basis = '2026-12-17T15:00:00.000001Z'
        gap = dict(address('core', 4), covered=False, coverage_reason='OUTAGE', source='private-feed',
                   purpose='not an argument', department='private-department')
        p = self.open_map([address('core', 2), gap], requester=False, map_time=lambda: basis)
        panel = p.locator('#coverage-handoff')
        expect(panel).to_have_count(0)
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => copies.push(text)}});
        }''')
        cell(p, 4).click()
        expect(p.locator('#request')).to_be_hidden()
        expect(panel).to_be_visible(timeout=1000)
        requests = []
        p.on('request', lambda r: requests.append(urlsplit(r.url).path) if '/api/v2/' in r.url else None)
        p.set_viewport_size({'width': 320, 'height': 720})
        panel.locator('summary').press('Enter')
        value = panel.get_by_role('textbox', name='운영자에게 전달할 조회 조건')
        args = f'--vrf core --ip 10.10.10.4 --as-of {basis}'
        expect(value).to_have_value(args)
        expect(value).not_to_be_editable()
        self.assertEqual(p.evaluate('copies'), [])
        self.assertTrue(value.evaluate('''e => e.scrollWidth <= e.clientWidth && e.scrollHeight <= e.clientHeight &&
            e.getBoundingClientRect().left >= 0 && e.getBoundingClientRect().right <= innerWidth'''))
        p.keyboard.press('Tab')
        expect(value).to_be_focused()
        p.keyboard.press('Tab')
        copy = panel.get_by_role('button', name='조회 조건 복사')
        expect(copy).to_be_focused()
        copy.dispatch_event('click')
        self.assertEqual(p.evaluate('copies'), [])
        p.keyboard.press('Space')
        expect(panel.get_by_role('status')).to_contain_text('복사했습니다')
        expect(copy).to_be_focused(timeout=1000)
        self.assertEqual(p.evaluate('copies'), [args])
        self.assertEqual(requests, [])
        p.set_viewport_size({'width': 1280, 'height': 800})
        cell(p, 2).click()
        expect(panel).to_have_count(0)
        self.assertEqual(p.evaluate('copies'), [args])

    def test_coverage_handoff_handles_denial_and_retires_stale_copy_controls(self):
        from tests.portal_browser import address, cell

        p = self.open_map([address('core', 112), dict(address('core', 4), covered=False)])
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText(text) {
                copies.push(text);
                return new Promise((ok, fail) => { window.finishCopy = success => success ? ok() : fail(); });
            }}});
        }''')
        panel = p.locator('#coverage-handoff')
        status, copy, field = panel.locator('[role=status]'), panel.locator('button'), panel.locator('textarea')
        panel.locator('summary').click()
        copy.click()
        expect(copy).to_be_disabled()
        p.keyboard.press('Space')
        self.assertEqual(p.evaluate('copies'), [f'--vrf core --ip 10.10.10.4 --as-of {NOW}'])
        p.evaluate('finishCopy(false)')
        expect(status).to_contain_text('직접 복사')
        expect(field).to_be_focused()
        self.assertTrue(field.evaluate('e => e.selectionStart === 0 && e.selectionEnd === e.value.length'))
        for success in (True, False):
            copy.click()
            old = copy.element_handle()
            cell(p, 112).click()
            expect(panel.locator('summary')).to_be_visible()
            panel.locator('summary').click()
            expect(field).to_have_value(f'--vrf core --ip 10.10.10.112 --as-of {NOW}')
            count = p.evaluate('copies.length')
            copy.click()
            with self.subTest(previous_succeeded=success):
                self.assertEqual(p.evaluate('copies.length'), count)
                expect(status).to_contain_text('다시 시도')
            p.evaluate('ok => finishCopy(ok)', success)
            old.evaluate('e => e.click()')
            self.assertEqual(p.evaluate('copies.length'), count)
            expect(status).not_to_contain_text('복사했습니다')
            expect(status).not_to_contain_text('직접 복사')
            expect(field).not_to_be_focused()
            copy.click()
            self.assertEqual(p.evaluate('copies.at(-1)'), field.input_value())
            p.evaluate('finishCopy(true)')
            expect(status).to_contain_text('복사했습니다')
            cell(p, 4).click()
            panel.locator('summary').click()
        copy.click()
        p.locator('#query').focus()
        p.evaluate('finishCopy(false)')
        expect(status).to_contain_text('직접 복사')
        expect(p.locator('#query')).to_be_focused(timeout=1000)

    def test_coverage_handoff_is_absent_for_invalid_basis_or_retired_read_access(self):
        from tests.portal_browser import address

        basis = '2026-12-17T15:00:00.1234567Z'
        p = self.open_map([address('core', 112)], map_time=lambda: basis)
        panel = p.locator('#coverage-handoff')
        expect(p.locator('#ip')).to_have_text('10.10.10.112')
        expect(panel).to_have_count(0)
        basis = NOW
        p.locator('#refresh').click()
        panel.locator('summary').click()
        p.evaluate("Object.defineProperty(navigator, 'clipboard', {value: undefined})")
        panel.locator('button').click()
        expect(panel.get_by_role('status')).to_contain_text('직접 복사')
        p.route('**/api/v2/session', lambda r: r.fulfill(json={
            'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'revision': 9, 'actions': [], 'vrfs': [],
            'vrf_scopes': {}, 'write_enabled': False, 'groups': [], 'grants': []}))
        p.locator('#refresh').click()
        expect(p.locator('#message')).to_contain_text('조회 권한이 없습니다')
        expect(panel).to_have_count(0)

    def test_coverage_navigation_counts_seen_and_cycles_only_returned_addresses(self):
        from tests.portal_browser import address, cell

        items = [dict(address('core', 112), coverage_reason='STALE'), address('core', 5),
                 dict(address('core', 4), pool_managed=True, covered=False, coverage_reason='OUTAGE'),
                 address('core', 3), dict(address('core', 2), covered=False, coverage_reason='DELAYED')]
        p = self.open_map(items)
        reads = []
        p.on('request', lambda req: reads.append(req.method) if '/addresses?' in req.url else None)
        jump = p.locator('#summary #coverage-next')
        self.assertEqual(jump.count(), 1)
        expect(jump).to_have_accessible_name('수집 불완전 3개 · 관측 2개 포함 · 다음 IP →')
        expect(p.locator('#next')).to_contain_text('미할당 관측 2개')
        expect(p.locator('#map [data-gap]')).to_have_count(3)
        for i in [1, 3, 5]:
            self.assertNotIn('수집 불완전', cell(p, i).get_attribute('aria-label'))
        cell(p, 3).click()
        p.locator('#by-activity').click()
        jump.press('Enter')
        expect(cell(p, 4)).to_be_focused()
        expect(cell(p, 4)).to_have_class('SEEN')
        expect(cell(p, 4)).to_have_attribute('data-flag', 'true')
        expect(cell(p, 4)).to_have_attribute('data-gap', 'true')
        self.assertIn('수집 불완전', cell(p, 4).get_attribute('aria-label'))
        expect(p.locator('#assignment-hold')).to_contain_text('최근 30일 내 관측')
        expect(p.locator('#request')).to_be_disabled()
        p.locator('#next').click()
        expect(cell(p, 5)).to_be_focused()
        p.set_viewport_size({'width': 320, 'height': 700})
        for i, sector in [(112, '0'), (2, '0'), (4, '1')]:
            jump.click()
            expect(cell(p, i)).to_be_focused()
            expect(cell(p, i)).to_have_attribute('aria-pressed', 'true')
            expect(p.locator('#slice')).to_have_value(sector)
            expect(p.locator('#ip')).to_have_text(f'10.10.10.{i}')
            self.assertTrue(jump.evaluate('e => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= innerWidth'))
        self.assertEqual(reads, [])

    def test_coverage_guidance_tracks_the_selected_read_only_snapshot(self):
        from tests.portal_browser import address, cell

        checks = [('OUTAGE', '장애 구간'), ('NO_SCOPE', '필수 관측 범위'), ('COVERAGE_GAP', '누락 구간'),
                  ('DELAYED', '지연'), ('SAMPLED', '표본'), ('INVALID', '격리'), ('STALE', '정상 구간의 종료 시각')]
        items: list[dict] = [dict(address('core', 112), ip=f'10.10.10.{i}', coverage_reason=code)
                             for i, (code, _) in enumerate(checks, 10)]
        items.extend([dict(address('core', 4), covered=False, coverage_reason='OUTAGE'),
                      dict(address('core', 112), coverage_reason='constructor'), address('core', 5)])
        basis = NOW
        p = self.open_map(items, requester=False, map_time=lambda: basis)
        details, jump = p.locator('#evidence'), p.locator('#coverage-next')
        for i, (code, hint) in enumerate(checks, 10):
            cell(p, i).click()
            self.assertIn(hint, details.inner_text())
            self.assertIn(code, details.inner_text())
            expect(p.locator('#request')).to_be_hidden()
        cell(p, 112).click()
        self.assertNotIn('constructor', details.inner_text())
        self.assertIn('운영자', details.inner_text())
        retired = jump.element_handle()
        items[:] = [row for row in items if row['activity'] == 'SEEN']
        basis = '2026-12-17T14:00:00Z'
        p.locator('#activity').select_option('SEEN')
        p.locator('#as-of-input').fill('2026-12-17T23:00:00')
        with p.expect_response('**/addresses?*') as reply:
            p.get_by_role('button', name='필터 적용').click()
        query = parse_qs(urlsplit(reply.value.url).query)
        self.assertEqual(query['activity'], ['SEEN'])
        self.assertEqual(query['as_of'], [basis])
        self.assertNotIn('review', query)
        expect(p.locator('#as-of')).to_contain_text('과거 조회 · 2026-12-17 23:00:00 KST')
        expect(jump).to_contain_text('수집 불완전 1개 · 관측 1개 포함')
        cell(p, 5).click()
        retired.evaluate('e => e.click()')
        expect(p.locator('#ip')).to_have_text('10.10.10.5')
        self.assertNotIn('수집 점검', details.inner_text())
        jump.press('Space')
        expect(cell(p, 4)).to_be_focused()
        expect(details).to_contain_text('장애 구간')
        expect(details).to_contain_text('미할당 관측')
        expect(p.locator('#request')).to_be_hidden()
        items.clear()
        p.locator('#refresh').click()
        expect(p.locator('#message')).to_contain_text('조회 결과가 없습니다')
        expect(jump).to_have_count(0)
        expect(p.locator('#map [data-gap]')).to_have_count(0)
        expect(details).to_be_empty()

    def open_coverage_dashboard(self, *, publication=None, **options):
        from tests.portal_browser import SUBNET, address

        items = [address('core', 112), address('core', 6), address('core', 5),
                 dict(address('core', 4), covered=False, coverage_reason='OUTAGE'),
                 dict(address('core', 2), covered=False, coverage_reason='DELAYED')]
        p = self.open_map(items, **options)
        # The published snapshot predates the outage. Only .112 changed activity.
        groups = [{'key': SUBNET, 'allocation': a, 'activity': b, 'count': n}
                  for a, b, n in [('FREE', 'QUIET', 2), ('FREE', 'SEEN', 2), ('ASSIGNED', 'SEEN', 1)]]
        report = {'vrf': 'core', 'cidr': '10.10.0.0/16', 'as_of': '2026-12-17T15:59:00Z',
                  'generation': 7, 'lag_seconds': 60, 'total': 5, 'blocks': groups, 'department_names': [],
                  'departments': [dict(row, key='SEC' if row['allocation'] == 'ASSIGNED' else 'IDC') for row in groups],
                  'spans': [{'block': SUBNET, 'longest': 1}]}
        if publication is not None:
            publication.update(report)
            report = publication
        p.route('**/api/v2/dashboard?*', lambda r: r.fulfill(json=report))
        p.locator('#show-dashboard').click()
        expect(p.locator('#dash-grid [data-host]')).to_have_count(len(items))
        return p, items

    def test_dashboard_verification_pages_and_retires_old_differences(self):
        from tests.portal_browser import SUBNET

        p, _ = self.open_coverage_dashboard(requester=False)
        calls = []
        rows = [{'ip': f'10.10.10.{n}', 'reason': 'MISSING', 'ledger_status': 'COMPLETE',
                 'published_memberships': 0, 'changed_fields': []} for n in range(12, 32)]
        rows.extend([
            {'ip': '10.10.10.32', 'reason': 'DUPLICATE', 'ledger_status': 'INCOMPLETE',
             'published_memberships': 2, 'changed_fields': []},
            {'ip': '10.10.10.33', 'reason': 'UNEXPECTED', 'ledger_status': 'ABSENT',
             'published_memberships': 1, 'changed_fields': []},
            {'ip': '10.10.10.34', 'reason': 'HISTORY_INCOMPLETE', 'ledger_status': 'INCOMPLETE',
             'published_memberships': 0, 'changed_fields': []},
            {'ip': '10.10.10.112', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE', 'published_memberships': 1,
             'changed_fields': ['managing_department_code', 'using_department_code', 'department_code',
                                'allocation', 'activity']}])
        report = {'vrf': 'core', 'cidr': SUBNET, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                  'matched_count': 1, 'difference_count': 23, 'history_incomplete_count': 2, 'details': rows}
        route = '**/api/v2/dashboard/verification?*'

        def respond(r):
            calls.append((r.request.method, parse_qs(urlsplit(r.request.url).query)))
            r.fulfill(json=report)

        p.route(route, respond)
        panel = p.locator('#dash-verify')
        run = panel.get_by_role('button', name='발행 시점 대조', exact=True)
        expect(run).to_be_visible(timeout=1500)
        self.assertFalse(calls)
        run.press('Enter')
        expect(panel).to_contain_text('차이 23개')
        expect(panel).to_contain_text('이력 불완전 2개')
        expect(panel).to_contain_text('차이와 중복 1개')
        expect(panel.locator('[data-issue]')).to_have_count(8)
        for width in (1280, 320):
            p.set_viewport_size({'width': width, 'height': 720})
            self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
            self.assertTrue(panel.evaluate('e=>e.scrollWidth <= e.clientWidth'))
        next_page = panel.get_by_role('button', name='다음', exact=True)
        next_page.press('Enter')
        next_page.press('Enter')
        expect(panel).to_contain_text('10.10.10.112')
        expect(panel).to_contain_text('관리 부서 · 사용 부서 · 담당 부서 · 할당 · 활동')
        panel.get_by_role('button', name='중복 소속 1개').press('Enter')
        expect(panel.locator('[data-issue]')).to_have_count(1)
        expect(panel.locator('[data-issue]')).to_contain_text('발행 그룹 2개')
        self.assertEqual(calls, [('GET', {'vrf': ['core'], 'cidr': [SUBNET], 'generation': ['7']})])
        report['generation'] = 8
        run.click()
        expect(panel).to_contain_text('대조하지 못했습니다')
        expect(panel.locator('[data-issue]')).to_have_count(0)
        p.route(route, lambda r: r.fulfill(status=409, json={'code': 'GENERATION_MISMATCH'}), times=1)
        run.click()
        expect(panel).to_contain_text('상단 새로고침')
        expect(p.locator('#dash-grid [data-host]')).to_have_count(5)

    def test_dashboard_verification_handoff_binds_the_accepted_comparison_only(self):
        from tests.portal_browser import SUBNET

        p, _ = self.open_coverage_dashboard(requester=False)
        report = {'vrf': 'core', 'cidr': SUBNET, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                  'matched_count': 4, 'difference_count': 1, 'history_incomplete_count': 0,
                  'details': [{'ip': '10.10.10.112', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
                               'published_memberships': 1, 'changed_fields': ['department_code']}]}
        p.route('**/api/v2/dashboard/verification?*', lambda r: r.fulfill(json=report))
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => copies.push(text)}});
        }''')
        panel = p.locator('#dash-verify')
        run = panel.get_by_role('button', name='발행 시점 대조')
        handoff = panel.locator('#verify-handoff')
        expect(handoff).to_have_count(0)
        run.press('Enter')
        expect(panel.locator('[data-issue]')).to_have_count(1)
        expect(handoff.locator('summary')).to_be_visible(timeout=1500)
        requests = []
        p.on('request', lambda req: requests.append(urlsplit(req.url).path))
        handoff.locator('summary').press('Enter')
        field = handoff.get_by_role('textbox', name='운영자에게 전달할 대조 조건')
        args = f'--vrf core --cidr {SUBNET} --expect-generation 7'
        expect(field).to_have_value(args)
        expect(field).not_to_be_editable()
        expect(handoff).to_contain_text('verify-rollup')
        for width in (1280, 320):
            p.set_viewport_size({'width': width, 'height': 720})
            self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
            self.assertTrue(field.evaluate('e => e.scrollWidth <= e.clientWidth && e.scrollHeight <= e.clientHeight'))
        p.keyboard.press('Tab')
        expect(field).to_be_focused()
        p.keyboard.press('Tab')
        copy = handoff.get_by_role('button', name='대조 조건 복사')
        expect(copy).to_be_focused()
        copy.dispatch_event('click')
        self.assertEqual(p.evaluate('copies'), [])
        copy.press('Space')
        expect(handoff.get_by_role('status')).to_contain_text('복사했습니다')
        self.assertEqual(p.evaluate('copies'), [args])
        self.assertEqual(requests, [])
        report['generation'] = 8
        run.click()
        expect(panel).to_contain_text('대조하지 못했습니다')
        expect(handoff).to_have_count(0)

    def test_dashboard_verification_handoff_requires_https_and_accounts(self):
        from tests.portal_browser import SUBNET

        for origin, account in [('https://atlas.invalid', False), ('http://atlas.invalid', True)]:
            with self.subTest(origin=origin, account=account):
                p, _ = self.open_coverage_dashboard(origin=origin, account=account)
                p.route('**/api/v2/dashboard/verification?*', lambda r: r.fulfill(json={
                    'vrf': 'core', 'cidr': SUBNET, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                    'matched_count': 5, 'difference_count': 0, 'history_incomplete_count': 0, 'details': []}))
                panel = p.locator('#dash-verify')
                panel.get_by_role('button', name='발행 시점 대조').click()
                expect(panel).to_contain_text('모두 일치')
                expect(panel.locator('textarea')).to_have_count(0)

    def test_dashboard_recheck_rejects_regressed_or_rewritten_publications(self):
        from tests.portal_browser import SUBNET

        for generation, instant in [(6, NOW), (7, '2026-12-17T15:59:00.000001Z'),
                                    (8, '2026-12-17T15:58:59.999999Z')]:
            with self.subTest(generation=generation):
                current, calls = {}, []
                p, _ = self.open_coverage_dashboard(publication=current, requester=False)
                p.on('request', lambda req, *, log=calls: log.append(req.method) if '/verification?' in req.url else None)
                p.route('**/api/v2/dashboard/verification?*', lambda r: r.fulfill(json={
                    'vrf': 'core', 'cidr': SUBNET, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                    'matched_count': 5, 'difference_count': 0, 'history_incomplete_count': 0, 'details': []}))
                panel = p.locator('#dash-verify')
                panel.get_by_role('button', name='발행 시점 대조').click()
                expect(panel).to_contain_text('모두 일치')
                current.update(generation=generation, as_of=instant)
                panel.get_by_role('button', name='최신 집계로 같은 범위 재대조').click()
                expect(p.locator('#message')).to_contain_text('대시보드를 표시하지 못했습니다', timeout=1500)
                expect(p.locator('#dashboard')).to_be_empty()
                self.assertEqual(calls, ['GET'])

    def test_dashboard_recheck_retires_pending_copy_and_cannot_follow_a_later_view(self):
        from tests.portal_browser import SUBNET, address

        p, items = self.open_coverage_dashboard(requester=False)
        items[:] = [address('core', n) for n in range(256)]
        p.locator('#dash-reload').click()
        coverage = p.locator('#coverage-handoff')
        expect(coverage).to_have_count(1)
        calls = []
        p.on('request', lambda req: calls.append(req.method) if '/verification?' in req.url else None)
        p.route('**/api/v2/dashboard/verification?*', lambda r: r.fulfill(json={
            'vrf': 'core', 'cidr': SUBNET, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
            'matched_count': 5, 'difference_count': 0, 'history_incomplete_count': 0, 'details': []}))
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText(text) {
                copies.push(text);
                return new Promise((ok, fail) => { window.rejectCopy = fail; });
            }}});
        }''')
        panel = p.locator('#dash-verify')
        panel.get_by_role('button', name='발행 시점 대조').press('Enter')
        handoff = panel.locator('#verify-handoff')
        handoff.locator('summary').click()
        copy = handoff.get_by_role('button', name='대조 조건 복사')
        copy.press('Enter')
        expect(copy).to_be_disabled()
        coverage.locator('summary').click()
        coverage.locator('button').click()
        expect(coverage.get_by_role('status')).to_contain_text('다시 시도')
        p.evaluate('rejectCopy()')
        expect(handoff.get_by_role('status')).to_contain_text('직접 복사')
        expect(coverage.locator('button')).to_be_focused()
        copy.click()
        p.evaluate('''() => {
            const original = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await original.call(this);
                if (!this.url.includes('/api/v2/dashboard?')) return data;
                Response.prototype.json = original;
                return new Promise(resolve => { window.finishDashboard = () => resolve(data); });
            };
        }''')
        panel.get_by_role('button', name='최신 집계로 같은 범위 재대조').press('Enter')
        p.wait_for_function('Boolean(window.finishDashboard)')
        expect(handoff).to_have_count(0)
        p.locator('#show-map').click()
        expect(p.locator('#map button:enabled')).to_have_count(256)
        p.locator('#show-dashboard').click()
        expect(panel).to_be_visible()
        p.locator('#dash-demand').focus()
        p.evaluate('() => { rejectCopy(); finishDashboard(); }')
        expect(p.locator('#dash-demand')).to_be_focused()
        expect(handoff).to_have_count(0)
        expect(panel).not_to_contain_text('모두 일치')
        self.assertEqual(calls, ['GET'])
        self.assertEqual(p.evaluate('copies'), [f'--vrf core --cidr {SUBNET} --expect-generation 7'] * 2)

    def test_dashboard_recheck_distinguishes_changed_identities_and_retires_the_baseline(self):
        from tests.portal_browser import SUBNET

        p, _ = self.open_coverage_dashboard(requester=False)
        panel = p.locator('#dash-verify')
        changes = panel.get_by_role('group', name='IP별 차이 변화')
        rows = changes.locator('li')
        run = panel.get_by_role('button', name='발행 시점 대조')
        again = panel.get_by_role('button', name='최신 집계로 같은 범위 재대조')
        calls = []

        def missing(n):
            return {'ip': f'10.10.10.{n}', 'reason': 'MISSING', 'ledger_status': 'COMPLETE',
                    'published_memberships': 0, 'changed_fields': []}

        def gap(n):
            return dict(missing(n), reason='HISTORY_INCOMPLETE', ledger_status='INCOMPLETE')

        report = {'vrf': 'core', 'cidr': SUBNET, 'generation': 7, 'as_of': '2026-12-17T15:59:00Z',
                  'matched_count': 5, 'difference_count': 4, 'history_incomplete_count': 1,
                  'details': [missing(1), missing(2), missing(3), missing(4), gap(9)]}

        def respond(route):
            calls.append(parse_qs(urlsplit(route.request.url).query))
            route.fulfill(json=report)

        p.route('**/api/v2/dashboard/verification?*', respond)
        run.click()
        expect(again).to_be_visible()
        expect(changes).to_have_count(0)
        report.update(matched_count=2, matched_ips=['10.10.10.2', '10.10.10.99'], history_incomplete_count=2,
                      details=[dict(missing(1), reason='DUPLICATE', published_memberships=2), gap(3),
                               dict(gap(9), reason='UNEXPECTED', published_memberships=1), missing(10), missing(112)])
        again.press('Enter')
        expect(changes).to_be_visible(timeout=1500)
        expect(panel.locator('> [role=status]')).to_contain_text('차이 4개 → 4개')
        expect(rows).to_have_count(0)
        added = changes.get_by_role('button', name='신규 3개')
        added.press('Enter')
        expect(added).to_have_attribute('aria-expanded', 'true')
        expect(rows.locator('.mono')).to_have_text(['10.10.10.9', '10.10.10.10', '10.10.10.112'])
        expect(rows.first).to_contain_text('신규 · 예상 외 발행')
        expect(panel).to_contain_text('이번 대조 결과')
        panel.get_by_role('button', name='중복 소속 1개').click()
        expect(panel.locator('[data-issue]')).to_have_count(1)
        expect(rows).to_have_count(3)
        changes.get_by_role('button', name='지속 1개').click()
        expect(added).to_have_attribute('aria-expanded', 'false')
        expect(rows).to_contain_text('발행 누락 → 중복 소속')
        changes.get_by_role('button', name='해소 1개').click()
        expect(rows).to_contain_text('10.10.10.2')
        expect(rows).to_contain_text('발행 누락 → 일치')
        excluded = changes.get_by_role('button', name='확인 필요 2개')
        excluded.press('Enter')
        expect(rows.locator('.mono')).to_have_text(['10.10.10.3', '10.10.10.4'])
        expect(rows.first).to_contain_text('이력 부족으로 제외')
        expect(rows.last).to_contain_text('원장·발행 모두 없음')
        expect(rows.locator('button')).to_have_count(0)
        excluded.press('Enter')
        expect(rows).to_have_count(0)
        expect(excluded).to_be_focused()
        query = {'vrf': ['core'], 'cidr': [SUBNET], 'generation': ['7']}
        self.assertEqual(calls, [query, {**query, 'include_matches': ['true']}])
        expect(panel.locator('#verify-handoff textarea')).to_have_value(f'--vrf core --cidr {SUBNET} --expect-generation 7')
        again.click()
        expect(changes.get_by_role('button', name='지속 4개')).to_be_visible()
        expect(changes.get_by_role('button', name='해소 0개')).to_be_disabled()
        report.update(matched_count=5, difference_count=0, history_incomplete_count=0, details=[],
                      matched_ips=[f'10.10.10.{n}' for n in range(20, 25)])
        again.click()
        expect(changes).to_contain_text('확인 필요 4개')
        expect(panel.locator('> [role=status]')).to_contain_text('일치 확인 필요 4개')
        expect(panel).not_to_contain_text('모두 일치')
        del report['matched_ips']
        report.update(difference_count=1, details=[missing(9)])
        run.click()
        expect(panel.locator('[data-issue]')).to_have_count(1)
        expect(changes).to_have_count(0)
        again.click()  # Missing match list must fail the entire recheck.
        expect(panel).to_contain_text('대조하지 못했습니다')
        expect(panel.locator('.verify-report')).to_have_count(0)
        expect(again).to_have_count(0)

    def test_dashboard_persistent_checks_filter_the_latest_evidence_and_open_only_complete_history(self):
        from tests.portal_browser import SUBNET, address

        current, calls = {}, []
        p, _ = self.open_coverage_dashboard(requester=False, publication=current)
        panel = p.locator('#dash-verify')
        changes = panel.get_by_role('group', name='IP별 차이 변화')
        run = panel.get_by_role('button', name='발행 시점 대조')
        again = panel.get_by_role('button', name='최신 집계로 같은 범위 재대조')
        priority = changes.get_by_role('button', name='우선 점검 · 중복 소속 · 10.10.10.128')
        triage = changes.get_by_role('group', name='지속 차이 점검')
        rows = changes.locator('li')

        def missing(n):
            return {'ip': f'10.10.10.{n}', 'reason': 'MISSING', 'ledger_status': 'COMPLETE',
                    'published_memberships': 0, 'changed_fields': []}

        prior = [missing(n) for n in (*range(1, 11), 112, 128, 129)]
        after = [*prior[:10],
                 dict(missing(112), reason='CHANGED', published_memberships=1, changed_fields=['allocation', 'activity']),
                 dict(missing(128), reason='DUPLICATE', published_memberships=2, ledger_status='ABSENT'),
                 dict(missing(129), reason='UNEXPECTED', published_memberships=1, ledger_status='INCOMPLETE'),
                 dict(missing(130), reason='UNEXPECTED', published_memberships=1, ledger_status='ABSENT')]

        def verify(r):
            query = parse_qs(urlsplit(r.request.url).query)
            calls.append(query)
            initial = current['generation'] == 7
            r.fulfill(json={'vrf': 'core', 'cidr': SUBNET, 'as_of': current['as_of'], 'generation': current['generation'],
                            'matched_count': 5 if initial else 0, 'history_incomplete_count': 0 if initial else 1,
                            'difference_count': 13 if initial else 14, 'details': prior if initial else after,
                            **({'matched_ips': []} if 'include_matches' in query else {})})

        p.route('**/api/v2/dashboard/verification?*', verify)
        run.click()
        expect(again).to_be_visible()
        expect(changes).to_have_count(0)
        instant = '2026-12-17T15:59:01.000003Z'
        current.update(generation=8, as_of=instant)
        again.press('Enter')
        expect(priority).to_be_visible(timeout=1500)
        expect(p.locator('#dash-grid [data-host]')).to_have_count(5)
        expect(changes).to_contain_text('유형 변경 3개')
        expect(triage).to_be_hidden()
        expect(rows).to_have_count(0)
        reads = []
        p.on('request', lambda r: reads.append((r.method, parse_qs(urlsplit(r.url).query)))
             if '/addresses?' in r.url else None)
        priority.press('Enter')
        expect(triage).to_be_visible()
        expect(rows).to_be_focused()
        expect(rows).to_contain_text('발행 누락 → 중복 소속')
        expect(rows).to_contain_text('발행 그룹 2개')
        expect(rows).to_contain_text('원장에 없음')
        expect(rows.locator('button')).to_have_count(0)
        expect(triage.get_by_role('button', name='중복 소속 1개', exact=True)).to_have_attribute('aria-pressed', 'true')
        self.assertEqual(triage.locator('[aria-pressed]:not(button)').count(), 0)
        triage.get_by_role('button', name='예상 외 발행 1개', exact=True).click()
        expect(rows).to_contain_text('10.10.10.129')
        expect(rows).to_contain_text('이력 불완전')
        expect(rows.locator('button')).to_have_count(0)
        triage.get_by_role('button', name='발행 누락 10개').press('Enter')
        expect(rows).to_have_count(8)
        changes.get_by_role('button', name='변화 다음').press('Enter')
        expect(rows.locator('.mono')).to_have_text(['10.10.10.9', '10.10.10.10'])
        panel.get_by_role('group', name='확인할 IP 유형').get_by_role('button', name='예상 외 발행 2개').click()
        expect(panel.locator('[data-issue]')).to_have_count(2)
        expect(rows).to_have_count(2)
        changes.get_by_role('button', name='신규 1개').press('Enter')
        expect(triage).to_be_hidden()
        expect(rows).to_contain_text('10.10.10.130')
        expect(rows.locator('button')).to_have_count(0)
        changes.get_by_role('button', name='지속 13개').press('Enter')
        expect(triage.get_by_role('button', name='전체 13개')).to_have_attribute('aria-pressed', 'true')
        expect(rows.first).to_contain_text('10.10.10.1')
        for width in (1280, 320):
            p.set_viewport_size({'width': width, 'height': 720})
            self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
            self.assertTrue(panel.evaluate('e => e.scrollWidth <= e.clientWidth'))
        for name in ('항목 차이 1개', '할당 1개', '활동 1개'):
            triage.get_by_role('button', name=name, exact=True).press('Enter')
            expect(triage.locator('[aria-pressed=true]')).to_have_count(1)
            expect(rows).to_contain_text('발행 누락 → 항목 차이')
            expect(rows).to_contain_text('할당 · 활동')
        expect(panel.locator('[data-issue]')).to_have_count(2)
        self.assertEqual(reads, [])
        self.assertEqual(len(calls), 2)
        panel.get_by_role('button', name='결과 닫기').press('Enter')
        expect(run).to_be_focused()
        expect(changes).to_have_count(0)
        run.press('Enter')
        expect(again).to_be_visible()
        expect(changes).to_have_count(0)
        self.assertEqual(calls[-1], {'vrf': ['core'], 'cidr': [SUBNET], 'generation': ['8']})
        instant = '2026-12-17T15:59:01.000004Z'
        current.update(generation=9, as_of=instant)
        again.press('Enter')
        changes.get_by_role('button', name='지속 14개').press('Enter')
        expect(p.locator('#dash-grid [data-host]')).to_have_count(5)
        expect(changes).to_contain_text('유형 변경 0개')
        triage.get_by_role('button', name='활동 1개', exact=True).press('Enter')
        link = rows.get_by_role('button', name='10.10.10.112 · 지속 차이 원장 보기 · 2026-12-18 00:59:01.000004 KST')
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': instant, 'vrf': 'core', 'items': [address('core', 112)], 'next_cursor': None}))
        with p.expect_request('**/addresses?*as_of=*') as drill:
            link.press('Enter')
        historical = {'vrf': ['core'], 'cidr': ['10.10.10.112/32'], 'as_of': [instant], 'limit': ['500']}
        self.assertEqual(parse_qs(urlsplit(drill.value.url).query), historical)
        expect(p.locator('#ip')).to_have_text('10.10.10.112')
        expect(changes).to_have_count(0)
        self.assertEqual(reads, [('GET', {'vrf': ['core'], 'cidr': [SUBNET], 'limit': ['500']}), ('GET', historical)])

    def open_ledger_pair(self, *, requester=False):
        from tests.portal_browser import SUBNET

        p, _ = self.open_coverage_dashboard(requester=requester)
        calls = []
        instant = '2026-12-17T15:59:00Z'
        missing = [{'ip': f'10.10.10.{n}', 'reason': 'MISSING', 'ledger_status': 'COMPLETE',
                    'published_memberships': 0, 'changed_fields': []} for n in range(1, 11)]
        report = {'vrf': 'core', 'cidr': SUBNET, 'as_of': instant, 'generation': 7,
                  'matched_count': 5, 'difference_count': 10, 'history_incomplete_count': 0, 'details': missing}
        p.route('**/dashboard/verification?*', lambda r: r.fulfill(json=report))
        before = {'managing_department_code': 'OPS', 'using_department_code': None, 'department_code': 'OPS',
                  'allocation': 'FREE', 'activity': 'UNKNOWN'}
        current = dict(before, using_department_code='DEV', department_code='DEV', allocation='ASSIGNED', activity='SEEN')
        data = {'vrf': 'core', 'published_at': instant, 'as_of': NOW, 'generation': 7,
                'at_publication': before, 'current': current,
                'timeline': {'status': 'COMPLETE', 'changes': [{'at': NOW, 'values': current}]}}

        def respond(route):
            query = parse_qs(urlsplit(route.request.url).query)
            calls.append((route.request.method, query))
            route.fulfill(json={'ip': query['ip'][0], **data})

        p.route('**/dashboard/ledger-pair?*', respond)
        panel = p.locator('#dash-verify')
        panel.get_by_role('button', name='발행 시점 대조').press('Enter')
        again = panel.get_by_role('button', name='최신 집계로 같은 범위 재대조')
        expect(again).to_be_visible()
        expect(panel.locator('.ledger-toggle')).to_have_count(0)
        report['matched_ips'] = [f'10.10.10.{n}' for n in range(11, 16)]
        again.press('Enter')
        panel.get_by_role('button', name='지속 10개').press('Enter')
        expect(panel.locator('.ledger-toggle')).to_have_count(8, timeout=1500)
        self.assertFalse(calls)
        return p, panel, data, calls

    def test_dashboard_ledger_timestamp_opens_exact_evidence_from_second_page(self):
        from tests.portal_browser import address

        p, panel, data, calls = self.open_ledger_pair(requester=True)
        p.set_viewport_size({'width': 320, 'height': 720})
        ip = '10.10.10.2'
        reads = []
        p.on('request', lambda r: reads.append((r.method, parse_qs(urlsplit(r.url).query)))
             if '/addresses?' in r.url or '/history?' in r.url else None)
        events = [{'at': f'2026-12-17T15:59:00.{i:06d}Z', 'values': {
            **data['current'], 'managing_department_code': f'OPS-{i}'}} for i in range(1, 11)]
        data['timeline']['changes'] = events
        data['current'] = events[-1]['values']
        target = events[8]['at']
        when = '2026-12-18 00:59:00.000009 KST'
        panel.get_by_role('button', name=ip + ' · 두 시점 원장 비교').press('Enter')
        pair = panel.locator('.ledger-pair')
        summary = pair.locator('summary')
        summary.press('Enter')
        first = pair.get_by_role('button', name=ip + ' · 변경 시점 상세 · 2026-12-18 00:59:00.000001 KST')
        expect(first).to_be_visible(timeout=1200)
        detached = first.element_handle()
        summary.press('Enter')
        detached.evaluate('button => button.click()')
        summary.press('Enter')
        pair.get_by_role('button', name='변경 이력 다음').press('Enter')
        detached.evaluate('button => button.click()')
        expect(pair.locator('li').first.locator('bdi')).to_have_text(['OPS-8', 'OPS-9'])
        link = pair.get_by_role('button', name=ip + ' · 변경 시점 상세 · ' + when)
        expect(link).to_be_visible()
        expect(link.locator('time')).to_have_attribute('datetime', target)
        p.keyboard.press('Shift+Tab')
        expect(pair.locator('.edge-toggle').last).to_be_focused()
        p.keyboard.press('Shift+Tab')
        expect(pair.locator('.ledger-point').last).to_be_focused()
        p.keyboard.press('Shift+Tab')
        expect(pair.locator('.edge-toggle').first).to_be_focused()
        p.keyboard.press('Shift+Tab')
        expect(link).to_be_focused()
        self.assertTrue(link.evaluate('''el => {
            const box = el.getBoundingClientRect(), css = getComputedStyle(el);
            const gap = parseFloat(css.outlineWidth) + parseFloat(css.outlineOffset);
            return el.matches(':focus-visible') && css.outlineStyle !== 'none' && gap > 0 &&
                box.left >= gap && box.right + gap <= innerWidth && box.top >= gap && box.bottom + gap <= innerHeight;
        }'''))
        p.keyboard.press('Tab')
        expect(pair.locator('.edge-toggle').first).to_be_focused()
        p.keyboard.press('Tab')
        expect(pair.locator('.ledger-point').last).to_be_focused()
        p.keyboard.press('Shift+Tab')
        p.keyboard.press('Shift+Tab')
        expect(link).to_be_focused()
        self.assertTrue(link.evaluate('el => el.scrollWidth <= el.clientWidth && el.clientHeight >= 32'))
        self.assertTrue(panel.evaluate('el => el.scrollWidth <= el.clientWidth'))
        self.assertEqual(reads, [])
        self.assertEqual(len(calls), 1)
        # A later correction is visible only on the new read, not in the timeline.
        row = dict(address('core', 2), valid_from=target, valid_to=events[9]['at'],
                   last_seen=target, source='late-arp', covered=False, coverage_reason='OUTAGE')
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': target, 'vrf': 'core', 'items': [row], 'next_cursor': None}))
        with p.expect_response('**/addresses?*as_of=*'):
            p.keyboard.press('Enter')
        details = p.locator('#details')
        expect(details).to_be_focused()
        expect(p.locator('#as-of')).to_have_text('과거 조회 · ' + when + ' 기준')
        expect(p.locator('#scope')).to_have_text(ip + '/32')
        expect(p.locator('#ip')).to_have_text(ip)
        expect(p.locator('#map button:enabled')).to_have_count(1)
        expect(p.locator('#request')).to_be_hidden()
        expect(p.locator('#dashboard')).to_be_empty()
        expect(details).to_contain_text('변경 시점 · ' + when)
        expect(details).to_contain_text('보안팀 · SEC')
        expect(details).not_to_contain_text('OPS-9')
        expect(details).to_contain_text('late-arp')
        expect(details).to_contain_text('불완전 · OUTAGE')
        expect(details.locator('#coverage-handoff textarea')).to_have_value(f'--vrf core --ip {ip} --as-of {target}')
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        self.assertEqual(reads, [('GET', {'vrf': ['core'], 'ip': [ip], 'as_of': [target]})])
        self.assertEqual(parse_qs(urlsplit(p.url).query), {'vrf': ['core'], 'ip': [ip], 'cidr': [ip + '/32'],
                                                          'as_of': [target], 'mode': ['allocation']})
        p.go_back()
        expect(panel.locator('.verify-head')).to_be_visible()
        expect(panel.locator('.ledger-pair,.verify-report')).to_have_count(0)
        expect(p.locator('#evidence')).to_be_empty()
        self.assertEqual(len(calls), 1)

    def open_timestamp(self):
        p, panel, _, _ = self.open_ledger_pair()
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        panel.locator('.ledger-pair summary').press('Enter')
        return p, panel.locator('.ledger-point')

    def edge_history(self):
        from tests.portal_browser import address

        previous, following = '2026-12-17T15:59:59.999999Z', '2026-12-17T16:00:00.000001Z'
        before = dict(address('core', 6), ip='10.10.10.2', covered=False, coverage_reason='NO_SCOPE',
                      activity='UNKNOWN', reason='COVERAGE_GAP')
        after = dict(address('core', 2), valid_from=NOW, last_seen=NOW, source='late-arp', covered=False,
                     coverage_reason='OUTAGE')
        return {'as_of': following, 'ip': after['ip'], 'vrf': 'core', 'items': [
            {'from': previous, 'to': NOW, 'item': before, 'code': None},
            {'from': NOW, 'to': following, 'item': after, 'code': None}]}

    def test_dashboard_evidence_edges_use_one_fresh_read_and_never_replace_the_timeline(self):
        p, link = self.open_timestamp()
        p.set_viewport_size({'width': 320, 'height': 720})
        history = self.edge_history()
        before, after = history['items']
        reads = []
        p.on('request', lambda r: reads.append((r.method, parse_qs(urlsplit(r.url).query)))
             if '/history?' in r.url or '/addresses?' in r.url else None)
        p.route('**/history?*', lambda r: r.fulfill(json=history))
        when = '2026-12-18 01:00:00.000000 KST'
        toggle = p.get_by_role('button', name='10.10.10.2 · 전후 관측 근거 비교 · ' + when)
        link.press('Tab')
        expect(toggle).to_be_focused(timeout=1000)
        original = p.url
        self.assertFalse(reads)
        p.keyboard.press('Enter')
        result = p.get_by_role('region', name='10.10.10.2 변경 전후 관측 근거')
        expect(result.locator('td')).to_have_text([
            '미할당', '할당', '판정 불가', '관측', '기록 없음', when, '기록 없음', 'late-arp',
            '불완전 · NO_SCOPE', '불완전 · OUTAGE', '해당 없음', '있음'])
        expect(result.locator('thead th')).to_have_text(['직전2026-12-18 00:59:59.999999 KST', '적용 시각' + when])
        self.assertTrue(result.evaluate('''el => [...el.querySelectorAll('thead th,tbody:nth-of-type(3) td:last-child')]
            .every(cell => {
                const text = cell.querySelector('span') || cell, range = document.createRange();
                const walker = document.createTreeWalker(text, NodeFilter.SHOW_TEXT);
                while (walker.nextNode()) {
                    const value = walker.currentNode, start = value.data.indexOf('.');
                    if (start < 0) continue;
                    range.setStart(value, start);
                    range.setEnd(value, start + 7);
                    return range.getClientRects().length === 1;
                }
                return false;
            })'''))
        expect(result.locator('[data-changed=true]')).to_have_count(6)
        expect(result.get_by_role('status')).to_contain_text('활동 변경 · 판정 불가 → 관측', timeout=1200)
        self.assertTrue(result.locator('.edge-activity').evaluate('''el => {
            const range = document.createRange();
            range.selectNodeContents(el);
            return el.textContent === '판정 불가 → 관측' && range.getClientRects().length === 1;
        }'''))
        explanation = result.locator('.edge-reasons')
        expect(explanation.locator('strong')).to_have_text(['신규 관측', '수집 사유 변경', '할당 변경'])
        expect(explanation).to_contain_text('필수 범위 미등록 → 수집 장애')
        expect(explanation).to_contain_text('미할당 → 할당')
        expect(explanation).to_contain_text('장애 구간이 모두 복구됐는지 확인하세요.')
        expect(explanation).not_to_contain_text('late-arp')
        self.assertTrue(explanation.evaluate('e => e.scrollWidth <= e.clientWidth && e.clientWidth > 0'))
        expect(result).to_contain_text('수집 불완전')
        expect(result).not_to_contain_text('미관측')
        expect(result).not_to_contain_text('SEC')
        expect(toggle).to_be_focused()
        expect(toggle).to_have_attribute('aria-expanded', 'true')
        self.assertEqual(p.url, original)
        self.assertEqual(reads, [('GET', {'vrf': ['core'], 'ip': [history['ip']],
                                         'from': [before['from']], 'to': [after['to']]})])
        self.assertTrue(result.evaluate('''el => document.documentElement.scrollWidth <= innerWidth &&
            [el,...el.querySelectorAll('table,th,td')].every(n => n.scrollWidth <= n.clientWidth)'''))
        p.keyboard.press('Enter')
        expect(result).to_have_count(0)
        expect(toggle).to_have_attribute('aria-expanded', 'false')
        # A correction since loading the pair can coalesce both ticks into one interval.
        history['items'] = [{**before, 'to': after['to']}]
        toggle.click()
        expect(result).to_contain_text('비교 항목 변화 없음')
        expect(result.get_by_role('status')).to_contain_text('활동 유지 · 판정 불가')
        expect(explanation).to_contain_text('수집 불완전 유지')
        expect(explanation).not_to_contain_text('신규 관측')
        expect(explanation).not_to_contain_text('수집 장애')
        expect(result.locator('td')).to_have_count(12)
        expect(result.locator('[data-changed=true]')).to_have_count(0)
        expect(p.locator('.ledger-field bdi').last).to_have_text('관측')
        self.assertEqual(len(reads), 2)
        p.locator('.ledger-pair summary').click()
        expect(p.locator('.edge-comparison')).to_have_count(0)
        p.locator('.ledger-pair summary').click()
        expect(toggle).to_have_attribute('aria-expanded', 'false')
        self.assertEqual(len(reads), 2)

    def test_dashboard_evidence_edges_separate_expiration_from_new_observations(self):
        p, _ = self.open_timestamp()
        p.set_viewport_size({'width': 320, 'height': 720})
        data = self.edge_history()
        first, last = data['items']
        source = '<img src=x>' + '가' * 117
        seen = dict(first['item'], last_seen='2026-11-17T15:59:59.999999Z', source=source,
                    covered=True, coverage_reason=None, reason='UNALLOCATED_SEEN', activity='SEEN')
        first['item'] = seen
        last['item'] = dict(seen, activity='QUIET', reason=None)
        p.route('**/history?*', lambda r: r.fulfill(json=data))
        p.locator('.edge-toggle').press('Enter')
        result = p.locator('.edge-comparison')
        expect(result).to_contain_text('비교 항목 1개 변경')
        expect(result.get_by_role('status')).to_contain_text('활동 변경 · 관측 → 미관측', timeout=1200)
        expect(result.locator('.edge-reasons strong')).to_have_text(['관측 유효기간 만료'])
        expect(result.locator('.edge-reasons')).to_contain_text('720시간')
        expect(result.locator('.edge-reasons')).not_to_contain_text('신규 관측')
        expect(result.locator('[data-changed=true] td')).to_have_text(['관측', '미관측'])
        expect(result.locator('td').filter(has_text=source)).to_have_count(2)
        expect(result.locator('img')).to_have_count(0)
        self.assertTrue(result.evaluate('''el => [...el.querySelectorAll('td')]
            .every(n => n.scrollWidth <= n.clientWidth) && document.documentElement.scrollWidth <= innerWidth'''))
        p.locator('.verify-triage button').first.click()
        expect(result).to_have_count(0)

    def test_dashboard_evidence_edges_distinguish_coverage_loss_recovery_and_simultaneous_expiry(self):
        p, _ = self.open_timestamp()
        data = self.edge_history()
        a, b = data['items']
        quiet = dict(a['item'], covered=True, coverage_reason=None, activity='QUIET', reason=None)
        seen = dict(quiet, activity='SEEN', last_seen='2026-11-17T15:59:59.999999Z', source='arp')
        p.route('**/history?*', lambda r: r.fulfill(json=data))
        toggle, panel = p.locator('.edge-toggle'), p.locator('.edge-comparison')
        reason = panel.locator('.edge-reasons')
        for code, title in [('NO_SCOPE', '필수 범위 미등록'), ('COVERAGE_GAP', '수집 공백'), ('STALE', '수집 기한 초과'),
                            ('DELAYED', '수집 지연'), ('SAMPLED', '표본 수집'), ('INVALID', '수집 오류'), ('OUTAGE', '수집 장애')]:
            gap = dict(quiet, covered=False, coverage_reason=code, activity='UNKNOWN', reason='COVERAGE_GAP')
            a['item'], b['item'] = quiet, gap
            toggle.press('Enter')
            expect(panel.get_by_role('status')).to_contain_text('활동 변경 · 미관측 → 판정 불가', timeout=1200)
            expect(reason.locator('strong')).to_have_text(['수집 불완전'])
            expect(reason).to_contain_text(title)
            if code != 'OUTAGE':
                expect(reason).not_to_contain_text('수집 장애')
            toggle.press('Enter')
        a['item'], b['item'] = gap, quiet
        toggle.press('Enter')
        expect(panel.get_by_role('status')).to_contain_text('활동 변경 · 판정 불가 → 미관측')
        expect(panel.get_by_role('status')).to_contain_text('직전 수집 불완전', timeout=1000)
        expect(reason.locator('strong')).to_have_text(['수집 범위 회복'])
        expect(reason).not_to_contain_text('신규 관측')
        toggle.press('Enter')
        a['item'], b['item'] = seen, dict(gap, last_seen=seen['last_seen'], source='arp')
        toggle.press('Enter')
        expect(panel.get_by_role('status')).to_contain_text('활동 변경 · 관측 → 판정 불가')
        expect(panel.get_by_role('status')).to_contain_text('적용 시각 수집 불완전')
        expect(reason.locator('strong')).to_have_text(['관측 유효기간 만료', '수집 불완전'])
        expect(reason).to_contain_text('수집 장애')

    def test_dashboard_evidence_edges_never_attribute_an_old_observation_to_a_new_assignment(self):
        p, _ = self.open_timestamp()
        data = self.edge_history()
        a, b = data['items']
        prior = dict(b['item'], covered=True, coverage_reason=None, last_seen=a['from'], valid_from=a['from'], valid_to=NOW)
        a['item'] = prior
        b['item'] = dict(prior, valid_from=NOW, valid_to=None, seen_during_assignment=False, reason='PREVIOUS_ALLOCATION')
        p.route('**/history?*', lambda r: r.fulfill(json=data))
        toggle, panel = p.locator('.edge-toggle'), p.locator('.edge-comparison')
        toggle.press('Enter')
        expect(panel.get_by_role('status')).to_contain_text('활동 유지 · 관측', timeout=1200)
        reason = panel.locator('.edge-reasons')
        expect(reason.locator('strong')).to_have_text(['할당 구간 교체'])
        expect(reason).to_contain_text('이번 할당 전')
        expect(reason).not_to_contain_text('신규 관측')
        expect(panel.locator('[data-changed=true] td')).to_have_text(['있음', '없음'])
        toggle.press('Enter')
        b['item'].update(last_seen=NOW, seen_during_assignment=True, reason=None)
        toggle.press('Enter')
        expect(panel.get_by_role('status')).to_contain_text('활동 유지 · 관측')
        expect(reason.locator('strong')).to_have_text(['신규 관측', '할당 구간 교체'])
        expect(reason).not_to_contain_text('이번 할당 전')
        toggle.press('Enter')
        # A department-only correction is not evidence of any activity event.
        a['item'] = dict(prior, valid_to=None)
        data['items'] = [dict(a, to=b['to'])]
        toggle.press('Enter')
        expect(panel).to_contain_text('비교 항목 변화 없음')
        expect(reason).to_contain_text('관측·수집·할당 변화 없음')

    def test_dashboard_evidence_edges_reject_gaps_mixed_snapshots_and_denials_without_partial_results(self):
        p, _ = self.open_timestamp()
        toggle = p.locator('.edge-toggle')
        expect(toggle).to_be_visible(timeout=1000)
        result = p.locator('.edge-comparison')
        data = self.edge_history()
        a, b = data['items']
        row = b['item']
        invalid = '근거를 비교하지 못했습니다'
        cases = [
            ({'ip': '10.10.10.1'}, 200, invalid), ({'vrf': 'lab'}, 200, invalid),
            ({'as_of': NOW}, 200, invalid), ({'items': [b]}, 200, invalid),
            ({'items': [a, a, b]}, 200, invalid), ({'items': [a, dict(b, to=NOW)]}, 200, invalid),
            ({'items': [dict(a, to=b['to']), b]}, 200, invalid),
            ({'items': [dict(a, item=None, code='HISTORY_INCOMPLETE'), b]}, 200, '이력 불완전'),
            ({'items': [a, dict(b, item=None, code='HISTORY_INCOMPLETE')]}, 200, '이력 불완전'),
            ({'code': 'FORBIDDEN'}, 403, '조회 권한과 범위'),
            ({'code': 'NOT_FOUND'}, 404, '조회 권한과 범위'),
        ]
        for bad in [{'vrf': 'lab'}, {'ip': '10.10.10.3'}, {'valid_to': NOW}, {'source': None},
                    {'source': 'x' * 129}, {'last_seen': b['to']}, {'activity': 'UNKNOWN'},
                    {'allocation': ['ASSIGNED']}, {'covered': True}, {'seen_during_assignment': False},
                    {'coverage_reason': 'FAKE'}, {'valid_from': a['from']}]:
            cases.append(({'items': [a, dict(b, item=dict(row, **bad))]}, 200, invalid))
        for delta, status, message in cases:
            with self.subTest(delta=delta):
                body = {**data, **delta} if status == 200 else delta
                p.route('**/history?*', lambda r, *, body=body, status=status:
                        r.fulfill(status=status, json=body), times=1)
                toggle.click()
                expect(result).to_contain_text(message, timeout=1000)
                expect(result.locator('table,.edge-reasons')).to_have_count(0)
                expect(result).not_to_contain_text('활동 변경')
                expect(result).not_to_contain_text('late-arp')
                expect(result).not_to_contain_text('NO_SCOPE')
                expect(result).not_to_contain_text('FAKE')
                toggle.click()
                expect(result).to_have_count(0)

    def test_dashboard_evidence_edges_discard_delayed_replies_on_reopen_page_and_exit(self):
        p, panel, data, _ = self.open_ledger_pair()
        data['timeline']['changes'] = [{'at': f'2026-12-17T15:59:59.{n:06d}Z',
                                        'values': data['current'] if n % 2 else data['at_publication']}
                                       for n in range(1, 10)]
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        toggle = pair.locator('.edge-toggle').first
        expect(toggle).to_be_visible(timeout=1000)
        result = pair.locator('.edge-comparison')
        reads = []

        def respond(route):
            query = parse_qs(urlsplit(route.request.url).query)
            row = self.edge_history()['items'][1]['item']
            reads.append(query)
            row.update(valid_from='2026-12-01T00:00:00Z', last_seen=query['from'][0], source=f'source-{len(reads)}')
            period = {'from': query['from'][0], 'to': query['to'][0], 'item': row, 'code': None}
            route.fulfill(json={'vrf': 'core', 'ip': row['ip'], 'as_of': NOW, 'items': [period]})

        p.route('**/history?*', respond)
        for action in ('reopen', 'page', 'exit'):
            p.evaluate('''() => {
                window.finishEdge = null;
                const original = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await original.call(this);
                    if (!this.url.includes('/history?')) return data;
                    Response.prototype.json = original;
                    return new Promise(resolve => { window.finishEdge = () => resolve(data); });
                };
            }''')
            toggle.press('Enter')
            p.wait_for_function('Boolean(window.finishEdge)')
            retired = toggle.element_handle()
            if action == 'exit':
                panel.locator('.ledger-toggle').nth(1).press('Enter')
                p.evaluate('finishEdge()')
                retired.evaluate('el => el.click()')
                expect(pair).to_have_count(0)
                break
            if action == 'reopen':
                toggle.press('Enter')
            else:
                pair.get_by_role('button', name='변경 이력 다음').press('Enter')
                retired.evaluate('el => el.click()')
            expect(result).to_have_count(0)
            toggle.press('Enter')
            expected = 'source-2' if action == 'reopen' else 'source-4'
            expect(result).to_contain_text(expected)
            p.evaluate('finishEdge()')
            expect(result).to_contain_text(expected)
            expect(result.get_by_role('status')).to_contain_text('활동 유지 · 관측')
            expect(result.locator('.edge-reasons')).not_to_contain_text('신규 관측')
            expect(toggle).to_be_focused()
            toggle.press('Enter')
        self.assertEqual(len(reads), 5)
        self.assertEqual(reads[-1]['from'], ['2026-12-17T15:59:59.000008Z'])

    def test_dashboard_ledger_timestamp_rejects_unrelated_or_unavailable_evidence(self):
        from tests.portal_browser import address

        row = address('core', 2)
        later = '2026-12-17T16:00:00.000001Z'
        invalid = '응답을 확인하지 못했습니다'
        for case, status, fields, message in [
            ('expired', 200, {'items': [dict(row, valid_to=NOW)]}, invalid),
            ('future', 200, {'items': [dict(row, valid_from=later)]}, invalid),
            ('source', 200, {'items': [dict(row, source=None)]}, invalid),
            ('observation', 200, {'items': [dict(row, last_seen=later)]}, invalid),
            ('instant', 200, {'as_of': later}, invalid),
            ('vrf', 200, {'vrf': 'lab'}, invalid),
            ('item vrf', 200, {'items': [dict(row, vrf='lab')]}, invalid),
            ('neighbor', 200, {'items': [address('core', 3)]}, invalid),
            ('empty', 200, {'items': []}, invalid),
            ('multiple', 200, {'items': [row, row]}, invalid),
            ('cursor', 200, {'next_cursor': 'more'}, invalid),
            ('gap', 409, {'code': 'HISTORY_INCOMPLETE'}, '이력 불완전'),
            ('denied', 403, {'code': 'FORBIDDEN'}, '권한이 없습니다'),
        ]:
            with self.subTest(case=case):
                p, link = self.open_timestamp()
                body = {'vrf': 'core', 'as_of': NOW, 'items': [row], 'next_cursor': None, **fields} if status == 200 else fields
                p.route('**/api/v2/addresses?*as_of=*', lambda r, *, body=body, status=status:
                        r.fulfill(status=status, json=body), times=1)
                with p.expect_response('**/addresses?*as_of=*') as reply:
                    link.click()
                self.assertEqual(reply.value.status, status)
                expect(p.locator('#message')).to_contain_text(message, timeout=1200)
                expect(p.locator('#workspace')).to_be_hidden()
                expect(p.locator('#evidence')).to_be_empty()
                expect(p.locator('.ledger-pair,#map button')).to_have_count(0)
                p.close()

    def test_dashboard_ledger_timestamp_late_body_respects_navigation_and_focus(self):
        from tests.portal_browser import address

        for back in (False, True):
            with self.subTest(back=back):
                p, link = self.open_timestamp()
                p.route('**/api/v2/addresses?*as_of=*', lambda r: r.fulfill(json={
                    'vrf': 'core', 'as_of': NOW, 'items': [address('core', 2)], 'next_cursor': None}), times=1)
                p.evaluate('''() => {
                    const original = Response.prototype.json;
                    Response.prototype.json = async function() {
                        const data = await original.call(this);
                        if (!this.url.includes('/addresses?') || !this.url.includes('as_of=')) return data;
                        Response.prototype.json = original;
                        return new Promise(resolve => { window.finishPoint = () => resolve(data); });
                    };
                }''')
                link.press('Enter')
                p.wait_for_function('Boolean(window.finishPoint)')
                expect(p.locator('#message')).to_be_focused()
                if back:
                    p.go_back()
                    destination = p.get_by_role('button', name='발행 시점 대조')
                else:
                    destination = p.locator('#query')
                destination.focus()
                p.evaluate('finishPoint()')
                if back:
                    expect(p.locator('#evidence')).to_be_empty()
                    expect(p.locator('#workspace')).to_be_hidden()
                else:
                    expect(p.locator('#evidence')).to_contain_text('IPFIX')
                expect(destination).to_be_focused()
                p.close()

    def test_dashboard_timeline_filters_keep_the_whole_event_and_real_previous_value(self):
        from tests.portal_browser import address

        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 720})
        initial_url = p.url
        states = []
        current = data['at_publication']
        for i in range(1, 10):
            seen = dict(current, activity='SEEN')
            moved = dict(seen, managing_department_code=f'OPS-{i}')
            current = dict(moved, activity='QUIET', allocation='ASSIGNED' if i % 2 else 'FREE',
                           using_department_code='OPS' if i % 2 else None)
            states.extend([seen, moved, current])
        data['current'] = current
        events = [{'at': f'2026-12-17T15:59:00.{i:06d}Z', 'values': state} for i, state in enumerate(states, 1)]
        data['timeline']['changes'] = events
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/history?' in r.url or '/addresses?' in r.url else None)
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        filters = pair.get_by_role('group', name='변경 유형')
        expect(filters).to_be_visible(timeout=1200)
        expect(filters.locator('button')).to_have_text([
            '전체 27건', '동시 변경 9건', '관리 부서 9건', '사용 부서 9건', '담당 부서 0건', '할당 9건', '활동 18건'])
        expect(filters.get_by_role('button', name='담당 부서 0건')).to_be_disabled()
        expect(filters.locator('[aria-pressed=true]')).to_have_text('전체 27건')
        entries = pair.get_by_role('list', name='시각별 원장 변경')
        stamps = entries.locator('time')
        first_page = [e['at'] for e in events[:8]]
        times = 'nodes => nodes.map(el => el.dateTime)'
        self.assertEqual(stamps.evaluate_all(times), first_page)
        next_page = pair.get_by_role('button', name='변경 이력 다음')
        next_page.press('Enter')
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('2 / 4')
        multiple = filters.get_by_role('button', name='동시 변경 9건')
        multiple.press('Space')
        expect(multiple).to_be_focused()
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('1 / 2')
        self.assertEqual(stamps.evaluate_all(times), [e['at'] for e in events[2::3][:8]])
        expect(entries.locator('li').first.locator('strong')).to_have_text(['사용 부서', '할당', '활동'])
        filters.get_by_role('button', name='관리 부서 9건').press('Enter')
        self.assertEqual(stamps.evaluate_all(times), [e['at'] for e in events[1::3][:8]])
        expect(entries.locator('li').first.locator('bdi')).to_have_text(['OPS', 'OPS-1'])
        active = filters.get_by_role('button', name='활동 18건')
        active.press('Enter')
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('1 / 3')
        picker = filters.get_by_role('combobox', name='변경 후 활동')
        p.keyboard.press('Tab')
        expect(picker).to_be_focused()
        expect(picker.locator('option')).to_have_text(['전체 18건', '관측 9건', '미관측 9건', '판정 불가 0건'])
        expect(picker.locator('option').last).to_be_disabled()
        picker.select_option('QUIET')
        expect(filters.locator('[role=status]')).to_have_text('활동 → 미관측 · 9건 / 전체 27건')
        expect(filters.locator('[aria-pressed=true]')).to_have_text('활동 18건')
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('1 / 2')
        self.assertTrue(pair.evaluate('''el => document.documentElement.scrollWidth <= innerWidth &&
            [el,...el.querySelectorAll('.timeline-filters,button,select')].every(n => n.scrollWidth <= n.clientWidth)'''))
        next_page.press('Enter')
        expect(stamps).to_have_count(1)
        expect(stamps).to_have_attribute('datetime', events[-1]['at'])
        # The previous filtered entry was QUIET. The immediately preceding tick was SEEN.
        expect(entries.locator('bdi')).to_have_text(['미지정', 'OPS', '미할당', '할당', '관측', '미관측'])
        picker.select_option('SEEN')
        self.assertEqual(stamps.evaluate_all(times), [e['at'] for e in events[::3][:8]])
        filters.get_by_role('button', name='전체 27건').click()
        expect(picker).to_be_hidden()
        self.assertEqual(stamps.evaluate_all(times), first_page)
        active.press('Enter')
        expect(picker).to_have_value('all')
        self.assertEqual(p.url, initial_url)
        self.assertEqual(len(calls), 1)
        self.assertFalse(reads)
        picker.select_option('QUIET')
        next_page.press('Enter')
        target = events[-1]['at']
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': target, 'vrf': 'core', 'items': [address('core', 2)], 'next_cursor': None}))
        entries.locator('.ledger-point').press('Enter')
        expect(p.locator('#details')).to_be_focused()
        self.assertEqual([parse_qs(urlsplit(url).query) for url in reads], [
            {'vrf': ['core'], 'ip': ['10.10.10.2'], 'as_of': [target]}])

    def test_dashboard_timeline_filters_cancel_evidence_and_retire_with_the_pair(self):
        p, panel, _, calls = self.open_ledger_pair()
        toggle = panel.locator('.ledger-toggle').nth(1)
        toggle.press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        filters = pair.get_by_role('group', name='변경 유형')
        expect(filters).to_be_visible(timeout=1200)
        history = self.edge_history()
        p.route('**/history?*', lambda r: r.fulfill(json=history))
        p.evaluate('''() => {
            const original = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await original.call(this);
                if (!this.url.includes('/history?')) return data;
                Response.prototype.json = original;
                return new Promise(resolve => { window.finishFiltered = () => resolve(data); });
            };
        }''')
        edge = pair.locator('.edge-toggle')
        edge.press('Enter')
        p.wait_for_function('Boolean(window.finishFiltered)')
        result = pair.locator('.edge-comparison')
        activity = filters.get_by_role('button', name='활동 1건')
        activity.press('Enter')
        expect(result).to_have_count(0)
        picker = filters.get_by_role('combobox', name='변경 후 활동')
        history['items'][1]['item']['source'] = 'new-read'
        edge.press('Enter')
        expect(result).to_contain_text('new-read')
        p.evaluate('finishFiltered()')
        expect(result).not_to_contain_text('late-arp')
        expect(result).to_contain_text('new-read')
        expect(edge).to_be_focused()
        picker.select_option('SEEN')
        expect(result).to_have_count(0)
        expect(edge).to_have_attribute('aria-expanded', 'false')
        self.assertEqual(len(calls), 1)
        old = activity.element_handle()
        panel.locator('.ledger-toggle').first.press('Enter')
        pair.locator('summary').press('Enter')
        old.evaluate('el => el.click()')
        expect(filters.locator('[aria-pressed=true]')).to_have_text('전체 1건')
        expect(picker).to_be_hidden()
        activity.press('Enter')
        panel.get_by_role('button', name='최신 집계로 같은 범위 재대조').press('Enter')
        panel.get_by_role('button', name='지속 10개').press('Enter')
        expect(pair).to_have_count(0)
        toggle.press('Enter')
        pair.locator('summary').press('Enter')
        expect(filters.locator('[aria-pressed=true]')).to_have_text('전체 1건')
        self.assertEqual(len(calls), 3)

    def test_dashboard_timeline_window_intersection_jump_and_exact_read(self):
        from tests.portal_browser import address

        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 720})
        url = p.url
        # All instants fall inside one millisecond. Only the even ticks end in UNKNOWN.
        events = [{'at': f'2026-12-17T15:59:00.{i:06d}Z', 'values': {
            **data['at_publication'], 'managing_department_code': f'OPS-{i}',
            'activity': 'SEEN' if i % 2 else 'UNKNOWN'}} for i in range(1, 26)]
        data['timeline']['changes'] = events
        data['current'] = events[-1]['values']
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/history?' in r.url or '/addresses?' in r.url else None)
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        toggle = pair.get_by_role('button', name='기간 · 시각 이동')
        expect(toggle).to_be_visible(timeout=1200)
        expect(toggle).to_have_attribute('aria-expanded', 'false')
        expect(pair.locator('.timeline-tools option')).to_have_count(0)
        toggle.press('Enter')
        start, end = pair.get_by_label('시작 (KST)'), pair.get_by_label('종료 (KST)')
        jump = pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')
        go = pair.get_by_role('button', name='변경으로 이동')
        entries = pair.get_by_role('list', name='시각별 원장 변경')
        count = pair.locator('.timeline-count')
        expect(jump.locator('option')).to_have_count(25)
        start.fill('2026-12-18 00:59:00.000004 KST')
        end.fill('2026-12-18 00:59:00.000022')
        expect(go).to_be_disabled()
        expect(pair.locator('.timeline-tools')).to_contain_text('기간을 적용한 뒤 이동하세요')
        end.press('Enter')
        expect(count).to_contain_text('기간 내 19건 / 전체 25건')
        expect(entries.locator('time').first).to_have_attribute('datetime', events[3]['at'])
        pair.get_by_role('button', name='활동 25건').click()
        pair.get_by_role('combobox', name='변경 후 활동').select_option('UNKNOWN')
        expect(count).to_contain_text('활동 → 판정 불가 · 기간 내 10건 / 전체 25건')
        expect(jump.locator('option')).to_have_text([f'2026-12-18 00:59:00.{i:06d}' for i in range(4, 23, 2)])
        self.assertEqual(jump.locator('option').evaluate_all('els=>els.map(n=>n.value)'),
                         [e['at'] for e in events[3:22:2]])
        self.assertTrue(pair.evaluate('''el => document.documentElement.scrollWidth <= innerWidth &&
            [el,...el.querySelectorAll('.timeline-tools,button,input,select')].every(n=>n.scrollWidth<=n.clientWidth)'''))
        jump.press('End')
        expect(jump).to_be_focused()
        # A native select can hide the final digit under its arrow even when
        # scrollWidth == clientWidth. Reserve the arrow separately at 320px.
        self.assertTrue(jump.evaluate('''el => {
            const css = getComputedStyle(el), ctx = document.createElement('canvas').getContext('2d');
            ctx.font = [css.fontWeight, css.fontSize, css.fontFamily].join(' ');
            ctx.letterSpacing = css.letterSpacing;
            const width = ctx.measureText(el.selectedOptions[0].textContent).width;
            return width + parseFloat(css.paddingLeft) + parseFloat(css.paddingRight) + 24 <= el.clientWidth;
        }'''))
        expect(entries.locator('time')).to_have_count(8)
        p.keyboard.press('Tab')
        expect(go).to_be_focused()
        p.keyboard.press('Enter')
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('2 / 2')
        target = events[21]['at']
        expect(entries.locator('time')).to_have_count(2)
        link = entries.locator('.ledger-point').last
        expect(link).to_be_focused()
        expect(link.locator('time')).to_have_attribute('datetime', target)
        expect(entries.locator('li').last.locator('bdi')).to_have_text(['OPS-21', 'OPS-22', '관측', '판정 불가'])
        self.assertTrue(link.evaluate('''e => {const b=e.getBoundingClientRect(); return e.matches(':focus-visible') &&
            b.top >= 5 && b.bottom <= innerHeight - 5 && b.left >= 5 && b.right <= innerWidth - 5}'''))
        self.assertEqual((len(calls), reads, p.url), (1, [], url))
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': target, 'vrf': 'core', 'items': [address('core', 2)], 'next_cursor': None}))
        p.keyboard.press('Enter')
        expect(p.locator('#details')).to_be_focused()
        self.assertEqual([parse_qs(urlsplit(u).query) for u in reads], [
            {'vrf': ['core'], 'ip': ['10.10.10.2'], 'as_of': [target]}])

    def test_dashboard_timeline_window_keeps_applied_range_separate_from_drafts(self):
        _, panel, _, calls = self.open_ledger_pair()
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        summary = pair.locator('summary')
        summary.press('Enter')
        toggle = pair.get_by_role('button', name='기간 · 시각 이동')
        expect(toggle).to_be_visible(timeout=1200)
        toggle.click()
        start, end = pair.get_by_label('시작 (KST)'), pair.get_by_label('종료 (KST)')
        apply = pair.get_by_role('button', name='기간 적용')
        jump = pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')
        go = pair.get_by_role('button', name='변경으로 이동')
        entries = pair.locator('#dash-ledger-events')
        error = pair.get_by_role('alert')
        end.fill('2026-12-17')
        apply.click()
        expect(entries).to_be_hidden()
        expect(pair).to_contain_text('조건에 맞는 변경이 없습니다')
        expect(jump.locator('option')).to_have_count(0)
        expect(go).to_be_disabled()
        end.fill('2026-12-18')
        apply.click()
        expect(entries).to_be_visible()
        expect(jump).to_have_value(NOW)
        start.fill('2026-12-19')
        apply.press('Enter')
        expect(error).to_contain_text('종료')
        expect(end).to_be_focused()
        expect(end).to_have_attribute('aria-invalid', 'true')
        expect(entries.locator('time')).to_have_attribute('datetime', NOW)
        expect(go).to_be_disabled()
        start.fill('2026-02-29')
        apply.click()
        expect(error).to_contain_text('시작')
        expect(start).to_be_focused()
        toggle.click()
        expect(pair.locator('.timeline-tools option')).to_have_count(0)
        expect(pair.locator('.timeline-count')).to_contain_text('2026-12-18')
        toggle.press('Enter')
        expect(start).to_have_value('')
        expect(end).to_have_value('2026-12-18')
        expect(go).to_be_enabled()
        start.fill('2026-12-18')
        start.press('Enter')
        expect(pair.locator('.timeline-count')).to_contain_text('2026-12-18')
        pair.get_by_role('button', name='할당 1건').click()
        pair.get_by_role('button', name='기간 해제').click()
        expect(end).to_have_value('')
        expect(pair.locator('.timeline-count')).to_have_text('할당 · 1건 / 전체 1건')
        summary.press('Enter')
        expect(pair.locator('.timeline-tools option')).to_have_count(0)
        summary.press('Enter')
        expect(toggle).to_have_attribute('aria-expanded', 'false')
        self.assertEqual(len(calls), 1)

    def open_timeline_trend(self):
        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 720})
        ticks = [*range(1, 13), 14, *range(21, 31), 45, 46, 48, 51, 60]
        events = [{'at': f'2026-12-17T15:59:00.{tick:06d}Z', 'values': dict(
            data['at_publication'], managing_department_code=f'OPS-{tick}',
            activity='UNKNOWN' if i % 2 else 'SEEN')} for i, tick in enumerate(ticks)]
        data.update(current=events[-1]['values'], as_of=events[-1]['at'])
        data['timeline']['changes'] = events
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        trend = pair.get_by_role('group', name='변경 추이')
        expect(trend).to_be_visible(timeout=1200)
        return p, pair, calls, events, trend

    def open_combination_zoom(self, patterns):
        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 740})
        prior = data['at_publication']
        if 'D' in patterns[0]:
            prior.update(allocation='ASSIGNED', using_department_code='OPS')
        events = []
        for tick, fields in enumerate(patterns, 1):
            current = dict(prior)
            if 'M' in fields:
                current['managing_department_code'] = f'OPS-{tick}'
            if 'A' in fields:
                current['activity'] = 'UNKNOWN' if prior['activity'] == 'SEEN' else 'SEEN'
            if 'D' in fields:
                current.update(using_department_code=f'LAB-{tick}', department_code=f'LAB-{tick}')
            elif 'U' in fields:
                assign = prior['allocation'] != 'ASSIGNED'
                current.update(allocation='ASSIGNED' if assign else 'FREE', department_code='LAB' if assign else 'OPS',
                               using_department_code='LAB' if assign else None)
            elif 'H' in fields:
                current['allocation'] = 'BLOCKED' if prior['allocation'] == 'FREE' else 'FREE'
            events.append({'at': f'2026-12-17T15:59:00.{tick:06d}Z', 'values': current})
            prior = current
        data.update(current=prior, as_of='2026-12-17T15:59:00.003000Z')
        data['timeline']['changes'] = events
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        combinations = pair.get_by_role('group', name='동시 변경 조합', exact=True)
        expect(combinations).to_have_count(0)
        pair.get_by_role('button', name='구간 확대', exact=True).press('Enter')
        expect(combinations).to_be_visible(timeout=1200)
        return p, pair, combinations, events, calls

    def test_dashboard_zoom_combinations_rank_expand_jump_and_retire(self):
        patterns = ['MA'] * 9 + ['MHA', 'A', 'HA', 'MH', 'MA', 'MHA', 'HA', 'MH', 'MUA', 'MUA', 'MA']
        p, pair, combos, events, calls = self.open_combination_zoom(patterns)
        reads, url = [], p.url
        p.on('request', lambda r: reads.append(r.method) if '/api/v2/' in r.url else None)
        expect(combos).to_contain_text('동시 변경 조합 · 5가지')
        expect(combos).to_contain_text('20건 중 동시 변경 19건')
        expect(combos).not_to_contain_text('OPS-')
        choices = combos.locator('.combo-choice')
        times = combos.locator('.combo-time')
        expect(choices).to_have_count(3)
        expect(choices.first).to_have_accessible_name('관리 부서 + 활동 · 11건 · 최다')
        expect(choices.nth(1)).to_have_accessible_name('관리 부서 + 할당 + 활동 · 2건')
        expect(choices.nth(2)).to_have_accessible_name('할당 + 활동 · 2건')
        expect(times).to_have_count(0)
        tools = pair.get_by_role('button', name='기간 · 시각 이동')
        tools.press('Enter')
        picker = pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')
        choices.first.press('Space')
        expect(times).to_have_count(8)
        pages = combos.get_by_role('combobox', name='조합 시각 범위')
        p.keyboard.press('Tab')
        expect(pages).to_be_focused()
        old = times.first.element_handle()
        p.keyboard.press('End')
        expect(pages).to_be_focused()
        expect(times).to_have_text([f'2026-12-18 00:59:00.{i:06d} KST' for i in (9, 14, 20)])
        p.keyboard.press('Tab')
        p.keyboard.press('Tab')
        expect(times.nth(1)).to_be_focused()
        p.keyboard.press('Enter')
        point = pair.locator('.ledger-point:focus time')
        expect(point).to_have_attribute('datetime', events[13]['at'])
        expect(picker).to_have_value(events[13]['at'])
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('2 / 3')
        expect(pair.locator('#dash-ledger-events li').nth(5).locator('bdi').first).to_have_text('OPS-13')
        old.evaluate('b=>b.click()')
        expect(point).to_have_attribute('datetime', events[13]['at'])
        more = combos.get_by_role('button', name='나머지 2가지 보기')
        more.click()
        expect(choices).to_have_count(5)
        expect(choices.last).to_have_accessible_name('관리 부서 + 사용 부서 + 담당 부서 + 할당 + 활동 · 2건')
        choices.last.click()
        expect(choices.first).to_have_attribute('aria-expanded', 'false')
        expect(times).to_have_count(2)
        self.assertTrue(combos.evaluate('''e=>document.documentElement.scrollWidth<=innerWidth &&
            [e,...e.querySelectorAll('button,span,select')].every(n=>n.scrollWidth<=n.clientWidth)'''))
        stale = times.first.element_handle()
        combos.get_by_role('button', name='추가 조합 접기').click()
        expect(times).to_have_count(0)
        pair.get_by_role('button', name='할당 · 8건').click()
        expect(combos).to_contain_text('8건 중 동시 변경 8건')
        expect(combos).to_contain_text('동시 변경 조합 · 4가지')
        combos.get_by_role('button', name='나머지 1가지 보기').click()
        expect(combos.get_by_role('button', name='공동 최다')).to_have_count(4)
        choices.last.press('Enter')
        times.last.press('Enter')
        expect(point).to_have_attribute('datetime', events[18]['at'])
        expect(picker).to_have_value(events[18]['at'])
        expect(pair.locator('.zoom-note')).to_have_text('확대 구간 · 할당 8건 / 20건')
        stale.evaluate('b=>b.click()')
        expect(point).to_have_attribute('datetime', events[18]['at'])
        pair.get_by_label('시작 (KST)').fill('2026-12-18')
        expect(times.first).to_be_disabled()
        expect(choices.first).to_be_disabled()
        tools.click()
        expect(times.first).to_be_enabled()
        old = times.first.element_handle()
        pair.get_by_role('button', name='구간 전체 보기').click()
        expect(times).to_have_count(0)
        expect(choices).to_have_count(3)
        old.evaluate('b=>b.click()')
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('2 / 3')
        pair.get_by_role('button', name='확대 해제').press('Enter')
        expect(combos).to_have_count(0)
        self.assertEqual((url, len(calls), reads), (p.url, 1, []))

    def test_dashboard_zoom_combinations_last_of_499(self):
        _, pair, combos, events, calls = self.open_combination_zoom(['MA'] * 499)
        combos.get_by_role('button', name='관리 부서 + 활동 · 499건').press('Enter')
        pages = combos.get_by_role('combobox', name='조합 시각 범위')
        expect(pages.locator('option')).to_have_count(63)
        pages.press('End')
        times = combos.locator('.combo-time')
        expect(times).to_have_count(3)
        times.last.click()
        expect(pair.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[-1]['at'])
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('63 / 63')
        expect(pair.locator('#dash-ledger-events li')).to_have_count(3)
        pair.locator('summary').press('Enter')
        expect(pair.locator('.combo-time, .zoom-combos option')).to_have_count(0)
        self.assertEqual(len(calls), 1)

    def test_dashboard_zoom_combinations_keep_department_names_together_and_drop_old_times(self):
        _, pair, combos, events, calls = self.open_combination_zoom(['MD'] * 10)
        choice = combos.locator('.combo-choice')
        expect(choice).to_have_accessible_name('관리 부서 + 사용 부서 + 담당 부서 · 10건 · 최다')
        self.assertTrue(choice.evaluate('''button => {
            const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
            const names = [];
            while (walker.nextNode()) {
                const t = walker.currentNode;
                for (const match of t.data.matchAll(/(관리|사용|담당)\\s부서/g)) {
                    const r = new Range();
                    r.setStart(t, match.index);
                    r.setEnd(t, match.index + match[0].length);
                    if (r.getClientRects().length !== 1) return false;
                    names.push(match[1]);
                }
            }
            return names.join() === '관리,사용,담당';
        }'''))
        choice.click()
        pages = combos.get_by_role('combobox', name='조합 시각 범위')
        pages.press('End')
        old = combos.locator('.combo-time').last.element_handle()
        pair.get_by_role('button', name='기간 · 시각 이동').press('Enter')
        pair.get_by_label('시작 (KST)').fill('2026-12-18 00:59:00.000010')
        expect(pages).to_be_disabled()
        pair.get_by_role('button', name='기간 적용').press('Enter')
        expect(combos).to_have_count(0)
        pair.get_by_role('button', name='구간 확대', exact=True).press('Enter')
        expect(pages).to_have_count(0)
        expect(choice).to_have_attribute('aria-expanded', 'false')
        choice.press('Enter')
        old.evaluate('b=>b.click()')
        expect(choice).to_be_focused()
        combos.locator('.combo-time').press('Enter')
        expect(pair.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[-1]['at'])
        self.assertEqual(len(calls), 1)

    def test_dashboard_zoom_combinations_exclude_single_changes(self):
        _, pair, combos, _, calls = self.open_combination_zoom(['M', 'A', 'M'])
        expect(combos).to_contain_text('동시에 바뀐 항목이 없습니다')
        expect(combos.get_by_role('button')).to_have_count(0)
        expect(pair.locator('#dash-ledger-events li')).to_have_count(3)
        self.assertEqual(len(calls), 1)

    def test_dashboard_zoom_field_filters_replace_and_restore_both_navigation_levels(self):
        from tests.portal_browser import address

        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 740})
        prior = data['at_publication']
        events = []
        for tick in [1, *range(61, 91), 180]:
            current = dict(prior)
            if tick % 3:
                current['managing_department_code'] = f'OPS-{tick}'
            if tick % 3 != 1:
                current['activity'] = 'UNKNOWN' if prior['activity'] == 'SEEN' else 'SEEN'
            events.append({'at': f'2026-12-17T15:59:00.{tick:06d}Z', 'values': current})
            prior = current
        data.update(current=prior, as_of=events[-1]['at'])
        data['timeline']['changes'] = events
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        pair.get_by_role('button', name='기간 · 시각 이동').click()
        picker = pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')
        go = pair.get_by_role('button', name='변경으로 이동')
        enter = pair.get_by_role('button', name='구간 확대', exact=True)
        leave = pair.get_by_role('button', name='확대 해제')
        page = pair.locator('.dash-pages [role=status]')
        url, reads = p.url, []
        p.on('request', lambda r: reads.append(r.url) if '/api/v2/' in r.url else None)
        picker.select_option(events[-1]['at'])
        go.press('Enter')
        expect(page).to_have_text('4 / 4')
        enter.press('Enter')
        group = pair.get_by_role('group', name='확대 구간의 변경 유형')
        multiple = group.get_by_role('button', name='동시 변경 · 10건')
        manager = group.get_by_role('button', name='관리 부서 · 20건')
        activity = group.get_by_role('button', name='활동 · 20건')
        reset = pair.get_by_role('button', name='구간 전체 보기')
        expect(multiple).to_be_visible(timeout=1200)
        expect(group.get_by_role('button', name='할당 · 0건')).to_be_disabled()
        expect(reset).to_be_disabled()
        expect(leave).to_be_focused()
        p.keyboard.press('Tab')
        expect(multiple).to_be_focused()
        expect(group.locator('b')).to_have_text(['10건', '20건', '0건', '0건', '0건', '20건'])
        picker.select_option(events[18]['at'])
        go.press('Enter')
        expect(page).to_have_text('3 / 4')
        multiple.press('Space')
        expect(multiple).to_be_focused()
        expect(multiple).to_have_attribute('aria-pressed', 'true')
        expect(page).to_have_text('1 / 2')
        entries = pair.locator('#dash-ledger-events')
        bars = pair.locator('.trend-bars button')
        expect(bars.locator('b')).to_have_text(['2', '1', '2', '2', '1', '2'])
        expect(pair.locator('.trend-axis span')).to_have_text(['00:59:00.000061', '00:59:00.000090'])
        self.assertEqual(picker.locator('option').evaluate_all('els=>els.map(e=>e.value)'),
                         [e['at'] for e in events[2:31:3]])
        expect(entries.locator('li').first.locator('bdi')).to_have_text(['OPS-61', 'OPS-62', '판정 불가', '관측'])
        bars.last.press('Enter')
        expect(page).to_have_text('2 / 2')
        expect(entries.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[26]['at'])
        manager.locator('i').click()
        expect(group.locator('[aria-pressed=true]')).to_have_count(1)
        expect(manager).to_have_attribute('aria-pressed', 'true')
        expect(bars.locator('b')).to_have_text(['4', '3', '3', '4', '3', '3'])
        expect(entries.locator('time').first).to_have_attribute('datetime', events[1]['at'])
        manager.press('Tab')
        expect(activity).to_be_focused()
        p.keyboard.press('Enter')
        expect(bars.locator('b')).to_have_text(['3', '3', '4', '3', '3', '4'])
        expect(pair.locator('.zoom-note')).to_have_text('확대 구간 · 활동 20건 / 30건')
        expect(group.locator('b')).to_have_text(['10건', '20건', '0건', '0건', '0건', '20건'])
        expect(picker.locator('option')).to_have_count(20)
        self.assertTrue(group.evaluate('''el=>document.documentElement.scrollWidth<=innerWidth &&
            [...el.querySelectorAll('button')].every(b=>b.clientHeight>=32 && b.scrollWidth<=b.clientWidth)'''))
        reset.press('Enter')
        expect(activity).to_be_focused()
        expect(page).to_have_text('3 / 4')
        expect(picker).to_have_value(events[18]['at'])
        expect(group.locator('[aria-pressed=true]')).to_have_count(0)
        expect(pair.locator('.zoom-note')).to_have_count(1)
        expect(entries.locator('time').first).to_have_attribute('datetime', events[17]['at'])
        multiple.click()
        multiple.click()
        expect(page).to_have_text('3 / 4')
        expect(picker).to_have_value(events[18]['at'])
        manager.click()
        old = activity.element_handle()
        leave.press('Enter')
        expect(page).to_have_text('4 / 4')
        expect(picker).to_have_value(events[-1]['at'])
        expect(pair.locator('.zoom-note')).to_have_count(0)
        enter.press('Enter')
        old.evaluate('b=>b.click()')
        expect(group.locator('[aria-pressed=true]')).to_have_count(0)
        expect(leave).to_be_focused()
        multiple.click()
        bars.last.click()
        target = events[26]['at']
        self.assertEqual((p.url, len(calls), reads), (url, 1, []))
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': target, 'vrf': 'core', 'items': [address('core', 2)], 'next_cursor': None}))
        p.keyboard.press('Enter')
        expect(p.locator('#details')).to_be_focused()
        self.assertEqual([parse_qs(urlsplit(u).query) for u in reads if '/addresses?' in u], [
            {'vrf': ['core'], 'ip': ['10.10.10.2'], 'as_of': [target]}])

    def test_dashboard_timeline_zoom_restores_the_parent_page_and_exact_event(self):
        from tests.portal_browser import address

        p, pair, calls, events, trend = self.open_timeline_trend()
        url, reads = p.url, []
        p.on('request', lambda r: reads.append(r.url) if '/api/v2/' in r.url else None)
        controls = pair.get_by_role('group', name='구간 탐색')
        expect(controls).to_be_visible(timeout=1200)
        choose = controls.get_by_role('combobox', name='확대할 구간')
        enter = controls.get_by_role('button', name='구간 확대', exact=True)
        leave = controls.get_by_role('button', name='확대 해제', exact=True)
        expect(choose.locator('option')).to_have_text([
            '1구간 · 10건 · 최다', '2구간 · 3건', '3구간 · 10건 · 최다', '5구간 · 3건', '6구간 · 2건'])
        expect(choose).to_have_value('1')
        pair.get_by_role('button', name='기간 · 시각 이동').click()
        picker = pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')
        picker.select_option(events[-1]['at'])
        pair.get_by_role('button', name='변경으로 이동').press('Enter')
        page = pair.locator('.dash-pages [role=status]')
        expect(page).to_have_text('4 / 4')
        choose.focus()
        p.keyboard.press('ArrowDown')
        p.keyboard.press('ArrowDown')
        expect(choose).to_have_value('3')
        expect(controls).to_contain_text('00:59:00.000021')
        expect(controls).to_contain_text('00:59:00.000030')
        expect(page).to_have_text('4 / 4')
        p.keyboard.press('Tab')
        expect(enter).to_be_focused()
        detached = enter.element_handle()
        p.keyboard.press('Enter')
        expect(leave).to_be_focused()
        expect(enter).to_have_count(0)
        expect(controls).to_contain_text('3구간 확대 · 10건')
        expect(controls.locator('.zoom-counts b')).to_have_text(['10건', '10건', '0건', '0건', '0건', '10건'])
        expect(trend.locator('.trend-bars b')).to_have_text(['1', '2', '2', '1', '2', '2'])
        expect(page).to_have_text('1 / 2')
        self.assertEqual(picker.locator('option').evaluate_all('els=>els.map(e=>e.value)'),
                         [event['at'] for event in events[13:23]])
        entries = pair.locator('#dash-ledger-events')
        expect(entries.locator('li')).to_have_count(8)
        expect(entries.locator('li').first.locator('bdi')).to_have_text(['OPS-14', 'OPS-21', '관측', '판정 불가'])
        self.assertTrue(controls.evaluate('''el => document.documentElement.scrollWidth <= innerWidth &&
            [el,...el.querySelectorAll('button,select,span,b')].every(n=>n.scrollWidth<=n.clientWidth)'''))
        trend.get_by_role('button').last.press('Enter')
        expect(page).to_have_text('2 / 2')
        expect(entries.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[21]['at'])
        leave.press('Enter')
        expect(enter).to_be_focused()
        expect(choose).to_have_value('3')
        expect(page).to_have_text('4 / 4')
        expect(picker).to_have_value(events[-1]['at'])
        detached.evaluate('b=>b.click()')
        expect(page).to_have_text('4 / 4')
        pair.get_by_role('button', name='활동 28건').click()
        verdict = pair.get_by_role('combobox', name='변경 후 활동')
        verdict.select_option('SEEN')
        choose.select_option('3')
        enter.click()
        expect(controls.locator('.zoom-counts b')).to_have_text(['5건', '5건', '0건', '0건', '0건', '5건'])
        expect(trend.locator('.trend-bars b')).to_have_text(['0', '1', '1', '1', '1', '1'])
        expect(entries.locator('li').first.locator('bdi')).to_have_text(['OPS-21', 'OPS-22', '판정 불가', '관측'])
        verdict.select_option('UNKNOWN')
        expect(leave).to_have_count(0)
        expect(picker.locator('option')).to_have_count(14)
        choose.select_option('3')
        enter.click()
        target = events[21]['at']
        picker.select_option(target)
        pair.get_by_role('button', name='변경으로 이동').press('Enter')
        expect(entries.locator('.ledger-point:focus time')).to_have_attribute('datetime', target)
        self.assertEqual((p.url, reads, len(calls)), (url, [], 1))
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': target, 'vrf': 'core', 'items': [address('core', 2)], 'next_cursor': None}))
        p.keyboard.press('Enter')
        expect(p.locator('#details')).to_be_focused()
        self.assertEqual([parse_qs(urlsplit(u).query) for u in reads if '/addresses?' in u], [
            {'vrf': ['core'], 'ip': ['10.10.10.2'], 'as_of': [target]}])

    def test_dashboard_timeline_zoom_period_edits_and_all_499_instants(self):
        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 720})
        events = [{'at': f'2026-12-17T15:59:00.{i:06d}Z', 'values': dict(
            data['at_publication'], managing_department_code=f'OPS-{i}')} for i in range(1, 500)]
        data.update(current=events[-1]['values'], as_of=events[-1]['at'])
        data['timeline']['changes'] = events
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        choose = pair.get_by_role('combobox', name='확대할 구간')
        expect(choose).to_have_value('6', timeout=1200)
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/api/v2/' in r.url else None)
        bars = pair.locator('.trend-bars button')
        enter = pair.get_by_role('button', name='구간 확대', exact=True)
        leave = pair.get_by_role('button', name='확대 해제', exact=True)
        entries = pair.locator('#dash-ledger-events')
        for n in range(6):
            bars.nth(n).press('Enter')
            expect(entries.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[n*83]['at'])
            expect(entries.locator('li')).to_have_count(8)
        enter.click()
        expect(pair.locator('.zoom-counts b')).to_have_text(['0건', '84건', '0건', '0건', '0건', '0건'])
        expect(bars.locator('b')).to_have_text(['14'] * 6)
        bars.last.click()
        expect(entries.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[485]['at'])
        pair.get_by_role('button', name='기간 · 시각 이동').press('Enter')
        picker = pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')
        expect(picker.locator('option')).to_have_count(84)
        picker.press('End')
        pair.get_by_role('button', name='변경으로 이동').press('Enter')
        expect(entries.locator('li')).to_have_count(4)
        expect(entries.locator('.ledger-point:focus time')).to_have_attribute('datetime', events[-1]['at'])
        start = pair.get_by_label('시작 (KST)')
        start.fill('2026-02-30')
        start.press('Enter')
        expect(leave).to_be_disabled()
        expect(entries.locator('li')).to_have_count(4)
        start.fill('2026-12-18 00:59:00.000498')
        start.press('Enter')
        expect(leave).to_have_count(0)
        expect(choose.locator('option')).to_have_count(2)
        expect(choose).to_have_value('1')
        expect(picker.locator('option')).to_have_count(2)
        start.fill('2026-12-19')
        expect(enter).to_be_disabled()
        expect(choose).to_be_disabled()
        start.press('Enter')
        expect(pair.locator('.timeline-zoom')).to_be_hidden()
        expect(pair.locator('.timeline-zoom button')).to_have_count(0)
        self.assertEqual((len(calls), reads), (1, []))

    def test_dashboard_timeline_zoom_distribution_keeps_one_late_change_visible(self):
        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 720})
        events = [{'at': f'2026-12-17T15:59:00.{i:06d}Z', 'values': dict(
            data['at_publication'], managing_department_code=f'OPS-{i}',
            activity='SEEN' if i == 499 else 'UNKNOWN')} for i in range(1, 500)]
        data.update(current=events[-1]['values'])
        data['timeline']['changes'] = events
        toggle = panel.locator('.ledger-toggle').nth(1)
        toggle.press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        pair.get_by_role('button', name='구간 확대', exact=True).press('Enter')
        stats = pair.get_by_role('group', name='확대 구간의 변경 유형')
        expect(stats.locator('b')).to_have_text(['1건', '499건', '0건', '0건', '0건', '1건'])
        widths = stats.locator('i').evaluate_all('els=>els.map(e=>e.getBoundingClientRect().width)')
        self.assertEqual(widths[0], widths[-1])
        self.assertGreaterEqual(widths[0], 1)
        self.assertGreater(widths[1], widths[0])
        self.assertEqual(widths[2:5], [0, 0, 0])
        activity = stats.get_by_role('button', name='활동 · 1건')
        expect(activity).to_be_visible(timeout=1200)
        activity.click()
        expect(pair.locator('#dash-ledger-events time')).to_have_attribute('datetime', events[-1]['at'])
        expect(pair.locator('.dash-pages')).to_be_hidden()
        tools = pair.get_by_role('button', name='기간 · 시각 이동')
        tools.click()
        pair.get_by_label('종료 (KST)').fill('2026-02-29')
        expect(activity).to_be_disabled()
        expect(pair.get_by_role('button', name='구간 전체 보기')).to_be_disabled()
        tools.click()
        expect(activity).to_have_attribute('aria-pressed', 'true')
        expect(activity).to_be_enabled()
        stats.get_by_role('button', name='관리 부서 · 499건').click()
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('1 / 63')
        expect(pair.locator('#dash-ledger-events li')).to_have_count(8)
        panel.get_by_role('button', name='최신 집계로 같은 범위 재대조').press('Enter')
        panel.get_by_role('button', name='지속 10개').press('Enter')
        toggle.press('Enter')
        pair.locator('summary').press('Enter')
        expect(stats).to_have_count(0)
        expect(pair.get_by_role('button', name='구간 확대', exact=True)).to_be_enabled()
        self.assertEqual(len(calls), 2)

    def test_dashboard_timeline_trend_uses_all_pages_and_jumps_within_applied_filters(self):
        from tests.portal_browser import address

        p, pair, calls, events, trend = self.open_timeline_trend()
        url = p.url
        bars = trend.get_by_role('button')
        expect(bars.locator('b')).to_have_text(['10', '3', '10', '0', '3', '2'])
        expect(trend).to_contain_text('최다 10건 · 2개 구간')
        expect(trend.locator('[data-peak=true]')).to_have_count(2)
        expect(bars.nth(3)).to_be_disabled()
        expect(bars.nth(2)).to_have_accessible_name(
            '3구간 · 10건 · 최다 · 2026-12-18 00:59:00.000021 KST ~ 2026-12-18 00:59:00.000030 KST · 첫 변경 시각으로 이동')
        heights = bars.locator('i').evaluate_all('els=>els.map(e=>e.getBoundingClientRect().height)')
        self.assertEqual(heights[0], heights[2])
        self.assertGreater(heights[0], heights[1])
        self.assertGreater(heights[1], heights[-1])
        self.assertGreater(heights[-1], 0)
        self.assertEqual(heights[3], 0)
        self.assertTrue(trend.evaluate('''e=>document.documentElement.scrollWidth<=innerWidth &&
            [e,...e.querySelectorAll('button,span,b')].every(x=>x.scrollWidth<=x.clientWidth) &&
            [...e.querySelectorAll('button')].every(b=>b.clientWidth>=24 && b.clientHeight>=44)'''))
        reads = []
        p.on('request', lambda r: reads.append(r.url) if '/api/v2/' in r.url else None)
        entries = pair.get_by_role('list', name='시각별 원장 변경')
        focused = entries.locator('.ledger-point:focus time')
        bars.nth(1).press('Tab')
        expect(bars.nth(2)).to_be_focused()
        expect(trend.locator('.trend-range')).to_contain_text('00:59:00.000021')
        bars.last.hover()
        expect(bars.nth(2)).to_be_focused()
        expect(trend.locator('.trend-range')).to_contain_text('3구간 · 10건', timeout=1000)
        p.keyboard.press('Tab')
        expect(bars.nth(3)).to_be_focused()
        expect(trend.locator('.trend-range')).to_contain_text('4구간 · 0건')
        expect(trend.locator('.trend-range span')).to_have_text(['00:59:00.000031', '00:59:00.000040'])
        p.keyboard.press('Enter')
        p.keyboard.press('Space')
        expect(bars.nth(3)).to_be_focused()
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('1 / 4')
        p.keyboard.press('Shift+Tab')
        expect(bars.nth(2)).to_be_focused()
        p.keyboard.press('Enter')
        expect(focused).to_have_attribute('datetime', events[13]['at'])
        expect(pair.locator('.dash-pages [role=status]')).to_have_text('2 / 4')
        expect(entries.locator('li').nth(5).locator('bdi')).to_have_text(['OPS-14', 'OPS-21', '관측', '판정 불가'])
        expect(entries.locator('li')).to_have_count(8)
        old = bars.nth(2).element_handle()
        pair.get_by_role('button', name='활동 28건').click()
        pair.get_by_role('combobox', name='변경 후 활동').select_option('SEEN')
        expect(bars.locator('b')).to_have_text(['5', '2', '5', '0', '1', '1'])
        pair.get_by_role('button', name='기간 · 시각 이동').click()
        pair.get_by_label('시작 (KST)').fill('2026-12-18 00:59:00.000008')
        expect(bars.nth(0)).to_be_disabled()
        end = pair.get_by_label('종료 (KST)')
        end.fill('2026-12-18 00:59:00.000031')
        end.press('Enter')
        expect(bars.locator('b')).to_have_text(['2', '1', '0', '1', '2', '2'])
        expect(trend).to_contain_text('최다 2건 · 3개 구간')
        expect(bars.nth(2)).to_be_disabled()
        bars.last.click()
        target = events[20]['at']
        expect(focused).to_have_attribute('datetime', target)
        expect(pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')).to_have_value(target)
        expect(pair.locator('.timeline-count')).to_contain_text('활동 → 관측 · 기간 내 8건 / 전체 28건')
        old.evaluate('el=>el.click()')
        expect(focused).to_have_attribute('datetime', target)
        self.assertEqual((p.url, len(calls), reads), (url, 1, []))
        p.route('**/addresses?*as_of=*', lambda r: r.fulfill(json={
            'as_of': target, 'vrf': 'core', 'items': [address('core', 2)], 'next_cursor': None}))
        p.keyboard.press('Enter')
        expect(p.locator('#details')).to_be_focused()
        self.assertEqual([parse_qs(urlsplit(u).query) for u in reads if '/addresses?' in u], [
            {'vrf': ['core'], 'ip': ['10.10.10.2'], 'as_of': [target]}])

    def test_dashboard_timeline_trend_ignores_retired_period_edits(self):
        _, panel, _, _ = self.open_ledger_pair()
        panel.locator('.ledger-toggle').first.press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        tools = pair.get_by_role('button', name='기간 · 시각 이동')
        peak = pair.locator('.timeline-trend [data-peak=true]')
        tools.press('Enter')
        draft = pair.get_by_label('시작 (KST)')
        old = draft.element_handle()
        tools.press('Enter')
        old.evaluate("el=>{el.value='2026-12-19'; el.dispatchEvent(new Event('input', {bubbles:true}))}")
        expect(peak).to_be_enabled(timeout=1000)
        tools.press('Enter')
        draft.fill('2026-12-20')
        old.evaluate("el=>{el.value=''; el.dispatchEvent(new Event('input', {bubbles:true}))}")
        expect(peak).to_be_disabled(timeout=1000)
        tools.press('Enter')
        expect(peak).to_be_enabled()

    def test_dashboard_timeline_window_retires_pending_evidence_and_old_controls(self):
        p, panel, _, calls = self.open_ledger_pair()
        panel.locator('.ledger-toggle').nth(1).press('Enter')
        pair = panel.locator('.ledger-pair')
        pair.locator('summary').press('Enter')
        toggle = pair.get_by_role('button', name='기간 · 시각 이동')
        expect(toggle).to_be_visible(timeout=1200)
        toggle.press('Enter')
        p.route('**/history?*', lambda r: r.fulfill(json=self.edge_history()))
        p.evaluate('''() => {
            const original = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await original.call(this);
                if (!this.url.includes('/history?')) return data;
                return new Promise(resolve => { window.finishEdge = () => {delete window.finishEdge; resolve(data)}; });
            };
        }''')
        edge = pair.locator('.edge-toggle')
        go = pair.get_by_role('button', name='변경으로 이동')
        peak = pair.locator('.timeline-trend [data-peak=true]')
        expect(peak).to_be_visible(timeout=1200)
        for action in ('기간 적용', '변경으로 이동', '구간 확대', '동시 변경 · 1건', '활동 · 1건',
                       '구간 전체 보기', '조합 시각으로 이동', '확대 해제', '최다 구간'):
            edge.press('Enter')
            p.wait_for_function('Boolean(window.finishEdge)')
            if action == '기간 적용':
                pair.get_by_label('시작 (KST)').fill('2026-12-18')
            if action == '최다 구간':
                peak.press('Enter')
            elif action == '조합 시각으로 이동':
                pair.locator('.combo-choice').press('Enter')
                expect(edge).to_have_attribute('aria-expanded', 'true')
                pair.get_by_role('button', name=action).press('Enter')
            else:
                pair.get_by_role('button', name=action, exact=True).press('Enter')
            p.evaluate('finishEdge()')
            expect(pair.locator('.edge-comparison')).to_have_count(0)
            expect(edge).to_have_attribute('aria-expanded', 'false')
        expect(pair.locator('.ledger-point')).to_be_focused()
        old = go.element_handle()
        old_peak = peak.element_handle()
        pair.get_by_role('button', name='구간 확대', exact=True).press('Enter')
        old_leave = pair.get_by_role('button', name='확대 해제').element_handle()
        panel.locator('.ledger-toggle').first.press('Enter')
        pair.locator('summary').press('Enter')
        expect(pair.locator('.timeline-count')).to_have_text('전체 1건 · 시간순')
        toggle.press('Enter')
        expect(pair.get_by_label('시작 (KST)')).to_have_value('')
        go.focus()
        old.evaluate('b=>b.click()')
        old_peak.evaluate('b=>b.click()')
        old_leave.evaluate('b=>b.click()')
        expect(pair.locator('.zoom-counts')).to_have_count(0)
        expect(go).to_be_focused()
        self.assertEqual(len(calls), 2)

    def test_dashboard_ledger_timeline_reversions_and_pages_stay_in_the_same_read(self):
        p, panel, data, calls = self.open_ledger_pair()
        p.set_viewport_size({'width': 320, 'height': 720})
        first = panel.locator('.ledger-toggle').first
        pair = panel.locator('.ledger-pair')
        old = data['at_publication']
        changed = {**data['current'], 'managing_department_code': '<b>A</b>' + 'X' * 120}
        data['current'] = old
        events = [{'at': f'2026-12-17T15:59:00.{i:06d}Z', 'values': changed if i % 2 else old}
                  for i in range(1, 11)]
        data['timeline']['changes'] = events
        first.press('Enter')
        expect(pair).to_contain_text('원장 변화 0개', timeout=1500)
        expect(pair).to_contain_text('중간에 변경 후 원상복귀')
        summary = pair.locator('summary')
        expect(summary).to_have_text('변경 타임라인 · 10건')
        expect(first).to_be_focused()
        first.press('Tab')
        expect(summary).to_be_focused()
        summary.press('Enter')
        timeline = pair.get_by_role('list', name='시각별 원장 변경')
        expect(timeline).to_be_visible()
        expect(pair.get_by_role('group', name='변경 유형').locator('button')).to_have_text([
            '전체 10건', '동시 변경 10건', '관리 부서 10건', '사용 부서 10건', '담당 부서 10건', '할당 10건', '활동 10건'])
        self.assertTrue(summary.evaluate('''el => {
            const css = getComputedStyle(el);
            const edge = el.getBoundingClientRect().bottom + parseFloat(css.outlineWidth) + parseFloat(css.outlineOffset);
            return el.nextElementSibling.getBoundingClientRect().top >= edge;
        }'''))
        expect(timeline.locator('time')).to_have_text([f'2026-12-18 00:59:00.{i:06d} KST' for i in range(1, 9)])
        items = timeline.get_by_role('listitem')
        expect(items).to_have_count(8)
        expect(items.first.locator('bdi')).to_have_text(['OPS', changed['managing_department_code'], '미지정', 'DEV',
                                                        'OPS', 'DEV', '미할당', '할당', '판정 불가', '관측'])
        expect(items.nth(1).locator('bdi')).to_have_text([changed['managing_department_code'], 'OPS', 'DEV', '미지정',
                                                         'DEV', 'OPS', '할당', '미할당', '관측', '판정 불가'])
        expect(timeline.locator('bdi b')).to_have_count(0)
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        self.assertTrue(timeline.evaluate('''e => [e, ...e.querySelectorAll("li,bdi")]
            .every(x => x.scrollWidth <= x.clientWidth)'''))
        previous = pair.get_by_role('button', name='변경 이력 이전')
        following = pair.get_by_role('button', name='변경 이력 다음')
        following.press('Enter')
        expect(previous).to_be_focused()
        expect(timeline.locator('time')).to_have_text(['2026-12-18 00:59:00.000009 KST', '2026-12-18 00:59:00.000010 KST'])
        previous.press('Enter')
        expect(following).to_be_focused()
        expect(items).to_have_count(8)
        self.assertEqual(len(calls), 1)
        panel.get_by_role('button', name='변화 다음').press('Enter')
        expect(pair).to_have_count(0)
        expect(panel).not_to_contain_text(changed['managing_department_code'])

    def test_dashboard_ledger_timeline_unknown_is_not_zero_and_invalid_is_not_partial(self):
        _, panel, data, _ = self.open_ledger_pair()
        first = panel.locator('.ledger-toggle').first
        pair = panel.locator('.ledger-pair')
        for status, reason in [('HISTORY_INCOMPLETE', '중간 이력 불완전'), ('RANGE_TOO_DENSE', '500개 초과'),
                               ('RANGE_TOO_LONG', '366일 초과')]:
            data['timeline'] = {'status': status}
            data['as_of'] = '2028-01-01T00:00:00Z' if status == 'RANGE_TOO_LONG' else NOW
            first.click()
            expect(pair).to_contain_text(reason, timeout=1500)
            expect(pair).to_contain_text('원장 변화 4개')
            expect(pair).not_to_contain_text('0건')
            expect(pair.locator('summary,time,.timeline-filters,.timeline-tools,.timeline-trend,.timeline-zoom')).to_have_count(0)
            first.click()
        data['as_of'] = NOW
        data['timeline'] = {'status': 'COMPLETE', 'changes': []}
        first.click()
        expect(pair).to_contain_text('원장을 비교하지 못했습니다')
        expect(pair.locator('table,summary,time,.timeline-filters,.timeline-tools')).to_have_count(0)
        expect(pair).not_to_contain_text('DEV')

    def test_dashboard_ledger_pair_exact_values_and_no_partial_state_on_error(self):
        p, panel, data, calls = self.open_ledger_pair()
        first = panel.get_by_role('button', name='10.10.10.1 · 두 시점 원장 비교')
        pair = panel.get_by_role('region', name='10.10.10.1 두 시점 원장')
        first.press('Enter')
        expect(first).to_be_focused()
        expect(first).to_have_attribute('aria-expanded', 'true')
        expect(pair).to_contain_text('원장 변화 4개')
        expect(pair).to_contain_text('2026-12-18 00:59:00 KST')
        expect(pair).to_contain_text('2026-12-18 01:00:00.000000 KST')
        expect(pair.locator('tbody tr')).to_have_count(5)
        expect(pair.locator('tr[data-changed=true]')).to_have_count(4)
        expect(pair.locator('td')).to_have_text(['OPS', 'OPS', '미지정', 'DEV', 'OPS', 'DEV',
                                                '미할당', '할당', '판정 불가', '관측'])
        expect(pair.locator('tbody th')).to_contain_text(['관리 부서', '사용 부서', '담당 부서', '할당', '활동'])
        self.assertEqual(calls, [('GET', {'vrf': ['core'], 'ip': ['10.10.10.1'], 'generation': ['7'],
                                         'include_timeline': ['true']})])
        expect(pair.locator('td').nth(2)).to_have_accessible_name('미지정 · 부서 코드 없음')
        self.assertNotIn('10.10.10.1', p.url)
        expect(panel.locator('#verify-handoff textarea')).to_have_value('--vrf core --cidr 10.10.10.0/24 --expect-generation 7')
        first.press('Enter')
        expect(pair).to_have_count(0)
        data['current'] = {**data['at_publication'], 'managing_department_code': '<b>QA</b>' + '나' * 119}
        data['timeline']['changes'][0]['values'] = data['current']
        p.set_viewport_size({'width': 320, 'height': 720})
        first.press('Enter')
        expect(pair).to_contain_text('원장 변화 1개')
        expect(pair.locator('td b')).to_have_count(0)
        expect(pair.locator('td').nth(1)).to_have_text(data['current']['managing_department_code'])
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        self.assertTrue(panel.evaluate('e => e.scrollWidth <= e.clientWidth'))
        p.locator('#dash-reload').click()
        expect(pair).to_have_count(0)
        data.update(ip='10.10.10.2')
        first.click()
        expect(pair).to_contain_text('원장을 비교하지 못했습니다')
        expect(pair.locator('table')).to_have_count(0)
        expect(panel).not_to_contain_text('<b>QA</b>')
        first.click()
        path = '**/dashboard/ledger-pair?*'
        p.route(path, lambda r: r.fulfill(status=409, json={'code': 'HISTORY_INCOMPLETE'}), times=1)
        first.click()
        expect(pair).to_contain_text('이력 불완전')
        expect(pair.locator('table')).to_have_count(0)
        first.click()
        p.route(path, lambda r: r.fulfill(status=409, json={'code': 'GENERATION_MISMATCH'}), times=1)
        first.click()
        expect(panel).to_contain_text('발행 세대가 바뀌었습니다')
        expect(panel.locator('.verify-report')).to_have_count(0)
        expect(panel.get_by_role('button', name='최신 집계로 같은 범위 재대조')).to_be_visible()

    def test_dashboard_ledger_pair_late_conflict_and_updated_permissions(self):
        p, panel, _, calls = self.open_ledger_pair()
        path = '**/dashboard/ledger-pair?*'
        p.route(path, lambda r: r.fulfill(status=409, json={'code': 'GENERATION_MISMATCH'}), times=1)
        p.evaluate('''() => {
            const original = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await original.call(this);
                if (!this.url.includes('/dashboard/ledger-pair?')) return data;
                Response.prototype.json = original;
                return new Promise(resolve => { window.finishConflict = () => resolve(data); });
            };
        }''')
        button = panel.locator('.ledger-toggle').first
        button.press('Enter')
        p.wait_for_function('Boolean(window.finishConflict)')
        panel.get_by_role('button', name='최신 집계로 같은 범위 재대조').press('Enter')
        panel.get_by_role('button', name='지속 10개').press('Enter')
        button.press('Enter')
        expect(panel.locator('.ledger-pair')).to_contain_text('원장 변화 4개')
        p.evaluate('finishConflict()')
        expect(button).to_be_focused()
        expect(panel.locator('.ledger-pair')).to_contain_text('원장 변화 4개')
        self.assertEqual(len(calls), 1)
        p.route(path, lambda r: r.fulfill(status=403, headers={'X-Access-Revision': '9'},
                                         json={'code': 'FORBIDDEN'}), times=1)
        with p.expect_response('**/api/v2/session'):
            panel.locator('.ledger-toggle').nth(1).press('Enter')
        expect(p.locator('#dashboard')).to_be_empty()
        expect(p.locator('#workspace')).to_be_visible()
        expect(p.locator('.ledger-pair')).to_have_count(0)

    def test_dashboard_ledger_pair_discards_late_bodies_on_ip_page_filter_close_and_exit(self):
        p, panel, data, calls = self.open_ledger_pair()
        data['current'] = data['at_publication']
        data['timeline']['changes'] = []
        first = panel.locator('.ledger-toggle').first
        second = panel.locator('.ledger-toggle').nth(1)
        next_page = panel.get_by_role('button', name='변화 다음')
        prev = panel.get_by_role('button', name='변화 이전')
        for action in ('ip', 'page', 'filter', 'collapse', 'close', 'exit'):
            p.evaluate('''() => {
                const original = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await original.call(this);
                    if (!this.url.includes('/dashboard/ledger-pair?')) return data;
                    Response.prototype.json = original;
                    return new Promise(resolve => { window.releasePair = () => resolve(data); });
                };
            }''')
            first.press('Enter')
            p.wait_for_function('Boolean(window.releasePair)')
            expect(panel.locator('.ledger-pair')).to_contain_text('조회 중')
            if action == 'ip':
                second.press('Enter')
                expect(panel.locator('.ledger-pair')).to_contain_text('원장 변화 0개')
                expect(panel.locator('.ledger-pair')).to_contain_text('변경 타임라인 · 0건')
                expect(first).to_have_attribute('aria-expanded', 'false')
            elif action == 'page':
                next_page.press('Enter')
                prev.press('Enter')
            elif action == 'filter':
                panel.locator('.verify-triage').get_by_role('button', name='발행 누락 10개').press('Enter')
            elif action == 'collapse':
                panel.get_by_role('button', name='지속 10개').press('Enter')
                panel.get_by_role('button', name='지속 10개').press('Enter')
            elif action == 'close':
                first.press('Enter')
            else:
                p.locator('#show-map').click()
                expect(p.locator('#workspace')).to_be_visible()
            p.evaluate('() => { releasePair(); delete window.releasePair; }')
            if action == 'ip':
                expect(panel.locator('.ledger-pair')).to_have_count(1)
                expect(second).to_be_focused()
                expect(panel.locator('.ledger-pair')).to_have_attribute('aria-label', '10.10.10.2 두 시점 원장')
            else:
                expect(p.locator('.ledger-pair')).to_have_count(0)
        self.assertEqual(len(calls), 7)

    def test_dashboard_recheck_uses_the_same_slice_and_stops_on_another_publication(self):
        current, calls = {}, []
        p, _ = self.open_coverage_dashboard(publication=current, requester=False)
        left, right = '10.10.10.4/31', '10.10.10.112/32'
        grants = [{'vrf': 'core', 'cidr': cidr, 'department_code': None, 'group_name': '운영팀', 'group_id': 'ops',
                   'actions': ['read'] if cidr.endswith('/16') else ['read', 'history']}
                  for cidr in ('10.10.0.0/16', left, right)]
        p.route('**/api/v2/session', lambda r: r.fulfill(json={
            'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'revision': 9, 'actions': ['read', 'history'],
            'vrfs': ['core'], 'vrf_scopes': {'core': '10.10.0.0/16'}, 'write_enabled': False, 'groups': [], 'grants': grants}))
        p.locator('#refresh').click()
        panel = p.locator('#dash-verify')
        select = panel.locator('select')
        select.select_option(right)
        p.locator('#dash-demand').fill('3')

        def verify(r):
            query = parse_qs(urlsplit(r.request.url).query)
            calls.append((r.request.method, query))
            if current['generation'] == 8:
                r.fulfill(status=409, json={'code': 'GENERATION_MISMATCH'})
                return
            different = current['generation'] == 7 and len(calls) == 1
            r.fulfill(json={'vrf': 'core', 'cidr': right, 'as_of': current['as_of'], 'generation': current['generation'],
                            **({'matched_ips': ['10.10.10.112']} if len(calls) == 2 else {}),
                            'matched_count': int(not different), 'difference_count': int(different),
                            'history_incomplete_count': 0, 'details': [] if not different else [
                                {'ip': '10.10.10.112', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
                                 'published_memberships': 1, 'changed_fields': ['activity']}]})

        p.route('**/api/v2/dashboard/verification?*', verify)
        run = panel.get_by_role('button', name='발행 시점 대조')
        again = panel.get_by_role('button', name='최신 집계로 같은 범위 재대조')
        run.click()
        expect(panel).to_contain_text('차이 1개')
        expect(again).to_be_visible(timeout=1500)
        with p.expect_request('**/api/v2/dashboard?*'):
            again.press('Enter')
        expect(panel).to_contain_text('같은 세대 7')
        expect(panel).to_contain_text('차이 1개 → 0개')
        expect(panel).to_contain_text('모두 일치')
        expect(panel.get_by_role('button', name='해소 1개')).to_be_visible()
        expect(select).to_have_value(right)
        expect(run).to_be_focused()
        current.update(generation=8, as_of='2026-12-17T15:59:01.000001Z')
        again.click()
        expect(panel).to_contain_text('발행 세대가 바뀌었습니다')
        expect(panel.get_by_role('group', name='IP별 차이 변화')).to_have_count(0)
        expect(panel.locator('#verify-handoff')).to_have_count(0)
        expect(panel.locator('[data-issue]')).to_have_count(0)
        current.update(generation=9, as_of='2026-12-17T15:59:01.000002Z')
        again.click()
        expect(panel).to_contain_text('세대 8 → 9')
        expect(panel).to_contain_text('모두 일치')
        expect(select).to_have_value(right)
        expect(p.locator('#dash-demand')).to_have_value('3')
        expect(p.locator('#as-of')).to_contain_text('세대 9')
        expect(panel.locator('#verify-handoff textarea')).to_have_value(f'--vrf core --cidr {right} --expect-generation 9')
        expect(panel.get_by_role('group', name='IP별 차이 변화')).to_have_count(0)
        self.assertEqual(calls, [('GET', {'vrf': ['core'], 'cidr': [right], 'generation': [str(n)],
                                         **({'include_matches': ['true']} if i == 1 else {})})
                                 for i, n in enumerate((7, 7, 8, 9))])
        self.assertNotIn('112', p.url)
        # No replay when the selected block has vanished. A different tile is not a substitute.
        current.update(generation=10, as_of=NOW)
        for group in current['blocks']:
            group['key'] = '10.10.11.0/24'
        current['spans'][0]['block'] = '10.10.11.0/24'
        again.click()
        expect(p.locator('#message')).to_contain_text('같은 범위를 찾을 수 없습니다')
        expect(p.locator('#dashboard')).to_be_empty()
        self.assertEqual(len(calls), 4)

    def test_dashboard_verification_retires_a_pending_slice_on_selection_and_revocation(self):
        p, _ = self.open_coverage_dashboard(requester=False)
        left, right = '10.10.10.4/31', '10.10.10.112/32'
        grant = {'vrf': 'core', 'cidr': '10.10.0.0/16', 'department_code': None,
                 'actions': ['read', 'history'], 'group_name': '운영팀', 'group_id': 'ops'}
        read = dict(grant, actions=['read'])
        session = {'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'actions': grant['actions'],
                   'vrfs': ['core'], 'vrf_scopes': {'core': '10.10.0.0/16'},
                   'write_enabled': False, 'groups': [], 'grants': [read, dict(grant, cidr=right),
                       dict(grant, cidr='10.10.10.5/32'), dict(grant, cidr=left), dict(grant, department_code='SEC')]}
        p.route('**/api/v2/session', lambda r: r.fulfill(json=session))
        p.locator('#refresh').click()
        panel = p.get_by_role('region', name='발행 시점 원장 대조')
        select = panel.get_by_role('combobox', name='대조 가능 범위')
        expect(select.locator('option')).to_have_text([left, right])
        run = panel.get_by_role('button', name='발행 시점 대조')
        requests = []

        def respond(r):
            params = parse_qs(urlsplit(r.request.url).query)
            cidr = params['cidr'][0]
            requests.append((cidr, params.get('include_matches')))
            if 'include_matches' in params:
                r.fulfill(json={'vrf': 'core', 'cidr': cidr, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                                'matched_count': 1, 'matched_ips': ['10.10.10.112'], 'difference_count': 0,
                                'history_incomplete_count': 0, 'details': []})
                return
            r.fulfill(json={'vrf': 'core', 'cidr': cidr, 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                            'matched_count': 0, 'difference_count': 1, 'history_incomplete_count': 0,
                            'details': [{'ip': cidr.split('/')[0], 'reason': 'MISSING', 'ledger_status': 'COMPLETE',
                                         'published_memberships': 0, 'changed_fields': []}]})

        p.route('**/api/v2/dashboard/verification?*', respond)
        for action in ('select', 'recheck', 'revoke'):
            p.evaluate('''() => {
                const original = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await original.call(this);
                    if (!this.url.includes('/dashboard/verification?')) return data;
                    Response.prototype.json = original;
                    return new Promise(resolve => { window.releaseCheck = () => resolve(data); });
                };
            }''')
            if action == 'select':
                run.press('Enter')
            else:
                panel.get_by_role('button', name='최신 집계로 같은 범위 재대조').press('Enter')
            p.wait_for_function('() => Boolean(window.releaseCheck)')
            expect(run).to_be_disabled()
            if action == 'revoke':
                session.update(actions=['read'], grants=[read])
                with p.expect_response('**/api/v2/dashboard?*'):
                    p.locator('#refresh').click()
                expect(p.locator('#dash-grid [data-host]')).to_have_count(5)
            else:
                if action == 'recheck':
                    select.select_option(left)
                select.select_option(right)
                expect(run).to_be_enabled()
                run.press('Enter')
                expect(panel.locator('[data-issue]')).to_contain_text('10.10.10.112')
            p.evaluate('() => { window.releaseCheck(); delete window.releaseCheck; }')
            if action == 'revoke':
                expect(p.locator('#dash-verify')).to_be_empty()
                expect(panel).to_be_hidden()
            else:
                expect(panel.locator('.verify-delta')).to_have_count(0)
                expect(panel.locator('[data-issue]')).to_contain_text('10.10.10.112')
                expect(panel).not_to_contain_text('대조하지 못했습니다')
        self.assertEqual(requests, [(left, None), (right, None), (right, ['true']), (right, None), (right, ['true'])])

    def test_dashboard_coverage_handoff_copies_only_the_complete_live_block(self):
        from tests.portal_browser import SUBNET, address

        basis = '2026-12-17T16:00:00.123456Z'
        p, items = self.open_coverage_dashboard(requester=False, map_time=lambda: basis)
        panel = p.locator('#dashboard #coverage-handoff')
        expect(panel).to_have_count(0)
        # Five addresses were published, but the current read includes all 256.
        items[:] = [address('core', n) for n in range(256)]
        items[112].update(covered=True, coverage_reason=None, activity='QUIET', reason=None)
        items[4].update(covered=False, coverage_reason='OUTAGE')  # SEEN is the only gap.
        items.reverse()
        with p.expect_request('**/addresses?*') as read:
            p.locator('#dash-reload').click()
        self.assertEqual(parse_qs(urlsplit(read.value.url).query),
                         {'vrf': ['core'], 'cidr': [SUBNET], 'limit': ['500']})
        expect(p.locator('#dash-grid button')).to_have_count(256)
        expect(p.locator('#dash-grid [data-gap]')).to_have_text(['4'])
        self.assertEqual(panel.count(), 1)
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => copies.push(text)}});
        }''')
        requests = []
        p.on('request', lambda req: requests.append(urlsplit(req.url).path))
        p.keyboard.press('Tab')
        expect(panel.locator('summary')).to_be_focused()
        p.keyboard.press('Enter')
        expect(panel).to_contain_text('2026-12-18 01:00:00.123456 KST')
        field = panel.get_by_role('textbox', name='운영자에게 전달할 대역 조회 조건')
        args = f'--vrf core --cidr {SUBNET} --as-of {basis}'
        expect(field).to_have_value(args)
        expect(field).not_to_be_editable()
        for width in (1366, 320):
            p.set_viewport_size({'width': width, 'height': 720})
            self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
            self.assertTrue(field.evaluate('''e => e.scrollWidth <= e.clientWidth && e.scrollHeight <= e.clientHeight &&
                e.getBoundingClientRect().left >= 0 && e.getBoundingClientRect().right <= innerWidth'''))
        p.keyboard.press('Tab')
        expect(field).to_be_focused()
        p.keyboard.press('Tab')
        copy = panel.get_by_role('button', name='대역 조회 조건 복사')
        expect(copy).to_be_focused()
        copy.dispatch_event('click')
        self.assertEqual(p.evaluate('copies'), [])
        p.keyboard.press('Space')
        expect(panel.get_by_role('status')).to_contain_text('복사했습니다')
        self.assertEqual(p.evaluate('copies'), [args])
        self.assertEqual(requests, [])

    def test_dashboard_coverage_handoff_requires_both_https_and_account_mode(self):
        from tests.portal_browser import address

        for origin, account in [('https://atlas.invalid', False), ('http://atlas.invalid', True)]:
            with self.subTest(origin=origin, account=account):
                p, items = self.open_coverage_dashboard(origin=origin, account=account)
                items[:] = [address('core', n) for n in range(256)]
                p.locator('#dash-reload').click()
                expect(p.locator('#dash-grid button')).to_have_count(256)
                expect(p.locator('#dash-grid [data-gap]')).to_have_text(['112'])
                expect(p.locator('#coverage-handoff')).to_have_count(0)
                p.locator('[data-host="112"]').click()
                expect(p.locator('#ip')).to_have_text('10.10.10.112')
                expect(p.locator('#coverage-handoff')).to_have_count(0)

    def test_dashboard_coverage_handoff_retires_incomplete_and_invalid_reads(self):
        from tests.portal_browser import address

        basis = NOW
        p, items = self.open_coverage_dashboard(requester=False, map_time=lambda: basis)
        reload = p.locator('#dash-reload')
        panel = p.locator('#dashboard #coverage-handoff')
        items[:] = [address('core', n) for n in range(256)]
        reload.click()
        expect(panel).to_be_visible()
        pending = []

        def hold(route):
            pending.append(route)
            p.evaluate('window.heldAddressRead = true')

        p.route('**/api/v2/addresses?*', hold, times=1)
        reload.click()
        p.wait_for_function('() => window.heldAddressRead')
        expect(panel).to_have_count(0)
        pending.pop().fulfill(json={'as_of': basis, 'vrf': 'core', 'next_cursor': 'more', 'items': items})
        expect(p.locator('#dash-live')).to_contain_text('현재 주소를 확인하지 못했습니다')
        expect(panel).to_have_count(0)
        items[-1] = items[0]
        reload.click()
        expect(reload).to_be_enabled()
        expect(p.locator('#dash-grid')).to_be_empty()
        expect(panel).to_have_count(0)
        items.pop()
        reload.click()
        expect(p.locator('#dash-grid button')).to_have_count(255)
        expect(p.locator('#dash-grid [data-gap]')).to_have_text(['112'])
        expect(panel).to_have_count(0)
        items.append(address('core', 255))
        basis = '2026-12-17T16:00:00.1234567Z'
        reload.click()
        expect(p.locator('#dash-grid button')).to_have_count(256)
        expect(panel).to_have_count(0)
        basis = NOW
        reload.click()
        expect(panel).to_be_visible()
        items[112].update(covered=True, coverage_reason=None, activity='QUIET', reason=None)
        reload.click()
        expect(p.locator('#dash-grid button')).to_have_count(256)
        expect(p.locator('#dash-grid [data-gap]')).to_have_count(0)
        expect(panel).to_have_count(0)

    def test_dashboard_coverage_handoff_does_not_race_single_address_copy(self):
        from tests.portal_browser import SUBNET, address

        p, items = self.open_coverage_dashboard()
        items[:] = [address('core', n) for n in range(256)]
        p.locator('#dash-reload').click()
        panel = p.locator('#dashboard #coverage-handoff')
        panel.locator('summary').click()
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText(text) {
                copies.push(text);
                return new Promise((ok, fail) => { window.denyCopy = fail; });
            }}});
        }''')
        panel.locator('button').click()
        expect(panel.locator('button')).to_be_disabled()
        p.locator('[data-host="112"]').click()
        single = p.locator('#evidence #coverage-handoff')
        single.locator('summary').click()
        expect(panel).to_have_count(0)
        copy = single.locator('button')
        copy.click()
        expect(single.get_by_role('status')).to_contain_text('다시 시도')
        p.evaluate('denyCopy()')
        expect(copy).to_be_focused()
        expect(single.get_by_role('status')).to_contain_text('다시 시도')
        copy.click()
        p.evaluate('denyCopy()')
        expect(single.get_by_role('status')).to_contain_text('직접 복사')
        self.assertEqual(p.evaluate('copies'), [f'--vrf core --cidr {SUBNET} --as-of {NOW}',
                                                f'--vrf core --ip 10.10.10.112 --as-of {NOW}'])

    def test_dashboard_coverage_is_independent_of_published_unknown_and_cell_state(self):
        p, _ = self.open_coverage_dashboard(requester=False)
        published = p.locator('[data-signal=UNKNOWN]')
        self.assertEqual(published.locator('span').inner_text(), '판정 불가')
        expect(published.locator('strong')).to_have_text('0')
        expect(p.locator('[data-open=UNKNOWN]')).to_be_disabled()
        expect(p.locator('#dash-live')).to_contain_text('위 집계와 수량 차이')
        expect(p.locator('#dash-grid [data-gap]')).to_have_text(['2', '4', '112'])
        expect(p.locator('#dash-grid span')).to_have_count(251)
        expect(p.locator('[data-host="2"]')).to_have_attribute('data-state', 'assignedSeen')
        expect(p.locator('[data-host="4"]')).to_have_attribute('data-state', 'freeSeen')
        expect(p.locator('[data-host="112"]')).to_have_attribute('data-state', 'UNKNOWN')
        expect(p.locator('[data-host="6"]')).to_have_attribute('data-state', 'unverified')
        jumps = p.locator('#dash-coverage button')
        expect(jumps).to_have_text(['수집 불완전 3개', '그중 관측 2개'])
        reads = []
        p.on('request', lambda req: reads.append(req.method) if '/addresses?' in req.url else None)
        for width in (1366, 320):
            p.set_viewport_size({'width': width, 'height': 700})
            self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
            for index, host in [(0, 2), (1, 4), (0, 112), (1, 2)]:
                jumps.nth(index).press('Enter')
                target = p.locator(f'[data-host="{host}"]')
                expect(target).to_be_focused()
                expect(target).to_be_in_viewport(ratio=1)
                expect(p.locator('#dash-grid [tabindex="0"]')).to_have_count(1)
                self.assertIn('수집 불완전', target.get_attribute('aria-label'))
                # Scrolling a shortcut target into view can move a different IP under the pointer.
                p.locator('[data-host="5"]').dispatch_event('mouseenter')
                self.assertIn(f'10.10.10.{host} ·', p.locator('#dash-hover').inner_text())
                expect(p.locator('#dash-hover')).to_contain_text('수집 불완전')
            p.keyboard.press('ArrowRight')
            expect(p.locator('[data-host="4"]')).to_be_focused()
            p.keyboard.press('ArrowRight')
            expect(p.locator('[data-host="5"]')).to_be_focused()
            expect(p.locator('#dash-hover')).not_to_contain_text('수집 불완전')
            jumps.last.click()
            expect(p.locator('[data-host="2"]')).to_be_focused()
            p.locator('[data-host="112"]').focus()
        self.assertEqual(reads, [])
        jumps.last.click()
        p.keyboard.press('Enter')
        expect(p.locator('#ip')).to_have_text('10.10.10.2')
        expect(p.locator('#evidence')).to_contain_text('DELAYED')
        expect(p.locator('#request')).to_be_hidden()
        self.assertEqual(reads, ['GET'])

    def test_dashboard_coverage_caption_returns_to_stationary_pointer_after_keyboard_exit(self):
        p, _ = self.open_coverage_dashboard(requester=False)
        p.set_viewport_size({'width': 1366, 'height': 1300})
        jump = p.locator('#dash-coverage button').last
        caption = p.locator('#dash-hover')
        gap, covered = p.locator('[data-host="2"]'), p.locator('[data-host="5"]')
        jump.press('Enter')
        expect(gap).to_be_focused()
        covered.hover()
        self.assertEqual(caption.inner_text(), gap.get_attribute('title'))
        p.keyboard.press('Shift+Tab')
        expect(jump).to_be_focused()
        self.assertTrue(covered.evaluate('e => e.matches(":hover")'))
        self.assertEqual(caption.inner_text(), covered.get_attribute('title'))
        expect(caption).not_to_contain_text('수집 불완전')
        p.keyboard.press('Tab')
        expect(gap).to_be_focused()
        self.assertEqual(caption.inner_text(), gap.get_attribute('title'))
        jump.hover()
        p.keyboard.press('Shift+Tab')
        expect(jump).to_be_focused()
        self.assertNotIn('10.10.10.', caption.inner_text())

    def test_dashboard_coverage_reload_retires_evidence_and_preserves_the_published_generation(self):
        p, items = self.open_coverage_dashboard()
        reload = p.get_by_role('button', name='원장만 새로고침')
        self.assertEqual(reload.count(), 1)
        p.locator('#dash-order').select_option('UNKNOWN')
        self.assertIn('발행 집계', p.locator('#dash-insight').inner_text())
        p.locator('#dash-demand').fill('1')
        expect(p.locator('#dash-grid [data-match]')).to_have_text(['6'])
        coverage = p.locator('#dash-coverage')
        stale = coverage.locator('button').last.element_handle()
        previous = p.locator('[data-host="4"]').element_handle()
        reads = []
        p.on('request', lambda req: reads.append((req.method, urlsplit(req.url)))
             if '/addresses?' in req.url or '/dashboard?' in req.url else None)
        pending = []

        def hold(route):
            pending.append(route)
            p.evaluate('window.heldAddressRead = true')

        p.route('**/api/v2/addresses?*', hold, times=1)
        reload.press('Enter')
        p.wait_for_function('() => window.heldAddressRead')
        expect(p.locator('#dash-live')).to_contain_text('확인하고 있습니다')
        expect(reload).to_be_disabled()
        expect(coverage).to_be_empty()
        expect(p.locator('#dash-grid')).to_be_empty()
        expect(p.locator('#dash-proposal')).to_be_empty()
        reload.dispatch_event('click')
        p.locator('#dash-demand').fill('2')
        self.assertEqual(len(reads), 1)
        # Invalid block: no partial warning, host or suggestion is usable.
        pending.pop().fulfill(json={'vrf': 'core', 'as_of': NOW, 'items': items + [items[0]], 'next_cursor': None})
        expect(p.locator('#dash-live')).to_contain_text('현재 주소를 확인하지 못했습니다')
        expect(coverage).to_be_empty()
        expect(p.locator('#dash-grid')).to_be_empty()
        expect(reload).to_be_enabled()
        for row in items:
            row.update(covered=True, coverage_reason=None)
            if row['activity'] == 'UNKNOWN':
                row.update(activity='QUIET', reason=None)
        reload.click()
        expect(p.locator('#dash-grid button')).to_have_count(len(items))
        expect(coverage).to_be_empty()
        expect(p.locator('#dash-grid [data-gap]')).to_have_count(0)
        expect(p.locator('#dash-proposal')).to_contain_text('연속 2개 검토 구간 없음')
        expect(p.locator('#dash-order')).to_have_value('UNKNOWN')
        expect(p.locator('#as-of')).to_contain_text('세대 7')
        expect(p.locator('[data-open=UNKNOWN]')).to_be_disabled()
        stale.evaluate('e => e.click()')
        previous.evaluate('e => { e.dispatchEvent(new MouseEvent("mouseenter")); e.click(); }')
        expect(p.locator('#dash-hover')).not_to_contain_text('수집 불완전')
        expect(reload).to_be_focused()
        self.assertEqual(len(reads), 2)
        for method, url in reads:
            self.assertEqual((method, url.path), ('GET', '/api/v2/addresses'))
            self.assertEqual(parse_qs(url.query), {'vrf': ['core'], 'cidr': ['10.10.10.0/24'],
                                                   'limit': ['500'], 'review': ['true']})

    def open_department_review(self, *, requester=False, review_time=lambda: NOW, **options):
        from tests.portal_browser import SUBNET

        p, items = self.open_coverage_dashboard(requester=requester, **options)
        blocks = {'vrf': 'core', 'as_of': '2026-12-17T15:59:00Z', 'generation': 7, 'lag_seconds': 60,
                  'group_by': 'block', 'total': 4, 'groups': [
                      {'key': SUBNET, 'allocation': 'FREE', 'activity': state, 'count': 2}
                      for state in ('QUIET', 'SEEN')]}
        p.route('**/api/v2/rollups?*', lambda r: r.fulfill(json=blocks))
        reads = []

        def read(route):
            query = parse_qs(urlsplit(route.request.url).query)
            reads.append(query)
            rows = [row for row in items if all(row[k] == query[k][0]
                    for k in ('department_code', 'allocation', 'activity') if k in query)]
            if query['cidr'] != [SUBNET]:
                rows = [row for row in rows if query['cidr'] == [row['ip'] + '/32']]
            data = {'as_of': review_time(), 'vrf': 'core', 'items': rows, 'next_cursor': None}
            if 'review' in query:
                data['restrictions'] = [{'ip': r['ip'], 'protected': True, 'scheduled': False} for r in rows]
            route.fulfill(json=data)

        p.route('**/api/v2/addresses?*', read)
        p.locator('[data-team="IDC"]').click()
        expect(p.locator('#plan-addresses button')).to_have_text(['10.10.10.6'])
        return p, items, reads

    def test_department_coverage_handoff_uses_one_visible_gap_at_the_review_instant(self):
        at = '2026-12-17T16:01:02.000007Z'
        p, _, reads = self.open_department_review(review_time=lambda: at)
        panel = p.locator('#plan-coverage-handoff')
        expect(panel).to_have_count(0)
        p.locator('#plan-reason').select_option('coverage')
        ips = ['10.10.10.4', '10.10.10.112']
        expect(p.locator('#plan-addresses button')).to_have_text(ips)
        self.assertEqual(panel.count(), 1)
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => copies.push(text)}});
        }''')
        requests = []
        p.on('request', lambda req: requests.append(urlsplit(req.url).path))
        p.set_viewport_size({'width': 320, 'height': 720})
        p.locator('#plan-reload').focus()
        p.keyboard.press('Tab')
        expect(panel.locator('summary')).to_be_focused()
        p.keyboard.press('Enter')
        expect(panel).to_contain_text('2026-12-18 01:01:02.000007 KST')
        p.keyboard.press('Tab')
        picker = panel.get_by_role('combobox', name='점검할 IP')
        expect(picker).to_be_focused()
        self.assertEqual(picker.locator('option').evaluate_all('opts => opts.map(o => o.value)'), ['', *ips])
        expect(picker).to_have_value('')
        expect(panel.locator('textarea,button')).to_have_count(0)
        p.keyboard.press('End')
        expect(picker).to_have_value(ips[-1])
        field = panel.get_by_role('textbox', name='운영자에게 전달할 IP 조회 조건')
        args = f'--vrf core --ip {ips[-1]} --as-of {at}'
        expect(field).to_have_value(args)
        expect(field).not_to_be_editable()
        self.assertEqual(p.evaluate('copies'), [])
        for width in (320, 721, 1366):
            p.set_viewport_size({'width': width, 'height': 720})
            for el in (p.locator('#plan-inspection'), panel, picker, field, panel.locator('button')):
                self.assertTrue(el.evaluate('''e => e.scrollWidth <= e.clientWidth &&
                    e.getBoundingClientRect().left >= 0 && e.getBoundingClientRect().right <= innerWidth'''), width)
            self.assertTrue(field.evaluate('e => e.scrollHeight <= e.clientHeight'))
        p.keyboard.press('Tab')
        expect(field).to_be_focused()
        p.keyboard.press('Tab')
        expect(panel.get_by_role('button', name='조회 조건 복사')).to_be_focused()
        p.keyboard.press('Space')
        expect(panel.get_by_role('status')).to_contain_text('복사했습니다')
        self.assertEqual(p.evaluate('copies'), [args])
        picker.select_option(ips[0])
        expect(field).to_have_value(f'--vrf core --ip {ips[0]} --as-of {at}')
        expect(panel.get_by_role('status')).to_be_empty()
        picker.select_option('')
        expect(panel.locator('textarea,button')).to_have_count(0)
        self.assertEqual(requests, [])
        self.assertEqual(len(reads), 2)

    def test_department_coverage_handoff_matches_public_planning_roles(self):
        p, items, reads = self.open_department_review()
        p.keyboard.press('Escape')
        # Both managing and using drills read all five rows, including .2 from SEC.
        # The public manager of .112 is now masked, despite the older published counts.
        for row in items:
            if row['ip'] in ('10.10.10.2', '10.10.10.112'):
                row.update(managing_department_code=None, managing_department_name=None)

        def rollup(route):
            role = parse_qs(urlsplit(route.request.url).query)['group_by'][0]
            if role == 'block':
                return route.fallback()
            free = None if role == 'using' else 'IDC'
            other = None if role == 'managing' else 'SEC'
            groups = [{'key': free, 'allocation': 'FREE', 'activity': state, 'count': 2}
                      for state in ('QUIET', 'SEEN')]
            groups.append({'key': other, 'allocation': 'ASSIGNED', 'activity': 'SEEN', 'count': 1})
            route.fulfill(json={'vrf': 'core', 'as_of': '2026-12-17T15:59:00Z', 'generation': 7,
                                'lag_seconds': 60, 'group_by': role, 'total': 5, 'groups': groups})

        p.route('**/api/v2/rollups?*', rollup)
        p.locator('#show-plan').click()
        expect(p.locator('#planning')).to_be_visible()
        for role, name, expected in [('managing', 'IDC', ['10.10.10.4']),
                                     ('using', '미지정·비공개', ['10.10.10.4', '10.10.10.112'])]:
            with self.subTest(role=role):
                p.locator(f'[data-basis={role}]').click()
                p.locator('#plan-rows').get_by_role('button', name=name, exact=True).click()
                p.locator('#inspect-plan').click()
                expect(p.locator('#plan-addresses button')).to_have_text(['10.10.10.6'])
                p.locator('#plan-reason').select_option('coverage')
                expect(p.locator('#plan-addresses button')).to_have_text(expected)
                self.assertEqual(reads[-1], {'vrf': ['core'], 'cidr': ['10.10.10.0/24']})
                panel = p.locator('#planning #plan-coverage-handoff')
                panel.locator('summary').click()
                expect(panel.locator('option').filter(has_text='10.10.')).to_have_text(expected)
                panel.locator('select').select_option(expected[-1])
                expect(panel.locator('textarea')).to_have_value(f'--vrf core --ip {expected[-1]} --as-of {NOW}')
                p.keyboard.press('Escape')
                expect(panel).to_have_count(0)

    def test_department_coverage_handoff_retires_pending_copies_on_selection_and_close(self):
        p, _, _ = self.open_department_review()
        p.locator('#plan-reason').select_option('coverage')
        panel = p.locator('#plan-coverage-handoff')
        panel.locator('summary').click()
        p.evaluate('''() => {
            window.copies = [];
            Object.defineProperty(navigator, 'clipboard', {value: {writeText(text) {
                copies.push(text);
                return new Promise((ok, fail) => { window.finishCopy = success => success ? ok() : fail(); });
            }}});
        }''')
        picker, copy = panel.locator('select'), panel.locator('button')
        for success in (True, False):
            picker.select_option('10.10.10.4')
            copy.click()
            expect(copy).to_be_disabled()
            picker.select_option('10.10.10.112')
            copy.click()
            expect(panel.get_by_role('status')).to_contain_text('다시 시도')
            p.evaluate('ok => finishCopy(ok)', success)
            expect(panel.get_by_role('status')).to_contain_text('다시 시도')
            expect(copy).to_be_focused()
        self.assertEqual(p.evaluate('copies'), [f'--vrf core --ip 10.10.10.4 --as-of {NOW}'] * 2)
        copy.click()
        p.evaluate('finishCopy(false)')
        expect(panel.get_by_role('status')).to_contain_text('직접 복사')
        expect(panel.locator('textarea')).to_be_focused()
        copy.click()
        p.keyboard.press('Escape')
        expect(panel).to_have_count(0)
        p.evaluate('finishCopy(true)')
        expect(p.locator('[data-team="IDC"]')).to_be_focused()

    def test_department_coverage_handoff_requires_https_account_and_exact_time(self):
        for options in [{'account': False}, {'origin': 'http://atlas.invalid'},
                        {'review_time': lambda: '2026-12-17T16:00:00.1234567Z'}]:
            with self.subTest(case=next(iter(options))):
                p, _, _ = self.open_department_review(**options)
                p.locator('#plan-reason').select_option('coverage')
                expect(p.locator('#plan-addresses button')).to_have_count(2)
                expect(p.locator('#plan-coverage-handoff')).to_have_count(0)

    def test_department_coverage_includes_seen_without_a_published_unknown_bucket(self):
        p, items, reads = self.open_department_review()
        reason, table = p.locator('#plan-reason'), p.locator('#plan-addresses')
        self.assertEqual(reason.locator('option[value=coverage]').count(), 1)
        expect(reason.locator('[value=freeUnknown]')).to_have_count(0)
        items[0].update(coverage_reason='SAMPLED', allocation='RESERVED', purpose='담당자 확인 필요')
        reason.select_option('coverage')
        expect(table.locator('button')).to_have_text(['10.10.10.4', '10.10.10.112'])
        self.assertEqual(reads[-1], {'vrf': ['core'], 'cidr': ['10.10.10.0/24'], 'department_code': ['IDC']})
        expect(p.locator('#plan-block option:checked')).to_contain_text('전체 4개')
        expect(p.locator('#plan-live-time')).to_contain_text('부서 주소 4개 · 수집 불완전 2개 · 그중 관측 1개')
        expect(p.locator('#plan-live-time')).not_to_contain_text('다릅니다')
        for row, texts in zip(table.locator('tbody tr').all(), [
                ('미할당 · 관측', 'OUTAGE', '장애 구간', '보호 정보 미확인'),
                ('예약 · 판정 불가', 'SAMPLED', '표본')], strict=True):
            for text in texts:
                self.assertIn(text, row.inner_text())
        self.assertNotIn('DELAYED', table.inner_text())
        for width in (1366, 721, 320):
            p.set_viewport_size({'width': width, 'height': 760})
            for selector in ('#plan-inspection', '#plan-addresses'):
                self.assertTrue(p.locator(selector).evaluate('e => e.scrollWidth <= e.clientWidth'))
            self.assertTrue(table.locator('button').evaluate_all('''buttons => buttons.every(b => {
                const text = document.createRange();
                text.selectNodeContents(b);
                return text.getClientRects().length === 1 && b.scrollWidth <= b.clientWidth;
            })'''), width)
        table.locator('button').first.press('Enter')
        expect(p.locator('#ip')).to_have_text('10.10.10.4')
        expect(p.locator('#evidence')).to_contain_text('장애 구간')
        expect(p.locator('#request')).to_be_hidden()

    def test_department_coverage_reload_clears_stale_rows_and_keeps_the_selected_snapshot(self):
        p, items, reads = self.open_department_review(requester=True)
        dialog = p.locator('#plan-inspection')
        refresh = dialog.get_by_role('button', name='원장만 새로고침')
        table, status = p.locator('#plan-addresses'), p.locator('#plan-live-time')
        p.locator('#plan-reason').select_option('coverage')
        expect(table.locator('button')).to_have_count(2)
        expect(table).to_contain_text('보호·의존성 차단')
        expect(table).to_contain_text('운영자에게')
        self.assertNotIn('SOURCE_DOWN', table.inner_text())
        self.assertEqual(refresh.count(), 1)
        self.assertEqual(reads[-1]['review'], ['true'])
        old = table.locator('button').first.element_handle()
        panel = dialog.locator('#plan-coverage-handoff')
        panel.locator('summary').click()
        panel.locator('select').select_option('10.10.10.4')
        expect(panel.locator('textarea')).to_be_visible()
        # Neither an empty nor a nonempty partial response can establish the handoff list.
        for partial in ([items[0]], []):
            def truncated(route, *, rows=partial):
                reads.append(parse_qs(urlsplit(route.request.url).query))
                route.fulfill(json={'as_of': NOW, 'vrf': 'core', 'items': rows, 'restrictions': [], 'next_cursor': 'more'})

            p.route('**/api/v2/addresses?*', truncated, times=1)
            with p.expect_response('**/addresses?*'):
                refresh.press('Enter')
            expect(refresh).to_be_enabled()
            expect(status).to_contain_text('응답을 확인하지 못했습니다')
            expect(panel).to_have_count(0)
            expect(table).to_be_empty()
            self.assertEqual(reads[-1], reads[-2])
        old.evaluate('b => b.click()')
        expect(dialog).to_be_visible()
        items[:] = [row for row in items if row['covered']]
        refresh.click()
        expect(status).to_contain_text('부서 주소 2개 · 수집 불완전 0개')
        expect(panel).to_have_count(0)
        expect(status).to_contain_text('집계 4개와 다릅니다')
        expect(table).to_contain_text('수집이 불완전한 주소가 없습니다')
        self.assertEqual(reads[-1], reads[-2])
        expect(p.locator('#plan-snapshot')).to_contain_text('세대 7')
        items.clear()
        refresh.click()
        expect(status).to_contain_text('부서 주소 0개')
        self.assertNotIn('수집 불완전 0개', status.inner_text())
        self.assertIn('수집 상태 확인 불가', status.inner_text())
        expect(table).to_contain_text('현재 조건에 맞는 주소가 없습니다')
        p.keyboard.press('Escape')
        expect(dialog).to_have_count(0)
        expect(p.locator('[data-team="IDC"]')).to_be_focused()

    def hold_department_refresh(self, p):
        p.evaluate('''() => {
            const original = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await original.call(this);
                if (!this.url.includes('/api/v2/addresses?')) return data;
                Response.prototype.json = original;
                return new Promise(resolve => { window.releaseCoverage = () => resolve(data); });
            };
        }''')
        p.locator('#plan-reload').press('Enter')
        p.wait_for_function('() => Boolean(window.releaseCoverage)')
        expect(p.locator('#plan-coverage-handoff')).to_have_count(0)

    def test_department_coverage_handoff_rejects_retired_dialog_and_lost_access(self):
        at = NOW
        p, items, _ = self.open_department_review(review_time=lambda: at)
        reason, panel = p.locator('#plan-reason'), p.locator('#plan-coverage-handoff')
        reason.select_option('coverage')
        expect(panel).to_be_visible()
        self.hold_department_refresh(p)
        p.keyboard.press('Escape')
        at = '2026-12-17T16:01:02.000009Z'
        items[:] = [row for row in items if row['ip'] != '10.10.10.4']
        p.locator('[data-team="IDC"]').click()
        expect(p.locator('#plan-addresses button')).to_have_text(['10.10.10.6'])
        reason.select_option('coverage')
        panel.locator('summary').click()
        panel.locator('select').select_option('10.10.10.112')
        p.evaluate('releaseCoverage()')
        expect(panel.locator('textarea')).to_have_value(f'--vrf core --ip 10.10.10.112 --as-of {at}')
        expect(panel.locator('option')).to_have_count(2)
        expect(p.locator('#plan-addresses button')).to_have_text(['10.10.10.112'])
        p.route('**/api/v2/session', lambda r: r.fulfill(json={
            'as_of': at, 'subject': 'operator', 'name': '담당자', 'revision': 9, 'actions': [], 'vrfs': [],
            'vrf_scopes': {}, 'write_enabled': False, 'groups': [], 'grants': []}))
        p.route('**/api/v2/addresses?*', lambda r: r.fulfill(
            status=403, headers={'X-Access-Revision': '9'}, json={'code': 'FORBIDDEN'}), times=1)
        p.locator('#plan-reload').click()
        expect(p.locator('#message')).to_contain_text('조회 권한이 없습니다')
        expect(p.locator('#plan-inspection, .coverage-handoff')).to_have_count(0)

    def test_department_coverage_late_response_cannot_repopulate_another_condition(self):
        p, _, reads = self.open_department_review()
        reason, refresh = p.locator('#plan-reason'), p.locator('#plan-reload')
        table = p.locator('#plan-addresses')
        reason.select_option('coverage')
        expect(table.locator('button')).to_have_count(2)
        self.hold_department_refresh(p)
        expect(refresh).to_be_disabled()
        expect(table).to_be_empty()
        refresh.dispatch_event('click')
        reason.select_option('freeSeen')
        # The existing activity view preserves the fixture's reverse response order.
        expect(table.locator('button')).to_have_text(['10.10.10.5', '10.10.10.4'])
        p.evaluate('releaseCoverage()')
        expect(table.locator('button')).to_have_text(['10.10.10.5', '10.10.10.4'])
        expect(p.locator('#plan-coverage-handoff')).to_have_count(0)
        expect(table.locator('.coverage-advice')).to_have_count(0)
        expect(refresh).to_be_enabled()
        retired = refresh.element_handle()
        p.keyboard.press('Escape')
        expect(p.locator('#plan-inspection')).to_have_count(0)
        retired.evaluate('e => e.click()')
        expect(p.locator('#dashboard')).to_be_visible()
        self.assertEqual(len(reads), 4)

    def test_managed_map_counts_visible_ips_once_and_keeps_overlapping_reasons(self):
        from tests.portal_browser import address, cell

        # Sparse, unordered response: not every readable row belongs to a managed range.
        rows: dict[int, dict] = {n: {**address('core', n), 'pool_managed': True} for n in (7, 4, 6, 8, 9, 10, 12, 15)}
        rows[4].update(covered=False, coverage_reason='OUTAGE', future_reserved=True)
        rows[8].update(allocation='BLOCKED', valid_from=NOW, release_hold={'release_id': CURRENT, 'eligible_at': NOW})
        rows[9].update(allocation='RESERVED', valid_from=NOW)
        rows[12].update(covered=False, coverage_reason='NO_SCOPE', activity='UNKNOWN', reason='COVERAGE_GAP')
        rows[15].update(allocation='BLOCKED', valid_from=NOW)
        flags = [{'ip': row['ip'], 'protected': i == 4, 'scheduled': i in (4, 6)}
                 for i, row in reversed(rows.items()) if i != 10]
        page = self.open_map([*rows.values(), address('core', 11)], flags=flags)
        guide = page.get_by_role('group', name='IP 사용 등록', exact=True)
        expect(guide).to_contain_text('관리 IP 8개', timeout=1200)
        for text in ('미할당 5개', '검토 후보 1개', '보류 4개', 'IP별 중복 가능'):
            expect(guide).to_contain_text(text)
        expect(guide.locator('option')).to_have_text(['10.10.10.7'])
        expect(guide).not_to_contain_text('10.10.10.11')
        requests = []
        page.on('request', lambda r: requests.append((r.method, urlsplit(r.url).path)) if '/api/v2/' in r.url else None)
        for width in (320, 768, 1366):
            page.set_viewport_size({'width': width, 'height': 800})
            for reason, host in [('수집 불완전 2개', 12), ('필수 범위 미등록 1개', 12), ('최근 관측 1개', 4),
                                 ('수집 장애 1개', 4), ('향후 예약 1개', 4), ('보호·의존성 1개', 4),
                                 ('예정 구간 1개', 6), ('보호·예정 미확인 1개', 10), ('반납 유예 1개', 8),
                                 ('예약 중 1개', 9), ('할당 제외 1개', 15), ('다음 후보 IP', 7)]:
                guide.get_by_role('button', name=reason).press('Enter')
                expect(cell(page, host)).to_be_focused()
                expect(cell(page, host)).to_be_visible()
                expect(page.locator('#ip')).to_have_text(rows[host]['ip'])
                if host == 4:
                    for detail in ('최근 30일 내 관측', '수집 장애', '보호 정책', '향후 예약'):
                        expect(page.locator('#assignment-hold')).to_contain_text(detail)
            expect(page.locator('#request')).to_be_enabled()
            self.assertTrue(guide.evaluate('''g => document.documentElement.scrollWidth <= innerWidth &&
                [g, ...g.querySelectorAll('button, label, select')].every(e => e.scrollWidth <= e.clientWidth + 1)'''))
            cell(page, 7).press('Home')
        # Trusted keyboard activity may touch the account, never the ledger.
        self.assertFalse(set(requests) - {('POST', '/api/v2/auth/touch')})
        expect(page.locator('#change')).to_be_hidden()

    def test_managed_candidate_jump_follows_map_not_dropdown_and_retires_on_reload(self):
        from tests.portal_browser import address, cell

        items = [dict(address('core', i), pool_managed=True) for i in (221, 4, 31, 7)]
        flags = [{'ip': row['ip'], 'protected': False, 'scheduled': False} for row in items]
        page = self.open_map(items, flags=flags)
        page.set_viewport_size({'width': 320, 'height': 780})
        picker, jump = page.locator('#usage-picker'), page.locator('#usage-next')
        picker.press('End')
        expect(picker).to_have_value('10.10.10.221')
        for n in (7, 31, 221, 7):
            expect(jump).to_have_text(f'다음 후보 IP · 10.10.10.{n} →')
            jump.press('Enter')
            expect(cell(page, n)).to_be_focused()
            expect(picker).to_have_value(f'10.10.10.{n}')
        old_jump = jump.element_handle()
        old_reason = page.locator('.usage-reasons button').element_handle()
        flags.clear()
        page.locator('#refresh').click()
        guide = page.locator('.usage-picker')
        expect(guide).to_contain_text('보호·예정 미확인 4개')
        expect(guide).to_contain_text('보류 4개')
        expect(jump).to_have_count(0)
        expect(picker).to_have_count(0)
        expect(page.locator('#request')).to_be_disabled()
        for old in (old_jump, old_reason):
            old.evaluate('el => el.click()')
            expect(page.locator('#ip')).to_have_text('10.10.10.7')

    def test_managed_usage_guide_selects_only_reviewed_candidates_and_keeps_purpose(self):
        from tests.portal_browser import address, cell

        items = [dict(address('core', i), pool_managed=True) for i in (2, 4, 6, 7, 8, 9, 10, 112)]
        items[2]['future_reserved'] = True
        flags = [{'ip': row['ip'], 'protected': i == 8, 'scheduled': i == 9}
                 for i, row in zip((2, 4, 6, 7, 8, 9), items[:6], strict=True)]
        p = self.open_map(items, flags=flags)
        p.set_viewport_size({'width': 320, 'height': 780})
        guide = p.get_by_role('group', name='IP 사용 등록', exact=True)
        expect(guide).to_be_visible(timeout=1200)
        expect(p.locator('#usage-card')).to_contain_text('사용 등록됨')
        expect(p.locator('#usage-card')).to_contain_text('<img src=x>')
        expect(p.locator('#usage-card img')).to_have_count(0)
        expect(guide.locator('option')).to_have_text(['10.10.10.7'])
        jump = guide.get_by_role('button', name='IP 선택')
        jump.press('Enter')
        expect(p.locator('#ip')).to_have_text('10.10.10.7')
        expect(p.locator('#request')).to_be_focused()
        p.keyboard.press('Enter')
        expect(p.locator('#change-title')).to_have_text('IP 사용 등록')
        expect(p.locator('#purpose')).to_be_focused()
        expect(p.locator('#usage-guide')).to_contain_text('승인 후')
        expect(p.locator('#usage-guide')).to_contain_text('720시간')
        expect(p.locator('#usage-guide')).to_contain_text('예정 구간')
        expect(p.locator('#usage-guide')).to_contain_text('최대 24시간')
        expect(p.locator('#target-department')).to_have_value('IDC')
        expect(p.locator('#target-department')).to_have_accessible_name('사용 부서 코드 (배정 부서로 고정)')
        expect(p.locator('#target-department')).not_to_be_editable()
        p.locator('#purpose').fill('사내 업무 포털 · 운영 1호기')
        p.locator('#action').select_option('RESERVE')
        expect(p.locator('#usage-guide')).to_contain_text('예약')
        expect(p.locator('#purpose-help')).to_contain_text('예약 기간')
        p.locator('#action').select_option('ASSIGN')
        expect(p.locator('#purpose')).to_have_value('사내 업무 포털 · 운영 1호기')
        self.assertEqual(parse_qs(urlsplit(p.url).query), {
            'vrf': ['core'], 'cidr': ['10.10.10.0/24'], 'ip': ['10.10.10.7'], 'mode': ['allocation']})
        self.assertTrue(p.locator('#change').evaluate('e=>e.scrollWidth<=e.clientWidth'))
        p.keyboard.press('Escape')
        p.locator('#slice').select_option('2')
        expect(p.locator('#ip')).to_have_text('10.10.10.8')
        expect(p.locator('#usage-card')).to_contain_text('보호')
        for host, notice in [(8, '보호'), (9, '예정'), (10, '미확인')]:
            cell(p, host).click()
            expect(p.locator('#request')).to_be_disabled()
            expect(p.locator('#assignment-hold')).to_contain_text(notice)
            p.locator('#request').dispatch_event('click')
            expect(p.locator('#change')).not_to_be_visible()
        p.locator('#slice').select_option('0')
        cell(p, 112).click()
        expect(p.locator('#request')).to_be_disabled()
        old = jump.element_handle()
        p.locator('#as-of-input').fill('2026-12-14T23:00:00')
        p.get_by_role('button', name='필터 적용').click()
        expect(p.locator('#as-of')).to_contain_text('과거 조회')
        old.evaluate('b=>b.click()')
        expect(guide).to_have_count(0)
        expect(p.locator('#request')).to_be_hidden()
        expect(p.locator('#usage-card')).to_be_hidden()
        reader = self.open_map(items, requester=False)
        expect(reader.locator('#usage-picker')).to_have_count(0)
        expect(reader.locator('#request')).to_be_hidden()
        expect(reader.locator('#usage-card')).to_be_hidden()

    def test_managed_demo_uses_the_same_evidence_for_map_and_picker(self):
        from tests.portal_browser import address, cell

        items = [dict(address('core', i), pool_managed=True) for i in (4, 6, 7, 112, 3)]
        items[1]['future_reserved'] = True
        page = self.open_map(items, account=False)
        expect(page.locator('#usage-picker option')).to_have_text(['10.10.10.7'])
        for host, hold in [(6, '향후 예약'), (4, '최근 30일 내 관측'), (112, '수집 공백')]:
            cell(page, host).click()
            expect(page.locator('#request')).to_be_disabled()
            expect(page.locator('#assignment-hold')).to_contain_text(hold)
            page.locator('#request').dispatch_event('click')
            expect(page.locator('#change')).to_be_hidden()
        cell(page, 7).click()
        page.locator('#request').click()
        expect(page.locator('#purpose')).to_be_focused()
        choices = page.locator('#action option:enabled')
        assert choices.evaluate_all('opts => opts.map(o => o.value)') == ['ASSIGN', 'RESERVE']
        expect(page.locator('#targets option')).to_have_count(1)
        expect(page.locator('#targets option')).to_have_attribute('value', 'IDC')
        page.keyboard.press('Escape')
        cell(page, 3).click()
        page.locator('#request').click()
        expect(choices).to_have_count(1)
        expect(choices).to_have_attribute('value', 'RELEASE')

    def test_managed_same_ip_in_another_vrf_replaces_owner_usage_and_candidates(self):
        from tests.portal_browser import address

        core = [dict(address('core', i), pool_managed=True) for i in (6, 7)]
        lab = [dict(address('lab', i), pool_managed=True, managing_department_code='LAB',
                    managing_department_name='연구소') for i in (6, 7)]
        lab[1].update(allocation='ASSIGNED', using_department_code='LAB', using_department_name='연구소',
                      purpose='연구 전용', valid_from=NOW)
        page = self.open_map(core, lab_items=lab)
        page.locator('#usage-picker').select_option('10.10.10.7')
        jump = page.get_by_role('button', name='IP 선택', exact=True)
        old = jump.element_handle()
        jump.click()
        page.locator('#request').click()
        expect(page.locator('#target-department')).to_have_value('IDC')
        page.locator('#purpose').fill('운영 전용')
        page.keyboard.press('Escape')
        page.locator('#vrf').select_option('lab')
        expect(page.locator('#vrf-name')).to_contain_text('lab')
        expect(page.locator('#usage-picker option')).to_have_text(['10.10.10.6'])
        expect(page.locator('#usage-card')).to_contain_text('연구 전용')
        expect(page.locator('#usage-card')).to_contain_text('LAB')
        expect(page.locator('#request')).to_have_text('반납 검토')
        jump.click()
        old.evaluate('b=>b.click()')
        expect(page.locator('#ip')).to_have_text('10.10.10.6')
        page.locator('#request').click()
        expect(page.locator('#target-department')).to_have_value('LAB')
        expect(page.locator('#purpose')).to_have_value('')

    def test_managed_request_hold(self):
        from tests.portal_browser import address, cell

        gaps = [(10, 'NO_SCOPE', '필수 관측 범위'), (11, 'STALE', '최근 수집 시각'),
                (12, 'INVALID', '유효하지'), (13, 'COVERAGE_GAP', '불완전')]
        items = [
            dict(address('core', i), pool_managed=True, covered=False, activity='UNKNOWN',
                 reason='COVERAGE_GAP', coverage_reason=code) for i, code, _ in gaps
        ] + [
            dict(address('core', 4), pool_managed=True, covered=False, coverage_reason='NO_SCOPE', future_reserved=True),
            dict(address('core', 5), pool_managed=True),
            dict(address('core', 6), pool_managed=True, future_reserved=True),
            dict(address('core', 7), pool_managed=True),
            dict(address('core', 2), pool_managed=True),
            dict(address('core', 8), pool_managed=True, allocation='BLOCKED', valid_from='2026-12-01T00:00:00Z',
                 release_hold={'release_id': CURRENT, 'eligible_at': NOW}),
            address('core', 112),
        ]
        p = self.open_map(items)
        request, notice = p.locator('#request'), p.locator('#assignment-hold')
        for i, code, reason in [*gaps, (4, 'NO_SCOPE', '최근 30일 내 관측'),
                               (5, None, '최근 30일 내 관측'), (6, None, '향후 예약')]:
            cell(p, i).click()
            self.assertTrue(request.is_visible(), i)
            self.assertTrue(request.is_disabled(), i)
            self.assertTrue(notice.is_visible())
            self.assertIn('예약·할당 보류', notice.inner_text())
            self.assertIn(reason, notice.inner_text())
            guidance = notice.inner_text().split('예약·할당 보류: ')[1]
            self.assertEqual(p.locator('#details').inner_text().count(guidance), 1)
            expect(request).to_have_accessible_description(notice.inner_text())
            if code:
                self.assertIn(code, p.locator('#evidence').inner_text())
            if i == 10:
                self.assertNotIn('장애나 범위 누락', p.locator('#evidence').inner_text())
            request.dispatch_event('click')
            self.assertFalse(p.locator('#change').is_visible())
        for i, action in [(7, 'ASSIGN'), (2, 'RELEASE'), (8, 'FINALIZE'), (112, 'DELEGATE')]:
            cell(p, i).click()
            self.assertFalse(notice.is_visible())
            request.click()
            expect(p.locator('#change')).to_be_visible()
            if action == 'DELEGATE':
                p.locator('#action').select_option(action)
            expect(p.locator('#action')).to_have_value(action)
            p.keyboard.press('Escape')
        cell(p, 10).click()
        p.locator('#as-of-input').fill('2026-12-14T23:00:00')
        p.get_by_role('button', name='필터 적용').click()
        expect(p.locator('#as-of')).to_contain_text('과거 조회')
        expect(request).to_be_hidden()
        expect(notice).to_have_count(0)

    def reservation_form(self):
        from tests.portal_browser import address

        p = self.open_map([dict(address('core', 8), pool_managed=True)])
        p.locator('#request').click()
        p.locator('#action').select_option('RESERVE')
        for field, value in [('purpose', '점검'), ('reason', '교체'), ('ticket', 'NOC-94')]:
            p.locator('#' + field).fill(value)
        return p

    def test_reservation_uses_the_ledger_clock_and_blocks_invalid_periods_before_preview(self):
        p = self.reservation_form()
        p.set_viewport_size({'width': 320, 'height': 760})
        p.evaluate('Date.now = () => Date.parse("2032-01-01T00:00:00Z")')
        calls = []

        def preview(route):
            payload = route.request.post_data_json
            calls.append(payload)
            route.fulfill(json={'as_of': NOW, 'payload': payload, 'requester': 'operator', 'status': 'PREVIEW',
                                'affected_count': 1, 'expires_at': None, 'diff_hash': 'a' * 64})

        p.route('**/changes/preview', preview)
        action, button = p.locator('#action'), p.locator('#preview')
        start, end = p.locator('#valid-from'), p.locator('#valid-to')
        guide = p.locator('#reservation-guide')
        expect(button).to_be_disabled(timeout=1000)
        expect(guide).to_contain_text('종료 시각을 입력')
        for lo, hi, issue in [('', '01:00:00', '조회 시각 이후'), ('00:59:59', '02:00:00', '조회 시각 이후'),
                              ('01:00:00', '02:00:00', '조회 시각 이후'), ('01:30:00', '01:30:00', '시작보다 늦게'),
                              ('01:30:00', '01:20:00', '시작보다 늦게')]:
            start.fill('2026-12-18T' + lo if lo else '')
            end.fill('2026-12-18T' + hi)
            expect(guide).to_contain_text(issue)
            expect(button).to_be_disabled()
            p.locator('#draft').evaluate('form => form.requestSubmit()')
        self.assertFalse(calls)
        start.fill('2026-12-18T01:00:01')
        expect(button).to_be_enabled()
        expect(guide).to_contain_text('예약 시작 전')
        expect(guide).to_contain_text('최대 24시간')
        expect(start).to_have_accessible_description(guide.inner_text())
        expect(end).to_have_accessible_description(guide.inner_text())
        for width in (1280, 320):
            p.set_viewport_size({'width': width, 'height': 760})
            self.assertTrue(p.locator('#change').evaluate('''dialog => {
                const box = dialog.getBoundingClientRect();
                const fields = ['valid-from', 'valid-to', 'reservation-guide', 'preview']
                    .map(id => dialog.querySelector('#' + id).getBoundingClientRect());
                return dialog.scrollWidth <= dialog.clientWidth && fields.every((r, i) =>
                    r.width > 0 && r.left >= box.left && r.right <= box.right && (!i || r.top >= fields[i - 1].bottom));
            }'''))
        button.click()
        expect(p.locator('#submit-change')).to_be_visible()
        self.assertEqual(calls[0]['valid_from'], '2026-12-17T16:00:01Z')
        self.assertEqual(calls[0]['valid_to'], '2026-12-17T16:20:00Z')
        expect(p.locator('#diff')).to_contain_text('예약 종료 (제외)')
        expect(p.locator('#diff')).to_contain_text('예약 시작 전')
        start.fill('')
        expect(p.locator('#submit-change')).to_be_hidden()
        expect(guide).to_contain_text('승인 즉시')
        button.click()
        expect(p.locator('#submit-change')).to_be_visible()
        self.assertNotIn('valid_from', calls[1])
        self.assertEqual(calls[1]['valid_to'], '2026-12-17T16:20:00Z')
        expect(p.locator('#diff')).to_contain_text('승인 즉시')
        end.fill('2026-12-18T00:00')
        expect(button).to_be_disabled()
        action.select_option('ASSIGN')
        expect(guide).to_be_hidden()
        expect(button).to_be_enabled()
        button.click()
        expect(p.locator('#submit-change')).to_be_visible()
        self.assertFalse({'valid_from', 'valid_to'}.intersection(calls[2]))
        self.assertEqual([r['action'] for r in calls], ['RESERVE', 'RESERVE', 'ASSIGN'])
        action.select_option('RESERVE')
        p.keyboard.press('Escape')
        expect(guide).to_be_empty()
        expect(p.locator('#request')).to_be_focused()
        p.locator('#request').click()
        expect(guide).to_be_hidden()
        expect(end).to_have_value('')
        expect(p.locator('#submit-change')).to_be_hidden()

    def test_reservation_rejection_allows_correction_but_uncertain_delivery_keeps_the_same_request(self):
        p = self.reservation_form()
        p.route('**/changes/preview', lambda r: r.fulfill(json={
            'as_of': NOW, 'payload': r.request.post_data_json, 'requester': 'operator', 'status': 'PREVIEW',
            'affected_count': 1, 'expires_at': None, 'diff_hash': 'a' * 64}))
        sent = []

        def submit(route):
            request = route.request
            sent.append((request.headers['idempotency-key'], request.post_data_buffer))
            if len(sent) in (1, 3):
                route.fulfill(status=422, json={'code': 'INVALID_INPUT', 'request_id': OTHER})
            elif len(sent) == 4:
                route.fulfill(status=409, json={'code': 'POLICY_STALE', 'request_id': OTHER})
            else:
                route.fulfill(status=503, json={'code': 'UNAVAILABLE', 'request_id': CURRENT})

        p.route('**/api/v2/changes', submit)
        end, send = p.locator('#valid-to'), p.locator('#submit-change')
        end.fill('2026-12-18T01:00:01')
        p.locator('#ticket').press('Enter')
        expect(send).to_be_visible()
        send.evaluate('button => { button.click(); button.click(); }')
        expect(p.locator('#change-error')).to_contain_text('INVALID_INPUT')
        expect(p.locator('#change-error')).to_contain_text('예약 시각', timeout=1000)
        expect(send).to_be_hidden()
        expect(p.locator('#diff')).to_be_empty()
        expect(end).to_be_enabled()
        expect(p.locator('#ticket')).to_have_value('NOC-94')
        end.fill('2026-12-18T01:15')
        p.locator('#preview').click()
        send.click()
        expect(send).to_have_text('같은 요청 재시도')
        expect(end).to_be_disabled()
        send.click()
        expect(p.locator('#change-error')).to_contain_text('INVALID_INPUT')
        expect(send).to_be_visible()
        expect(end).to_be_disabled()
        send.click()
        expect(p.locator('#change-error')).to_contain_text('권한 정책')
        expect(end).to_be_disabled(timeout=1000)
        expect(send).to_be_visible()
        send.click()
        expect(p.locator('#change-error')).to_contain_text('UNAVAILABLE')
        self.assertEqual(len(sent), 5)
        self.assertIn(b'2026-12-17T16:00:01Z', sent[0][1])
        self.assertIn(b'2026-12-17T16:15:00Z', sent[1][1])
        self.assertTrue(sent[0][0] != sent[1][0] and sent[1:] == [sent[1]] * 4)

    def test_uncertain_submission_is_retired_on_revocation(self):
        for action in ('RESERVE', 'ASSIGN'):
            with self.subTest(action=action):
                self.check_revoked_retry(action)

    def check_revoked_retry(self, action):
        p = self.reservation_form()
        p.locator('#valid-to').fill('2026-12-18T02:00')
        p.locator('#action').select_option(action)
        p.route('**/changes/preview', lambda r: r.fulfill(json={
            'as_of': NOW, 'payload': r.request.post_data_json, 'requester': 'operator', 'status': 'PREVIEW',
            'affected_count': 1, 'expires_at': None, 'diff_hash': 'a' * 64}))
        attempts = []

        def submit(route):
            request = route.request
            attempts.append((request.headers['idempotency-key'], request.post_data_buffer))
            if len(attempts) == 1:
                route.abort('failed')
            elif len(attempts) == 2:
                route.fulfill(status=409, json={'code': 'POLICY_STALE', 'request_id': OTHER})
            else:
                route.fulfill(status=403, headers={'X-Access-Revision': '9'},
                              json={'code': 'FORBIDDEN', 'request_id': CURRENT})

        p.route('**/api/v2/changes', submit)
        p.locator('#preview').click()
        send = p.locator('#submit-change')
        if action == 'ASSIGN':
            expect(p.locator('.change-next')).to_contain_text('신청 전')
        send.click()
        expect(send).to_have_text('같은 요청 재시도')
        expect(p.locator('.change-next')).to_have_count(0)
        send.click()
        expect(p.locator('#change-error')).to_contain_text('권한 정책')
        expect(p.locator('#action')).to_be_disabled()
        p.route('**/api/v2/session', lambda r: r.fulfill(json={
            'as_of': NOW, 'subject': 'operator', 'name': '담당자', 'revision': 9, 'actions': [], 'vrfs': [],
            'vrf_scopes': {}, 'write_enabled': False, 'groups': [], 'grants': []}))
        send.click()
        expect(p.locator('#message')).to_contain_text('조회 권한이 없습니다')
        expect(p.locator('#change')).to_be_hidden()
        expect(p.locator('#ticket')).to_have_value('')
        expect(p.locator('#diff')).to_be_empty()
        expect(send).to_be_hidden()
        send.dispatch_event('click')
        self.assertEqual(attempts, [attempts[0]] * 3)

    def test_reservation_cannot_submit_a_preview_for_another_schedule(self):
        p = self.reservation_form()
        p.locator('#valid-to').fill('2026-12-18T02:00')
        cases = [
            ('RESERVE', {'valid_from': '2026-12-17T16:30:00Z'}, 'operator'),
            ('RESERVE', {'valid_to': '2026-12-17T17:00:01Z'}, 'operator'),
            ('RESERVE', {}, 'someone-else'),
            ('RESERVE', {'action': 'ASSIGN'}, 'operator'),
            ('ASSIGN', {'action': 'RESERVE', 'valid_to': '2026-12-17T17:00:00Z'}, 'operator'),
            ('ASSIGN', {'ip': '10.10.10.9'}, 'operator'),
        ]
        for action, overrides, requester in cases:
            with self.subTest(action=action, overrides=overrides, requester=requester):
                p.locator('#action').select_option(action)

                def preview(route, *, overrides=overrides, requester=requester):
                    payload = {**route.request.post_data_json, **overrides}
                    if overrides.get('action') == 'ASSIGN':
                        del payload['valid_to']
                    route.fulfill(json={'as_of': NOW, 'payload': payload, 'requester': requester,
                                        'status': 'PREVIEW', 'affected_count': 1, 'diff_hash': 'a' * 64})

                p.route('**/changes/preview', preview, times=1)
                with p.expect_response('**/changes/preview') as response:
                    p.locator('#preview').click()
                self.assertEqual(response.value.request.post_data_json['action'], action)
                self.assertTrue(response.value.ok)
                expect(p.locator('#diff')).not_to_contain_text('영향을 확인하고 있습니다')
                expect(p.locator('#submit-change')).to_be_hidden()
                expect(p.locator('#change-error')).to_contain_text('응답을 확인하지 못했습니다', timeout=1000)
                expect(p.locator('#diff')).to_be_empty()

    def test_reservation_receipt_preserves_fractional_times_and_distinguishes_registration(self):
        from tests.portal_browser import address

        p = self.open_map([dict(address('core', 8), pool_managed=True)])
        payload = {'ip': '10.10.10.8', 'vrf': 'core', 'address_version': 7, 'policy_version': 2,
                   'action': 'RESERVE', 'department_code': 'IDC', 'purpose': '점검', 'reason': '교체', 'ticket': 'NOC-92',
                   'valid_from': '2026-12-17T16:10:00.000001Z', 'valid_to': '2026-12-17T16:10:00.000002Z'}
        p.route('**/changes/' + CURRENT, lambda r: r.fulfill(json={
            'as_of': NOW, 'status': 'APPLIED', 'change_id': CURRENT, 'requester': 'operator',
            'diff_hash': 'a' * 64, 'affected_count': 1, 'audit_id': 18, 'payload': payload,
            'expires_at': '2026-12-17T16:10:00.000001Z'}))
        p.locator('#review').click()
        p.locator('#change-id').fill(CURRENT)
        p.locator('#lookup').click()
        receipt = p.locator('#diff')
        expect(receipt).to_contain_text('예약 일정을 등록했습니다', timeout=1000)
        expect(receipt).to_contain_text('승인 시각 · 2026-12-18 01:00:00.000000 KST', timeout=1000)
        expect(receipt).to_contain_text('2026-12-18 01:10:00.000001 KST')
        expect(receipt).to_contain_text('2026-12-18 01:10:00.000002 KST')
        expect(receipt).to_contain_text('현재 상태')
        expect(receipt).to_contain_text('감사 번호 18')
        expect(p.locator('#approve')).to_be_hidden()
        del payload['valid_from']
        p.locator('#lookup').click()
        expect(receipt.locator('dt', has_text='예약 시작 (포함)').locator('+ dd')).to_have_text(
            '2026-12-18 01:00:00.000000 KST', timeout=1000)
        payload['valid_from'] = payload['valid_to']
        p.locator('#lookup').click()
        expect(p.locator('#change-error')).to_contain_text('응답을 확인하지 못했습니다')
        expect(receipt).to_be_empty()

    def test_release_grace_uses_map_snapshot_and_never_defaults_to_compensation(self):
        from tests.portal_browser import address, cell

        release = {'release_id': CURRENT, 'eligible_at': '2026-12-17T16:00:00.000001Z'}
        held = dict(address('core', 8), pool_managed=True, allocation='BLOCKED', release_hold=release)
        as_of = NOW
        p = self.open_map([held, dict(address('core', 7), pool_managed=True), address('core', 3)], map_time=lambda: as_of)
        calls = []

        def preview(route):
            calls.append(route.request.post_data_json)
            route.fulfill(status=409, json={'code': 'HOLD_MISMATCH', 'request_id': OTHER})

        p.route('**/changes/preview', preview)
        request, action, button = p.locator('#request'), p.locator('#action'), p.locator('#preview')
        panel = p.locator('#release-review')
        cell(p, 8).click()
        expect(p.locator('#ip')).to_have_text(held['ip'])
        expect(panel).to_contain_text('반납 유예 중', timeout=1000)
        expect(panel).to_contain_text('2026-12-18 01:00:00.000001 KST')
        expect(panel).to_contain_text('새로고침')
        expect(request).to_have_accessible_description(panel.inner_text())
        request.click()
        expect(action).to_have_value('')
        expect(p.locator('#action option[value=FINALIZE]')).to_be_disabled()
        expect(p.locator('#action option:enabled')).to_have_text(['반납 취소 · 보상 변경'])
        expect(p.locator('#release-guide')).to_contain_text('보상 변경')
        expect(button).to_be_disabled()
        expect(p.locator('#reason')).to_be_hidden()
        p.locator('#draft').evaluate('form => form.requestSubmit()')
        self.assertFalse(calls)
        p.set_viewport_size({'width': 320, 'height': 740})
        self.assertTrue(p.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth'))
        action.select_option('COMPENSATE')
        expect(p.locator('#release-checks')).to_be_hidden()
        expect(button).to_be_enabled()
        p.locator('#reason').fill('이전 상태 복원')
        p.locator('#ticket').fill('S3-01')
        button.click()
        expect(p.locator('#change-error')).to_contain_text('HOLD_MISMATCH')
        self.assertEqual([body['action'] for body in calls], ['COMPENSATE'])
        self.assertEqual(calls[0]['release_id'], CURRENT)
        self.assertNotIn('checks', calls[0])
        p.keyboard.press('Escape')
        p.set_viewport_size({'width': 1280, 'height': 840})

        # Only a fresh ledger response can move the displayed hold past its boundary.
        as_of = release['eligible_at']
        request.click()
        expect(action).to_have_value('')
        p.keyboard.press('Escape')
        p.locator('#refresh').click()
        expect(panel).to_contain_text('반납 확정 검토')
        request.click()
        expect(action).to_have_value('FINALIZE')
        expect(p.locator('#action option:enabled')).to_have_text(['반납 확정', '반납 취소 · 보상 변경'])
        p.locator('#release-checks').check()
        action.select_option('COMPENSATE')
        action.select_option('FINALIZE')
        expect(p.locator('#release-checks')).not_to_be_checked()
        p.locator('#reason').fill('재검증')
        p.locator('#ticket').fill('S3-02')
        p.locator('#release-checks').check()
        button.click()
        expect(p.locator('#change-error')).to_contain_text('HOLD_MISMATCH')
        self.assertEqual([body['action'] for body in calls], ['COMPENSATE', 'FINALIZE'])
        self.assertEqual((calls[1]['release_id'], calls[1]['checks']), (CURRENT, 'ASSET_DNS_SECURITY'))
        p.keyboard.press('Escape')
        for index, expected in [(7, ['할당', '예약']), (3, ['할당', '예약', '반납', '대역 위임'])]:
            cell(p, index).click()
            expect(panel).to_have_count(0)
            request.click()
            expect(p.locator('#release-guide')).to_be_hidden()
            expect(p.locator('#action option:enabled')).to_have_text(expected)
            expect(button).to_be_enabled()
            p.keyboard.press('Escape')

    def test_managed_release_checks_one_snapshot_and_blocks_ineligible_previews(self):
        from tests.portal_browser import address, cell

        held = {'allocation': 'BLOCKED', 'release_hold': {'release_id': CURRENT, 'eligible_at': NOW}}
        items: list[dict] = [dict(address('core', i), pool_managed=True, allocation='ASSIGNED',
                                  valid_from='2026-12-01T00:00:00Z') for i in range(10, 18)]
        items[0].update(activity='SEEN', covered=False, coverage_reason='OUTAGE',
                        last_seen='2026-12-14T13:12:00Z', source='IPFIX')
        items[1].update(held, covered=False, activity='UNKNOWN', coverage_reason='STALE', reason='COVERAGE_GAP')
        items[2].update(allocation='BLOCKED', release_hold={'release_id': OTHER, 'eligible_at': '2026-12-17T17:00:00Z'})
        items[3].update(allocation='RESERVED')
        items[4].update(held)
        items[5].update(future_reserved=True)
        items[7].update(allocation='RESERVED')
        flags = [{'ip': row['ip'], 'protected': i == 2, 'scheduled': i == 3}
                 for i, row in reversed(list(enumerate(items))) if i != 4]
        p = self.open_map(items, flags=flags)
        calls = []
        p.on('request', lambda req: calls.append(req.method) if '/changes' in req.url else None)
        panel = p.locator('#release-review')
        for i, detail in [(10, '최근 30일 내 관측'), (11, '최근 수집 시각'), (12, '보호'),
                          (13, '예정 구간'), (14, '보호 정보 미확인'), (15, '향후 예약')]:
            cell(p, i).click()
            expect(panel).to_contain_text('보류', timeout=1000)
            expect(panel).to_contain_text(detail)
            if i == 11:
                expect(p.locator('#evidence')).to_contain_text('STALE')
            p.locator('#request').click()
            expect(p.locator('#release-guide')).to_contain_text(detail)
            if i == 12:
                for notice in (panel, p.locator('#release-guide')):
                    expect(notice).to_contain_text('2026-12-18 02:00:00 KST')
                    expect(notice).to_contain_text('새로고침', timeout=1000)
                expect(p.locator('#action')).to_be_disabled()
                expect(p.locator('#action option:enabled')).to_have_count(0)
            expect(p.locator('#reason')).to_be_hidden()
            expect(p.locator('#preview')).to_be_disabled()
            p.locator('#draft').evaluate('form => form.requestSubmit()')
            p.keyboard.press('Escape')
            expect(p.locator('#release-guide')).to_be_empty()
        self.assertFalse(calls)
        for i in (16, 17):
            cell(p, i).click()
            expect(panel).to_contain_text('반납 검토')
            p.locator('#request').click()
            expect(p.locator('#action option:enabled')).to_have_text(['반납'])
            expect(p.locator('#release-checks')).to_be_visible()
            expect(p.locator('#preview')).to_be_enabled()
            p.keyboard.press('Escape')
        p.locator('#as-of-input').fill('2026-12-14T23:00:00')
        p.get_by_role('button', name='필터 적용').click()
        expect(p.locator('#as-of')).to_contain_text('과거 조회')
        expect(panel).to_have_count(0)
        expect(p.locator('#request')).to_be_hidden()

    def test_clearing_a_blocker_during_grace_allows_compensation_review_without_waiting(self):
        from tests.portal_browser import address

        held = dict(address('core', 8), allocation='BLOCKED', pool_managed=True,
                    release_hold={'release_id': CURRENT, 'eligible_at': '2026-12-17T17:00:00Z'})
        flags = {'ip': held['ip'], 'protected': True, 'scheduled': False}
        p = self.open_map([held], flags=[flags])
        panel, request = p.locator('#release-review'), p.locator('#request')
        request.click()
        expect(p.locator('#action')).to_be_disabled()
        notices = [notice.inner_text() for notice in (panel, p.locator('#release-guide'))]
        p.keyboard.press('Escape')

        # Only the blocker changes: the map snapshot is still an hour before eligibility.
        flags['protected'] = False
        p.locator('#refresh').click()
        expect(panel).to_contain_text('반납 유예 중')
        request.click()
        expect(p.locator('#action')).to_have_value('')
        expect(p.locator('#action option:enabled')).to_have_text(['반납 취소 · 보상 변경'])
        expect(p.locator('#preview')).to_be_disabled()
        p.locator('#action').select_option('COMPENSATE')
        expect(p.locator('#preview')).to_be_enabled()
        for notice in notices:
            self.assertIn('보류 사유를 해소한 뒤 바로 새로고침', notice)
            self.assertIn('유예 중에도 보상 변경을 검토', notice)
            self.assertIn('반납 확정은 2026-12-18 02:00:00 KST 이후', notice)

    def test_applied_return_receipt_describes_past_transition_not_current_availability(self):
        from tests.portal_browser import address

        p = self.open_map([address('core', 3)])
        payload = {'ip': '10.10.10.3', 'vrf': 'core', 'address_version': 7, 'policy_version': 2,
                   'action': 'FINALIZE', 'reason': '반납 확정', 'ticket': 'S3-04',
                   'checks': 'ASSET_DNS_SECURITY', 'release_id': OTHER}
        p.route('**/changes/' + CURRENT, lambda r: r.fulfill(json={
            'as_of': NOW, 'status': 'APPLIED', 'change_id': CURRENT, 'requester': 'operator',
            'diff_hash': 'a' * 64, 'affected_count': 1, 'audit_id': 17, 'payload': payload,
            'expires_at': '2026-12-17T16:10:00Z'}))
        p.locator('#review').click()
        p.locator('#change-id').fill(CURRENT)
        p.locator('#lookup').click()
        expect(p.locator('#diff')).to_contain_text('승인 당시 미할당으로 전환했습니다', timeout=1000)
        expect(p.locator('#diff')).to_contain_text('원반납 요청 ' + OTHER)
        expect(p.locator('#diff')).to_contain_text('감사 번호 17')
        expect(p.locator('#approve')).to_be_hidden()

    def test_release_review_is_scoped_to_a_valid_requester_snapshot(self):
        from tests.portal_browser import address

        held = dict(address('core', 3), allocation='BLOCKED', reason=None, pool_managed=True,
                    release_hold={'release_id': CURRENT, 'eligible_at': NOW})
        viewer = self.open_map([held], requester=False)
        expect(viewer.locator('#request')).to_be_hidden()
        expect(viewer.locator('#release-review')).to_have_count(0)
        expect(viewer.locator('#evidence')).to_contain_text('반납 유예')

        flags = [{'ip': held['ip'], 'protected': False, 'scheduled': False}]
        p = self.open_map([held], flags=flags)
        expect(p.locator('#release-review')).to_contain_text('반납 확정 검토')
        flags.append({**flags[0], 'protected': True})
        p.locator('#refresh').click()
        expect(p.locator('#message')).to_contain_text('응답을 확인하지 못했습니다')
        expect(p.locator('#release-review')).to_have_count(0)
        expect(p.locator('#request')).to_be_hidden()

    def test_block_overview_switches_scopes_and_discards_delayed_and_foreign_blocks(self):
        from tests.integrated_portal import hold_rollup
        from tests.portal_browser import address

        scopes = {'core': '10.10.0.0/16', 'lab': '172.20.0.0/16'}
        blocks = {'core': '10.10.10.0/24', 'lab': '172.20.255.0/24'}
        p, session = self.scoped_page(**scopes)
        session['integrated'] = True
        queries = []

        def read(route):
            url = urlsplit(route.request.url)
            params = parse_qs(url.query)
            vrf, cidr = params['vrf'][0], params['cidr'][0]
            if url.path.endswith('rollups'):
                queries.append(params)
                group = {'key': blocks[vrf], 'allocation': 'FREE', 'activity': 'UNKNOWN', 'count': 1}
                return route.fulfill(json={'vrf': vrf, 'as_of': NOW, 'generation': 7, 'lag_seconds': 0,
                                           'group_by': 'block', 'total': 1, 'groups': [group]})
            row = dict(address(vrf, 112), ip=blocks[vrf][:-4] + '112', matched_prefix=blocks[vrf])
            route.fulfill(json={'vrf': vrf, 'as_of': NOW, 'next_cursor': None, 'restrictions': [],
                                'items': [row] if cidr == blocks[vrf] else []})

        p.route('**/api/v2/{addresses,rollups}?*', read)
        p.goto(ORIGIN + '/?vrf=lab&cidr=' + blocks['lab'])
        expect(p.locator('#scope')).to_have_text(blocks['lab'])
        self.assertEqual(queries, [{'vrf': ['lab'], 'cidr': [scopes['lab']], 'group_by': ['block']}])
        expect(p.locator('#block')).to_have_value(blocks['lab'])
        expect(p.locator('#coverage-handoff textarea')).to_have_value(f'--vrf lab --ip 172.20.255.112 --as-of {NOW}')
        hold_rollup(p, p.locator('#refresh').click)
        p.locator('#vrf').select_option('core')
        expect(p.locator('#stats-title')).to_contain_text('core · ' + scopes['core'])
        p.locator('#rollups button').click()
        expect(p.locator('#block')).to_have_value(blocks['core'])
        expect(p.locator('#ip')).to_have_text('10.10.10.112')
        p.evaluate('release({generation: 999})')
        expect(p.locator('#block-info')).to_contain_text('세대 7')
        expect(p.locator('#block option')).to_have_text(['10.10.10.0/24 · 관리 1개'])
        expect(p.locator('#coverage-handoff textarea')).to_have_value(f'--vrf core --ip 10.10.10.112 --as-of {NOW}')
        p.locator('#vrf').select_option('lab')
        expect(p.locator('#stats-title')).to_contain_text('lab · ' + scopes['lab'])
        p.locator('#rollups button').click()
        expect(p.locator('#block')).to_have_value(blocks['lab'])
        blocks['lab'] = blocks['core']
        p.locator('#up').click()
        expect(p.locator('#message')).to_contain_text('응답을 확인하지 못했습니다')
        expect(p.locator('#rollups tbody')).to_be_empty()
        self.assertEqual(queries, [{'vrf': [v], 'cidr': [scopes[v]], 'group_by': ['block']}
                                   for v in ('lab', 'lab', 'core', 'core', 'lab', 'lab', 'lab')])

    def test_out_of_scope_search_and_url_do_not_read_the_demo_network(self):
        from tests.portal_browser import address

        scope, block = '172.20.0.0/16', '172.20.0.0/24'
        p, session = self.scoped_page(core=scope)
        session['grants'][0].update(cidr='172.20.0.0/32', department_code='IDC')
        row = dict(address('core', 0), ip='172.20.0.0', matched_prefix=block)
        reads = []
        p.on('request', lambda r: reads.append(parse_qs(urlsplit(r.url).query)) if '/addresses?' in r.url or
             '/rollups?' in r.url else None)
        p.route('**/api/v2/addresses?*', lambda r: r.fulfill(json={'vrf': 'core', 'as_of': NOW, 'next_cursor': None,
                'restrictions': [], 'items': [row]}))
        p.goto(ORIGIN + '/')
        expect(p.locator('#scope')).to_have_text(block)
        expect(p.locator('#map button:enabled')).to_have_count(1)
        self.assertEqual(len(reads), 1)
        self.assertEqual(reads[0]['cidr'], [block])
        for target in ('10.10.10.2', '10.10.0.0/16', '172.21.0.0/24', '172.19.255.255/32'):
            p.locator('#query').fill(target)
            p.locator('#query').press('Enter')
            expect(p.locator('#search-error')).to_contain_text(scope)
            self.assertEqual(len(reads), 1)
        for query in ('cidr=10.10.10.0/24', 'cidr=172.20.0.1/24', 'ip=10.10.10.2'):
            p.goto(ORIGIN + '/?vrf=core&' + query)
            expect(p.locator('#search-error')).to_contain_text(scope)
            expect(p.locator('#workspace')).to_be_hidden()
            expect(p.locator('#request')).to_be_hidden()
            self.assertEqual(len(reads), 1)

    def test_rejected_search_retires_pending_find(self):
        from tests.portal_browser import address

        row = address('core', 3)
        for target, notice in [('10.11.10.2', '10.10.0.0/16'), ('10.11.0.0/16', '10.10.0.0/16'),
                               ('10.10.10.3/24', '정렬된 CIDR'), ('bad', 'IPv4'), ('', None)]:
            with self.subTest(target=target):
                p = self.open_map([address('core', 2), row])
                original = p.url
                reads = []
                p.on('request', lambda r, *, log=reads: log.append(r.url)
                     if '/addresses?' in r.url or '/rollups?' in r.url else None)
                find = ORIGIN + '/api/v2/addresses?vrf=core&ip=' + row['ip']
                p.route(find, lambda r: r.fulfill(json={'vrf': 'core', 'as_of': NOW, 'items': [row], 'next_cursor': None}))
                # Hold a valid body after receipt so abort alone cannot suppress the callback.
                p.evaluate('''() => {
                    const read = Response.prototype.json;
                    Response.prototype.json = async function() {
                        const data = await read.call(this);
                        if (!this.url.includes('/addresses?')) return data;
                        Response.prototype.json = read;
                        return new Promise(resolve => { window.releaseFind = () => resolve(data); });
                    };
                }''')
                query = p.locator('#query')
                query.fill(row['ip'])
                query.press('Enter')
                p.wait_for_function('typeof window.releaseFind === "function"')
                query.fill(target)
                p.locator('#find button').click()
                error = p.locator('#search-error')
                if notice:
                    expect(error).to_contain_text(notice)
                else:
                    self.assertTrue(query.evaluate('el => el.validity.valueMissing'))
                before = error.inner_text()
                p.evaluate('releaseFind()')
                self.assertEqual(error.inner_text(), before)
                self.assertEqual(p.url, original)
                self.assertEqual(reads, [find])
                expect(query).to_have_value(target)
                expect(p.locator('#message')).to_be_empty()
                expect(p.locator('#workspace')).to_be_hidden()
                query.fill(row['ip'])
                query.press('Enter')
                expect(p.locator('#ip')).to_have_text(row['ip'])
                expect(error).to_be_empty()

    def test_explicit_vrf_loss_does_not_retarget_address_or_rollup(self):
        from tests.portal_browser import address

        scope, block = '10.10.0.0/16', '10.10.10.0/24'
        p, session = self.scoped_page(core=scope, lab=scope)
        reads = []

        def read(route):
            params = parse_qs(urlsplit(route.request.url).query)
            reads.append(params)
            vrf = params['vrf'][0]
            route.fulfill(json={'vrf': vrf, 'as_of': NOW, 'items': [address(vrf, 2)],
                                'restrictions': [], 'next_cursor': None})

        p.route('**/api/v2/{addresses,rollups}?*', read)
        p.goto(ORIGIN + '/?vrf=core&ip=10.10.10.2')
        expect(p.locator('#ip')).to_have_text('10.10.10.2')
        self.assertEqual(reads[0]['vrf'], ['core'])
        bookmark = p.url
        session.update(vrfs=['lab'], vrf_scopes={'lab': scope}, grants=session['grants'][1:], revision=8)
        for target in (None, 'vrf=core&ip=10.10.10.2', 'vrf=core&cidr=' + block, 'vrf=core&cidr=' + scope,
                       'vrf=&cidr=' + block, 'vrf=lab&vrf=core&cidr=' + block):
            with self.subTest(target=target):
                reads.clear()
                if target is None:
                    p.locator('#refresh').click()
                else:
                    bookmark = ORIGIN + '/?' + target
                    p.goto(bookmark)
                expect(p.locator('#vrf option')).to_have_text(['lab'])
                self.assertEqual(reads, [])
                self.assertEqual(p.url, bookmark)
                expect(p.locator('#search-error')).to_contain_text('VRF')
                expect(p.locator('#workspace')).to_be_hidden()
                expect(p.locator('#request')).to_be_hidden()
                expect(p.locator('#query')).to_have_value('')
                p.locator('#query').fill(block)
                p.locator('#find button').click()
                expect(p.locator('#ip')).to_have_text('10.10.10.2')
                self.assertEqual([q['vrf'] for q in reads], [['lab']])
                expect(p.locator('#search-error')).to_be_empty()
                if target is None:
                    p.go_back()
                    expect(p.locator('#search-error')).to_contain_text('VRF')
                    self.assertEqual(p.url, bookmark)
                    self.assertEqual(len(reads), 1)
                    p.go_forward()
                    expect(p.locator('#ip')).to_have_text('10.10.10.2')
                    expect(p.locator('#search-error')).to_be_empty()
        p.goto(ORIGIN + '/')
        expect(p.locator('#vrf-name')).to_have_text('VRF · lab')
        expect(p.locator('#ip')).to_have_text('10.10.10.2')

    def test_policy_reconnect_preserves_lost_vrf_address_and_rollup_links(self):
        from tests.portal_browser import address

        scope, block = '10.10.0.0/16', '10.10.10.0/24'
        for endpoint, target in [('addresses', 'ip=10.10.10.2'), ('rollups', 'cidr=' + scope),
                                 ('dashboard', 'view=dashboard&range=' + scope), ('rollups', 'view=plan&range=' + scope)]:
            with self.subTest(endpoint=endpoint, target=target):
                p, session = self.scoped_page(core=scope, lab=scope)
                reads = []

                def read(route, *, reads=reads, session=session):
                    url = urlsplit(route.request.url)
                    vrf = parse_qs(url.query)['vrf'][0]
                    reads.append((url.path, vrf, route.request.frame.url))
                    if len(reads) == 1:
                        session.update(vrfs=['lab'], vrf_scopes={'lab': scope}, grants=session['grants'][1:], revision=8)
                        return route.fulfill(status=403, headers={'X-Access-Revision': '8'}, json={'code': 'FORBIDDEN'})
                    route.fulfill(json={'vrf': vrf, 'as_of': NOW, 'items': [address(vrf, 2)],
                                        'restrictions': [], 'next_cursor': None})

                p.route('**/api/v2/{addresses,rollups,dashboard}?*', read)
                p.goto(ORIGIN + '/?vrf=core&' + target)
                expect(p.locator('#vrf option')).to_have_text(['lab'])
                self.assertEqual(reads[0][:2], ('/api/v2/' + endpoint, 'core'))
                self.assertEqual(p.url, reads[0][2])
                expect(p.locator('#search-error')).to_contain_text('링크의 VRF')
                expect(p.locator('#query')).to_have_value('')
                expect(p.locator('#workspace')).to_be_hidden()
                expect(p.locator('#stats')).to_be_hidden()
                self.assertEqual(len(reads), 1)
                p.locator('#query').fill(block)
                p.locator('#find button').click()
                expect(p.locator('#ip')).to_have_text('10.10.10.2')
                expect(p.locator('#vrf-name')).to_have_text('VRF · lab')
                expect(p.locator('#search-error')).to_be_empty()
                self.assertEqual([r[:2] for r in reads[1:]], [('/api/v2/addresses', 'lab')])

    def test_policy_reconnect_keeps_publish_warning_after_session_and_map(self):
        from tests.portal_browser import address

        scope = '10.10.0.0/16'
        for remaining in ('core', 'lab'):
            with self.subTest(remaining=remaining):
                p, session = self.scoped_page(core=scope, lab=scope)
                reads, writes = [], []

                def read(route, *, reads=reads):
                    vrf = parse_qs(urlsplit(route.request.url).query)['vrf'][0]
                    reads.append(vrf)
                    row = dict(address(vrf, 8), pool_managed=True)
                    flags = [{'ip': row['ip'], 'protected': False, 'scheduled': False}]
                    route.fulfill(json={'vrf': vrf, 'as_of': NOW, 'items': [row], 'restrictions': flags,
                                        'next_cursor': None})

                def submit(route, *, writes=writes):
                    writes.append(route.request.method)
                    route.fulfill(status=403, headers={'X-Access-Revision': '8'}, json={'code': 'FORBIDDEN'})

                p.route('**/api/v2/addresses?*', read)
                p.route('**/changes/preview', lambda r: r.fulfill(json={
                    'as_of': NOW, 'payload': r.request.post_data_json, 'requester': 'operator', 'status': 'PREVIEW',
                    'affected_count': 1, 'expires_at': None, 'diff_hash': 'a' * 64}))
                p.route('**/api/v2/changes', submit)
                p.goto(ORIGIN + '/?vrf=core&ip=10.10.10.8')
                p.locator('#request').click()
                for field, value in [('purpose', '점검'), ('reason', '교체'), ('ticket', 'NOC-94')]:
                    p.locator('#' + field).fill(value)
                p.locator('#preview').click()
                expect(p.locator('#submit-change')).to_be_visible()
                bookmark = p.url
                session.update(vrfs=[remaining], vrf_scopes={remaining: scope}, revision=8,
                               grants=[g for g in session['grants'] if g['vrf'] == remaining])
                p.locator('#submit-change').click()
                expect(p.locator('#vrf option')).to_have_text([remaining])
                expect(p.locator('#change')).to_be_hidden()
                expect(p.locator('#ticket')).to_have_value('')
                expect(p.locator('#diff')).to_be_empty()
                notice = p.locator('#publish-notice')
                if remaining == 'core':
                    expect(p.locator('#ip')).to_have_text('10.10.10.8')
                    self.assertEqual(reads, ['core', 'core'])
                else:
                    expect(p.locator('#search-error')).to_contain_text('링크의 VRF')
                    expect(p.locator('#workspace')).to_be_hidden()
                    self.assertEqual(reads, ['core'])
                self.assertEqual(p.url, bookmark)
                self.assertEqual(writes, ['POST'])
                self.assertIn('변경 내역을 다시 확인하세요.', notice.inner_text())
                expect(notice).to_be_visible()
                p.set_viewport_size({'width': 320, 'height': 740})
                self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
                if remaining == 'core':
                    with p.expect_response('**/api/v2/addresses?*'):
                        p.locator('#refresh').click()
                    expect(p.locator('#ip')).to_have_text('10.10.10.8')
                    expect(notice).to_be_visible()
                    notice.get_by_role('button', name='안내 확인').press('Enter')
                    expect(notice).to_be_hidden()
                    with p.expect_response('**/api/v2/addresses?*'):
                        p.locator('#refresh').click()
                    expect(p.locator('#ip')).to_have_text('10.10.10.8')
                    expect(notice).to_be_hidden()
                else:
                    p.route('**/api/v2/session', lambda r: r.fulfill(status=401, json={'code': 'UNAUTHENTICATED'}))
                    p.route(ORIGIN + '/', lambda r: r.fulfill(content_type='text/html; charset=utf-8',
                                                             body='<main>로그인</main>'))
                    p.locator('#refresh').click()
                    expect(p.locator('main')).to_have_text('로그인')
                    expect(notice).to_have_count(0)
                self.assertEqual(writes, ['POST'])

    def test_role_switch_starts_without_the_previous_vrf_bookmark(self):
        from tests.portal_browser import address

        p = self.open_map([address('core', 2)], account=False, lab_items=[address('lab', 3)])
        p.route('**/api/v2/session', lambda r: r.fulfill(json={
            'as_of': NOW, 'subject': 'viewer', 'name': '조회자', 'actions': ['read'], 'vrfs': ['lab'],
            'vrf_scopes': {'lab': '10.10.0.0/16'}, 'write_enabled': False}), times=1)
        for actor, vrf, ip in [('viewer', 'lab', '10.10.10.3'), ('manager', 'core', '10.10.10.2')]:
            p.locator('#actor').select_option(actor)
            expect(p.locator('#vrf-name')).to_have_text('VRF · ' + vrf)
            expect(p.locator('#ip')).to_have_text(ip)
            expect(p.locator('#search-error')).to_be_empty()

    def test_unpublished_rollup(self):
        from tests.portal_browser import address

        p = self.open_map([address('core', 2)])
        p.route('**/rollups?*', lambda r: r.fulfill(status=503, json={'code': 'ROLLUP_NOT_READY', 'request_id': OTHER}))
        p.locator('#up').click()
        message = p.locator('#message')
        expect(message).to_contain_text('ROLLUP_NOT_READY')
        for text in [OTHER, '운영자', '집계 발행', '새로고침']:
            self.assertIn(text, message.inner_text())
        expect(p.locator('#rollups')).to_be_hidden()
        expect(p.locator('#rollups tfoot')).to_be_empty()


if __name__ == '__main__':
    import sys
    sys.path.insert(0, str(PORTAL.parent))
    unittest.main()
