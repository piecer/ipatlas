"""Exercise account mode, not the role picker, in independent real browsers."""
import os
from pathlib import Path
from secrets import token_urlsafe

from tests.lookup import check_lookup
from tests.test_accounts import private_db, server


def sign_in(page, username, password):
    page.locator('#login-username').fill(username)
    page.locator('#login-password').fill(password)
    page.locator('#login-submit').click()


def first_login(page, username, temp):
    from playwright.sync_api import expect

    updated = token_urlsafe(24)
    sign_in(page, username, temp)
    expect(page.locator('#change-current')).to_be_visible()
    expect(page.locator('#map')).to_have_count(0)
    page.locator('#change-current').fill(temp)
    page.locator('#change-new').fill(updated)
    page.locator('#change-confirm').fill(updated)
    page.locator('#change-submit').click()
    expect(page.locator('#login-submit')).to_be_enabled()
    sign_in(page, username, updated)
    return updated


def approval(browser, admin, base, errors):
    import psycopg
    from playwright.sync_api import expect

    auth = base + '/api/v2/auth/'
    headers = {'Origin': base, 'X-CSRF-Token': admin.request.get(auth + 'me').json()['csrf_token']}
    manager, approver = browser.new_page(), browser.new_page()
    logins = {}
    for page, name in [(manager, 'manager'), (approver, 'approver')]:
        temp = token_urlsafe(24)
        assert admin.request.post(auth + 'admin/reset', headers=headers, data={'subject': name, 'password': temp}).ok
        page.on('pageerror', lambda exc: errors.append(type(exc).__name__))
        page.goto(base)
        logins[name] = first_login(page, name, temp)
        expect(page.locator('#review')).to_be_visible()
    # Recover an accepted CSV after losing the response and the in-tab key.
    # Account cookies, not the demo role picker, must isolate the list.
    exports = base + '/api/v2/exports'
    accepted = []

    def lose_csv(route):
        response = route.fetch()
        assert response.status == 202
        accepted.append(response.json()['job_id'])
        route.abort()

    manager.locator('#ops-export > summary').click()
    manager.locator('#export-reason').fill('접수 확인')
    manager.route(exports, lose_csv, times=1)
    manager.locator('#export-submit').click()
    expect(manager.locator('#export-error')).not_to_be_empty()
    manager.reload()
    manager.locator('#ops-export > summary').click()
    with manager.expect_response(exports + '?*') as listed:
        manager.locator('#export-list').click()
    assert [r['job_id'] for r in listed.value.json()['items']] == accepted
    with manager.expect_response(exports + '/' + accepted[0]) as selected:
        manager.locator('#export-items button').click()
    assert selected.value.request.method == 'GET' and selected.value.ok
    expect(manager.locator('#export-download')).to_be_enabled(timeout=10000)
    assert approver.request.get(exports, params={'vrf': 'core'}).status == 403
    assert admin.request.get(exports, params={'vrf': 'core'}).status == 403
    with psycopg.connect() as db:
        assert db.execute("SELECT job_id::text FROM ipam.export_job WHERE owner='manager'").fetchall() == [(accepted[0],)]
    manager.locator('#ops-export > summary').click()
    print('PASS account CSV: lost 202 → reload → one job, no access for approver or directory admin')
    # The HTTP account demo has synthetic gaps, not an operator DB.
    manager.locator('#map button[data-gap]').first.click()
    expect(manager.locator('#evidence')).to_contain_text('수집 점검')
    expect(manager.locator('#coverage-handoff')).to_have_count(0, timeout=1000)
    items = manager.request.get(base + '/api/v2/addresses', params={
        'vrf': 'core', 'cidr': '10.10.10.0/24', 'allocation': 'FREE', 'activity': 'QUIET'}).json()['items']
    free = iter(row['ip'] for row in items if not row['future_reserved'])

    def preview(ip):
        manager.locator(f'#map button[data-ip="{ip}"]').click()
        expect(manager.locator('#ip')).to_have_text(ip)
        manager.locator('#request').click()
        for field, value in [('target-department', 'DEV'), ('reason', '신청 사유'), ('ticket', 'IPAM-14'), ('purpose', '업무용')]:
            manager.locator('#' + field).fill(value)
        manager.locator('#preview').click()
        expect(manager.locator('#submit-change')).to_be_visible()

    first_ip = next(free)
    preview(first_ip)
    manager.locator('#submit-change').click()
    expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
    expect(manager.locator('#approval-time')).to_contain_text('내 신청')
    key = manager.locator('#receipt').inner_text()
    manager.locator('#close').click()
    manager.locator('#show-requests').click()
    own = manager.locator('#requests-items button').filter(has_text=key)
    expect(own).to_contain_text('승인 대기')
    approver.locator('#review').click()
    check_lookup(approver, key, own=False)
    approver.locator('#close').click()
    approver.locator('#show-requests').click(timeout=3000)
    expect(approver.locator('#requests-mine')).to_be_hidden()
    expect(approver.locator('#requests-review')).to_have_attribute('aria-pressed', 'true')
    entry = approver.locator('#requests-items button').filter(has_text=key)
    expect(entry).to_contain_text(first_ip)
    with approver.expect_response(f'**/changes/{key}') as fresh:
        entry.press('Enter')
    assert fresh.value.request.method == 'GET' and fresh.value.json()['status'] == 'PENDING'
    expect(approver.locator('#diff')).to_contain_text('IPAM-14')
    expect(approver.locator('#approve')).to_be_visible()
    with approver.expect_response(f'**/changes/{key}/approve') as response:
        approver.locator('#approve').click()
    result = response.value.json()
    assert result['status'] == 'APPLIED' and result['requester'] == 'manager'
    expect(approver.locator('#diff')).to_contain_text('적용 완료')
    approver.locator('#close').click()
    expect(entry).to_have_count(0)
    approver.locator('#requests-approved').click()
    expect(entry).to_contain_text('승인자 approver')
    expect(entry).to_contain_text(f"감사 번호 {result['audit_id']}")
    # The other context still has the pre-approval list. A newer detail must
    # retire that stale state without another write or manual list refresh.
    own.click()
    expect(manager.locator('#diff')).to_contain_text('적용 완료')
    manager.locator('#close').click()
    expect(own).to_contain_text('승인자 approver')
    manager.locator('#account-logout').click()
    expect(manager.locator('#login-submit')).to_be_enabled()
    sign_in(manager, 'manager', logins['manager'])
    manager.locator('#show-requests').click()
    manager.reload()
    expect(manager.locator('#requests-mine')).to_have_attribute('aria-pressed', 'true')
    manager.locator('#requests-ip').fill(first_ip)
    manager.locator('#requests-state').select_option('APPLIED')
    manager.locator('#requests-action').select_option('ASSIGN')
    with manager.expect_response('**/changes?*') as filtered:
        manager.locator('#requests-search').click()
    assert [row['change_id'] for row in filtered.value.json()['items']] == [key]
    expect(own).to_contain_text('승인자 approver')
    own.click()
    expect(manager.locator('#diff')).to_contain_text('신청 사유')
    expect(manager.locator('#approve')).to_be_hidden()
    assert key not in manager.url and first_ip not in manager.url
    manager.locator('#close').click()
    manager.locator('#requests-new').click()
    expect(manager.locator('#find')).to_be_visible()
    manager.locator('#query').fill('10.10.10.0/24')
    manager.locator('#find button').click()
    approver.locator('#show-map').click()
    print('PASS account request center: approved from a fresh read, personal history after reload')

    # A lost acknowledgement followed by a full reload must not require replay
    # or copying an ID between the two independent browser contexts.
    ip = next(free)
    preview(ip)
    lost, writes = [], []

    def capture(request):
        if request.method == 'POST' and '/api/v2/changes' in request.url:
            writes.append(request.url)

    def drop(route):
        accepted = route.fetch()
        assert accepted.status == 202
        lost.append(accepted.json()['change_id'])
        route.abort()

    for page in (manager, approver):
        page.on('request', capture)
    manager.route('**/api/v2/changes', drop, times=1)
    manager.locator('#submit-change').click()
    expect(manager.locator('#change-error')).to_contain_text('재시도')
    manager.reload()
    ident, = lost
    changes = base + '/api/v2/changes'
    for page, label in ((manager, '내 신청'), (approver, '승인 대기')):
        page.locator('#review').click()
        page.locator('#change-id').fill('')
        with page.expect_response('**/api/v2/changes?*') as inbox:
            page.get_by_role('button', name=label, exact=True).click()
        assert inbox.value.ok and inbox.value.request.method == 'GET'
        assert '신청 사유' not in inbox.value.text() and 'IPAM-14' not in inbox.value.text()
        expect(page.locator('#approve')).to_be_hidden()
        target = page.locator('#inbox-items button').filter(has_text=ip)
        expect(target).to_have_count(1)
        if page is approver:
            # A new directory revision invalidates the selected row even if
            # the current operator's grants did not change.
            url = base + '/api/v2/access'
            revision = admin.request.get(url).json()['revision']
            assert admin.request.post(url, headers=headers, data={
                'op': 'create_group', 'id': 'inbox-test', 'parent_id': None,
                'name': '다른 그룹', 'reason': '목록 재확인', 'revision': revision}).ok
            target.click()
            expect(page.locator('#change-error')).to_contain_text('목록을 다시 조회')
            expect(page.locator('#inbox-items')).to_be_empty()
            expect(page.locator('#receipt, #approval-time')).to_have_count(0)
            expect(page.locator('#approve')).to_be_hidden()
            page.locator('#inbox-review').click()
            expect(target).to_have_count(1)
        with page.expect_response(changes + '/' + ident):
            target.press('Enter')
        expect(page.locator('#receipt')).to_have_text(ident)
        expect(page.locator('#diff')).to_contain_text('신청 사유')
        assert ident not in page.url
        if page is manager:
            expect(page.locator('#approve')).to_be_hidden()
            page.locator('#close').click()
    assert writes == [changes]
    approval_url = changes + '/' + ident + '/approve'
    with approver.expect_response(approval_url) as applied:
        approver.locator('#approve').click()
    assert applied.value.json()['status'] == 'APPLIED' and writes == [changes, approval_url]
    for page in (manager, approver):
        page.remove_listener('request', capture)
    with psycopg.connect() as db:
        assert db.execute('''SELECT c.requester,c.approver,a.version,s.version,s.allocation
            FROM ipam.change_request c JOIN ipam.audit a ON a.id=c.audit_id
            JOIN ipam.outbox o ON o.audit_id=a.id JOIN ipam.current_address s ON s.id=a.address_id
            WHERE c.change_id=%s AND s.vrf='core' AND s.ip=%s''', (ident, ip)).fetchall() == [
                ('manager', 'approver', 1, 1, 'ASSIGNED')]
    print('PASS account inbox: lost 202 → reload → my requests → separate reviewer → one audited approval')

    # Losing the session during an open draft must not resubmit, even once.
    preview(next(free))
    assert admin.request.post(auth + 'admin/revoke', headers=headers, data={'subject': 'manager'}).ok
    statuses = []
    manager.on('response', lambda r: statuses.append(r.status) if r.url.endswith('/changes') else None)
    manager.locator('#submit-change').click()
    expect(manager.locator('#login-submit')).to_be_enabled()
    assert statuses == [401], statuses
    assert not errors, errors


def concurrent_tabs(pw, browser, base, password):
    """Delay the first anonymous challenge until the other tab has started."""
    from playwright.sync_api import expect

    with browser.new_context(ignore_https_errors=True) as ctx:
        first, second = ctx.new_page(), ctx.new_page()
        held = []
        # Isolate the delayed response's cookie until the browser receives it.
        wire = pw.request.new_context(ignore_https_errors=True)
        try:
            def delay(route):
                response = wire.get(route.request.url)
                held.append((route, response))
                first.evaluate('window.challengeHeld = true')

            first.route('**/auth/csrf', delay, times=1)
            first.goto(base)
            first.wait_for_function('() => window.challengeHeld', timeout=5000)
            second.goto(base)
            second.wait_for_function('''async () => !document.getElementById('login-submit').disabled ||
                                        (await navigator.locks.query()).pending.length > 0''', timeout=5000)
            route, response = held.pop()
            assert response.status == 200
            route.fulfill(response=response)
        finally:
            wire.dispose()
        for tab in (first, second):
            expect(tab.locator('#login-submit')).to_be_enabled()
        with second.expect_response('**/auth/login') as login:
            sign_in(second, 'access', password)
        assert login.value.status == 200, login.value.status
        expect(second.locator('#acl-users')).to_be_visible()
        first.reload()
        expect(first.locator('#acl-users')).to_be_visible()
        # The pointerdown touch can finish after logout commits but before its
        # response is consumed. Keep both responses real; only order delivery.
        touches = []
        second.route('**/auth/touch', lambda route: touches.append(route), times=1)
        second.evaluate('''() => {
            const consume = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await consume.call(this);
                if (!this.url.endsWith('/auth/logout')) return data;
                Response.prototype.json = consume;
                // This document must retire on the concurrent 401 alone.
                return new Promise(() => {});
            };
        }''')
        with second.expect_response('**/auth/logout') as signed_out:
            second.locator('#account-logout').click()
        assert signed_out.value.status == 200
        with second.expect_response('**/auth/touch') as activity:
            touch, = touches
            touch.continue_()
        assert activity.value.status == 401
        expect(second.locator('#login-submit')).to_be_enabled()
        expect(first.locator('#login-submit')).to_be_enabled()


def exercise(base, password, *, screenshots=None, tls=False):
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        if tls:
            concurrent_tabs(pw, browser, base, password)
        admin, viewer = (browser.new_context(ignore_https_errors=tls).new_page() for _ in range(2))
        errors = []
        for user in (admin, viewer):
            user.set_default_timeout(8000)
            user.on('pageerror', lambda exc: errors.append(type(exc).__name__))
            user.goto(base)
            expect(user.locator('#login-submit')).to_be_enabled()
            expect(user.locator('#actor')).to_have_count(0)
        if screenshots:
            for width in (1366, 360):
                admin.set_viewport_size({'width': width, 'height': 820})
                admin.screenshot(path=str(Path(screenshots) / f'login{width}.png'))
                assert admin.evaluate('document.documentElement.scrollWidth <= innerWidth')
            admin.set_viewport_size({'width': 1366, 'height': 880})
        sign_in(admin, 'access', password)
        expect(admin.locator('#acl-users')).to_be_visible()
        expect(admin.locator('#actor')).to_have_count(0)
        expect(admin.locator('#account-logout')).to_be_visible()
        assert admin.context != viewer.context
        admin.locator('#acl-users').click()
        protected = admin.locator('[data-user=access]')
        expect(protected).to_be_visible()
        expect(protected).to_contain_text('보호 계정')
        admin.locator('#acl-search').fill('access')
        expect(protected).to_have_attribute('aria-current', 'true')
        expect(admin.locator('.acl-detail')).to_contain_text('access-admin')
        expect(admin.locator('#acl-edit-user,#acl-delete-user,#acl-login,#acl-switch,#acl-login-detail')).to_have_count(0)
        admin.locator('#acl-search').fill('')
        if tls:
            assert '합성 데이터' not in admin.locator('header').inner_text()
            assert admin.evaluate('window.isSecureContext')
            expect(admin.locator('#acl-login-overview [data-state="ALL"] strong')).to_have_text('0')
            expect(admin.locator('#acl-users')).to_contain_text('사용자 1')
            expect(admin.locator('.acl-detail')).to_contain_text('권한 관리자')
            from tests.access_lifecycle_browser import exercise as lifecycle
            from tests.setup_browser import exercise as setup
            setup(admin, browser, base, errors, first_login, screenshots)
            lifecycle(admin, base)
            # Keep the real HTTPS identity; fail only the initial grants request.
            tab = admin.context.new_page()
            tab.on('pageerror', lambda exc: errors.append(type(exc).__name__))
            tab.route('**/api/v2/session', lambda route: route.fulfill(status=503, json={'code': 'UNAVAILABLE'}))
            tab.goto(base)
            expect(tab.locator('#message')).to_contain_text('UNAVAILABLE')
            expect(tab.locator('#account-logout')).to_be_enabled(timeout=2000)
            tab.locator('#account-logout').click()
            expect(tab.locator('#login-submit')).to_be_enabled()
            expect(admin.locator('#login-submit')).to_be_enabled()
            assert not errors, errors
            browser.close()
            return
        overview = admin.locator('#acl-login-overview')
        expect(overview.locator('[data-state="UNISSUED"] strong')).to_have_text('6')
        overview.locator('[data-state="UNISSUED"]').click()
        expect(protected).to_have_count(0)
        expect(admin.locator('#acl-users')).to_have_attribute('aria-pressed', 'true')
        admin.locator('#acl-create-user').click()
        admin.locator('#acl-id').fill('branchviewer')
        admin.locator('#acl-name').fill('연구소 열람자')
        admin.locator('#acl-memberships [value=observers]').check()
        admin.locator('#acl-reason').fill('연구소 주소 확인')
        admin.locator('#acl-save').click()
        expect(admin.locator('#acl-dialog')).to_have_count(0)
        admin.locator('button[data-user="branchviewer"]').click()
        expect(admin.locator('#acl-switch')).to_have_count(0)
        detail = admin.locator('#acl-login-detail')
        expect(detail).to_contain_text('미발급')
        expect(detail).to_contain_text('기록 없음')
        expect(overview.locator('[data-state="ALL"] strong')).to_have_text('7')
        admin.locator('#acl-login').click()
        temp = token_urlsafe(24)
        admin.locator('#account-reset-password').fill(temp)
        admin.locator('#account-reset-confirm').fill(temp)
        with admin.expect_response(lambda r: r.url.endswith('/auth/admin/reset')) as response:
            admin.locator('#account-reset-submit').click()
        assert response.value.status == 200
        expect(detail).to_contain_text('변경 대기')
        expect(overview.locator('[data-state="TEMPORARY"] strong')).to_have_text('1')
        sign_in(viewer, 'branchviewer', temp)
        expect(viewer.locator('#change-submit')).to_be_enabled()
        viewer.locator('#change-current').fill(temp)
        tab = viewer.context.new_page()
        tab.goto(base)
        # Hold a real successful session read until a sibling tab has signed out.
        held = []
        def hold_session(route):
            held.append((route, route.fetch()))
            viewer.evaluate('window.sessionHeld = true')

        viewer.route('**/auth/me', hold_session, times=1)
        viewer.evaluate('''() => {
            window.notice = new BroadcastChannel('ipatlas-session');
            window.notice.onmessage = () => { window.notified = true; };
            document.dispatchEvent(new Event('visibilitychange'));
        }''')
        expect(viewer.locator('#change-submit')).to_be_disabled()
        viewer.wait_for_function('() => window.sessionHeld', timeout=5000)
        tab.locator('#change-logout').click()
        expect(tab.locator('#login-submit')).to_be_enabled()
        viewer.wait_for_function('() => window.notified', timeout=3000)
        route, stale = held.pop()
        assert stale.status == 200
        route.fulfill(response=stale)
        expect(viewer.locator('#login-submit')).to_be_enabled(timeout=2000)
        assert not viewer.locator('#change-current').input_value()
        tab.close()
        updated = first_login(viewer, 'branchviewer', temp)
        expect(viewer.locator('#vrf')).to_have_value('lab')
        expect(viewer.locator('#map button:enabled')).to_have_count(128)
        # The seeded .112/28 gap lies outside this reader's .128/25 grant.
        expect(viewer.locator('#map button').nth(112)).to_be_disabled()
        expect(viewer.locator('#map [data-gap]')).to_have_count(0)
        expect(viewer.locator('#coverage-next')).to_have_count(0)
        expect(viewer.locator('#coverage-handoff')).to_have_count(0)
        expect(viewer.locator('#show-pools')).to_be_hidden()
        expect(viewer.locator('#review')).to_be_hidden()
        expect(viewer.locator('#show-requests')).to_be_hidden()
        expect(viewer.locator('#account-open')).to_be_visible()
        assert viewer.evaluate('localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ""')
        viewer.reload()
        expect(viewer.locator('#map button:enabled')).to_have_count(128)
        viewer.locator('#account-open').click()
        expect(viewer.locator('#account-dialog')).to_be_visible()
        if screenshots:
            viewer.screenshot(path=str(Path(screenshots) / 'account.png'))
        viewer.keyboard.press('Escape')
        expect(viewer.locator('#account-dialog')).not_to_be_visible()
        admin.keyboard.press('Escape')
        admin.locator('#acl-reload').click()
        expect(detail).to_contain_text('설정 완료')
        expect(detail).to_contain_text('KST')
        expect(overview.locator('[data-state="LIVE"] strong')).to_have_text('1')
        # Invalid or incomplete account evidence must not become a zero count.
        def missing_row(route):
            response = route.fetch()
            data = response.json()
            data['logins'].pop()
            route.fulfill(response=response, json=data)

        admin.route('**/api/v2/access', missing_row, times=1)
        admin.locator('#acl-reload').click()
        expect(admin.locator('#acl-status')).to_contain_text('새로고침')
        expect(overview).to_have_count(0)
        admin.locator('#acl-reload').click()
        overview.locator('[data-state="LIVE"]').click()
        expect(admin.locator('[data-user]:visible')).to_have_count(1)
        admin.locator('#acl-search').fill('없는 이름')
        expect(admin.locator('[data-user]:visible')).to_have_count(0)
        expect(admin.locator('#acl-login')).to_have_count(0)
        admin.locator('#acl-search').fill('연구소')
        expect(admin.locator('[data-user="branchviewer"]')).to_have_attribute('aria-current', 'true')
        for width in (360, 1366):
            admin.set_viewport_size({'width': width, 'height': 900})
            assert admin.evaluate('document.documentElement.scrollWidth <= innerWidth')
            if screenshots:
                admin.screenshot(path=str(Path(screenshots) / f'directory{width}.png'))
        admin.locator('#acl-login').click()
        admin.once('dialog', lambda dialog: dialog.accept())
        # Close the dialog and refresh while the session termination is in flight.
        # The older GET must not overwrite the successful termination.
        waiting = []
        admin.route('**/auth/admin/revoke', waiting.append, times=1)
        admin.evaluate('''() => {
            const read = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await read.call(this);
                if (this.url.endsWith('/api/v2/access')) {
                    Response.prototype.json = read;
                    window.previousCount = data.logins.find(row => row.subject === 'branchviewer').active_sessions;
                    await new Promise(resolve => { window.resumeRead = resolve; });
                }
                return data;
            };
        }''')
        with admin.expect_request('**/auth/admin/revoke'):
            admin.locator('#account-revoke-all').click()
        admin.keyboard.press('Escape')
        admin.locator('#acl-reload').click()
        admin.wait_for_function('() => typeof window.resumeRead === "function"', timeout=5000)
        assert admin.evaluate('window.previousCount') == 1
        waiting.pop().continue_()
        expect(admin.locator('#account-logout')).to_be_enabled()
        admin.evaluate('window.resumeRead()')
        expect(overview.locator('[data-state="LIVE"] strong')).to_have_text('0')
        expect(admin.locator('[data-user="branchviewer"]')).to_have_attribute('aria-current', 'true')
        viewer.locator('#refresh').click()
        expect(viewer.locator('#login-submit')).to_be_enabled()
        sign_in(viewer, 'branchviewer', updated)
        expect(viewer.locator('#map button:enabled')).to_have_count(128)
        admin.locator('#acl-edit-user').click()
        admin.locator('#acl-enabled').uncheck()
        admin.locator('#acl-reason').fill('접근 종료')
        admin.on('dialog', lambda dialog: dialog.accept())
        admin.locator('#acl-save').click()
        expect(admin.locator('#acl-dialog')).to_have_count(0)
        expect(overview.locator('[data-state="DISABLED"] strong')).to_have_text('1')
        expect(admin.locator('#acl-login')).to_have_count(0)
        viewer.locator('#refresh').click()
        expect(viewer.locator('#login-submit')).to_be_enabled()
        expect(viewer.locator('#map')).to_have_count(0)
        expect(admin.locator('#acl-users')).to_be_visible()
        approval(browser, admin, base, errors)
        admin.locator('#account-logout').click()
        expect(admin.locator('#login-submit')).to_be_enabled()
        assert not errors, errors
        browser.close()


def main(screenshots=None):
    import psycopg

    from ops import accounts

    with private_db(synthetic=True), psycopg.connect() as db:
        secret = token_urlsafe(24)
        accounts.install(db, local=True)
        accounts.bootstrap(db, secret, local=True)
        db.commit()
        with server() as base:
            exercise(base, secret, screenshots=screenshots)
    from tests.test_account_tls import tls_material
    with private_db(), tls_material() as tls, psycopg.connect() as db:
        secret = token_urlsafe(24)
        accounts.install(db)
        accounts.bootstrap(db, secret)
        db.commit()
        with server(tls=tls) as base:
            exercise(base, secret, screenshots=screenshots, tls=True)
    print('PASS: login status, filters, scoped viewer, session revocation, disable, IP approval and HTTPS logout')


if __name__ == '__main__':
    main()
