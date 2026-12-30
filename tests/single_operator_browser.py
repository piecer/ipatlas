"""One fresh HTTPS administrator, no delegated roles, through actual IP readback."""
import os
from secrets import token_urlsafe
from urllib.parse import urlsplit

import psycopg
from playwright.sync_api import expect, sync_playwright

from ops import accounts
from tests.accounts_browser import sign_in
from tests.test_account_tls import tls_material
from tests.test_accounts import private_db, server
from tests.test_single_operator import cover


def exercise(page, base, secret):
    errors, writes = [], []
    page.on('pageerror', lambda e: errors.append(type(e).__name__))
    page.on('request', lambda req: writes.append(urlsplit(req.url).path) if req.method == 'POST' else None)
    page.goto(base)
    sign_in(page, 'access', secret)
    expect(page.locator('#operator-guide')).to_contain_text('1인 운영')
    expect(page.locator('#setup-manage')).to_be_disabled()
    expect(page.locator('#setup-request, #setup-approve, #setup-handoff, #actor')).to_have_count(0)
    expect(page.locator('#acl-setup')).not_to_contain_text('승인자')
    expect(page.locator('#acl-login-overview')).not_to_be_visible()
    page.locator('#setup-vrf-add').click()
    page.locator('#acl-id').fill('hq')
    page.locator('#acl-scope').fill('192.0.2.0/24')
    page.locator('#acl-save').click()
    expect(page.locator('#setup-vrf')).to_have_value('hq')
    page.locator('#setup-department-add').click()
    page.locator('#acl-id').fill('OPS')
    page.locator('#acl-name').fill('운영팀')
    page.locator('#acl-save').click()
    expect(page.locator('#setup-department')).to_have_value('OPS')
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
    page.locator('#setup-manage').click()
    expect(page.locator('#pool-meta')).to_contain_text('hq')
    expect(page.locator('#access-summary')).to_contain_text('1인 운영')
    expect(page.locator('#access-summary')).not_to_contain_text('권한 관리 전용')
    page.locator('#access-summary').click()
    expect(page.locator('#my-access')).to_contain_text('1인 운영에서만 적용')
    expect(page.locator('#my-access')).not_to_contain_text('상위 그룹의 허용 범위')
    page.locator('#access-summary').click()
    expect(page.locator('#pool-cidr')).to_have_value('')
    expect(page.locator('#pool-mode')).to_contain_text('직접 적용')
    expect(page.locator('#pool-approval-help')).not_to_contain_text('승인자')
    expect(page.locator('#operator-setup')).to_be_visible()
    expect(page.locator('#review')).to_contain_text('변경 이력')
    direct = page.locator('#operator-apply')

    def preview(button):
        with page.expect_response('**/api/v2/changes/preview') as response:
            page.locator(button).click()
        assert response.value.status == 200, response.value.json().get('code')
        expect(direct).to_be_visible()
        expect(page.locator('#submit-change, #approve, #practice-apply').filter(visible=True)).to_have_count(0)
        expect(page.locator('#diff')).not_to_contain_text('승인 요청')
        return response.value.json()

    def apply(button, action, *, lose=False):
        draft = preview(button)
        assert draft['payload']['action'] == action and draft['payload']['ticket'].startswith('SOLO-')
        assert page.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth')
        if lose:
            committed = []

            def drop(route):
                result = route.fetch()
                assert result.status == 200
                committed.append(result.json())
                route.abort()

            page.route('**/api/v2/operator/apply', drop, times=1)
            direct.click()
            expect(page.locator('#change-error')).to_contain_text('결과를 확인하지 못했습니다')
            count = len(writes)
            with page.expect_response('**/api/v2/operator/receipt') as received:
                page.locator('#operator-receipt').click()
            assert len(writes) == count and received.value.request.method == 'GET'
            assert committed == [received.value.json()]
        else:
            with page.expect_response('**/api/v2/operator/apply') as received:
                direct.press('Enter')
            assert received.value.request.headers['x-preview-hash'] == draft['diff_hash']
        result = received.value.json()
        assert received.value.status == 200 and result['payload'] == draft['payload'] and result['status'] == 'APPLIED'
        expect(page.locator('#diff')).to_contain_text('직접 적용')
        expect(page.locator('#diff')).to_contain_text(f"감사 번호 {result['audit_id']}")
        expect(direct).to_have_count(0)
        page.locator('#close').click()

    page.locator('#pool-cidr').fill('192.0.2.0/28')
    page.locator('#pool-name').fill('개발망')
    apply('#pool-preview', 'POOL_REGISTER')
    expect(page.locator('#pool-free')).to_have_value('192.0.2.0/28')
    expect(page.locator('#pool-team')).to_have_value('OPS')
    apply('#pool-preview', 'POOL_ALLOCATE')
    expect(page.locator('#pool-assigned')).to_have_value('192.0.2.0/28')
    expect(page.locator('#pool-history')).to_contain_text('직접 적용')
    page.locator('#pool-use').click()
    expect(page.locator('.usage-picker')).to_contain_text('권한 문제가 아닙니다')
    expect(page.locator('#usage-picker')).to_have_count(0)
    with psycopg.connect() as db:
        cover(db)
    page.locator('#refresh').click()
    page.locator('#usage-picker').select_option('192.0.2.4')
    page.get_by_role('button', name='IP 선택', exact=True).click()
    page.locator('#request').click()
    expect(page.locator('#usage-guide')).not_to_contain_text('승인자')
    page.locator('#purpose').fill('이전 초안')
    preview('#preview')
    page.locator('#purpose').fill('운영 서버')
    expect(direct).to_have_count(0)
    apply('#preview', 'ASSIGN', lose=True)
    expect(page.locator('#details')).to_contain_text('운영 서버')
    page.reload()
    expect(page.locator('#details')).to_contain_text('운영 서버')
    expect(page.locator('#release-review')).to_contain_text('반납 후 최소 24시간')
    page.locator('#review').click()
    expect(page.locator('#lookup')).to_have_text('변경 조회')
    page.locator('#inbox-mine').click()
    page.locator('#inbox li button').filter(has_text='192.0.2.4').click()
    expect(page.locator('#diff')).to_contain_text('1인 운영 · 직접 적용')
    expect(page.locator('#diff')).not_to_contain_text('승인')
    page.locator('#close').click()
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
    page.locator('#operator-setup').click()
    expect(page.locator('#setup-vrf')).to_have_value('hq')
    page.locator('#acl-users').click()
    page.locator('[data-user=access]').click()
    expect(page.locator('.acl-detail')).to_contain_text('1인 운영')
    expect(page.locator('#acl-edit-user,#acl-delete-user')).to_have_count(0)
    directory = page.request.get(base + '/api/v2/access').json()
    assert directory['grants'] == [] and [u['subject'] for u in directory['users']] == ['access']
    assert writes.count('/api/v2/auth/login') == 1 and writes.count('/api/v2/operator/apply') == 3
    assert not any(p == '/api/v2/changes' or p.endswith('/approve') or '/practice/' in p for p in writes)
    assert not errors, errors


def main():
    with private_db(), tls_material() as tls, sync_playwright() as pw:
        secret = token_urlsafe(32)
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, secret)
        with server(tls=tls, single_operator=True) as base:
            browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
            try:
                page = browser.new_page(ignore_https_errors=True, viewport={'width': 320, 'height': 780})
                page.set_default_timeout(6000)
                exercise(page, base, secret)
            finally:
                browser.close()
        with server(tls=tls) as base:
            browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
            try:
                page = browser.new_page(ignore_https_errors=True)
                page.goto(base)
                sign_in(page, 'access', secret)
                expect(page.locator('#acl-users')).to_be_visible()
                expect(page.locator('#operator-guide')).to_be_hidden()
                expect(page.locator('#views')).to_be_hidden()
                assert page.request.get(base + '/api/v2/pools?vrf=hq').status == 403
                assert page.request.get(base + '/api/v2/access').json()['vrfs'] == ['hq']
            finally:
                browser.close()
        with psycopg.connect() as db:
            assert db.execute("SELECT count(*) FROM ipam.change_request WHERE approver='single:direct'").fetchone() == (3,)
            assert db.execute("SELECT purpose FROM ipam.allocation WHERE state='ASSIGNED'").fetchall() == [('운영 서버',)]
    print('PASS HTTPS single operator: empty DB → VRF, team, pool, delegation, assignment, GET recovery → standard mode')


if __name__ == '__main__':
    main()
