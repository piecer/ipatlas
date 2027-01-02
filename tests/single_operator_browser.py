"""One fresh HTTPS administrator, no delegated roles, through actual IP readback."""
import csv
import hashlib
import io
import os
from secrets import token_urlsafe
from urllib.parse import urlsplit

import psycopg
from playwright.sync_api import expect, sync_playwright

from ops import accounts, mixed
from tests.accounts_browser import sign_in
from tests.test_account_tls import tls_material
from tests.test_accounts import private_db, server
from tests.test_single_operator import before_department_start, cover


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
        if action == 'POOL_ALLOCATE':
            with before_department_start(), page.expect_response('**/api/v2/operator/apply') as refused:
                direct.click()
            assert refused.value.status == 503 and refused.value.json()['code'] == 'CLOCK_SKEW'
            expect(page.locator('#change-error')).to_contain_text('DB 시각')
            expect(page.locator('#change-error')).to_contain_text('적용 결과 확인')
            expect(direct).to_have_text('같은 변경 재시도')
            count = len(writes)
            with page.expect_response('**/api/v2/operator/receipt') as lookup:
                page.locator('#operator-receipt').click()
            assert lookup.value.status == 404 and len(writes) == count
            expect(page.locator('#change-error')).to_contain_text('미적용을 뜻하지 않습니다')
            expect(page.locator('#change-error')).to_contain_text('변경 이력')
            expect(page.locator('#change-error')).not_to_contain_text('먼저 적용 결과 확인')
            expect(direct).to_have_text('같은 변경 재시도')
            with psycopg.connect() as db:
                assert db.execute('''SELECT state,(SELECT count(*) FROM ipam.change_request
                    WHERE request_key=%s) FROM ipam.pool_leaf''',
                                  (refused.value.request.headers['idempotency-key'],)).fetchall() == [('FREE', 0)]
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
            if action == 'POOL_ALLOCATE':
                assert refused.value.request.post_data_buffer == received.value.request.post_data_buffer
                assert len({r.value.request.headers['idempotency-key'] for r in (refused, lookup, received)}) == 1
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
    page.locator('#allocation').select_option('ASSIGNED')
    with page.expect_response('**/api/v2/addresses?*allocation=ASSIGNED*') as filtered:
        page.locator('#filters button').first.click()
    assert [row['ip'] for row in filtered.value.json()['items']] == ['192.0.2.4'], filtered.value.url
    page.locator('#ops-export > summary').click()
    expect(page.locator('#ops-export')).to_contain_text('할당')
    assert not page.locator('#export-reason').evaluate('el => el.required')
    with page.expect_download(timeout=12000) as delivery, page.expect_response('**/api/v2/exports') as accepted:
        page.locator('#export-submit').press('Enter')
    job = accepted.value.json()['job_id']
    assert accepted.value.request.post_data_json['allocation'] == 'ASSIGNED'
    assert writes.count('/api/v2/exports') == writes.count(f'/api/v2/exports/{job}/download') == 1
    raw = delivery.value.path().read_bytes()
    assert [row['ip'] for row in csv.DictReader(io.StringIO(raw.decode()))] == ['192.0.2.4']
    expect(page.locator('#export-receipt')).to_contain_text(hashlib.sha256(raw).hexdigest())
    with psycopg.connect() as db:
        assert db.execute('SELECT content,reason FROM ipam.export_job WHERE job_id=%s', (job,)).fetchone() == (
            raw, '1인 운영 · CSV 내보내기')
        assert db.execute('SELECT action FROM ipam.export_audit WHERE job_id=%s ORDER BY id', (job,)).fetchall() == [
            ('REQUESTED',), ('READY',), ('DOWNLOADED',)]
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
    page.locator('#ops-export > summary').click()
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
    assert writes.count('/api/v2/auth/login') == 1 and writes.count('/api/v2/operator/apply') == 4
    assert not any(p == '/api/v2/changes' or p.endswith('/approve') or '/practice/' in p for p in writes)
    assert not errors, errors


def wide_exports():
    with private_db(synthetic=True), sync_playwright() as pw:
        secret = token_urlsafe(32)
        with psycopg.connect() as db:
            mixed.populate(db)
            mixed.drain(db)
            accounts.install(db, local=True)
            accounts.bootstrap(db, secret, local=True)
            ips = [r[0] for r in db.execute("SELECT host(ip) FROM ipam.address WHERE vrf='core' ORDER BY ip")]
        with server(single_operator=True) as base:
            browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
            try:
                page = browser.new_page(viewport={'width': 320, 'height': 780})
                page.set_default_timeout(6000)
                saved = []
                page.on('download', saved.append)
                page.goto(base)
                sign_in(page, 'access', secret)
                expect(page.locator('#pool-meta')).to_contain_text('core')
                page.locator('#show-map').click()
                expect(page.locator('#stats-title')).to_contain_text('10.10.0.0/16')
                summary = page.locator('#ops-export > summary')
                expect(summary).to_be_visible()
                summary.click()
                expect(page.locator('#export-scope')).to_contain_text('core · 10.10.0.0/16')
                with page.expect_download(timeout=15000) as delivery, page.expect_response('**/api/v2/exports') as accepted:
                    page.locator('#export-submit').click()
                job = accepted.value.json()['job_id']
                raw = delivery.value.path().read_bytes()
                rows = list(csv.DictReader(io.StringIO(raw.decode())))
                assert len(raw) > 65536 and len(ips) > 256 and [row['ip'] for row in rows] == ips
                assert all(row['vrf'] == 'core' for row in rows)
                expect(page.locator('#export-receipt')).to_contain_text(hashlib.sha256(raw).hexdigest())
                assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
                page.locator('#department').fill('DEV')
                page.locator('#filters button').first.click()
                summary.click()
                expect(page.locator('#export-scope')).to_contain_text('부서 DEV')
                with page.expect_download(timeout=15000) as filtered:
                    page.locator('#export-submit').click()
                subset = list(csv.DictReader(io.StringIO(filtered.value.path().read_text())))
                assert 0 < len(subset) < len(rows) and subset == [row for row in rows if row['department_code'] == 'DEV']
                page.locator('#query').fill('10.10.10.0/24')
                page.locator('#query').press('Enter')
                expect(page.locator('#export-scope')).to_contain_text('10.10.10.0/24')
                page.reload()
                summary.click()
                page.locator('#export-list').click()
                page.locator(f'[data-job="{job}"]').click()
                save = page.locator('#export-download')
                expect(save).to_be_enabled()
                expect(save).to_contain_text('10.10.0.0/16')
                assert len(saved) == 2
                with page.expect_download() as again:
                    save.click()
                assert again.value.path().read_bytes() == raw and len(saved) == 3
            finally:
                browser.close()
    print('PASS CSV: full /16, filtered /16, explicit recovery from /24')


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
    wide_exports()


if __name__ == '__main__':
    main()
