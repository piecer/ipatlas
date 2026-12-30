"""Single-tab practice on its own integrated ledger, including the ordinary-mode controls."""
import os
import sys
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from ops import local, recovery
from ops.http_test import serve
from tests.lookup import check_lookup


def directory(page):
    expect(page.locator('#actor option[value=access]')).to_contain_text('access')
    expect(page.locator('#practice-access')).to_contain_text('access')
    page.locator('#practice-access').click()
    expect(page.locator('#actor')).to_have_value('access')
    expect(page.locator('#acl-setup, #acl-login-overview')).to_have_count(0)
    page.locator('#acl-users').click()
    page.locator('#acl-search').fill('권한 관리자')
    expect(page.locator('[data-user=access]')).to_be_visible()
    expect(page.locator('.acl-detail')).to_contain_text('보호 계정')
    expect(page.locator('#acl-switch,#acl-edit-user,#acl-delete-user,#setup-vrf-delete')).to_have_count(0)
    page.locator('#acl-teams').click()
    page.locator('#acl-create-department').click()
    page.locator('#acl-id').fill('FIELD')
    page.locator('#acl-name').fill('현장지원팀')
    expect(page.locator('#acl-reason')).to_be_empty()
    page.locator('#acl-save').click()
    expect(page.locator('[data-dept=FIELD]')).to_have_attribute('aria-current', 'true')
    expect(page.locator('#acl-audit')).to_contain_text('기능 검증 · 부서 등록')
    page.locator('#acl-groups').click()
    page.locator('#acl-create-group').click()
    page.locator('#acl-id').fill('field-team')
    page.locator('#acl-name').fill('현장지원 담당')
    page.locator('#acl-parent').select_option('')
    page.locator('#acl-reason').fill('부서 담당자 구성')
    page.locator('#acl-save').click()
    expect(page.locator('#acl-audit .acl-record').first).to_contain_text('부서 담당자 구성')
    expect(page.locator('[data-group=field-team]')).to_be_visible()
    page.locator('#acl-teams').click()
    page.locator('#acl-search').fill('FIELD')
    page.locator('#acl-team-vrf').select_option('lab')
    page.locator('#acl-team-specific').check()
    page.locator('#acl-team-add-grant').click()
    expect(page.locator('#acl-department')).to_have_value('FIELD')
    expect(page.locator('#acl-department')).to_be_disabled()
    page.locator('#acl-grant-group').select_option('field-team')
    page.locator('#acl-cidr').fill('10.10.48.7/32')
    page.locator('#acl-save').click()
    expect(page.locator('[data-effective-group=field-team]')).to_contain_text('10.10.48.7/32')
    page.locator('#acl-users').click()
    page.locator('#acl-create-user').click()
    page.locator('#acl-id').fill('field-reader')
    page.locator('#acl-name').fill('현장 조회자')
    page.locator('#acl-memberships [value=field-team]').check()
    expect(page.locator('#acl-membership-preview')).to_contain_text('저장 후 적용 규칙 1건')
    page.locator('#acl-save').click()
    expect(page.locator('[data-user=field-reader]')).to_have_attribute('aria-current', 'true')
    page.locator('#practice-pools').click()
    expect(page.locator('#actor')).to_have_value('manager')
    expect(page.locator('#pool-steps')).to_be_visible()
    expect(page.locator('#access-console')).to_be_empty()


def preview(page, button, action):
    with page.expect_response('**/api/v2/changes/preview') as reply:
        page.locator(button).click()
    assert reply.value.status == 200, reply.value.json().get('code')
    data = reply.value.json()['payload']
    assert data['action'] == action and data['ticket'].startswith('TEST-')
    expect(page.locator('#diff')).to_contain_text(data['ticket'])
    return data


def quick_apply(browser, base):
    page = browser.new_page(viewport={'width': 320, 'height': 780})
    page.set_default_timeout(5000)
    errors, writes = [], []
    page.on('pageerror', lambda e: errors.append(e.name))
    page.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)
    quick = page.get_by_role('button', name='검증용 즉시 적용', exact=True)
    route = '/api/v2/practice/apply'

    def apply(button, action, *, lose=False):
        before = len(writes)
        payload = preview(page, button, action)
        expect(quick).to_be_visible()
        expect(page.locator('#submit-change')).to_have_text('승인 요청')
        assert page.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth')
        assert writes[before:] == ['/api/v2/changes/preview']
        lost = []
        if lose:
            def drop(request):
                reply = request.fetch()
                assert reply.status == 200
                lost.append((reply.json(), request.request.headers['idempotency-key']))
                request.abort()

            page.route('**' + route, drop, times=1)
            quick.click()
            expect(page.locator('#submit-change')).to_be_hidden()
            expect(page.locator('#change-error')).to_contain_text('결과를 확인하지 못했습니다')
            expect(page.locator('#diff')).not_to_contain_text('승인 요청을 선택하세요')
        with page.expect_response('**' + route) as sent:
            if lose:
                page.get_by_role('button', name='같은 즉시 적용 재시도').click()
            else:
                quick.press('Enter')
        response = sent.value
        assert response.status == 200, response.json().get('code')
        data = response.json()
        assert data['status'] == 'APPLIED' and data['payload'] == response.request.post_data_json == payload
        assert response.request.headers['x-preview-hash'] == data['diff_hash']
        if lose:
            assert lost == [(data, response.request.headers['idempotency-key'])]
        assert writes[before:] == ['/api/v2/changes/preview', route] + ([route] if lose else [])
        expect(page.locator('#receipt')).to_have_text(data['change_id'])
        expect(page.locator('#diff')).to_contain_text('검증용 자동 처리')
        expect(page.locator('#diff')).to_contain_text(f"감사 번호 {data['audit_id']}")
        expect(page.locator('#actor')).to_have_value('manager')
        expect(page.locator('#practice-review, #practice-return, #approval-time')).to_have_count(0)
        expect(quick).to_be_hidden()
        page.locator('#close').click()

    try:
        page.goto(base + '/?view=pools&vrf=dr')
        expect(page.locator('#pool-meta')).to_contain_text('dr')
        expect(page.locator('#practice-guide')).to_contain_text('즉시 적용')
        expect(page.locator('#pool-mode')).to_contain_text('즉시 적용')
        expect(page.locator('#pool-allocate-help')).not_to_contain_text('승인을 받으세요')
        expect(quick).to_be_hidden()
        page.locator('#pool-cidr').fill('10.10.52.0/24')
        page.locator('#pool-name').fill('단독 검증망')
        apply('#pool-preview', 'POOL_REGISTER')
        expect(page.locator('#pool-free')).to_have_value('10.10.52.0/24')
        expect(page.locator('#pool-action')).to_have_value('POOL_ALLOCATE')
        page.locator('#pool-team').select_option('DEV')
        apply('#pool-preview', 'POOL_ALLOCATE')
        expect(page.locator('#pool-assigned')).to_have_value('10.10.52.0/24')
        expect(page.locator('#pool-history')).to_contain_text('practice:auto')
        page.locator('#pool-use').click()
        page.locator('#usage-picker').select_option('10.10.52.7')
        page.get_by_role('button', name='IP 선택', exact=True).click()
        page.locator('#request').click()
        page.locator('#purpose').fill('이전 초안')
        preview(page, '#preview', 'ASSIGN')
        expect(quick).to_be_visible()
        page.locator('#purpose').fill('검증용 서버')
        expect(quick).to_be_hidden()
        apply('#preview', 'ASSIGN', lose=True)
        expect(page.locator('#ip')).to_have_text('10.10.52.7')
        expect(page.locator('#details')).to_contain_text('검증용 서버')
        page.reload()
        expect(page.locator('#details')).to_contain_text('검증용 서버')
        page.locator('#show-pools').click()
        page.locator('#pool-add').click()
        page.locator('#pool-cidr').fill('10.10.53.0/24')
        page.locator('#pool-name').fill('수동 검증망')
        manual = preview(page, '#pool-preview', 'POOL_REGISTER')
        expect(quick).to_be_visible()
        approve(page, writes, manual)
        expect(page.locator('#pool-free')).to_have_value('10.10.53.0/24')
        page.locator('#actor').select_option('approver')
        expect(page.locator('#access-summary')).to_contain_text('(approver)')
        expect(page.locator('#practice-guide')).not_to_contain_text('즉시 적용')
        assert not errors
        print('PASS quick apply: pool → department → IP, same role, lost reply, reload and separate manual approval')
    finally:
        page.close()


def preview_delegation(page, base, ip, cidr=None):
    with page.expect_response('**/api/v2/addresses?*') as filtered:
        page.goto(base + '/?vrf=edge&cidr=10.10.11.0/24&department_code=BIZ')
    assert parse_qs(urlsplit(filtered.value.url).query)['department_code'] == ['BIZ']
    return draft_delegation(page, ip, cidr or ip + '/32')


def draft_delegation(page, ip, cidr):
    page.locator(f'#map button[data-ip="{ip}"]').click()
    expect(page.locator('#ip')).to_have_text(ip)
    page.locator('#request').click()
    page.locator('#action').select_option('DELEGATE')
    page.locator('#delegate').fill(cidr)
    page.locator('#target-department').fill('DEV')
    payload = preview(page, '#preview', 'DELEGATE')
    assert payload['cidr'] == cidr and 'ip' not in payload
    return payload


def check_delegation_map(page, response, ip):
    query = parse_qs(urlsplit(response.url).query)
    assert query['vrf'] == ['edge'] and query['cidr'] == ['10.10.11.0/24']
    assert 'department_code' not in query, 'delegation re-read retained the old department filter'
    row, = [r for r in response.json()['items'] if r['ip'] == ip]
    assert row['managing_department_code'] == 'DEV'
    expect(page.locator('#department')).to_have_value('')
    expect(page.locator('#ip')).to_have_text(ip)
    expect(page.locator('#details')).to_contain_text('DEV')


def quick_delegation(browser, base):
    page = browser.new_page()
    page.set_default_timeout(5000)
    ip = '10.10.11.8'
    try:
        payload = preview_delegation(page, base, ip)
        with (page.expect_response('**/api/v2/addresses?*') as current,
              page.expect_response('**/api/v2/practice/apply') as sent):
            page.get_by_role('button', name='검증용 즉시 적용', exact=True).click()
        assert sent.value.status == 200 and sent.value.request.post_data_json == payload
        expect(page.locator('#receipt')).to_have_text(sent.value.json()['change_id'])
        check_delegation_map(page, current.value, ip)
        print('PASS quick delegation: filtered edge map → unfiltered re-read of selected IP')
    finally:
        page.close()


def lose_delegation(page):
    lost = []

    def drop(route):
        response = route.fetch()
        assert response.status == 200 and response.json()['status'] == 'APPLIED'
        lost.append((response.json(), route.request.headers['idempotency-key']))
        route.abort()

    page.route('**/api/v2/practice/apply', drop, times=1)
    page.get_by_role('button', name='검증용 즉시 적용', exact=True).click()
    expect(page.locator('#change-error')).to_contain_text('결과를 확인하지 못했습니다')
    expect(page.get_by_role('button', name='같은 즉시 적용 재시도')).to_be_visible()
    expect(page.locator('#submit-change')).to_be_hidden()
    assert len(lost) == 1
    return lost[0]


def recover_delegation(browser, base):
    page = browser.new_page()
    page.set_default_timeout(5000)
    errors, requests = [], []
    page.on('pageerror', lambda error: errors.append(error.name))
    page.on('request', lambda r: requests.append((r.method, urlsplit(r.url).path)))
    guide = page.locator('#practice-guide')
    check = guide.get_by_role('button', name='위임 결과 확인', exact=True)
    route = '/api/v2/practice/receipt'
    ip = '10.10.11.3'
    try:
        # A wider delegation cannot reconstruct the selected IP from its network address.
        payload = preview_delegation(page, base, ip, '10.10.11.2/31')
        applied, key = lose_delegation(page)
        assert applied['payload'] == payload
        page.keyboard.press('Escape')
        expect(check).to_be_visible()
        expect(guide).to_contain_text('새로고침')
        expect(guide).to_contain_text('역할 전환')
        assert all(path != route for _, path in requests)
        # Neither the current map nor the last visible address identifies the lost request.
        with page.expect_response('**/api/v2/addresses?*'):
            page.locator('#vrf').select_option('core')
        expect(page.locator('#vrf-name')).to_contain_text('core')
        before = len(requests)
        with page.expect_response('**' + route) as received, page.expect_response('**/api/v2/addresses?*') as current:
            check.click()
        response = received.value
        assert response.status == 200 and response.json() == applied
        request = response.request
        assert not urlsplit(request.url).query and request.post_data is None
        assert request.headers['idempotency-key'] == key and 'x-access-revision' not in request.headers
        expect(page.locator('#change')).to_be_visible()
        expect(page.locator('#receipt')).to_have_text(applied['change_id'])
        expect(page.locator('#diff')).to_contain_text('검증용 자동 처리')
        expect(page.locator('#diff')).to_contain_text(f"감사 번호 {applied['audit_id']}")
        expect(page.locator('#diff')).to_contain_text(payload['cidr'])
        expect(page.locator('#approve')).to_be_hidden()
        expect(page.locator('#submit-change')).to_be_hidden()
        expect(page.locator('#actor')).to_have_value('manager')
        check_delegation_map(page, current.value, ip)
        page.locator('#close').click()
        expect(check).to_have_count(0)
        assert requests[before] == ('GET', route) and requests.count(('GET', route)) == 1
        assert [path for method, path in requests if method != 'GET'] == [
            '/api/v2/changes/preview', '/api/v2/practice/apply']
        assert key not in page.url and applied['change_id'] not in page.url
        assert page.evaluate('localStorage.length === 0 && sessionStorage.length === 0')
        assert not errors
        print('PASS quick delegation: committed reply lost → close → GET receipt only, original map and audit')
    finally:
        page.close()


def delegation_guards(browser, base):
    page = browser.new_page()
    page.set_default_timeout(5000)
    route = '/api/v2/practice/receipt'
    checks, errors = [], []
    page.on('pageerror', lambda error: errors.append(error.name))
    page.on('request', lambda r: checks.append(r.method) if urlsplit(r.url).path == route else None)
    button = page.locator('#practice-guide button').filter(has_text='위임 결과 확인')
    try:
        preview_delegation(page, base, '10.10.11.5')
        lose_delegation(page)
        page.locator('#close').click()
        # Inconsistent receipts must not consume the hint or navigate to another address.
        for field, value in [('diff_hash', '0' * 64), ('requester', 'approver'), ('status', 'PENDING'),
                             ('audit_id', 0), ('affected_count', 99), ('cidr', '10.10.11.4/31'),
                             ('department_code', 'NET'), ('vrf', 'core')]:
            def mismatch(request, *, key=field, changed=value):
                response = request.fetch()
                assert response.status == 200
                data = response.json()
                target = data if key in data else data['payload']
                assert target[key] != changed
                target[key] = changed
                request.fulfill(response=response, json=data)

            page.route('**' + route, mismatch, times=1)
            button.click()
            expect(page.locator('#change-error')).to_contain_text('미적용을 뜻하지 않습니다')
            expect(page.locator('#receipt')).to_have_count(0)
            expect(page.locator('#department')).to_have_value('BIZ')
            page.keyboard.press('Escape')

        # Hold a decoded, valid receipt across dismissal and a second committed delegation.
        button.evaluate('''(old, route) => {
          const fetch = window.fetch;
          window.clickOld = () => old.click();
          const gate = new Promise(resolve => { window.releaseOld = resolve; });
          window.fetch = async (...args) => {
            const response = await fetch(...args);
            if (args[0] === route) {
              window.fetch = fetch;
              const data = await response.json();
              response.json = async () => { document.body.dataset.held = 'yes'; await gate; return data; };
            }
            return response;
          };
        }''', route)
        button.click()
        expect(page.locator('body')).to_have_attribute('data-held', 'yes')
        page.locator('#close').click()
        with page.expect_response('**/api/v2/addresses?*'):
            page.get_by_role('button', name='필터 적용').click()
        ip = '10.10.11.9'
        draft_delegation(page, ip, ip + '/32')
        applied, key = lose_delegation(page)
        expect(button).to_have_count(1)
        expect(page.locator('#practice-guide')).to_contain_text(ip + '/32')
        count = len(checks)
        page.evaluate('window.releaseOld()')
        expect(page.locator('#receipt')).to_have_count(0)
        with (page.expect_response('**/api/v2/practice/apply') as retry,
              page.expect_response('**/api/v2/addresses?*') as current):
            page.get_by_role('button', name='같은 즉시 적용 재시도').click()
        assert retry.value.json() == applied and retry.value.request.headers['idempotency-key'] == key
        expect(page.locator('#receipt')).to_have_text(applied['change_id'])
        check_delegation_map(page, current.value, ip)
        page.locator('#close').click()
        page.evaluate('window.clickOld()')
        expect(page.locator('#change')).to_be_hidden()
        expect(button).to_have_count(0)
        assert checks == ['GET'] * count

        # A real 404 is inconclusive. The hint lasts until the manager changes roles.
        preview_delegation(page, base, '10.10.11.112')
        page.route('**/api/v2/practice/apply', lambda request: request.abort(), times=1)
        page.locator('#practice-apply').click()
        expect(page.locator('#change-error')).to_contain_text('위임 결과 확인')
        page.locator('#close').click()
        with page.expect_response('**' + route) as missing:
            button.click()
        assert missing.value.status == 404
        expect(page.locator('#change-error')).to_contain_text('미적용을 뜻하지 않습니다')
        page.locator('#close').click()
        expect(button).to_be_visible()
        for actor in ('approver', 'manager'):
            page.locator('#actor').select_option(actor)
            expect(page.locator('#access-summary')).to_contain_text(f'({actor})')
            expect(button).to_have_count(0)
        assert not errors
        print('PASS quick delegation: mismatches, late receipt, latest hint, same-key retry, 404 and role switch')
    finally:
        page.close()


def approve(page, writes, payload, *, lose_reply=False, before_return=None):
    before = len(writes)
    lost = []
    if lose_reply:
        def drop(route):
            reply = route.fetch()
            assert reply.status == 202
            lost.append((reply.json()['change_id'], route.request.post_data_json))
            route.abort()

        page.route('**/api/v2/changes', drop, times=1)
        page.locator('#submit-change').click()
        expect(page.locator('#submit-change')).to_have_text('같은 요청 재시도')
        expect(page.locator('#practice-review')).to_have_count(0)
        expect(page.locator('#usage-guide')).to_be_hidden()
        assert writes[before:] == ['/api/v2/changes']
        before += 1
    with page.expect_response('**/api/v2/changes') as sent:
        page.locator('#submit-change').click()
    assert sent.value.status == 202 and sent.value.request.post_data_json == payload
    key = sent.value.json()['change_id']
    if lose_reply:
        assert lost == [(key, payload)]
    expect(page.locator('#receipt')).to_have_text(key)
    expect(page.locator('#approve')).to_be_hidden()
    assert page.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth')
    with page.expect_response('**/api/v2/changes/' + key) as checked:
        page.locator('#practice-review').click()
    assert checked.value.request.method == 'GET' and checked.value.json()['payload'] == payload
    expect(page.locator('#actor')).to_have_value('approver')
    expect(page.locator('#change-id')).to_have_value(key)
    expect(page.locator('#approve')).to_be_visible()
    expect(page.locator('#practice-review')).to_be_hidden()
    assert writes[before:] == ['/api/v2/changes']
    page.locator('#approve').click()
    expect(page.locator('#diff')).to_contain_text('적용 완료')
    if before_return:
        before_return()
    page.locator('#practice-return').press('Enter')
    expect(page.locator('#actor')).to_have_value('manager')
    expect(page.locator('#vrf')).to_have_value(payload['vrf'])
    assert writes[before:] == ['/api/v2/changes', f'/api/v2/changes/{key}/approve']
    assert key not in page.url


def expired_handoff(page, writes):
    # A real pending receipt with no remaining review time must not switch roles.
    page.locator('#show-pools').click()
    page.locator('#pool-add').click()
    page.locator('#pool-cidr').fill('10.10.64.0/24')
    page.locator('#pool-name').fill('기한 확인')
    page.locator('#pool-ticket').fill('MANUAL-7')
    page.locator('#pool-preview').click()
    expect(page.locator('#diff')).to_contain_text('MANUAL-7')

    def expire(route):
        response = route.fetch()
        assert response.status == 202
        route.fulfill(response=response, headers={**response.headers, 'x-approval-remaining-ms': '0'})

    page.route('**/api/v2/changes', expire, times=1)
    before = len(writes)
    page.locator('#submit-change').click()
    expect(page.locator('#approval-time')).to_contain_text('기한 만료')
    expect(page.locator('#practice-review')).to_have_count(0)
    expect(page.locator('#approve')).to_be_hidden()
    expect(page.locator('#actor')).to_have_value('manager')
    assert writes[before:] == ['/api/v2/changes']
    page.keyboard.press('Escape')


def exercise(browser, base, config):
    page = browser.new_page(viewport={'width': 390, 'height': 780})
    errors, writes = [], []
    page.set_default_timeout(5000)
    page.on('pageerror', lambda e: errors.append(e.name))
    page.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)
    page.goto(base)
    expect(page.locator('#practice-guide')).to_contain_text('기능 검증')
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    expect(page.locator('.usage-picker')).to_contain_text('미배정 구간은 먼저 부서에 배정')
    expect(page.locator('.usage-picker')).not_to_contain_text('검토 후보')
    # Existing teams can skip directory setup from the initial manager view.
    page.locator('#vrf').select_option('lab')
    expect(page.locator('#practice-pools')).to_be_visible()
    page.locator('#practice-pools').press('Enter')
    expect(page.locator('#show-pools')).to_be_focused()
    expect(page.locator('#pool-meta')).to_contain_text('lab')
    expect(page.locator('#practice-pools')).to_be_hidden()
    assert not writes
    directory(page)
    assert writes == ['/api/v2/access'] * 4
    page.locator('#vrf').select_option('lab')
    expect(page.locator('#pool-meta')).to_contain_text('lab')
    page.locator('#pool-cidr').fill('10.10.48.0/24')
    page.locator('#pool-name').fill('검증망')
    assert not page.locator('#pool-ticket').evaluate('el => el.required')
    body = preview(page, '#pool-preview', 'POOL_REGISTER')
    expect(page.locator('#practice-apply')).to_have_count(0)
    assert body['reason'] == '기능 검증 · 상위 대역 등록'
    assert writes[-1] == '/api/v2/changes/preview'
    expect(page.locator('#practice-review')).to_be_hidden()
    approve(page, writes, body)
    expect(page.locator('#pool-action')).to_have_value('POOL_ALLOCATE')
    expect(page.locator('#pool-cidr')).to_have_value('10.10.48.0/24')
    page.locator('#pool-team').select_option('FIELD')
    page.locator('#pool-reason').fill('현장 네트워크')
    allocation = preview(page, '#pool-preview', 'POOL_ALLOCATE')
    assert allocation['ticket'] != body['ticket'] and allocation['reason'] == '현장 네트워크'
    approve(page, writes, allocation)
    expect(page.locator('#pool-owner')).to_contain_text('현장지원팀')
    # A protected address and a scheduled non-reservation both look FREE and QUIET.
    local.run(config, 'psql', '-Xq', '-v', 'ON_ERROR_STOP=1', '-c', '''
        INSERT INTO ipam.release_blocker SELECT id, 'VIP' FROM ipam.address
        WHERE vrf='lab' AND ip='10.10.48.5';
        INSERT INTO ipam.allocation(address_id,state,valid_from)
        SELECT id, 'BLOCKED', now() + interval '1 day' FROM ipam.address
        WHERE vrf='lab' AND ip='10.10.48.6';''')
    before = len(writes)
    with page.expect_response('**/api/v2/addresses?*') as current:
        page.locator('#pool-use').click()
    assert parse_qs(urlsplit(current.value.url).query).get('review') == ['true']
    limits = {entry['ip']: entry for entry in current.value.json()['restrictions']}
    assert limits['10.10.48.5']['protected'] and limits['10.10.48.6']['scheduled']
    expect(page.locator('.usage-picker')).to_contain_text('보류 2개')
    expect(page.locator('#usage-picker option')).to_have_count(252)
    page.locator('#slice').select_option('1')
    for host, reason in [(5, '보호 정책'), (6, '예정 구간')]:
        ip = f'10.10.48.{host}'
        expect(page.locator(f'#usage-picker option[value="{ip}"]')).to_have_count(0)
        page.locator(f'#map button[data-ip="{ip}"]').click()
        expect(page.locator('#assignment-hold')).to_contain_text(reason)
        expect(page.locator('#request')).to_be_disabled()
        expect(page.locator('#coverage-handoff')).to_have_count(0)
    assert len(writes) == before
    page.locator('#usage-picker').select_option('10.10.48.7')
    page.get_by_role('button', name='IP 선택', exact=True).click()
    page.locator('#request').click()
    page.locator('#purpose').fill('검증용 단말')
    assigned = preview(page, '#preview', 'ASSIGN')
    assert assigned['department_code'] == 'FIELD' and assigned['reason'] == '기능 검증 · 할당'
    approve(page, writes, assigned, lose_reply=True)
    expect(page.locator('#ip')).to_have_text('10.10.48.7')
    expect(page.locator('#details')).to_contain_text('검증용 단말')
    before = len(writes)
    page.locator('#review').click()
    expect(page.locator('#inbox-vrf')).to_have_value('lab')
    page.locator('#inbox-review').click()
    expect(page.locator('#inbox-status')).to_contain_text('없습니다')
    page.locator('#inbox-mine').click()
    entry = page.locator('#inbox-items button').filter(has_text='10.10.48.7')
    expect(entry).to_contain_text('적용 완료')
    expect(page.locator('#inbox-items button')).to_have_count(1)  # No POOL_* history.
    entry.click()
    expect(page.locator('#diff')).to_contain_text('검증용 단말')
    expect(page.locator('#approve')).to_be_hidden()
    page.locator('#close').click()
    assert len(writes) == before
    page.locator('#ops-export > summary').click()
    assert not page.locator('#export-reason').evaluate('el => el.required')
    with page.expect_response('**/api/v2/exports') as job:
        page.locator('#export-submit').click()
    assert job.value.request.post_data_json['reason'] == '기능 검증 · CSV 내보내기'
    expect(page.locator('#export-download')).to_be_enabled(timeout=10000)
    for w in (1366, 768, 320):
        page.set_viewport_size({'width': w, 'height': 820})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), w
    expired_handoff(page, writes)
    page.locator('#practice-access').click()
    page.locator('#acl-users').click()
    page.locator('[data-user=field-reader]').click()
    with page.expect_response('**/api/v2/addresses?*') as restricted:
        page.locator('#acl-switch').click()
    assert 'review' not in parse_qs(urlsplit(restricted.value.url).query)
    assert 'restrictions' not in restricted.value.json()
    expect(page.locator('.usage-picker')).to_have_count(0)
    expect(page.locator('#ip')).to_have_text('10.10.48.7')
    expect(page.locator('#map button:enabled')).to_have_count(1)
    expect(page.locator('#request')).to_be_hidden()
    expect(page.locator('#review')).to_be_hidden()
    assert not errors
    page.close()


def concurrent_return(browser, base):
    # The last approved change in the ledger may belong to another tab.
    def register(cidr, before_return=None):
        page = browser.new_page()
        writes = []
        page.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)
        try:
            page.goto(base + '/?view=pools&vrf=lab')
            page.locator('#pool-add').click()
            page.locator('#pool-cidr').fill(cidr)
            page.locator('#pool-name').fill('추가 검증망')
            body = preview(page, '#pool-preview', 'POOL_REGISTER')
            approve(page, writes, body, before_return=before_return)
            expect(page.locator('#pool-free')).to_have_value(cidr)
            expect(page.locator('#pool-cidr')).to_have_value(cidr)
        finally:
            page.close()

    register('10.10.72.0/24', lambda: register('10.10.80.0/24'))


def return_during_revocation(page, membership, writes, first):
    # Delay consumption of the real session. The next ledger read will see
    # the other administrator's edit, not the session's original grants.
    expect(page.locator('#practice-return')).to_be_visible()
    page.evaluate('''first => {
      const fetch = window.fetch;
      const gate = new Promise(resolve => { window.releaseSession = resolve; });
      const other = new Promise(resolve => { window.releaseOther = resolve; });
      delete document.body.dataset.sessionHeld;
      window.fetch = async (...args) => {
        const path = args[0].split('?')[0];
        if (args[0].includes('vrf=lab') && path !== '/api/v2/' + first) await other;
        const response = await fetch(...args);
        if (path === '/api/v2/session' && !document.body.dataset.sessionHeld) {
          const data = await response.json();
          response.json = async () => { await gate; return data; };
          document.body.dataset.sessionHeld = String(data.subject === 'manager' && data.vrfs.includes('lab'));
        }
        return response;
      };
      window.finishReturn = () => { window.fetch = fetch; window.releaseOther(); };
    }''', first)
    count = len(writes)
    page.locator('#practice-return').click()
    expect(page.locator('body')).to_have_attribute('data-session-held', 'true')
    membership('manager', 'managers', 'analysts')
    reads = []
    page.on('request', reads.append)
    try:
        page.evaluate('window.releaseSession()')
        expect(page.locator('#actor')).to_have_value('manager')
        expect(page.locator('#access-summary')).to_contain_text('SOC 분석')
        expect(page.locator('#vrf option')).to_have_count(1)
        expect(page.locator('#vrf')).to_have_value('core')
        page.evaluate('window.finishReturn()')
        expect(page.locator('#message')).not_to_contain_text('불러오고 있습니다')
        expect(page.locator('#ip')).to_have_text('')
        expect(page.locator('#query')).to_have_value('')
        expect(page.locator('#workspace')).to_be_hidden()
        expect(page.locator('#pools')).to_be_hidden()
        expect(page.locator('#request')).to_be_hidden()
        expect(page.locator('#search-error')).to_contain_text('다시 조회하세요')
        assert [urlsplit(r.url).path for r in reads if '/api/' in r.url] == ['/api/v2/' + first, '/api/v2/session']
        assert 'vrf=lab' in reads[0].url
        assert not urlsplit(page.url).query
        page.locator('#query').fill('10.10.10.2')
        page.locator('#query').press('Enter')
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
        expect(page.locator('#search-error')).to_be_empty()
        assert len(writes) == count
    finally:
        page.remove_listener('request', reads.append)
        membership('manager', 'analysts', 'managers')


def receipt_recovery(browser, base):
    page, admin = browser.new_page(), browser.new_page()
    for p in (page, admin):
        p.set_default_timeout(5000)
    writes, errors = [], []
    page.on('pageerror', lambda e: errors.append(e.name))
    page.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)
    admin.goto(base)
    admin.locator('#practice-access').click()
    admin.locator('#acl-users').click()

    def membership(subject, old, new):
        admin.locator(f'[data-user={subject}]').click()
        admin.locator('#acl-edit-user').click()
        admin.locator(f'#acl-memberships [value={old}]').uncheck()
        admin.locator(f'#acl-memberships [value={new}]').check()
        admin.locator('#acl-save').click()
        expect(admin.locator('#acl-dialog')).to_have_count(0)

    # Accept the POST, then let the map observe a newer, unrelated directory edit first.
    page.add_init_script('''{
      const fetch = window.fetch;
      const blocks = new Promise(resolve => { window.releaseBlocks = resolve; });
      const receipt = new Promise(resolve => { window.releaseReceipt = resolve; });
      window.fetch = async (...args) => {
        if (args[0].startsWith('/api/v2/rollups?')) await blocks;
        const response = await fetch(...args);
        if (args[0] === '/api/v2/changes' && args[1]?.method === 'POST') {
          window.fetch = fetch;
          const body = await response.json();
          response.json = async () => { await receipt; return body; };
        }
        return response;
      };
    }''')
    target = '10.10.48.8'
    page.goto(base + '?vrf=lab&ip=' + target)
    expect(page.locator('#ip')).to_have_text(target)
    page.locator('#request').click()
    page.locator('#purpose').fill('인계 복구 확인')
    payload = preview(page, '#preview', 'ASSIGN')
    with page.expect_response('**/api/v2/changes') as receipt:
        page.locator('#submit-change').click()
    sent = receipt.value
    assert sent.status == 202
    key = sent.json()['change_id']
    admin.locator('[data-user=viewer]').click()
    admin.locator('#acl-edit-user').click()
    admin.locator('#acl-name').fill('다른 열람자')
    admin.locator('#acl-save').click()
    expect(admin.locator('#acl-dialog')).to_have_count(0)
    with page.expect_response('**/api/v2/session') as rechecked:
        page.evaluate('window.releaseBlocks()')
    assert rechecked.value.json()['revision'] > int(sent.headers['x-access-revision'])
    expect(page.locator('#blocks')).to_be_visible()
    # The fresh check can itself see a newer name without any grant changes.
    admin.locator('[data-user=manager]').click()
    admin.locator('#acl-edit-user').click()
    admin.locator('#acl-name').fill('새 대역 담당자')
    admin.locator('#acl-save').click()
    expect(admin.locator('#acl-dialog')).to_have_count(0)
    page.evaluate('window.releaseReceipt()')
    expect(page.locator('#practice-review')).to_be_visible()
    expect(page.locator('#access-summary')).to_contain_text('새 대역 담당자 (manager)')
    assert page.locator('#receipt').inner_text() == key

    # Revoke the reviewing role between a list snapshot and a fresh detail read.
    reviewer = browser.new_page()
    reviewer.on('pageerror', lambda e: errors.append(e.name))
    reviewer.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)
    reviewer.goto(base)
    reviewer.locator('#actor').select_option('approver')
    expect(reviewer.locator('#ip')).to_have_text('10.10.10.2')
    reviewer.locator('#review').click()
    reviewer.locator('#inbox-vrf').select_option('lab')
    reviewer.locator('#inbox-review').click()
    row = reviewer.locator('#inbox-items button').filter(has_text=target)
    expect(row).to_contain_text(key)
    membership('approver', 'approvers', 'observers')
    try:
        with reviewer.expect_response('**/changes/' + key) as revoked:
            row.click()
        assert revoked.value.status == 403
        expect(reviewer.locator('#review')).to_be_hidden()
        expect(reviewer.locator('#inbox')).to_be_empty()
        expect(reviewer.locator('#approval-time')).to_have_count(0)
        expect(reviewer.locator('#change-id')).to_have_value('')
        expect(reviewer.locator('#approve')).to_be_hidden()
    finally:
        membership('approver', 'observers', 'approvers')
        reviewer.close()

    def recover():
        expect(page.locator('#practice-recover')).to_be_visible()
        with page.expect_response('**/api/v2/changes/' + key) as reply:
            page.locator('#practice-recover').click()
        assert reply.value.request.method == 'GET' and reply.value.json()['payload'] == payload
        expect(page.locator('#actor')).to_have_value('manager')
        expect(page.locator('#receipt')).to_have_text(key)
        expect(page.locator('#approve')).to_be_hidden()
        assert key not in page.url and writes == ['/api/v2/changes/preview', '/api/v2/changes']

    page.route('**/api/v2/session', lambda route: route.abort(), times=1)
    page.locator('#practice-review').click()
    expect(page.locator('#message')).to_contain_text('연결 상태')
    recover()
    # Explicitly closing the guided dialog resumes the normal map and lookup.
    page.keyboard.press('Escape')
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    page.locator('#review').click()
    expect(page.locator('#change-id')).to_have_value(key)
    check_lookup(page, key, own=True)
    expect(page.locator('#practice-review')).to_be_visible()
    membership('approver', 'approvers', 'observers')
    page.locator('#practice-review').click()
    expect(page.locator('#search-error')).to_contain_text('승인자의 권한')
    expect(page.locator('#change-id')).to_have_value('')
    recover()
    membership('approver', 'observers', 'approvers')
    # A guided review must not race a default map from the new role. Hold the
    # lookup while the directory advances, then confirm the actual request set.
    reads = []
    page.on('request', reads.append)
    page.evaluate('''() => {
      const fetch = window.fetch;
      const gate = new Promise(resolve => { window.releaseLookup = resolve; });
      window.fetch = async (...args) => {
        if (args[0].startsWith('/api/v2/changes/')) {
          window.fetch = fetch;
          document.body.dataset.lookup = 'held';
          await gate;
        }
        return fetch(...args);
      };
    }''')
    page.locator('#practice-review').click()
    expect(page.locator('body')).to_have_attribute('data-lookup', 'held')
    admin.locator('[data-user=viewer]').click()
    admin.locator('#acl-edit-user').click()
    admin.locator('#acl-name').fill('다른 사용자')
    admin.locator('#acl-save').click()
    expect(admin.locator('#acl-dialog')).to_have_count(0)
    page.evaluate('window.releaseLookup()')
    expect(page.locator('#approve')).to_be_visible()
    expect(page.locator('#change-id')).to_have_value(key)
    page.locator('#approve').click()
    expect(page.locator('#diff')).to_contain_text('적용 완료')
    page.remove_listener('request', reads.append)
    lookups = [urlsplit(r.url).path for r in reads if r.method == 'GET']
    assert lookups == ['/api/v2/session', f'/api/v2/changes/{key}', '/api/v2/session'], [
        path.split('/')[3] for path in lookups]
    # Now only .7 remains readable in this /24. It must not stand in for .8.
    membership('manager', 'managers', 'field-team')
    try:
        page.locator('#practice-return').click()
        expect(page.locator('#actor')).to_have_value('manager')
        expect(page.locator('#message')).to_contain_text('승인한 IP를 조회할 수 없습니다')
        expect(page.locator('#ip')).to_be_empty()
        expect(page.locator('#request')).to_be_hidden()
    finally:
        membership('manager', 'field-team', 'managers')
    assert writes == ['/api/v2/changes/preview', '/api/v2/changes', f'/api/v2/changes/{key}/approve']
    # If lab itself disappears, do not start a competing lookup in core.
    page.locator('#actor').select_option('approver')
    page.locator('#review').click()
    page.locator('#change-id').fill(key)
    page.locator('#lookup').click()
    expect(page.locator('#practice-return')).to_be_visible()
    membership('manager', 'managers', 'analysts')
    reads = []
    page.on('request', reads.append)
    try:
        page.locator('#practice-return').click()
        expect(page.locator('#search-error')).to_contain_text('신청자의 현재 조회 권한')
        expect(page.locator('#vrf option')).to_have_count(1)
        expect(page.locator('#vrf')).to_have_value('core')
        assert [urlsplit(r.url).path for r in reads] == ['/api/v2/session']
        expect(page.locator('#ip')).to_be_empty()
        expect(page.locator('#workspace')).to_be_hidden()
        page.locator('#query').fill('10.10.10.2')
        page.locator('#query').press('Enter')
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
    finally:
        page.remove_listener('request', reads.append)
        membership('manager', 'analysts', 'managers')
    for first in ('addresses', 'rollups'):
        page.locator('#actor').select_option('approver')
        page.locator('#review').click()
        page.locator('#change-id').fill(key)
        page.locator('#lookup').click()
        return_during_revocation(page, membership, writes, first)
    # If the demo approver is a requester, they need a different approver too.
    membership('approver', 'approvers', 'managers')
    try:
        page.locator('#actor').select_option('approver')
        expect(page.locator('#access-summary')).to_contain_text('(approver)')
        page.locator('#vrf').select_option('lab')
        page.locator('#query').fill('10.10.48.9')
        page.locator('#query').press('Enter')
        expect(page.locator('#ip')).to_have_text('10.10.48.9')
        page.locator('#request').click()
        expect(page.locator('#usage-guide')).to_contain_text('다른 승인자')
        page.keyboard.press('Escape')
        page.locator('#show-pools').click()
        expect(page.locator('#pool-approval-help')).to_contain_text('다른 승인자')
    finally:
        membership('approver', 'managers', 'approvers')
    # An approver-only requester still has the ledger but no workflow editor.
    page.locator('#refresh').click()
    expect(page.locator('#pool-approval-help')).to_contain_text('신청·승인 이력')
    page.locator('#pool-history button').filter(has_text='부서 배정').click()
    expect(page.locator('#diff')).to_contain_text('10.10.48.0/24')
    membership('manager', 'managers', 'approvers')
    try:
        page.locator('#practice-return').click()
        expect(page.locator('#actor')).to_have_value('manager')
        expect(page.locator('#pool-selected')).to_have_text('부서 배정 · 10.10.48.0/24')
        expect(page.locator('#pool-steps')).to_be_hidden()
        expect(page.locator('#pool-edit')).to_be_hidden()
    finally:
        membership('manager', 'approvers', 'managers')
    page.locator('#actor').select_option('approver')
    expect(page.locator('#access-summary')).to_contain_text('(approver)')
    page.locator('#vrf').select_option('lab')
    page.locator('#show-pools').click()
    page.locator('#pool-history button').filter(has_text='부서 배정').click()
    return_during_revocation(page, membership, writes, 'pools')
    assert not errors
    page.close()
    admin.close()


def standard(browser, base):
    page = browser.new_page()
    with page.expect_response('**/api/v2/addresses?*') as ordinary:
        page.goto(base + '/?practice=true')
    assert page.locator('body').get_attribute('data-practice') is None
    assert 'review' not in parse_qs(urlsplit(ordinary.value.url).query)
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    expect(page.locator('#practice-guide')).to_be_hidden()
    assert page.locator('#ticket').evaluate('el => el.required')
    assert page.locator('#export-reason').evaluate('el => el.required')
    page.locator('#actor').select_option('access')
    page.locator('#acl-teams').click()
    expect(page.locator('#acl-create-department')).to_have_count(0)
    page.locator('#acl-groups').click()
    page.locator('#acl-create-group').click()
    assert page.locator('#acl-reason').evaluate('el => el.required')
    page.close()


def read_only(browser, base):
    page = browser.new_page()
    page.goto(base + '/?practice=true')
    expect(page.locator('#practice-help')).to_be_visible()
    expect(page.locator('#practice-guide')).to_be_hidden()
    page.locator('#actor').select_option('access')
    expect(page.locator('#acl-create-group')).to_be_disabled()
    page.close()


def expect_manual_selection(page, target):
    expect(page.locator('#pool-approval-help')).to_contain_text(target)
    expect(page.locator('#pool-steps [aria-current=step]')).to_have_count(0)
    expect(page.locator('#pool-edit')).to_be_hidden()
    expect(page.locator('#pool-free')).to_have_value('')
    expect(page.locator('#pool-assigned')).to_have_value('')
    expect(page.locator('#pool-owner')).to_be_empty()
    expect(page.locator('#pool-allocate')).to_be_disabled()
    expect(page.locator('#pool-use')).to_be_disabled()


def protected_return(browser, base):
    # exercise and concurrent_return left both assigned and free ranges in lab.
    page = browser.new_page()
    writes = []
    page.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)
    try:
        page.goto(base + '/?view=pools&vrf=lab')
        page.locator('#pool-add').click()
        page.locator('#pool-cidr').fill('10.10.10.0/23')
        page.locator('#pool-name').fill('기존 원장 보호망')
        expect(page.locator('#pool-impact')).to_contain_text('기존 원장 512개 보호 · 미배정 0개')
        approve(page, writes, preview(page, '#pool-preview', 'POOL_REGISTER'))
        for block in ('10.10.10.0/24', '10.10.11.0/24'):
            expect(page.locator(f'#pool-tree details [data-pool-cidr="{block}"]')).to_contain_text('기존 원장')
        expect(page.locator('#pool-selected')).to_have_text('기존 원장 · 10.10.10.0/24')
        expect(page.locator('#pool-tree [aria-pressed=true]')).to_have_attribute('data-pool-cidr', '10.10.10.0/24')
        expect_manual_selection(page, '10.10.10.0/23')
        expect(page.locator('#pool-approval-help')).to_contain_text('미배정 구간이 없습니다')
        page.locator('#pool-free').select_option('10.10.72.0/24')
        page.locator('#pool-allocate').click()
        expect(page.locator('#pool-cidr')).to_have_value('10.10.72.0/24')
        page.locator('#pool-assigned').select_option('10.10.48.0/24')
        expect(page.locator('#pool-owner')).to_contain_text('현장지원팀')
        page.locator('#pool-use').click()
        expect(page.locator('#usage-picker')).to_be_visible()
    finally:
        page.close()


def stale_return(browser, base):
    page = browser.new_page()
    writes = []
    page.on('request', lambda r: writes.append(urlsplit(r.url).path) if r.method == 'POST' else None)

    def revisit(action, target):
        row = page.locator('#pool-history button').filter(has_text=action).filter(has_text=target)
        old = row.get_attribute('data-pool-change')
        page.locator('#actor').select_option('approver')
        page.locator('#review').click()
        page.locator('#change-id').fill(old)
        page.locator('#lookup').click()
        page.locator('#practice-return').click()
        expect(page.locator('#pool-meta')).to_contain_text('lab')
        expect(page.locator('#pool-selected')).to_have_text('대역 선택')
        expect(page.locator('#pool-tree [aria-pressed=true]')).to_have_count(0)
        expect_manual_selection(page, target)
        expect(page.locator('#pool-approval-help')).to_contain_text('일치하는 구간이 현재 원장에 없습니다')

    try:
        page.goto(base + '/?view=pools&vrf=lab')
        # Opening the ledger without a receipt still uses its ordinary defaults.
        expect(page.locator('#pool-free')).to_have_value('10.10.72.0/24')
        expect(page.locator('#pool-assigned')).to_have_value('10.10.48.0/24')
        page.locator('#pool-free').select_option('10.10.80.0/24')
        for action in ('POOL_HOLD', 'POOL_UNHOLD', 'POOL_SPLIT'):
            page.locator('#pool-action').select_option(action)
            approve(page, writes, preview(page, '#pool-preview', action))
        expect(page.locator('#pool-free')).to_have_value('10.10.80.0/25')
        # Revisit the approval whose exact /24 no longer exists after the split.
        revisit('예비 해제', '10.10.80.0/24')
        page.locator('#pool-add').click()
        expect(page.locator('#pool-action')).to_have_value('POOL_REGISTER')
        page.locator('#pool-tree [data-pool-cidr="10.10.80.128/25"]').click()
        expect(page.locator('#pool-free')).to_have_value('10.10.80.128/25')
        expect(page.locator('#pool-allocate')).to_be_enabled()
        # A past /25 split must not preselect the wider /24 after both merges.
        page.locator('#pool-action').select_option('POOL_SPLIT')
        approve(page, writes, preview(page, '#pool-preview', 'POOL_SPLIT'))
        expect(page.locator('#pool-free')).to_have_value('10.10.80.128/26')
        for parent in ('10.10.80.128/25', '10.10.80.0/24'):
            page.locator('#pool-action').select_option('POOL_MERGE')
            approve(page, writes, preview(page, '#pool-preview', 'POOL_MERGE'))
            expect(page.locator('#pool-free')).to_have_value(parent)
        revisit('균등 분할', '10.10.80.128/25')
        page.locator('#pool-free').select_option('10.10.80.0/24')
        page.locator('#pool-allocate').click()
        expect(page.locator('#pool-cidr')).to_have_value('10.10.80.0/24')
    finally:
        page.close()


def limited_map(browser, base):
    # Last journey: give the existing reader request rights only over four IPs.
    page = browser.new_page(viewport={'width': 320, 'height': 820})
    try:
        page.goto(base)
        page.locator('#practice-access').click()
        page.locator('#acl-teams').click()
        page.locator('#acl-search').fill('FIELD')
        page.locator('#acl-team-vrf').select_option('lab')
        page.locator('#acl-team-specific').check()
        page.locator('#acl-team-add-grant').click()
        page.locator('#acl-grant-group').select_option('field-team')
        page.locator('#acl-cidr').fill('10.10.48.4/30')
        page.locator('#acl-actions [value=request]').check()
        page.locator('#acl-save').click()
        expect(page.locator('#acl-dialog')).to_have_count(0)
        page.locator('#acl-users').click()
        page.locator('[data-user=field-reader]').click()
        writes = []
        page.on('request', lambda r: writes.append(r.method) if r.method != 'GET' else None)
        with page.expect_response('**/api/v2/addresses?*') as reply:
            page.locator('#acl-switch').click()
        query = parse_qs(urlsplit(reply.value.url).query)
        assert query['review'] == ['true'] and query['cidr'] == ['10.10.48.0/24']
        data = reply.value.json()
        for key in ('items', 'restrictions'):
            assert sorted(r['ip'] for r in data[key]) == [f'10.10.48.{n}' for n in range(4, 8)]
        guide = page.locator('.usage-picker')
        expect(guide).to_contain_text('관리 IP 4개 중 미할당 3개')
        expect(guide).to_contain_text('검토 후보 1개')
        expect(guide).to_contain_text('보류 2개')
        expect(guide.locator('option')).to_have_text(['10.10.48.4'])
        for reason, n in [('보호·의존성 1개', 5), ('예정 구간 1개', 6), ('다음 후보 IP · 10.10.48.4', 4)]:
            guide.get_by_role('button', name=reason).press('Enter')
            expect(page.locator(f'#map button[data-ip="10.10.48.{n}"]')).to_be_focused()
        expect(page.locator('#request')).to_be_enabled()
        expect(page.locator('#change')).to_be_hidden()
        assert not writes
        print('PASS practice: restricted /24 → 4 visible, 1 candidate, protected and scheduled IPs held')
    finally:
        page.close()


def retire_demo_role(browser, base, *, quick_apply=False):
    # Run last: retired synthetic roles cannot be recreated on this ledger.
    page = browser.new_page()
    page.set_default_timeout(5000)
    errors, reads = [], []
    page.on('pageerror', lambda e: errors.append(e.name))
    page.on('response', lambda r: errors.append(r.status) if r.status == 401 else None)

    def retire(subject):
        role = page.locator(f'#actor option[value={subject}]')
        expect(role).to_be_enabled()
        page.locator(f'[data-user={subject}]').click()
        page.locator('#acl-delete-user').click()
        page.once('dialog', lambda confirm: confirm.accept())
        with page.expect_response('**/api/v2/access') as reply:
            page.locator('#acl-save').click()
        assert reply.value.ok and reply.value.request.post_data_json['op'] == 'delete_user'
        expect(page.locator(f'[data-user={subject}]')).to_have_count(0)
        expect(role).to_be_disabled()

    try:
        page.goto(base)
        page.locator('#practice-access').click()
        page.locator('#acl-users').click()
        retire('viewer')
        page.reload()
        expect(page.locator('#actor option[value=viewer]')).to_be_disabled()
        roles = page.locator('body').get_attribute('data-demo-roles').split()
        assert sorted(roles) == ['access', 'approver', 'auditor', 'manager', 'security', 'soc']
        if quick_apply:
            expect(page.locator('#practice-guide')).to_contain_text('즉시 적용')
        page.locator('#practice-access').click()
        page.locator('#acl-users').click()
        expect(page.locator('#actor option[value=viewer]')).to_be_disabled()
        expect(page.locator('#actor option[value=access]')).to_be_enabled()
        retire('approver')
        page.locator('#practice-pools').click()
        page.locator('#pool-add').click()
        page.locator('#pool-cidr').fill('10.10.96.0/24')
        page.locator('#pool-name').fill('승인자 삭제 확인')
        preview(page, '#pool-preview', 'POOL_REGISTER')
        quick = page.locator('#practice-apply').is_visible()
        with page.expect_response('**/api/v2/changes') as sent:
            page.locator('#submit-change').click()
        assert sent.value.status == 202 and sent.value.json()['status'] == 'PENDING'
        expect(page.locator('#receipt')).to_have_text(sent.value.json()['change_id'])
        review = page.locator('#practice-review').is_visible()
        assert not quick and not review, {'quick': quick, 'handoff': review}
        expect(page.locator('#diff')).to_contain_text('다른 승인자')
        expect(page.locator('#actor')).to_have_value('manager')
        page.locator('#close').click()
        page.reload()
        expect(page.locator('#pool-approval-help')).to_contain_text('다른 승인자')
        expect(page.locator('#practice-guide')).not_to_contain_text('즉시 적용')
        expect(page.locator('#actor option[value=approver]')).to_be_disabled()
        print('PASS practice: retired approver → manual request only, no quick apply or role handoff')
        page.locator('#practice-access').click()
        page.locator('#acl-users').click()
        retire('manager')
        expect(page.locator('#practice-pools')).to_be_disabled()
        page.on('request', lambda r: reads.append(urlsplit(r.url).path) if '/api/' in r.url else None)
        page.reload()
        expect(page.locator('#message')).not_to_contain_text('확인하고 있습니다')
        assert not reads and not errors, (reads, errors)
        expect(page.locator('#message')).to_contain_text('체험 사용자')
        expect(page.locator('#actor')).to_have_value('')
        expect(page.locator('#actor option[value=manager]')).to_be_disabled()
        expect(page.locator('#actor option')).to_have_count(7)
        expect(page.locator('#practice-access')).to_be_visible()
        expect(page.locator('#practice-pools')).to_be_disabled()
        page.locator('#actor').select_option('soc')
        expect(page.locator('#access-summary')).to_contain_text('(soc)')
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
        assert '/api/v2/access' not in reads
        page.locator('#practice-access').click()
        expect(page.locator('#acl-users')).to_be_enabled()
        assert not errors
        print('PASS practice: retired manager → explicit role selection, no automatic session or directory read')
    finally:
        page.close()


def standard_after_retirement(browser, base):
    page = browser.new_page()
    try:
        requests = []
        page.on('request', lambda r: requests.append(r.method) if '/api/' in r.url else None)
        page.goto(base)
        expect(page.locator('#message')).to_contain_text('체험 사용자')
        expect(page.locator('#practice-guide')).to_be_hidden()
        expect(page.locator('#actor')).to_have_value('')
        for role in ('manager', 'approver', 'viewer'):
            expect(page.locator(f'#actor option[value={role}]')).to_be_disabled()
        assert not requests
        page.locator('#actor').select_option('soc')
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
        print('PASS ordinary writable demo: deleted roles remain unavailable on reopen')
    finally:
        page.close()


def main():
    with local.private_engine(), local.private_postgres() as config:
        recovery._private_container(config)
        local.install(config)
        local.run(config, sys.executable, '-m', 'ops.mixed')
        os.environ.update(config)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
            try:
                with serve() as base:
                    read_only(browser, base)
                with serve(writes=True) as base:
                    standard(browser, base)
                with serve(writes=True, practice=True, quick_apply=True) as base:
                    quick_delegation(browser, base)
                    recover_delegation(browser, base)
                    delegation_guards(browser, base)
                    quick_apply(browser, base)
                with serve(writes=True, practice=True) as base:
                    exercise(browser, base, config)
                    concurrent_return(browser, base)
                    protected_return(browser, base)
                    stale_return(browser, base)
                    receipt_recovery(browser, base)
                    limited_map(browser, base)
                with serve(writes=True, practice=True, quick_apply=True) as base:
                    retire_demo_role(browser, base, quick_apply=True)
                with serve(writes=True) as base:
                    standard_after_retirement(browser, base)
            finally:
                browser.close()
    print('PASS practice: isolated single-tab management and standard profile separation')


if __name__ == '__main__':
    main()
