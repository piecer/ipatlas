"""Allocation decisions in the real, isolated four-VRF portal."""
import os
import re

from playwright.sync_api import expect, sync_playwright


def check_publication_age(page, base):
    """Use real scoped responses with controlled lag and a paused browser clock."""
    requests, errors = [], []
    page.on('pageerror', errors.append)
    page.on('request', lambda req: requests.append(req.url) if '/api/v2/' in req.url else None)
    page.clock.install(time='2026-01-02T03:04:00Z')
    page.clock.pause_at('2026-01-02T03:04:10Z')
    lag = 299

    def boundary(route):
        response = route.fetch()
        assert response.ok
        route.fulfill(response=response, json={**response.json(), 'lag_seconds': lag})

    def cross_limit(selector):
        clock = page.locator(selector)
        expect(clock).to_contain_text('세대')
        before = len(requests)
        page.clock.run_for(1000)
        expect(clock).to_contain_text('300초', timeout=1000)
        expect(clock).not_to_contain_text('5분 초과')
        page.clock.run_for(1000)
        alert = clock.get_by_role('status')
        expect(alert).to_contain_text('5분 초과')
        expect(alert).to_contain_text('새로고침')
        announcement = alert.evaluate_handle('el => el.firstChild')
        page.clock.fast_forward(60000)
        expect(clock).to_contain_text('361초')
        assert announcement.evaluate('text => text.isConnected'), 'warning was announced again'
        announcement.dispose()
        assert len(requests) == before, requests[before:]
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')

    page.route('**/api/v2/rollups?*', boundary)
    page.route('**/api/v2/dashboard?*', boundary)
    page.goto(base)
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    cross_limit('#block-info')
    # Reuse of the native selector within this VRF must not reset its age.
    page.locator('#block').select_option('10.10.11.0/24')
    expect(page.locator('#scope')).to_have_text('10.10.11.0/24')
    expect(page.locator('#block-info')).to_contain_text('361초')
    expect(page.locator('#as-of')).not_to_contain_text('세대')
    page.locator('#up').click()
    expect(page.locator('#rollups')).to_be_visible()
    cross_limit('#generation')
    expect(page.locator('#block-info')).to_be_empty()
    page.locator('#show-dashboard').click()
    expect(page.locator('[data-host]')).to_have_count(256)
    page.set_viewport_size({'width': 320, 'height': 820})
    cross_limit('#as-of')
    expect(page.locator('#as-of')).to_contain_text('상단 새로고침')
    expect(page.locator('#generation')).to_be_empty()
    expect(page.locator('#dash-total')).to_have_text('2,341')
    expect(page.locator('#dash-live')).to_contain_text('현재 원장')
    # Neither the old success nor the old failure may replace the new /24.
    for outcome in ('resolve', 'reject'):
        page.locator('[data-block="10.10.10.0/24"]').click()
        expect(page.locator('#dash-grid [data-gap]')).to_have_count(16)
        expect(page.locator('#dash-coverage button').first).to_have_text('수집 불완전 16개')
        page.evaluate('''outcome => {
            const consume = Response.prototype.json;
            Response.prototype.json = async function() {
                const data = await consume.call(this);
                if (!this.url.includes('/api/v2/addresses?')) return data;
                Response.prototype.json = consume;
                return new Promise((resolve, reject) => {
                    window.finishBlock = () => outcome === 'resolve' ? resolve(data) : reject(new Error('old read'));
                    document.body.dataset.held = outcome;
                });
            };
        }''', outcome)
        page.locator('#dash-reload').click()
        expect(page.locator('body')).to_have_attribute('data-held', outcome)
        expect(page.locator('#dash-coverage')).to_be_empty()
        expect(page.locator('#dash-grid')).to_be_empty()
        page.locator('[data-block="10.10.19.0/24"]').click()
        expect(page.locator('#dash-grid button')).to_have_count(37)
        status = page.locator('#dash-live').inner_text()
        proposal = page.locator('#dash-proposal').inner_text()
        page.evaluate('finishBlock()')
        expect(page.locator('#dash-selected')).to_have_text('10.10.19.0/24')
        expect(page.locator('#dash-grid button')).to_have_count(37)
        expect(page.locator('#dash-coverage')).to_be_empty()
        expect(page.locator('#dash-reload')).to_be_enabled()
        expect(page.locator('#dash-live')).to_have_text(status)
        expect(page.locator('#dash-proposal')).to_have_text(proposal, use_inner_text=True)
        expect(page.locator('#as-of')).to_contain_text('361초')
    print('PASS dashboard: superseded /24 refresh cannot restore old gaps or reset publication age')
    page.locator('[data-team]').first.click()
    expect(page.locator('#plan-addresses button').first).to_be_visible()
    expect(page.locator('#plan-snapshot')).not_to_contain_text('5분 초과')
    cross_limit('#plan-snapshot')
    retired = page.locator('#plan-snapshot').get_by_text('361초', exact=True).element_handle()
    page.keyboard.press('Escape')
    expect(page.locator('#plan-inspection')).to_have_count(0)
    page.locator('#show-plan').click()
    expect(page.locator('#plan-total')).to_have_text('2,341')
    cross_limit('#plan-time')
    page.evaluate('document.dispatchEvent(new Event("visibilitychange"))')
    assert retired.text_content() == '361초', 'closed inspection continued ticking'
    retired.dispose()
    expect(page.locator('#as-of')).to_be_empty()
    # A manual refresh deactivates the old clock even when the new read fails.
    lag = -1
    page.locator('#refresh').click()
    expect(page.locator('#message')).to_contain_text('집계를 표시하지 못했습니다')
    page.clock.fast_forward(10000)
    expect(page.locator('#plan-time')).to_be_empty()
    lag = 1
    page.locator('#show-dashboard').click()
    expect(page.locator('[data-host]')).to_have_count(256)
    page.clock.fast_forward(2000)
    expect(page.locator('#as-of')).to_contain_text('3초')
    expect(page.locator('#as-of')).not_to_contain_text('5분 초과')
    # Time spent consuming a slow body belongs to the newly displayed snapshot.
    page.evaluate('''() => {
        const consume = Response.prototype.json;
        Response.prototype.json = async function() {
            const data = await consume.call(this);
            if (!this.url.includes('/api/v2/dashboard?')) return data;
            Response.prototype.json = consume;
            return new Promise(resolve => {
                window.releaseRollup = () => resolve(data);
                document.body.dataset.held = 'publication';
            });
        };
    }''')
    lag = 299
    page.locator('#refresh').click()
    expect(page.locator('body')).to_have_attribute('data-held', 'publication')
    expect(page.locator('#as-of')).to_be_empty()
    page.clock.run_for(1200)
    page.evaluate('releaseRollup()')
    expect(page.locator('#as-of')).to_contain_text('5분 초과')
    expect(page.locator('[data-host]')).to_have_count(256)
    page.locator('#actor').select_option('access')
    expect(page.locator('#dashboard')).to_be_empty()
    page.clock.fast_forward(301000)
    for selector in ('#block-info', '#generation', '#as-of', '#plan-time'):
        expect(page.locator(selector)).to_be_empty()
    assert not errors, errors
    print('PASS publication age: 300s boundary, no polling, modal, mobile, failed refresh and actor change')


def exercise(base, *, after_approval=False):
    if not __debug__ or os.getenv('IPAM_DISPOSABLE') != 'yes' or not re.fullmatch(r'http://127\.0\.0\.1:\d{1,5}', base):
        raise RuntimeError('requires the local synthetic server')
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        try:
            page = browser.new_page(viewport={'width': 1366, 'height': 900})
            page.set_default_timeout(4500)
            errors, mutations = [], []
            page.on('pageerror', errors.append)
            page.on('request', lambda req: mutations.append(req.method) if req.method != 'GET' else None)
            page.goto(base)
            tab = page.get_by_role('button', name='IP 할당 대시보드', exact=True)
            root = page.locator('#dashboard')
            with page.expect_response('**/api/v2/dashboard?*') as reply:
                tab.press('Enter')
            data = reply.value.json()
            assert data['total'] == 2341 and data['vrf'] == 'core'
            expect(tab).to_have_attribute('aria-pressed', 'true')
            expect(root.locator('#dash-total')).to_have_text('2,341')
            expect(root.locator('[data-block]')).to_have_count(10)
            expect(root.locator('[data-block="10.10.19.0/24"]')).to_contain_text('일부')
            for metric, allocation, activity in [('freeQuiet', 'FREE', 'QUIET'), ('assignedQuiet', 'ASSIGNED', 'QUIET'),
                                                 ('freeSeen', 'FREE', 'SEEN'), ('UNKNOWN', None, 'UNKNOWN')]:
                count = sum(b['count'] for b in data['blocks'] if b['activity'] == activity
                            and (not allocation or b['allocation'] == allocation))
                expect(root.locator(f'[data-signal={metric}] strong')).to_have_text(f'{count:,}')
            expect(root.locator('[data-host]')).to_have_count(256)
            for width in (1366, 1024, 768, 360, 320):
                page.set_viewport_size({'width': width, 'height': 800})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
                assert root.locator('[data-host]').evaluate_all('''cells => cells.every(cell =>
                    cell.scrollHeight <= cell.clientHeight && cell.scrollWidth <= cell.clientWidth)'''), width
            expect(root.locator('#dash-priority')).to_contain_text('수거 검토')
            root.locator('#dash-priority button').first.click()
            expect(root.locator('#plan-reason')).to_have_value('assignedQuiet')
            expect(root.locator('#review-rule')).to_contain_text('사용 부서 담당자')
            page.keyboard.press('Escape')
            demand = root.locator('#dash-demand')
            demand.fill('256')
            expect(root.locator('#dash-supply')).to_contain_text('연속 충족 0개')
            demand.fill('0')
            expect(root.locator('#dash-supply')).to_contain_text('1~256')
            demand.fill('2')
            fit = sum(s['longest'] >= 2 for s in data['spans'])
            expect(root.locator('#dash-supply')).to_contain_text(f'연속 충족 {fit}개')
            root.locator('[data-signal=freeSeen]').click()
            root.locator('[data-block="10.10.10.0/24"]').click()
            root.locator('[data-open=freeSeen]').click()
            expect(page.locator('#allocation')).to_have_value('FREE')
            expect(page.locator('#activity')).to_have_value('SEEN')
            expect(page.locator('#ip')).to_have_text('10.10.10.4')
            page.go_back()
            expect(root).to_be_visible()
            expect(demand).to_have_value('2')
            expect(root.locator('#dash-order')).to_have_value('freeSeen')
            page.set_viewport_size({'width': 1366, 'height': 900})
            root.locator('#dash-sort').select_option('assignedQuiet')
            root.locator('[data-team="IDC"]').press('Enter')
            expect(root.locator('#plan-reason')).to_have_value('assignedQuiet')
            expect(root.locator('#plan-addresses button').first).to_be_visible()
            root.locator('#plan-reason').select_option('freeSeen')
            expect(root.locator('#review-rule')).to_contain_text('네트워크 담당자')
            expect(root.locator('#plan-handoff')).to_be_empty()
            with page.expect_response('**/addresses?*') as current:
                root.get_by_role('button', name='10.10.10.4', exact=True).press('Enter')
            expect(page.locator('#scope')).to_have_text('10.10.10.4/32')
            expect(page.locator('#ip')).to_have_text('10.10.10.4')
            assert 'as_of=' not in current.value.url and current.value.ok
            page.go_back()
            expect(root).to_be_visible()
            print('PASS dashboard: review roles and current /32 by keyboard')
            root.locator('#dash-plan').click()
            expect(page.locator('#plan-total')).to_have_text('2,341')
            expect(page.locator('#plan-basis [data-basis=managing]')).to_have_attribute('aria-pressed', 'true')
            page.go_back()
            expect(root).to_be_visible()
            page.locator('#vrf').select_option('edge')
            expect(root.locator('#dash-total')).to_have_text('2,341')
            expect(demand).to_have_value('4')
            root.locator('[data-block="10.10.11.0/24"]').click()
            expect(root.locator('#dash-selected')).to_have_text('10.10.11.0/24')
            expect(root.locator('[data-host="7"]')).to_have_attribute('data-state', 'check')
            expect(root.locator('[data-host="9"]')).to_have_attribute('data-state', 'held')
            # The incident replay assigns .8 to DEV, splitting the original .7–.8 pair.
            target = root.locator('[data-host="8"]')
            expect(target).to_have_attribute('data-state', 'assignedQuiet' if after_approval else 'check')
            expect(root.locator('#dash-live')).to_contain_text('현재 원장')
            demand.fill('2')
            if after_approval:
                expect(target).to_have_accessible_name(re.compile(r'10\.10\.11\.8 .*DEV$'))
                expect(root.locator('[data-match]')).to_have_count(0)
                expect(root.locator('#dash-proposal')).to_contain_text('연속 2개 검토 구간 없음')
            else:
                expect(root.locator('[data-match]')).to_have_text(['7', '8'])
            demand.fill('1')
            expect(root.locator('[data-match]')).to_have_text(['7'])
            expect(root.locator('[data-host="9"]')).not_to_have_attribute('data-match', 'true')
            target.focus()
            page.keyboard.press('ArrowRight')
            expect(root.locator('[data-host="9"]')).to_be_focused()
            target.click()
            expect(page.locator('#ip')).to_have_text('10.10.11.8')
            page.go_back()
            expect(root).to_be_visible()
            expect(root.locator('#dash-selected')).to_have_text('10.10.11.0/24')
            expect(demand).to_have_value('1')
            page.reload()
            expect(page.locator('#vrf')).to_have_value('edge')
            expect(root).to_be_visible()
            page.evaluate('''() => {
                const consume = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await consume.call(this);
                    if (this.url.includes('/api/v2/dashboard?')) {
                        Response.prototype.json = consume;
                        data.spans = [];
                    }
                    return data;
                };
            }''')
            page.locator('#refresh').click()
            expect(page.locator('#message')).to_contain_text('대시보드를 표시하지 못했습니다')
            expect(root).to_be_empty()
            page.evaluate('''() => {
                const consume = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await consume.call(this);
                    if (!this.url.includes('/api/v2/dashboard?')) return data;
                    Response.prototype.json = consume;
                    return new Promise(resolve => {
                        window.finishDashboard = () => resolve(data);
                        document.body.dataset.held = 'dashboard';
                    });
                };
            }''')
            page.locator('#refresh').click()
            expect(page.locator('body')).to_have_attribute('data-held', 'dashboard')
            page.locator('#actor').select_option('viewer')
            expect(page.locator('#vrf')).to_have_value('lab')
            tab.click()
            expect(root.locator('#dash-total')).to_have_text('128')
            expect(root.locator('[data-host]')).to_have_count(128)
            expect(root.locator('#dash-verify')).to_be_hidden()
            expect(root.locator('#dash-coverage')).to_be_empty()
            expect(root.locator('[data-host="112"]')).to_have_count(0)
            expect(root.locator('[data-state=check]')).to_have_count(0)
            expect(root.locator('#dash-live')).to_contain_text('미확인')
            expect(root.locator('#dash-proposal')).to_contain_text('확인 필요')
            page.evaluate('finishDashboard()')
            expect(root.locator('#dash-total')).to_have_text('128')
            expect(root.locator('[data-host]')).to_have_count(128)
            expect(demand).to_have_value('4')
            page.locator('#actor').select_option('security')
            expect(page.locator('#vrf')).to_have_value('core')
            tab.click()
            expect(root.locator('#dash-total')).to_have_text('1')
            expect(root.locator('[data-host]')).to_have_count(1)
            expect(root.locator('#dash-verify')).to_be_hidden()
            expect(root).not_to_contain_text('IDC')
            page.locator('#actor').select_option('access')
            expect(tab).to_be_hidden()
            expect(root).to_be_empty()
            assert not errors and not mutations, (errors, mutations)
            check_publication_age(browser.new_page(), base)
        finally:
            browser.close()
