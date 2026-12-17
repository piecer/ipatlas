"""Allocation decisions in the real, isolated four-VRF portal."""
import os
import re

from playwright.sync_api import expect, sync_playwright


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
            root.locator('[data-team]').first.click()
            expect(root.locator('#plan-reason')).to_have_value('assignedQuiet')
            expect(root.locator('#plan-addresses button').first).to_be_visible()
            page.keyboard.press('Escape')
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
            expect(root).not_to_contain_text('IDC')
            page.locator('#actor').select_option('access')
            expect(tab).to_be_hidden()
            expect(root).to_be_empty()
            assert not errors and not mutations, (errors, mutations)
        finally:
            browser.close()
