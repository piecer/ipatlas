"""Drive the real, isolated integrated profile. Never supply a remote URL."""
import os
import re

from playwright.sync_api import expect, sync_playwright


def exercise(base):
    if not __debug__ or os.getenv('IPAM_DISPOSABLE') != 'yes' or not re.fullmatch(r'http://127\.0\.0\.1:\d{1,5}', base):
        raise RuntimeError('requires the local synthetic server')
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        try:
            page = browser.new_page(viewport={'width': 1366, 'height': 900})
            page.set_default_timeout(6000)
            errors, mutations = [], []
            page.on('pageerror', errors.append)
            page.on('request', lambda req: mutations.append(req.method) if req.method != 'GET' else None)
            page.goto(base)
            tab = page.get_by_role('button', name='전환 후 점검', exact=True)
            with page.expect_response(base + '/api/v2/followup') as report:
                tab.press('Enter')
            data = report.value.json()
            assert data['profile'] == 'synthetic-history' and data['decision'] == 'HOLD'
            root = page.locator('#followup')
            expect(root).to_be_visible()
            expect(page.locator('#followup-verdict')).to_contain_text('보류')
            chooser = root.get_by_role('combobox', name='비교 시점')
            expect(chooser).to_have_value('current')
            expect(root.locator('tbody')).not_to_contain_text('개발팀')
            chooser.select_option('day')
            dev = root.locator('tbody tr').filter(has_text='개발팀')
            expect(dev.locator('[data-field=delta]')).to_have_text('+1')
            expect(dev.locator('[data-field=assigned_quiet]')).to_have_text('1')
            expect(root.locator('[data-checkpoint=week]')).to_contain_text('미해결 1건')
            expect(root.locator('[data-checkpoint=current]')).to_contain_text('자료 없음')
            expect(root).to_contain_text('오판')
            expect(page.locator('#workspace')).to_be_hidden()
            expect(page.locator('#vrf')).to_be_disabled()
            for key in ('baseline', 'day', 'week', 'current'):
                expect(root.locator(f'[data-checkpoint={key}]').first).to_be_visible()
            for width in (1366, 360):
                page.set_viewport_size({'width': width, 'height': 800})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            assert page.url.endswith('?vrf=lab&view=followup')
            page.reload()
            root.locator('[data-checkpoint=day] button').click()
            expect(chooser).to_have_value('day')
            expect(dev.locator('[data-field=delta]')).to_have_text('+1')
            page.locator('#followup-history').click()
            expect(page.locator('#scope')).to_have_text(data['cidr'])
            expect(page.locator('#map button:enabled')).to_have_count(16)
            expect(page.locator('#now')).to_be_visible()
            expect(page.locator('#map button[data-ip="10.10.10.131"]')).to_have_class('ASSIGNED')
            page.go_back()
            page.locator('#followup-inspect').click()
            expect(page.locator('#scope')).to_have_text(data['cidr'])
            expect(page.locator('#map button:enabled')).to_have_count(16)
            expect(page.locator('#vrf')).to_be_enabled()
            page.go_back()
            expect(root).to_be_visible()
            page.evaluate('''() => {
                const consume = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await consume.call(this);
                    if (this.url.endsWith('/api/v2/followup')) {
                        Response.prototype.json = consume;
                        data.production_ready = true;
                    }
                    return data;
                };
            }''')
            page.locator('#refresh').click()
            expect(page.locator('#message')).to_contain_text('점검을 표시하지 못했습니다')
            expect(root).to_be_empty()
            page.locator('#refresh').click()
            expect(root).to_be_visible()
            page.locator('#show-plan').click()
            expect(page.locator('#plan-total')).to_have_text('2,341')
            expect(root).to_be_empty()
            page.evaluate('''() => {
                const consume = Response.prototype.json;
                Response.prototype.json = async function() {
                    const data = await consume.call(this);
                    if (!this.url.endsWith('/api/v2/followup')) return data;
                    Response.prototype.json = consume;
                    return new Promise(resolve => {
                        window.finishHeld = () => resolve(data);
                        document.body.dataset.held = 'followup';
                    });
                };
            }''')
            tab.click()
            expect(page.locator('body')).to_have_attribute('data-held', 'followup')
            page.locator('#actor').select_option('viewer')
            expect(page.locator('#map button:enabled')).to_have_count(128)
            page.evaluate('finishHeld()')
            expect(root).to_be_empty()
            expect(tab).to_have_count(0)
            expect(page.locator('#show-followup')).to_be_hidden()
            assert not mutations and not errors, (mutations, errors)
            print('PASS followup live HTTP, department review, mobile, Back and superseded actor', browser.version)
        finally:
            browser.close()
