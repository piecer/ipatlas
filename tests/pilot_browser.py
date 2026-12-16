"""Exercise both pilot profiles through the real loopback API and packaged portal."""
import os
from threading import Event
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from auth.pilot import Broker
from ops.http_test import serve


def navigation(browser):
    failures = []
    with serve(pilot='soc') as base:
        for case in ('reload', 'logout-back', 'reauth-back'):
            page = browser.new_page()
            page.goto(base)
            login = page.locator('#pilot-login')
            login.click()
            expect(page.locator('#ip')).to_have_text('10.10.10.2')
            page.locator('#map button[data-ip="10.10.10.8"]').click()
            expect(page.locator('#ip')).to_have_text('10.10.10.8')
            assert page.url == base + '/'
            if case == 'reload':
                page.locator('#by-activity').click()
                # Chromium can retire the page observer before its keepalive
                # request arrives. Require the real broker to revoke the session.
                revoked = Event()
                original = Broker.revoke

                def observe(broker, header):
                    result = original(broker, header)
                    if result:
                        revoked.set()
                    return result

                with patch.object(Broker, 'revoke', observe):
                    page.reload()
                    assert revoked.wait(3), 'server did not retire the previous session'
                expect(login).to_be_enabled()
                expect(page.locator('#map button')).to_have_count(0)
                login.click()
                expect(page.locator('#map button:enabled')).to_have_count(256)
                if page.locator('#ip').inner_text() != '10.10.10.8':
                    failures.append('reload lost selected address')
                expect(page.locator('#by-activity')).to_have_attribute('aria-pressed', 'true')
            else:
                page.locator('#up').click()
                expect(page.locator('#rollups')).to_be_visible()
                page.go_back()
                expect(page.locator('#ip')).to_have_text('10.10.10.8')
                page.go_forward()
                expect(page.locator('#rollups')).to_be_visible()
                page.locator('#pilot-logout').click()
                expect(login).to_be_enabled()
                assert not page.evaluate('history.state || location.search')
                if case == 'logout-back':
                    page.go_back()
                    expect(page.locator('#map button')).to_have_count(0)
                    if page.url != base + '/':
                        failures.append('back exposed previous URL after logout')
                login.click()
                expect(page.locator('#map button:enabled')).to_have_count(256)
                if case == 'reauth-back':
                    with page.expect_response('**/api/v2/addresses?*'):
                        page.go_back()
                    page.wait_for_function("document.querySelector('#map button:enabled')")
                if page.locator('#ip').inner_text() != '10.10.10.2':
                    failures.append(case + ' revived prior search')
            page.close()
    assert not failures, failures
    print('PASS pilot navigation: authenticated history, reload and logout isolation')


def verify(browser, subject):
    with serve(pilot=subject) as base:
        page = browser.new_page(viewport={'width': 1360, 'height': 900})
        errors = []
        paths = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.on('request', lambda req: paths.append(req.url.split('?')[0]))
        page.goto(base)
        expect(page.locator('#pilot-login')).to_be_enabled()
        expect(page.locator('#actor')).to_be_hidden()
        expect(page.locator('#map button')).to_have_count(0)
        assert not any('/api/' in path for path in paths)
        page.locator('#pilot-login').click()
        count = 256 if subject == 'soc' else 1
        expect(page.locator('#map button:enabled')).to_have_count(count)
        expect(page.locator('#pilot-status')).to_contain_text(f'조회 {count}개')
        expect(page.locator('#vrf option')).to_have_text(['core'])
        expect(page.locator('#review')).to_be_hidden()
        expect(page.locator('#request')).to_be_hidden()
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
        expect(page.locator('#evidence')).to_contain_text('정보보안팀')
        page.locator('#pilot-status summary').click()
        if subject == 'soc':
            expect(page.locator('#pilot-status')).to_contain_text('일치 253건')
            expect(page.locator('#pilot-status')).to_contain_text('격리 3건')
            expect(page.locator('#pilot-status')).to_contain_text('공백 16개')
            page.locator('#pilot-status button[data-ip="10.10.10.8"]').click()
            expect(page.locator('#ip')).to_have_text('10.10.10.8')
            expect(page.locator('#evidence')).to_contain_text('PILOT-IPFIX')
        else:
            expect(page.locator('#pilot-status')).to_contain_text('전체 대조 비공개')
            assert 'IDC' not in page.locator('#main').text_content()
            expect(page.locator('#pilot-status button')).to_have_count(0)
        page.set_viewport_size({'width': 360, 'height': 780})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        page.locator('#up').click()
        expect(page.locator('#rollups')).to_be_visible()
        page.locator('#show-plan').click()
        expect(page.locator('#plan-total')).to_have_text(str(count))
        expect(page.locator('#plan-rows')).to_contain_text('정보보안팀')
        page.locator('[data-basis=managing]').click()
        expect(page.locator('#plan-total')).to_have_text(str(count))
        if subject == 'security':
            expect(page.locator('#plan-rows')).to_contain_text('비공개')
            assert 'IDC' not in page.locator('#main').text_content()
        page.locator('#inspect-plan').click()
        expect(page.locator('#plan-addresses button').first).to_be_visible()
        assert page.url == base + '/'
        page.locator('#close-inspect').click()
        with page.expect_response('**/pilot/logout') as signed_out:
            page.locator('#pilot-logout').click()
        assert signed_out.value.ok
        expect(page.locator('#pilot-login')).to_be_enabled()
        expect(page.locator('#rollups')).to_be_hidden()
        expect(page.locator('#planning')).to_be_empty()
        expect(page.locator('#plan-time')).to_be_empty()
        expect(page.locator('#pilot-status')).to_be_empty()
        expect(page.locator('#my-access')).to_be_hidden()
        assert not page.evaluate('localStorage.length || sessionStorage.length || document.cookie')
        assert not any('/changes' in path or '/api/v2/access' in path for path in paths)
        assert not errors, errors
        page.close()
        print('PASS pilot Chromium', subject, count)


if __name__ == '__main__':
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise SystemExit('isolated DB required')
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        try:
            for subject in ('soc', 'security'):
                verify(browser, subject)
            navigation(browser)
        finally:
            browser.close()
