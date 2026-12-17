"""Exercise the actual manager and reviewer UI on an isolated synthetic database."""
import os
import re

from tests.test_pools import AREA, sandbox


def exercise(base):
    from playwright.sync_api import expect, sync_playwright

    if not __debug__ or os.getenv('IPAM_DISPOSABLE') != 'yes' or not re.fullmatch(r'http://127\.0\.0\.1:\d+', base):
        raise RuntimeError('isolated loopback test only')
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        errors = []
        manager, approver = browser.new_page(), browser.new_page()
        for page in manager, approver:
            page.set_default_timeout(8000)
            page.on('pageerror', errors.append)
            page.goto(base)
            expect(page.locator('#show-pools')).to_be_visible()
        approver.locator('#actor').select_option('approver')
        expect(approver.locator('#show-pools')).to_be_visible()
        manager.locator('#show-pools').click()
        expect(manager.locator('#pool-cidr')).to_have_value(AREA)

        def apply(title):
            manager.locator('#pool-ticket').fill('NET-500')
            manager.locator('#pool-reason').fill('신규 서비스 주소 계획')
            manager.locator('#pool-preview').click()
            expect(manager.locator('#diff')).to_contain_text(title)
            manager.locator('#submit-change').click()
            expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
            key = manager.locator('#receipt').inner_text()
            manager.locator('#close').click()
            approver.locator('#show-pools').click()
            expect(approver.locator('#pool-preview')).not_to_be_visible()
            approver.locator(f'[data-pool-change="{key}"]').click()
            expect(approver.locator('#diff')).to_contain_text(title)
            approver.locator('#approve').click()
            expect(approver.locator('#diff')).to_contain_text('적용 완료')
            approver.locator('#close').click()
            approver.locator('#show-map').click()
            manager.reload()
            expect(manager.locator(f'[data-pool-change="{key}"]')).to_contain_text('적용 완료')

        manager.locator('#pool-name').fill('본사 서비스망')
        apply('상위 대역 등록')
        manager.locator('#pool-demand').fill('500')
        manager.locator('#pool-suggest').click()
        expect(manager.locator('#pool-result')).to_contain_text('510')
        manager.locator('#pool-adopt').click()
        net = manager.locator('#pool-cidr').input_value()
        assert net.endswith('/23')
        manager.locator('#pool-team').select_option('DEV')
        apply('부서 배정')
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        manager.locator('#pool-tree [data-pool-cidr="' + net + '"]').first.click()
        expect(manager.locator('#pool-selected')).to_contain_text(net)
        manager.locator('#pool-action').select_option('POOL_MOVE')
        expect(manager.locator('#pool-destination')).to_be_visible()
        for width in (1366, 768, 390, 360):
            manager.set_viewport_size({'width': width, 'height': 840})
            assert manager.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
        manager.locator('#pool-explore').click()
        expect(manager.locator('#query')).to_have_value(net.split('/')[0] + '/24')
        manager.locator('#map button.FREE').first.click()
        manager.locator('#request').click()
        expect(manager.locator('#target-department')).to_have_value('DEV')
        expect(manager.locator('#target-department')).not_to_be_editable()
        expect(manager.locator('#action option[value=DELEGATE]')).to_be_disabled()
        manager.locator('#close').click()
        manager.locator('#map button.BLOCKED').first.click()
        expect(manager.locator('#request')).to_be_hidden()
        manager.go_back()
        manager.go_back()
        manager.go_back()
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        # Reject bad totals rather than displaying an impossible capacity or
        # preparing a change from the last successful snapshot.
        def corrupt(route):
            reply = route.fetch()
            body = reply.json()
            assigned, = [leaf for leaf in body['pools'][0]['leaves'] if leaf['state'] == 'DELEGATED']
            assigned['assigned'] = assigned['registered'] + 1
            route.fulfill(response=reply, json=body)

        manager.route('**/api/v2/pools?*', corrupt)
        manager.reload()
        expect(manager.locator('#message')).to_contain_text('대역 원장 응답을 확인할 수 없습니다')
        expect(manager.locator('#pools')).to_be_empty()
        manager.unroute('**/api/v2/pools?*', corrupt)
        # A historical owner can leave the active directory. Keep the ledger
        # available for recovery but never offer another delegation to it.
        def expired(route):
            reply = route.fetch()
            body = reply.json()
            body['departments'] = [d for d in body['departments'] if d['code'] != 'DEV']
            route.fulfill(response=reply, json=body)

        manager.route('**/api/v2/pools?*', expired)
        manager.reload()
        manager.locator(f'#pool-tree [data-pool-cidr="{net}"]').first.click()
        expect(manager.locator('#pool-info')).to_contain_text('현재 부서 목록에 없음')
        expect(manager.locator('#pool-action option')).to_have_text(['부서 이관', '대역 회수'])
        expect(manager.locator('#pool-team option[value="DEV"]')).to_have_count(0)
        manager.unroute('**/api/v2/pools?*', expired)
        manager.reload()
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        manager.locator('#vrf').select_option('lab')
        expect(manager.locator('#pool-cidr')).to_have_value(AREA)
        expect(manager.locator('#pools')).not_to_contain_text('본사 서비스망')
        manager.locator('#actor').select_option('security')
        expect(manager.locator('#show-pools')).to_be_hidden()
        expect(manager.locator('#pools')).to_be_empty()
        assert not errors, errors
        browser.close()
        print('PASS: administrator registration → 500-host recommendation → department allocation → live address map')


if __name__ == '__main__':
    from ops.http_test import serve

    with sandbox(), serve(writes=True) as url:
        exercise(url)
