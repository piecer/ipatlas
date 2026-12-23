"""Exercise the actual manager and reviewer UI on an isolated synthetic database."""
import os
import re

from tests.test_pools import AREA, sandbox


def check_pool_styles(page):
    from playwright.sync_api import expect

    # A populated tree and approval history both need their responsive styles.
    page.set_viewport_size({'width': 320, 'height': 910})
    pending = []

    def hold(route):
        pending.append(route)
        page.evaluate('window.heldPoolStyle = true')

    for css in ('pools.css', 'pool_tree.css'):
        page.route('**/' + css, hold, times=1)
        page.reload(wait_until='domcontentloaded')
        try:
            page.wait_for_function('''() => window.heldPoolStyle &&
                [...document.querySelectorAll('link[href*="pool"]')].some(link => link.sheet)''')
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), css
            expect(page.locator('#pools')).to_be_hidden()
        finally:
            while pending:
                pending.pop().continue_()
        expect(page.locator('#pool-tree')).to_contain_text('DEV')
        expect(page.locator('#pool-history')).to_contain_text('적용 완료')
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), css

    page.route('**/pools.css', lambda route: route.abort('failed'), times=1)
    page.reload()
    expect(page.locator('#message')).to_contain_text('IP 자원 관리 화면을 불러오지 못했습니다')
    expect(page.locator('#pools')).to_be_hidden()
    page.reload()
    expect(page.locator('#pool-steps')).to_be_visible()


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
        manager.get_by_role('button', name='IP 자원 관리로 이동', exact=True).press('Enter')
        expect(manager.locator('#pool-cidr')).to_have_value(AREA)
        expect(manager.locator('#show-pools')).to_be_focused()
        steps = manager.get_by_role('group', name='IP 관리 순서')
        expect(steps).to_be_visible(timeout=1400)
        expect(steps.get_by_role('button', name='부서 배정')).to_be_disabled()
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        steps.get_by_role('button', name='관리 대역 추가').press('Enter')
        expect(manager.locator('#pool-cidr')).to_be_focused()
        expect(manager.locator('#pool-form-help')).to_contain_text('개별 IP')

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
            expect(approver.locator('#pool-steps')).to_be_hidden()
            expect(approver.locator('#pool-approval-help')).to_contain_text('승인')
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
        expect(steps.get_by_role('button', name='관리 대역 추가')).to_be_disabled()
        expect(steps.get_by_role('button', name='부서 배정')).to_be_enabled()
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        manager.locator('#pool-demand').fill('500')
        manager.locator('#pool-suggest').click()
        expect(manager.locator('#pool-result')).to_contain_text('510')
        manager.locator('#pool-adopt').click()
        net = manager.locator('#pool-cidr').input_value()
        assert net.endswith('/23')
        manager.locator('#pool-team').select_option('DEV')
        apply('부서 배정')
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        expect(steps.get_by_role('combobox', name='부서 배정 대역')).to_have_value(net)
        expect(steps.locator('[aria-current=step] button')).to_have_text('IP 사용 등록')
        expect(manager.locator('#pool-selected')).to_contain_text(net)
        expect(manager.locator('#pool-edit')).to_be_hidden()
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#pool-block')).to_be_focused()
        expect(manager.locator('#pool-block option')).to_have_count(2)
        expect(manager.locator('#pool-edit')).to_be_hidden()
        first, second = manager.locator('#pool-block option').all_text_contents()
        assert first == net.split('/')[0] + '/24' and first != second
        manager.locator('#pool-block').select_option(second)
        manager.locator('#pool-maintain').click()
        manager.locator('#pool-action').select_option('POOL_MOVE')
        manager.locator('#pool-destination').fill('10.10.64.0/23')
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#pool-block')).to_be_focused()
        expect(manager.locator('#pool-block')).to_have_value(second)
        expect(manager.locator('#pool-maintain')).to_have_attribute('aria-expanded', 'false')
        expect(manager.locator('#pool-edit')).to_be_hidden()
        manager.locator('#pool-maintain').click()
        expect(manager.locator('#pool-action')).to_have_value('POOL_MOVE')
        expect(manager.locator('#pool-destination')).to_have_value('10.10.64.0/23')
        manager.locator('#pool-explore').click()
        expect(manager.locator('#scope')).to_have_text(second)
        manager.go_back()
        expect(manager.locator('#pool-block')).to_have_value(first)
        manager.locator('#pool-tree [data-pool-cidr="' + net + '"]').first.click()
        expect(manager.locator('#pool-selected')).to_contain_text(net)
        manager.locator('#pool-maintain').click()
        manager.locator('#pool-action').select_option('POOL_MOVE')
        expect(manager.locator('#pool-destination')).to_be_visible()
        for width in (1366, 768, 390, 360, 320):
            manager.set_viewport_size({'width': width, 'height': 840})
            assert manager.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
            assert steps.evaluate('e=>[...e.querySelectorAll("button,select")].every(n=>n.scrollWidth<=n.clientWidth)')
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
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        expect(manager.locator('#pool-action option')).to_have_text(['부서 이관', '대역 회수'])
        expect(manager.locator('#pool-team option[value="DEV"]')).to_have_count(0)
        manager.unroute('**/api/v2/pools?*', expired)
        manager.reload()
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        # A second department must not inherit the previous drill-down or destination.
        free = steps.get_by_role('combobox', name='미배정 구간')
        free.select_option(index=1)
        source = free.input_value()
        steps.get_by_role('button', name='부서 배정').press('Enter')
        expect(manager.locator('#pool-cidr')).to_have_value(source)
        other = source.split('/')[0] + '/32'
        manager.locator('#pool-cidr').fill(other)
        manager.locator('#pool-team').select_option('SEC')
        apply('부서 배정')
        assigned = steps.get_by_role('combobox', name='부서 배정 대역')
        expect(assigned.locator('option')).to_have_count(2)
        assigned.select_option(net)
        expect(manager.locator('#pool-owner')).to_contain_text('DEV')
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#pool-block option')).to_have_count(2)
        assigned.select_option(other)
        expect(manager.locator('#pool-owner')).to_contain_text('SEC')
        expect(manager.locator('#pool-selected')).to_contain_text(other)
        expect(manager.locator('#pool-block option')).to_have_count(1)
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#query')).to_have_value(other)
        expect(manager.locator('#map button:enabled')).to_have_count(1)
        expect(manager.locator('#ip')).to_have_text(other.split('/')[0])
        manager.go_back()
        expect(assigned.locator('option')).to_have_count(2)
        check_pool_styles(manager)
        old = steps.get_by_role('button', name='IP 사용 등록').element_handle()
        manager.locator('#vrf').select_option('lab')
        expect(manager.locator('#pool-cidr')).to_have_value(AREA)
        old.evaluate('b=>b.click()')
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        expect(manager.locator('#pool-meta')).to_contain_text('lab')
        expect(manager.locator('#pools')).not_to_contain_text('본사 서비스망')
        manager.locator('#actor').select_option('security')
        expect(manager.locator('#show-pools')).to_be_hidden()
        expect(manager.locator('#pools')).to_be_empty()
        assert not errors, errors
        browser.close()
        print('PASS: administrator registration → 500-host recommendation → department allocation → live address map')


if __name__ == '__main__':
    import psycopg

    from ops.http_test import serve

    with sandbox():
        # Newly delegated addresses need evidence too, just like the integrated demo.
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                          VALUES ('pool-test','TEST','core',%s,300)""", (AREA,))
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('pool-test',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        with serve(writes=True) as url:
            exercise(url)
