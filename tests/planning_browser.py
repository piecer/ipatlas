"""Plan with scoped rollups, then verify the ledger. Run only on a local synthetic server."""
import argparse
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlsplit

from playwright.sync_api import expect, sync_playwright


def query(response):
    assert response.ok
    return dict(parse_qsl(urlsplit(response.url).query))


def kst(data):
    return datetime.fromisoformat(data['as_of']).astimezone(timezone(timedelta(hours=9))).strftime('%Y-%m-%d %H:%M:%S KST')


def check_overview(page, base):
    page.goto(base)
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    tab = page.get_by_role('button', name='부서별 자원 계획', exact=True)
    expect(tab).to_be_visible(timeout=2000)
    with page.expect_response('**/rollups?*group_by=department*') as overview:
        tab.click()
    response = overview.value
    assert query(response) == {'vrf': 'core', 'group_by': 'department', 'names': 'true'}
    data = response.json()
    assert data['total'] > 256
    expect(page.locator('#workspace')).to_be_hidden()
    expect(page.locator('#plan-total')).to_have_text(f"{data['total']:,}")
    expect(page.locator('#plan-time')).to_contain_text(f"세대 {data['generation']}")
    expect(page.locator('#plan-time')).to_contain_text('KST')
    expected = Counter()
    for row in data['groups']:
        expected[row['allocation'], row['activity']] += row['count']
    for metric, key in [('assignedQuiet', ('ASSIGNED', 'QUIET')), ('assignedSeen', ('ASSIGNED', 'SEEN')),
                        ('assignedUnknown', ('ASSIGNED', 'UNKNOWN')), ('freeSeen', ('FREE', 'SEEN'))]:
        expect(page.locator(f'#plan-summary [data-metric={metric}]')).to_have_text(f'{expected[key]:,}')
    expect(page.locator('#plan-rows tr')).to_have_count(len({r['key'] for r in data['groups']}))
    expect(page.locator('#plan-rows')).to_contain_text('개발팀')
    expect(page.locator('#plan-summary [role=img]')).to_have_count(2)
    print('PASS planning single-generation overview', data['total'], dict(expected))
    return data


def check_map_summary(page, base):
    with page.expect_response('**/addresses?*') as ledger:
        page.goto(base)
    rows = ledger.value.json()['items']
    quiet = [r['ip'] for r in rows if (r['allocation'], r['activity']) == ('ASSIGNED', 'QUIET')]
    expect(page.locator('#summary [role=img]')).to_have_count(2)
    review = page.locator('#scope-review')
    expect(review).to_contain_text(f'할당 중 미관측 {len(quiet)}개')
    review.click()
    expect(page.locator('#map button:enabled')).to_have_count(len(quiet))
    assert page.locator('#map button:enabled').evaluate_all('xs=>xs.map(x=>x.dataset.ip)') == quiet
    page.locator('#scope-plan').click()
    expect(page.locator('#plan-total')).to_have_text('2,341')
    assert 'allocation=' not in page.url and 'activity=' not in page.url
    page.locator('#show-map').click()
    expect(page.locator('#map button:enabled')).to_have_count(len(quiet))
    print('PASS map scope vs VRF overview and retained filter')


def check_scenario(page, data):
    def count(code, allocation, activity):
        return sum(row['count'] for row in data['groups'] if (row['key'], row['allocation'], row['activity'])
                   == (code, allocation, activity))

    names = {item['code']: item['name'] for item in data['department_names']}
    rows = page.locator('#plan-rows tr')
    ordered = sorted(names, key=lambda code: -count(code, 'ASSIGNED', 'QUIET'))
    expect(rows.first).to_contain_text(names[ordered[0]])
    expect(page.locator('#plan-detail')).to_contain_text(names[ordered[0]])
    rows.filter(has_text='DEV').get_by_role('button').click()
    # DEV's override on 10.10.10.3 returns to IDC. No DEV capacity credit.
    expect(page.get_by_label('수거 가정', exact=True)).to_have_count(0, timeout=1200)
    expect(page.locator('#plan-detail')).to_contain_text('관리 부서')
    with page.expect_response('**/rollups?*group_by=managing*') as managed:
        page.locator('#plan-capacity').click()
    data = managed.value.json()
    assert data['group_by'] == 'managing'
    rows.filter(has_text='QA').get_by_role('button').press('Enter')
    expect(page.locator('#plan-detail')).to_contain_text(names['QA'])
    demand = page.get_by_label('신규 수요', exact=True)
    returns = page.get_by_label('수거 가정', exact=True)
    balance = page.locator('#plan-balance')
    limit = count('QA', 'ASSIGNED', 'QUIET')
    pool = count('QA', 'FREE', 'QUIET')
    assert limit > 3 and pool > 0
    demand.fill(str(pool + 2))
    expect(balance).to_contain_text('2개 부족')
    returns.fill('3')
    expect(balance).to_contain_text('1개 남음')
    returns.fill(str(limit + 1))
    expect(balance).to_contain_text('입력')
    assert '남음' not in balance.inner_text()
    returns.fill('0')
    demand.fill('1.5')
    expect(balance).to_contain_text('입력')
    page.locator('#plan-sort').select_option('freeSeen')
    expect(rows.first).to_contain_text(names['IDC'])
    expect(page.locator('#plan-free-label')).to_have_text('미할당 중 관측', timeout=1000)
    expect(rows.first.locator('td[data-field=freeSeen]')).to_have_text(str(count('IDC', 'FREE', 'SEEN')))
    expect(demand).to_have_value('0')
    page.locator('#plan-sort').select_option('freeQuiet')
    expect(page.locator('#plan-free-label')).to_have_text('미할당 중 미관측')
    expect(rows.first.locator('td[data-field=freeQuiet]')).to_have_text(str(count('IDC', 'FREE', 'QUIET')))
    page.locator('#plan-search').fill('ZZZZZ')
    expect(page.locator('#plan-detail')).to_be_empty()
    page.locator('[data-basis=department]').click()
    page.locator('#plan-search').fill('개발')
    expect(rows).to_have_count(2)
    expect(page.locator('#plan-rows')).to_contain_text(names['LAB'])
    page.locator('#plan-search').fill('dev')
    expect(rows).to_have_count(1)
    expect(page.locator('#plan-detail')).to_contain_text(names['DEV'])
    expect(page.locator('#plan-total')).to_have_text(f"{data['total']:,}")
    assert 'demand' not in page.url
    print('PASS planning selection, sorting, search and hypothetical balance')


def check_narrow(page):
    page.locator('#plan-search').fill('')
    for width in (390, 320):
        page.set_viewport_size({'width': width, 'height': 820})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        assert page.locator('#plan-free').bounding_box()['width'] > width * 0.75
        assert page.locator('#plan-rows th').first.bounding_box()['width'] >= 100, 'department column collapsed'
        assert page.locator('#plan-time').bounding_box()['width'] > width / 2
        region = page.get_by_role('region', name='부서별 할당과 활동')
        region.evaluate('''el => {
            el.scrollLeft = 0;
            delete el.dataset.moved;
            el.onscroll = () => { if (el.scrollLeft > 0) el.dataset.moved = 'yes'; };
        }''')
        region.press('ArrowRight')
        expect(region).to_have_attribute('data-moved', 'yes')
        page.locator('#plan-rows tr').filter(has_text='DEV').get_by_role('button').click()
        expect(page.locator('#plan-detail')).to_be_focused()
    page.set_viewport_size({'width': 1366, 'height': 900})
    print('PASS planning narrow layout, keyboard scroll and selection')


def check_inspect(page):
    expect(page.locator('#inspect-plan')).to_be_visible(timeout=1500)
    with page.expect_response('**/rollups?*filter_role=department*') as blocks:
        page.locator('#inspect-plan').click()
    assert query(blocks.value)['department_code'] == 'DEV'
    expect(page.locator('#plan-reason')).to_have_value('assignedQuiet')
    addresses = page.locator('#plan-addresses')
    rule = page.locator('#review-rule')
    expect(addresses.locator('button').first).to_be_visible()
    with page.expect_response('**/addresses?*') as initial:
        page.locator('#plan-block').select_option('10.10.10.0/24')
    target = addresses.get_by_role('button', name='10.10.10.3', exact=True)
    expect(target).to_be_visible()
    for text in ('사용 부서 담당자', '실제 사용 여부', '관리 부서 담당자', '보호·의존성'):
        expect(rule).to_contain_text(text)
    reload = page.get_by_role('button', name='원장만 새로고침')
    with page.expect_response('**/addresses?*') as refreshed:
        reload.press('Enter')
    assert query(refreshed.value) == query(initial.value) == {
        'vrf': 'core', 'cidr': '10.10.10.0/24', 'department_code': 'DEV',
        'allocation': 'ASSIGNED', 'activity': 'QUIET', 'review': 'true'}
    snapshot = blocks.value.json()
    expect(page.locator('#plan-snapshot')).to_contain_text(f"집계 기준 {kst(snapshot)} · 세대 {snapshot['generation']}")
    expect(page.locator('#plan-live-time')).to_contain_text(f'현재 원장 판단 기준 {kst(refreshed.value.json())}')
    expect(addresses).to_have_accessible_description(re.compile('사용 부서 담당자.*관리 부서 담당자.*현재 원장 판단 기준'))
    for width in (1366, 768, 320):
        page.set_viewport_size({'width': width, 'height': 820})
        for el in (page.locator('#plan-inspection'), rule, addresses):
            assert el.evaluate('e => e.scrollWidth <= e.clientWidth'), width
        reload.press('Tab')
        expect(addresses).to_be_focused()
        page.keyboard.press('Tab')
        expect(target).to_be_focused()
    with page.expect_response('**/addresses?*') as detail:
        page.keyboard.press('Enter')
    assert query(detail.value)['cidr'] == '10.10.10.3/32' and 'as_of' not in query(detail.value)
    expect(page.locator('#planning')).to_be_empty()
    expect(page.locator('#ip')).to_have_text('10.10.10.3')
    expect(page.locator('#map button:enabled')).to_have_count(1)
    expect(page.locator('#evidence')).to_contain_text('미관측')
    page.set_viewport_size({'width': 1366, 'height': 900})
    page.go_back()
    expect(page.locator('#planning')).to_be_visible()
    page.locator('[data-basis=managing]').click()
    expect(page.locator('#plan-rows')).not_to_contain_text('개발팀')
    page.locator('#plan-rows button').filter(has_text='IDC').click()
    with page.expect_response('**/rollups?*filter_role=managing*') as scoped:
        page.locator('#inspect-plan').click()
    assert query(scoped.value)['department_code'] == 'IDC'
    expect(addresses.locator('button').first).to_be_visible()
    page.locator('#plan-block').select_option('10.10.10.0/24')
    expect(addresses.locator('tr').filter(has_text='10.10.10.7').first).to_contain_text('보호', timeout=4000)
    with page.expect_response('**/addresses?*') as current:
        page.locator('#plan-reason').select_option('coverage')
    assert query(current.value) == {'vrf': 'core', 'cidr': '10.10.10.0/24', 'review': 'true'}
    members = [r for r in current.value.json()['items'] if r['managing_department_code'] == 'IDC']
    gaps = [r for r in members if not r['covered']]
    assert any(r['activity'] == 'SEEN' for r in gaps) and len(gaps) < len(members)
    expect(addresses.locator('button')).to_have_text([r['ip'] for state in ('SEEN', 'UNKNOWN')
                                                     for r in gaps if r['activity'] == state])
    expect(page.locator('#plan-live-time')).to_contain_text(f'부서 주소 {len(members)}개 · 수집 불완전 {len(gaps)}개')
    with page.expect_response('**/addresses?*') as seen:
        page.locator('#plan-reason').select_option('freeSeen')
    expect(addresses.locator('button')).to_have_text(['10.10.10.4'])
    expect(page.locator('#plan-live-time')).to_contain_text(f'현재 원장 판단 기준 {kst(seen.value.json())}')
    for text in ('네트워크 담당자', '관측 시각·출처', '이전 할당', '관리 부서 담당자', '사용처', '배정을 보류'):
        expect(rule).to_contain_text(text)
    expect(page.locator('#plan-handoff')).to_be_empty()
    # A returned row outside the public department, or evidence after the DB read, cannot drive advice.
    for masked in (False, True):
        pending = []
        page.route('**/addresses?*', pending.append, times=1)
        with page.expect_request('**/addresses?*'):
            reload.press('Enter')
        expect(page.locator('#plan-live-time')).to_contain_text('확인하고 있습니다')
        expect(rule).to_be_empty()
        expect(addresses).to_be_empty()
        route, = pending
        response = route.fetch()
        assert response.ok
        data = response.json()
        row, = data['items']
        if masked:
            row.update(managing_department_code=None, managing_department_name=None)
            data['restrictions'] = []
        else:
            tick = datetime.fromisoformat(data['as_of']) + timedelta(microseconds=1)
            row['last_seen'] = tick.isoformat().replace('+00:00', 'Z')
        route.fulfill(response=response, json=data)
        if masked:
            expect(addresses).to_contain_text('현재 조건에 맞는 주소가 없습니다')
        else:
            expect(page.locator('#plan-live-time')).to_contain_text('응답을 확인하지 못했습니다')
        expect(rule).to_be_empty()
        expect(addresses.locator('button')).to_have_count(0)
    print('PASS planning: scoped review, live clock, keyboard /32, pending, inconsistent and masked rows')
    page.locator('#plan-reason').select_option('assignedUnknown')
    expect(addresses).to_contain_text('수집')
    expect(rule).not_to_contain_text('네트워크 담당자')
    page.keyboard.press('Escape')
    expect(page.locator('#inspect-plan')).to_be_focused()
    expect(addresses).to_have_count(0)
    print('PASS planning department and managing drills, protected/unknown/conflicting, map and Back')


def check_scope(page):
    page.locator('#show-plan').click()
    page.locator('[data-basis=using]').click()
    expect(page.locator('#plan-rows')).to_contain_text('미지정')
    expect(page.locator('#plan-detail')).not_to_contain_text('시뮬레이션')
    page.locator('#plan-rows button[data-key="null"]').click()
    with page.expect_response('**/rollups?*filter_role=using*') as rollup:
        page.locator('#inspect-plan').click()
    assert query(rollup.value)['department_code'] == '-'
    expect(page.locator('#plan-live-time')).to_contain_text('KST')
    page.locator('#plan-reason').select_option('coverage')
    expect(page.locator('#plan-live-time')).to_contain_text('KST')
    with page.expect_response('**/addresses?*') as response:
        page.locator('#plan-block').select_option('10.10.10.0/24')
    assert query(response.value) == {'vrf': 'core', 'cidr': '10.10.10.0/24', 'review': 'true'}
    rows = response.value.json()['items']
    missing = [r for r in rows if not r['covered'] and r['using_department_code'] is None]
    assert 0 < len(missing) < sum(not r['covered'] for r in rows)
    expect(page.locator('#plan-addresses button')).to_have_text([r['ip'] for state in ('SEEN', 'UNKNOWN')
                                                                for r in missing if r['activity'] == state])
    page.keyboard.press('Escape')
    print('PASS department coverage: using-role null group excludes other users of the same /24')
    page.locator('#vrf').select_option('edge')
    expect(page.locator('#plan-context')).to_contain_text('edge')
    page.locator('[data-basis=managing]').click()
    with page.expect_response('**/rollups?*names=true*cidr=*') as regional:
        page.locator('#plan-range').select_option('10.10.0.0/16')
    assert query(regional.value)['cidr'] == '10.10.0.0/16'
    page.locator('#plan-rows button').filter(has_text='BIZ').click()
    page.locator('#inspect-plan').click()
    expect(page.locator('#plan-reason option[value=freeQuiet]')).to_have_count(1)
    page.locator('#plan-reason').select_option('freeQuiet')
    page.locator('#plan-block').select_option('10.10.11.0/24')
    target = page.locator('#plan-addresses tr').filter(has=page.get_by_role('button', name='10.10.11.9', exact=True))
    expect(target).to_contain_text('향후 예약')
    page.set_viewport_size({'width': 320, 'height': 780})
    for selector in ('#plan-inspection', '#plan-addresses'):
        assert page.locator(selector).evaluate('el=>el.clientWidth >= el.scrollWidth')
    page.locator('#close-inspect').click()
    page.locator('#actor').select_option('security')
    expect(page.locator('#map button:enabled')).to_have_count(1)
    expect(page.locator('#planning')).to_be_empty()
    page.locator('#show-plan').click()
    expect(page.locator('#plan-total')).to_have_text('1')
    page.locator('[data-basis=managing]').click()
    expect(page.locator('#plan-rows')).to_contain_text('비공개')
    with page.expect_response('**/addresses?*') as live:
        page.locator('#inspect-plan').click()
    assert 'review' not in query(live.value)
    expect(page.locator('#plan-addresses button')).to_have_text(['10.10.10.2'])
    expect(page.locator('#plan-addresses')).to_contain_text('보호 정보 미확인')
    expect(page.locator('#plan-addresses')).to_contain_text('일정 미확인')
    with page.expect_response('**/addresses?*') as scoped:
        page.locator('#plan-reason').select_option('coverage')
    assert query(scoped.value) == {'vrf': 'core', 'cidr': '10.10.10.0/24'}
    masked, = scoped.value.json()['items']
    assert masked['managing_department_code'] is None and masked['covered']
    expect(page.locator('#plan-live-time')).to_contain_text('부서 주소 1개 · 수집 불완전 0개')
    expect(page.locator('#plan-addresses button')).to_have_count(0)
    for text in ['IDC', 'BIZ', '예약 확인용', '개발팀', '10.10.11.9']:
        assert text not in page.locator('#main').text_content()
    page.locator('#close-inspect').click()
    page.locator('#actor').select_option('viewer')
    expect(page.locator('#map button:enabled')).to_have_count(128)
    page.locator('#show-plan').click()
    expect(page.locator('#plan-total')).to_have_text('128')
    expect(page.locator('#vrf option')).to_have_text(['lab'])
    assert not page.evaluate('localStorage.length || sessionStorage.length || document.cookie')
    print('PASS planning grant masks, partial CIDR, future reservation and narrow modal')


def check_faults(page, base):
    # Keep the real response headers and mutate only the indicated evidence.
    url = base.rstrip('/') + '/?view=plan&vrf=core'
    rollups = '**/rollups?*'

    def change(transform):
        def alter(route):
            reply = route.fetch()
            assert reply.ok
            route.fulfill(response=reply, json=transform(reply.json()))

        page.route(rollups, alter, times=1)

    change(lambda data: {**data, 'lag_seconds': 301})
    page.goto(url)
    expect(page.locator('#plan-time')).to_contain_text('5분 초과')
    change(lambda data: {**data, 'generation': data['generation'] + 1})
    page.locator('#inspect-plan').click()
    expect(page.locator('#plan-snapshot')).to_contain_text('새 집계')
    expect(page.locator('#plan-addresses button').first).to_be_visible()
    page.locator('#close-inspect').click()
    change(lambda data: {**data, 'total': data['total'] + 1})
    page.locator('#refresh').click()
    expect(page.locator('#message')).to_contain_text('집계를 표시하지 못했습니다')
    expect(page.locator('#planning')).to_be_empty()
    expect(page.locator('#plan-time')).to_be_empty()
    change(lambda data: {**data, 'total': 0, 'groups': [], 'department_names': []})
    page.locator('#refresh').click()
    expect(page.locator('#message')).to_contain_text('집계된 관리 주소가 없습니다')
    expect(page.locator('#plan-rows')).to_have_count(0)

    def maximum(data):
        groups = [{'key': f'D{i:04d}', 'allocation': 'BLOCKED', 'activity': 'UNKNOWN', 'count': 1}
                  for i in range(4096)]
        return {**data, 'total': len(groups), 'groups': groups, 'department_names': []}

    change(maximum)
    page.locator('#refresh').click()
    expect(page.locator('#plan-total')).to_have_text('4,096')
    expect(page.locator('#plan-rates')).to_have_text('할당률 — / 점유율 —')
    expect(page.locator('#plan-rows tr')).to_have_count(10)
    page.locator('#plan-next').click()
    expect(page.locator('#plan-rows tr').first).to_contain_text('D0010')
    page.locator('#plan-search').fill('D4095')
    expect(page.locator('#plan-detail')).to_contain_text('D4095')

    # Stall after fetch has been consumed, beyond what AbortController can cancel.
    page.evaluate('''() => {
        const original = Response.prototype.json;
        Response.prototype.json = async function () {
            const data = await original.call(this);
            if (!this.url.includes('/rollups?')) return data;
            Response.prototype.json = original;
            return new Promise(resolve => {
                window.finishOld = () => resolve(data);
                document.body.dataset.held = 'true';
            });
        };
    }''')
    page.locator('#refresh').click()
    expect(page.locator('body')).to_have_attribute('data-held', 'true')
    page.locator('#actor').select_option('security')
    expect(page.locator('#map button:enabled')).to_have_count(1)
    page.locator('#show-plan').click()
    expect(page.locator('#plan-total')).to_have_text('1')
    page.evaluate('finishOld()')
    expect(page.locator('#plan-total')).to_have_text('1')
    expect(page.locator('#plan-rows tr')).to_have_count(1)
    expect(page.locator('#planning')).not_to_contain_text('개발팀')
    print('PASS planning injected stale, new generation, bad totals, empty, maximum and superseded identity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-url', required=True)
    base = parser.parse_args().base_url
    if not re.fullmatch(r'http://127\.0\.0\.1:\d{1,5}/?', base):
        parser.error('Use a local synthetic v2 server')
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        try:
            page = browser.new_page(viewport={'width': 1366, 'height': 900}, timezone_id='UTC')
            page.set_default_timeout(6000)
            errors = []
            posts = []
            page.on('request', lambda req: posts.append(req.method) if req.method != 'GET' else None)
            page.on('pageerror', lambda exc: errors.append(str(exc)))
            data = check_overview(page, base)
            check_scenario(page, data)
            check_narrow(page)
            check_inspect(page)
            check_map_summary(page, base)
            check_scope(page)
            check_faults(page, base)
            assert not posts, posts
            assert not errors, errors
        finally:
            browser.close()


if __name__ == '__main__':
    main()
