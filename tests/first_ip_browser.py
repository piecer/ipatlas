"""Continue the HTTPS account drill with explicit, operator-supplied test observations."""
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from tests.test_observation_ops import (
    event,
    interval,
    invoke,
    operator_env,
    registration,
    scope_options,
)
from tests.test_rollup_schedule import publication, scheduler


def review_return(manager, approver, ip, release_id=None):
    """Leave the linked request open in the separate reviewer's browser."""
    from playwright.sync_api import expect

    manager.locator('#request').click()
    action = manager.locator('#action')
    if release_id:
        expect(action).to_have_value('')
        expect(action.locator('[value=FINALIZE]')).to_be_disabled()
        expect(manager.locator('#preview')).to_be_disabled()
        action.select_option('COMPENSATE')
        expect(manager.locator('#release-checks')).to_be_hidden()
    else:
        expect(action).to_have_value('RELEASE')
        manager.locator('#release-checks').check()
    manager.locator('#ticket').fill('NOC-39')
    manager.locator('#reason').fill('원래 상태 복원' if release_id else '장비 교체')
    manager.locator('#preview').click()
    expect(manager.locator('#diff')).to_contain_text(ip)
    manager.locator('#submit-change').click()
    expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
    ident = manager.locator('#receipt').inner_text()
    manager.locator('#close').click()
    approver.locator('#review').click()
    approver.locator('#change-id').fill(ident)
    approver.locator('#lookup').click()
    expect(approver.locator('#diff')).to_contain_text(ip)
    if release_id:
        expect(approver.locator('#diff')).to_contain_text('원반납 요청 ' + release_id)
    expect(approver.locator('#approve')).to_be_visible()
    return ident


def approve_return(approver, ident, note):
    from playwright.sync_api import expect

    with approver.expect_response(f'**/changes/{ident}/approve') as response:
        approver.locator('#approve').click()
    assert response.value.ok and response.value.json()['status'] == 'APPLIED'
    expect(approver.locator('#diff')).to_contain_text(note)
    approver.locator('#close').click()
    return datetime.fromisoformat(response.value.json()['as_of'])


def lost_reservation(manager, unrelated_edit):
    """Lose the accepted response, stale the first retry and recover the same receipt."""
    from playwright.sync_api import expect

    accepted = []

    def lose_receipt(route):
        response = route.fetch()
        assert response.status == 202 and response.json()['status'] == 'PENDING'
        accepted.append((route.request, response.json()))
        route.abort('failed')

    target = '**/api/v2/changes'
    send = manager.locator('#submit-change')
    manager.route(target, lose_receipt, times=1)
    send.click()
    expect(send).to_have_text('같은 요청 재시도')
    (original, receipt), = accepted
    unrelated_edit()
    with manager.expect_response(target) as stale:
        send.click()
    assert stale.value.status == 409 and stale.value.json()['code'] == 'POLICY_STALE'
    expect(manager.locator('#change-error')).to_contain_text('권한 정책')
    expect(manager.locator('#valid-to')).to_be_disabled()
    expect(send).to_be_visible()
    with manager.expect_response(target) as replay:
        send.click()
    assert replay.value.status == 202 and replay.value.json() == receipt
    for retry in (stale.value.request, replay.value.request):
        assert retry.headers['idempotency-key'] == original.headers['idempotency-key']
        assert retry.post_data_buffer == original.post_data_buffer
    assert replay.value.request.headers['x-access-revision'] == stale.value.headers['x-access-revision']
    return receipt


def reserve(manager, approver, ip, start, end, *, capped, unrelated_edit=None):
    """Enter KST, then compare both users' receipts against the original UTC instants."""
    from playwright.sync_api import expect

    def local(value):
        return value.astimezone(timezone(timedelta(hours=9))).replace(tzinfo=None).isoformat()

    def check_period(page, approved=None):
        view = page.locator('#diff')
        for label, value in [('예약 시작 (포함)', start or approved), ('예약 종료 (제외)', end), ('승인 만료', deadline)]:
            expected = local(value).replace('T', ' ') + ' KST' if value else '승인 시'
            expect(view.locator('dt', has_text=label).locator('+ dd')).to_have_text(expected)
        if approved:
            expect(view).to_contain_text('승인 시각 · ' + local(approved).replace('T', ' ') + ' KST')
            expect(view.locator('#approval-time')).to_have_count(0)
        else:
            expect(view.locator('#approval-time')).to_contain_text('남은 시간')

    manager.locator('#request').click()
    manager.locator('#action').select_option('RESERVE')
    if start:
        manager.locator('#valid-from').fill(local(start))
    manager.locator('#valid-to').fill(local(end))
    for field, value in [('purpose', '장비 점검'), ('reason', '교체 일정'), ('ticket', 'NOC-41')]:
        manager.locator('#' + field).fill(value)
    note = '예약 시작 전' if start else '승인 즉시'
    expect(manager.locator('#reservation-guide')).to_contain_text(note)
    manager.locator('#preview').click()
    expect(manager.locator('#diff')).to_contain_text('예약 종료 (제외)')
    if unrelated_edit:
        receipt = lost_reservation(manager, unrelated_edit)
    else:
        with manager.expect_response('**/api/v2/changes') as submitted:
            manager.locator('#submit-change').click()
        receipt = submitted.value.json()
        assert submitted.value.status == 202 and receipt['status'] == 'PENDING'
    payload = receipt['payload']
    assert payload['ip'] == ip and payload['action'] == 'RESERVE'
    assert datetime.fromisoformat(payload['valid_to']) == end
    if start:
        assert datetime.fromisoformat(payload['valid_from']) == start
    else:
        assert 'valid_from' not in payload
    cap = datetime.fromisoformat(receipt['as_of']) + timedelta(hours=24)
    boundary = start or end
    assert boundary > cap if capped else boundary < cap
    deadline = cap if capped else boundary
    assert datetime.fromisoformat(receipt['expires_at']) == deadline
    expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
    expect(manager.locator('#diff')).to_contain_text(note)
    check_period(manager)
    ident = receipt['change_id']
    manager.locator('#close').click()
    approver.locator('#review').click()
    approver.locator('#change-id').fill(ident)
    approver.locator('#lookup').click()
    view = approver.locator('#diff')
    expect(view).to_contain_text(ip)
    expect(view).to_contain_text(note)
    check_period(approver)
    with approver.expect_response(f'**/changes/{ident}/approve') as applied:
        approver.locator('#approve').click()
    result = applied.value.json()
    assert applied.value.ok and result['status'] == 'APPLIED' and result['payload'] == payload
    expect(view).to_contain_text('예약 일정을 등록했습니다')
    approved = datetime.fromisoformat(result['as_of'])
    check_period(approver, approved)
    approver.locator('#close').click()
    return ident, approved


def check_history(manager, db, vrf, address, late_at, *, covered):
    """Compare the displayed intervals against both edges of each ledger state."""
    from playwright.sync_api import expect

    def local(instant):
        return instant.astimezone(timezone(timedelta(hours=9))).replace(tzinfo=None).isoformat(sep=' ') + ' KST'

    basis = [datetime.fromisoformat(manager.locator('#' + key).input_value()).replace(tzinfo=timezone(timedelta(hours=9)))
             for key in ('from', 'to')]
    with manager.expect_response('**/history?*') as reply:
        manager.locator('#history button').press('Enter')
    assert reply.value.ok
    data = reply.value.json()
    assert data['vrf'] == vrf and data['ip'] == address
    timeline = manager.locator('#timeline')
    entries = data['items']
    assert [datetime.fromisoformat(entries[0]['from']), datetime.fromisoformat(entries[-1]['to'])] == basis
    known = [e for e in entries if e['item'] is not None]
    missing = len(entries) - len(known)
    assert missing and known
    count = 0 if covered else len(known)
    expect(timeline).to_contain_text(f'수집 불완전 {count}구간 · 그중 관측 {count}구간')
    expect(timeline).to_contain_text(f'원장 공백 {missing}구간')
    expect(timeline.locator('button')).to_have_count(len(known))
    for entry in entries:
        start, end = (datetime.fromisoformat(entry[key]) for key in ('from', 'to'))
        period = f'{local(start)} ~ {local(end)}'
        row = entry['item']
        if row is None:
            assert entry['code'] == 'HISTORY_INCOMPLETE'
            expect(timeline.locator('.notice', has_text=period)).to_be_visible()
        else:
            expect(timeline.locator('summary', has_text=period)).to_be_visible()
            expect(timeline.get_by_role('button', name='이 시점으로 조회 · ' + local(start), exact=True)).to_be_visible()
            assert row['ip'] == address and row['covered'] is covered and row['activity'] == 'SEEN'
            assert row['coverage_reason'] == (None if covered else 'OUTAGE')
            assert datetime.fromisoformat(row['last_seen']) == late_at
        for instant in (start, end - timedelta(microseconds=1)):
            actual, = db.execute('''SELECT history_complete, activity, covered, coverage_reason, last_seen
                                    FROM ipam.inventory_at(%s,%s,%s)''', (vrf, address + '/32', instant)).fetchall()
            assert actual[0] == (row is not None)
            if row:
                assert actual[1:] == (row['activity'], row['covered'], row['coverage_reason'], late_at)
    return entries


def exercise(manager, approver, base, screenshots, unrelated_edit, inspector):
    import psycopg
    from playwright.sync_api import expect

    ip, seen = '172.20.32.8', '172.20.32.4'
    subnet = '172.20.32.0/24'
    scope, vrf = 'branch-32', 'west-hq'
    api = base + '/api/v2/'
    proof = manager.request.get(api + 'auth/me').json()['csrf_token']
    headers = {'Origin': base, 'X-CSRF-Token': proof}

    def point(address):
        reply = manager.request.get(api + 'addresses', params={'vrf': vrf, 'ip': address})
        assert reply.ok
        row, = reply.json()['items']
        assert row['ip'] == address and row['vrf'] == vrf and row['pool_managed']
        return row

    def denied(row, reason):
        # Direct requests must be refused even with a valid session and proof.
        body = {k: row[k] for k in ('vrf', 'ip', 'address_version', 'policy_version', 'department_code')}
        reply = manager.request.post(api + 'changes/preview', headers=headers,
                                     data={**body, 'action': 'ASSIGN', 'purpose': '업무', 'reason': '확인', 'ticket': 'NOC-7'})
        assert reply.status == 409 and reply.json()['code'] == reason

    def select(address):
        manager.locator(f'#map button[data-ip="{address}"]').click()
        expect(manager.locator('#ip')).to_have_text(address)

    jump = manager.locator('#coverage-next')
    handoff = manager.locator('#coverage-handoff')

    def handoff_args(address, at):
        handoff.locator('summary').press('Enter')
        field = handoff.get_by_role('textbox', name='운영자에게 전달할 조회 조건')
        expect(field).to_be_visible()
        expect(field).not_to_be_editable()
        args = field.input_value().split(' ')
        if args != ['--vrf', vrf, '--ip', address, '--as-of', at]:
            raise AssertionError('Unexpected coverage handoff')
        return args

    def refresh_coverage(expected, observed, *, impact=None):
        with manager.expect_response('**/addresses?*review=true') as reply:
            manager.locator('#refresh').click()
        assert reply.value.ok
        data = reply.value.json()
        items = data['items']
        gaps = [row for row in items if not row['covered']]
        assert len(items) == 256 and len(gaps) == expected
        assert sum(row['activity'] == 'SEEN' for row in gaps) == observed
        expect(manager.locator('#map button:enabled')).to_have_count(len(items))
        marked = manager.locator('#map [data-gap]')
        expect(marked).to_have_count(expected)
        assert marked.evaluate_all('cells => cells.map(b => b.dataset.ip)') == [row['ip'] for row in gaps]
        # This requester can read the whole /24. Compare every host at the response instant, including SEEN.
        block = invoke('block-coverage', '--vrf', vrf, '--cidr', subnet, '--gaps', '--impact',
                       '--activity', '--as-of', data['as_of'], status=2 if expected else 0)
        states = [row['activity'] for row in items]
        assert block['activity'] == {'seen_count': states.count('SEEN'), 'quiet_count': states.count('QUIET'),
                                     'unknown_count': states.count('UNKNOWN'), 'seen_incomplete_count': observed}
        counts = block['impact']
        assert counts['single_scope_count'] + counts['multi_scope_count'] + block['no_scope_count'] == len(gaps)
        if impact is not None:
            assert counts == impact
        if (datetime.fromisoformat(block['as_of']) != datetime.fromisoformat(data['as_of']) or
                block['address_count'] != len(items) or block['not_in_inventory_count'] != 0 or
                block['incomplete_count'] != expected or
                block['no_scope_count'] != sum(row['coverage_reason'] == 'NO_SCOPE' for row in gaps)):
            raise AssertionError('Block coverage does not match the complete HTTPS map')
        actual = []
        for span in block['ranges']:
            first, last = IPv4Address(span['first_ip']), IPv4Address(span['last_ip'])
            if not 0 <= int(last) - int(first) < 256:
                raise AssertionError('Invalid inventory span')
            actual.extend((str(IPv4Address(ip)), span['status']) for ip in range(int(first), int(last) + 1))
        if actual != [(row['ip'], 'COVERED' if row['covered'] else
                       'NO_SCOPE' if row['coverage_reason'] == 'NO_SCOPE' else 'INCOMPLETE') for row in items]:
            raise AssertionError('Block coverage differs from the HTTPS address-by-address verdicts')
        if expected:
            part = f' · 관측 {observed}개 포함' if observed else ''
            expect(jump).to_have_accessible_name(f'수집 불완전 {expected}개{part} · 다음 IP →')
        else:
            expect(jump).to_have_count(0)
            expect(handoff).to_have_count(0)
        return data['as_of']

    verify = ('verify-rollup', '--vrf', vrf, '--cidr', subnet)

    def check_generation(published, changed_ips=()):
        changed = len(changed_ips)
        result = invoke(*verify, '--expect-generation', str(published['generation']), '--details',
                        status=2 if changed else 0)
        assert result['generation'] == published['generation']
        assert datetime.fromisoformat(result['as_of']) == datetime.fromisoformat(published['as_of'])
        assert result['status'] == ('DIFFERENT' if changed else 'MATCH')
        counts = result['comparison']
        assert counts['ledger_count'] == counts['published_count'] == 256
        assert counts['matched_count'] == 256 - changed
        assert counts['difference_count'] == counts['changed_count'] == counts['field_differences']['activity'] == changed
        assert counts['details'] == [
            {'ip': host, 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
             'published_memberships': 1, 'changed_fields': ['activity']}
            for host in sorted(changed_ips, key=IPv4Address)]
        return counts

    def verify_panel(page, published, cidr, expected, *, again=False, matches=False):
        panel = page.locator('#dash-verify')
        expect(panel).to_contain_text(cidr)
        with page.expect_response('**/api/v2/dashboard/verification?*') as reply:
            panel.get_by_role('button', name='최신 집계로 같은 범위 재대조' if again else '발행 시점 대조').press('Enter')
        assert reply.value.ok and reply.value.request.method == 'GET'
        assert reply.value.headers['cache-control'] == 'no-store' and len(reply.value.body()) < 65536
        data = reply.value.json()
        query = {'vrf': [vrf], 'cidr': [cidr], 'generation': [str(published['generation'])]}
        if matches:
            query['include_matches'] = ['true']
            # This fixture has a complete ledger for every address in the block.
            issues = {row['ip'] for row in expected['details']}
            assert data['matched_ips'] == [str(i) for i in IPv4Network(cidr) if str(i) not in issues]
        else:
            assert 'matched_ips' not in data
        assert parse_qs(urlsplit(reply.value.url).query) == query
        assert datetime.fromisoformat(data['as_of']) == datetime.fromisoformat(published['as_of'])
        assert (data['generation'], data['vrf'], data['cidr']) == (published['generation'], vrf, cidr)
        for field in ('matched_count', 'difference_count', 'history_incomplete_count', 'details'):
            assert data[field] == expected[field], field
        expect(panel).to_contain_text(f"차이 {expected['difference_count']}개")
        return panel

    def check_changes(panel, label, expected_ips):
        group = panel.get_by_role('group', name='IP별 차이 변화')
        toggle = group.get_by_role('button', name=f'{label} {len(expected_ips)}개', exact=True)
        toggle.press('Enter')
        expect(toggle).to_have_attribute('aria-expanded', 'true')
        if label == '지속':
            triage = group.get_by_role('group', name='지속 차이 점검')
            expect(triage.get_by_role('button', name='항목 차이 255개')).to_be_visible()
            triage.get_by_role('button', name='활동 255개').press('Enter')
            expect(triage.locator('[aria-pressed=true]')).to_have_text('활동 255개')
            expect(group.locator('li button.mono')).to_have_count(8)
            expect(group.locator('li .ledger-toggle')).to_have_count(8)
        else:
            expect(group.locator('.verify-priority')).to_have_count(0)
            expect(group.locator('.ledger-toggle')).to_have_count(0)
        assert group.evaluate('e => e.scrollWidth <= e.clientWidth')
        assert panel.evaluate('e => e.scrollWidth <= e.clientWidth')
        if screenshots:
            panel.screenshot(path=str(Path(screenshots) / f'dashboard-delta-{label}.png'))
        next_page = group.get_by_role('button', name='변화 다음')
        previous = group.get_by_role('button', name='변화 이전')
        expected = sorted(expected_ips, key=IPv4Address)
        for offset in range(0, len(expected), 8):
            if offset:
                next_page.press('Enter')
            assert group.locator('li .mono').all_text_contents() == expected[offset:offset + 8]
        expect(next_page).to_be_disabled()
        expect(previous).to_be_focused()
        previous.press('Enter')
        assert group.locator('li .mono').all_text_contents() == expected[offset - 8:offset]
        toggle.press('Enter')
        expect(group.locator('li')).to_have_count(0)

    def compare_times(panel, published, host, expected_changes, assigned_at=None):
        button = panel.get_by_role('button', name=host + ' · 두 시점 원장 비교')
        with inspector.expect_response('**/api/v2/dashboard/ledger-pair?*') as read:
            button.press('Enter')
        response = read.value
        assert response.ok and response.request.method == 'GET'
        assert response.headers['cache-control'] == 'no-store' and len(response.body()) < 8192
        assert parse_qs(urlsplit(response.url).query) == {
            'vrf': [vrf], 'ip': [host], 'generation': [str(published['generation'])], 'include_timeline': ['true']}
        data = response.json()
        assert (data['vrf'], data['ip'], data['generation']) == (vrf, host, published['generation'])
        assert datetime.fromisoformat(data['published_at']) == datetime.fromisoformat(published['as_of'])
        fields = ('managing_department_code', 'using_department_code', 'department_code', 'allocation', 'activity')
        for side, when in [('at_publication', 'published_at'), ('current', 'as_of')]:
            reply = inspector.request.get(api + 'addresses', params={'vrf': vrf, 'ip': host, 'as_of': data[when]})
            assert reply.ok and reply.json()['as_of'] == data[when]
            item, = reply.json()['items']
            assert data[side] == {key: item[key] for key in fields}
        changed = [key for key in fields if data['at_publication'][key] != data['current'][key]]
        assert changed == expected_changes, changed
        pair = panel.get_by_role('region', name=host + ' 두 시점 원장')
        expect(pair).to_contain_text(f'원장 변화 {len(changed)}개')
        expect(pair.locator('tr[data-changed=true]')).to_have_count(len(changed))
        names = {'allocation': {'BLOCKED': '할당 제외', 'FREE': '미할당', 'ASSIGNED': '할당'},
                 'activity': {'QUIET': '미관측', 'UNKNOWN': '판정 불가'}}
        cells = []
        for key in fields:
            for side in ('at_publication', 'current'):
                value = data[side][key]
                cells.append(names[key][value] if key in names else value or '미지정')
        expect(pair.locator('td')).to_have_text(cells)
        # Project the ordinary history independently, including the pair's last tick.
        end = datetime.fromisoformat(data['as_of']) + timedelta(microseconds=1)
        history = inspector.request.get(api + 'history', params={
            'vrf': vrf, 'ip': host, 'from': data['published_at'], 'to': end.isoformat()})
        assert history.ok
        previous, events = data['at_publication'], []
        for entry in history.json()['items']:
            state = {key: entry['item'][key] for key in fields}
            if previous != state:
                events.append({'at': entry['from'], 'values': state})
                previous = state
        assert previous == data['current'] and data['timeline'] == {'status': 'COMPLETE', 'changes': events}
        expect(pair).to_contain_text(f'변경 타임라인 · {len(events)}건')
        if assigned_at:
            assert [event['at'] for event in events] == [assigned_at]
            pair.locator('summary').press('Enter')
            types = pair.get_by_role('group', name='변경 유형')
            expect(types.locator('button')).to_have_text([
                '전체 1건', '동시 변경 1건', '관리 부서 0건', '사용 부서 1건', '담당 부서 0건', '할당 1건', '활동 0건'])
            expect(types.locator('button:disabled')).to_have_text(['관리 부서 0건', '담당 부서 0건', '활동 0건'])
            stamp = datetime.fromisoformat(assigned_at).astimezone(timezone(timedelta(hours=9)))
            expect(pair.locator('time')).to_have_text(stamp.replace(tzinfo=None).isoformat(sep=' ') + ' KST')
            expect(pair.locator('time')).to_have_attribute('datetime', assigned_at)
            expect(pair.locator('.ledger-field strong')).to_have_text(['사용 부서', '할당'])
            expect(pair.locator('.ledger-field bdi')).to_have_text(['미지정', 'HQ-ENG', '미할당', '할당'])
        else:
            assert not events
            expect(pair.locator('summary')).to_have_count(0)
            expect(pair.locator('.timeline-filters,.timeline-tools,.timeline-trend,.timeline-zoom')).to_have_count(0)
        print('PASS HTTPS ledger timeline: history and assignment boundary match, changes:', len(events))
        assert pair.evaluate('e => e.scrollWidth <= e.clientWidth')
        if screenshots:
            pair.screenshot(path=str(Path(screenshots) / f'ledger-pair-{len(changed)}.png'))
        button.press('Enter')
        expect(pair).to_have_count(0)
        print('PASS HTTPS ledger pair: both five-field states match independent point reads, changed fields:', changed)

    def verification_args(panel, published, cidr, expected):
        disclosure = panel.locator('#verify-handoff')
        disclosure.locator('summary').press('Enter')
        field = disclosure.get_by_role('textbox', name='운영자에게 전달할 대조 조건')
        expect(field).to_be_visible()
        expect(field).not_to_be_editable()
        args = field.input_value().split(' ')
        assert args == ['--vrf', vrf, '--cidr', cidr, '--expect-generation', str(published['generation'])]
        result = invoke('verify-rollup', *args, status=2 if expected['difference_count'] else 0)
        assert result['comparison'] == {k: v for k, v in expected.items() if k != 'details'}
        assert result['generation'] == published['generation']
        assert datetime.fromisoformat(result['as_of']) == datetime.fromisoformat(published['as_of'])
        return args

    def check_dashboard(published, assigned, quiet):
        with manager.expect_response('**/api/v2/dashboard?*') as reply:
            manager.locator('#show-dashboard').click()
        data = reply.value.json()
        assert reply.value.ok and data['generation'] == published['generation'] and data['total'] == 256
        check_generation(data)
        expect(manager.locator('#dash-total')).to_have_text('256')
        expect(manager.locator('#dash-legend [data-tone=ASSIGNED] b')).to_have_text(str(assigned))
        expect(manager.locator('[data-signal=freeQuiet] strong')).to_have_text(str(quiet))
        expect(manager.locator('[data-signal=freeSeen] strong')).to_have_text('1')
        expect(manager.locator('[data-signal=UNKNOWN] strong')).to_have_text('0')
        expect(manager.locator('[data-host="4"]')).to_have_attribute('data-state', 'freeSeen')
        expect(manager.locator('[data-host="8"]')).to_have_attribute('data-state', 'assignedQuiet' if assigned else 'check')

    select(ip)
    initial = point(ip)
    assert initial['coverage_reason'] == 'NO_SCOPE' and not initial['covered']
    denied(initial, 'COVERAGE_GAP')
    expect(manager.locator('#request')).to_be_disabled()
    expect(manager.locator('#details')).to_contain_text('필수 관측 범위')
    expect(manager.locator('#details')).to_contain_text('할당 보류')
    picker = manager.get_by_role('group', name='IP 사용 등록', exact=True)
    for text in ('관리 IP 256개 중 미할당 254개', '검토 후보 0개', '보류 254개', '필수 범위 미등록 254개', '할당 제외 2개'):
        expect(picker).to_contain_text(text)
    expect(picker.locator('#usage-next')).to_have_count(0)
    for width in (320, 1366):
        manager.set_viewport_size({'width': width, 'height': 900})
        assert manager.evaluate('document.documentElement.scrollWidth <= innerWidth')
        if screenshots:
            manager.locator('#details').screenshot(path=str(Path(screenshots) / f'no-scope-{width}.png'))
    with manager.expect_response('**/api/v2/dashboard?*') as missing:
        manager.locator('#show-dashboard').click()
    assert missing.value.status == 503 and missing.value.json()['code'] == 'ROLLUP_NOT_READY'
    expect(manager.locator('#message')).to_contain_text('집계 발행')
    expect(manager.locator('#dash-total')).not_to_be_visible()
    manager.go_back()
    expect(manager.locator('#ip')).to_have_text(ip)

    with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
        path = Path(directory, 'batch.jsonl')

        def clock():
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            return now

        def check_scope(reason):
            # This fixture has exactly one mandatory scope. Compare the independent operator and HTTPS views.
            status = invoke('scope-status', '--scope', scope, status=2 if reason else 0)
            current = point(ip)
            assert status['vrf'] == vrf and status['cidr'] == subnet
            assert status['covered'] == current['covered'] == (reason is None)
            assert status['coverage_reason'] == current['coverage_reason'] == reason
            return status['fault']

        def block_evidence(instant):
            # The account reads the live /24, but has historical access only to .4.
            # Independently compare all live rows to the operator's exact-instant DB result.
            response = manager.request.get(api + 'addresses', params={'vrf': vrf, 'cidr': subnet})
            assert response.ok
            data = response.json()
            assert len(data['items']) == 256 and data['next_cursor'] is None
            live = {r['ip']: (r['activity'], r['covered']) for r in data['items']}
            exact = {host: (state, covered) for host, state, covered in db.execute('''
                SELECT host(a.ip),e.activity,e.covered FROM ipam.address a
                CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e
                WHERE a.vrf=%s AND a.ip <<= %s::cidr''', (datetime.fromisoformat(instant), vrf, subnet))}
            assert live == exact and len(live) == 256
            return exact

        def check_activity_block(forecast, side, origin):
            block = forecast['block']
            exact = block_evidence(forecast['as_of'])
            assert len(exact) == block['address_count']
            committed = invoke('block-coverage', '--vrf', vrf, '--cidr', block['cidr'], '--as-of', forecast['as_of'],
                               '--activity', status=2 if block['incomplete_count'] else 0)
            assert committed['activity'] == block[side]
            states = [state for state, _ in exact.values()]
            assert block[side] == {'seen_count': states.count('SEEN'), 'quiet_count': states.count('QUIET'),
                                   'unknown_count': states.count('UNKNOWN'),
                                   'seen_incomplete_count': list(exact.values()).count(('SEEN', False))}
            assert block['incomplete_count'] == sum(not covered for _, covered in exact.values())
            assert block['newly_seen_count'] == block['from_' + origin + '_count'] == 1
            assert block['from_unknown_count'] + block['from_quiet_count'] == 1

        def check_replay_stage(preview, stage):
            exact = block_evidence(preview['as_of'])
            values = list(exact.values())
            assert len(values) == preview['address_count'] == 256
            assert preview[stage] == {
                'seen_count': sum(state == 'SEEN' for state, _ in values), 'quiet_count': values.count(('QUIET', True)),
                'unknown_count': values.count(('UNKNOWN', False)), 'seen_incomplete_count': values.count(('SEEN', False)),
                'incomplete_count': sum(not covered for _, covered in values)}

        def recover_event_import(sample_digest):
            # The actual export differs from the preregistration sample. Only its own review applies.
            actual = event(clock() - timedelta(hours=2), 'fixture-32-4', seen)
            path.write_text(json.dumps(actual) + '\n', encoding='utf-8')
            instant = clock().astimezone(UTC).isoformat()

            def replay_activity():
                response = manager.request.get(api + 'addresses', params={'vrf': vrf, 'ip': seen, 'as_of': instant})
                if not response.ok or datetime.fromisoformat(response.json()['as_of']) != datetime.fromisoformat(instant):
                    raise AssertionError('Expected the authorized address at the preview instant')
                item, = response.json()['items']
                if item['ip'] != seen or item['covered']:
                    raise AssertionError('Event import must not close the coverage gap')
                return item['activity']

            reviewed = invoke('inspect-events', '--scope', scope, '--activity-at', instant,
                              '--activity-cidr', subnet, str(path))
            completion = path.with_suffix('.coverage')
            completion.write_text(json.dumps(baseline) + '\n', encoding='utf-8')
            pair = invoke('inspect-replay', '--scope', scope, '--cidr', subnet, '--preview-at', instant,
                          '--events', str(path), '--coverage', str(completion))
            assert pair['events']['sha256'] == reviewed['sha256'] and pair['coverage']['sha256'] == digests['coverage']
            replay = pair['replay_preview']
            assert replay['as_of'] == instant
            check_replay_stage(replay, 'before')
            forecast = reviewed['activity_preview']
            check_activity_block(forecast, 'before', 'unknown')
            if forecast['as_of'] != instant or forecast['newly_seen_count'] != 1 or replay_activity() != 'UNKNOWN':
                raise AssertionError('Expected one new positive observation without changing the HTTPS result')
            assert reviewed['would_accept'] == 1 and reviewed['sha256'] != sample_digest
            args = ('--scope', scope, '--ticket', 'NOC-33')
            check = ('batch-status', *args, '--kind', 'events', '--sha256')
            command = ('events', *args, str(path), '--expect-sha256')
            assert invoke(*command, sample_digest, status=1) == 'FILE_CHANGED'
            assert invoke(*check, sample_digest, status=2)['status'] == 'NO_MATCH'
            assert point(seen)['last_seen'] is None
            assert not db.execute("SELECT FROM ipam.observation_audit WHERE operation='events'").fetchall()

            # Discard stdout from the real import. Recover without the file or a second submission.
            digest = reviewed['sha256']
            subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *command, digest],
                           env=operator_env(), stdout=subprocess.DEVNULL, check=True, timeout=30)
            path.rename(path.with_suffix('.processed'))
            if replay_activity() != 'SEEN':
                raise AssertionError('Checked event import did not match the fixed-instant forecast')
            check_activity_block(forecast, 'after', 'unknown')
            check_replay_stage(replay, 'after_events')
            before = point(seen)
            assert before['activity'] == 'SEEN' and not before['covered']
            assert datetime.fromisoformat(before['last_seen']) == datetime.fromisoformat(actual['observed_at'])
            query = '''SELECT id,encode(sha256,'hex') FROM ipam.observation_audit
                WHERE operation='events' AND scope_id=%s'''
            (audit_id, stored), = db.execute(query, (scope,)).fetchall()
            status = invoke(*check, digest)
            assert status['status'] == 'ONE_MATCH' and status['sha256'] == stored == digest
            receipt, = status['receipts']
            assert receipt['audit_id'] == audit_id and receipt['accepted'] == 1
            assert not receipt['quarantined'] and not receipt['duplicate']
            assert db.execute(query, (scope,)).fetchall() == [(audit_id, digest)]
            after = point(seen)
            assert all(before[k] == after[k] for k in ('covered', 'coverage_reason', 'activity', 'last_seen'))
            print('PASS batch-status: stale sample refused, discarded output recovered from one committed event receipt')
            return replay

        def reject_linked_completion(digest):
            # Even an exact digest does not authorize a symlink as a completion report.
            link = path.with_suffix('.link')
            link.symlink_to(path)
            rejected = invoke('coverage', '--scope', scope, '--ticket', 'NOC-33',
                              '--expect-sha256', digest, str(link), status=1)
            assert rejected == 'FILE_FAILED'
            assert check_scope('COVERAGE_GAP') is None
            denied(point(ip), 'COVERAGE_GAP')
            assert not db.execute("SELECT FROM ipam.observation_audit WHERE operation='coverage'").fetchall()
            refresh_coverage(256, 1)
            expect(manager.locator('#ip')).to_have_text(ip)
            expect(manager.locator('#evidence')).to_contain_text('COVERAGE_GAP')
            expect(manager.locator('#request')).to_be_disabled()

        def apply(kind, row, *, duplicate=False, target=scope, host=ip, sample_digest=None, preview_at=None,
                  block_impact=False, faults=False, replay_digest=None):
            path.write_text(json.dumps(row) + '\n', encoding='utf-8')
            address = row.get('ip', host)
            before = point(address)
            flags = [] if preview_at is None else ['--preview-at', preview_at]
            if block_impact:
                flags.extend(['--impact-cidr', subnet, '--activity'])
                initial_block = block_evidence(preview_at)
            if faults:
                flags.append('--faults')
            if kind == 'events':
                flags.extend(['--activity-at', clock().isoformat()])
            preview = invoke('inspect-' + kind, '--scope', target, str(path), *flags)
            if replay_digest is not None:
                assert preview['sha256'] == replay_digest
            if kind == 'events':
                activity = preview['activity_preview']
                if (activity['already_seen_count'], activity['newly_seen_count']) != (int(not duplicate), 0):
                    raise AssertionError('Delayed observation or duplicate counted as a newly seen address')
            if preview_at is not None:
                check = ('scope-status', '--scope', target, '--as-of', preview_at, '--gaps')
                if faults:
                    check += ('--faults',)
                projection = preview['coverage_preview']
                current = projection['before']
                actual = invoke(*check, status=0 if current['covered'] else 2)
                if actual.pop('operation') != 'scope-status' or actual != current:
                    raise AssertionError('File preview must start from the committed scope at the selected instant')
            assert not preview['issues'] and preview['rows'] == 1
            if sample_digest is not None:
                assert preview['sha256'] == sample_digest
                reject_linked_completion(sample_digest)
            assert preview['would_duplicate'] == int(duplicate)
            if kind == 'coverage':
                assert preview['quality_counts'] == {row['quality']: 1}
            after = point(address)
            assert all(before[k] == after[k] for k in ('covered', 'coverage_reason', 'activity', 'last_seen'))
            receipt = invoke(kind, '--scope', target, '--ticket', 'NOC-33',
                             '--expect-sha256', preview['sha256'], str(path))
            assert receipt['accepted'] == int(not duplicate) and receipt['duplicate'] == int(duplicate)
            assert not receipt['quarantined'] and receipt['sha256'] == preview['sha256']
            if preview_at is not None:
                predicted = projection['after']
                actual = invoke(*check, status=0 if predicted['covered'] else 2)
                if actual.pop('operation') != 'scope-status' or actual != predicted or receipt['sha256'] != preview['sha256']:
                    raise AssertionError('Checked import differs from the predicted scope or gaps')
                if block_impact:
                    final_block = block_evidence(preview_at)
                    changes = [(old, final_block[key]) for key, old in initial_block.items() if old != final_block[key]]
                    activity = projection['block']['activity']
                    assert activity == {
                        'unknown_to_quiet_count': changes.count((('UNKNOWN', False), ('QUIET', True))),
                        'quiet_to_unknown_count': changes.count((('QUIET', True), ('UNKNOWN', False))),
                        'seen_newly_covered_count': changes.count((('SEEN', False), ('SEEN', True))),
                        'seen_newly_incomplete_count': changes.count((('SEEN', True), ('SEEN', False)))}
                    assert sum(activity.values()) == len(changes)
                    return projection['block']

        invoke('install')
        refresh_coverage(256, 0)
        sample = event(clock() - timedelta(hours=2), 'preregistration-sample', seen)
        baseline = interval(clock(), scope)
        digests = {}
        for kind, row in [('events', sample), ('coverage', baseline)]:
            path.write_text(json.dumps(row) + '\n', encoding='utf-8')
            report = invoke('inspect-source', *scope_options(scope, cidr=subnet), '--kind', kind, str(path))
            assert not report['overlaps_mandatory'] and report['would_accept'] == 1
            limits = report['diagnostic_limits']
            assert (limits['status'], limits['address_count'], limits['max_scopes_per_ip']) == ('WITHIN_LIMIT', 256, 1)
            block, = limits['blocks']
            assert (block['cidr'], block['scope_count'], block['over_limit_ip_count']) == (subnet, 1, 0)
            digests[kind] = report['sha256']
        assert point(ip)['coverage_reason'] == point(seen)['coverage_reason'] == 'NO_SCOPE'
        assert point(seen)['last_seen'] is None
        assert not db.execute('SELECT FROM ipam.observation_audit').fetchall()
        denied(point(ip), 'COVERAGE_GAP')
        invoke(*registration(scope, cidr=subnet))
        assert point(ip)['coverage_reason'] == 'COVERAGE_GAP'
        assert check_scope('COVERAGE_GAP') is None
        replay = recover_event_import(digests['events'])
        denied(point(seen), 'RECENT_EVIDENCE')
        assert not point(ip)['covered']
        apply('coverage', baseline, sample_digest=digests['coverage'])
        check_replay_stage(replay, 'after_coverage')
        assert replay['after_coverage']['quiet_count'] == 255 and replay['after_coverage']['seen_count'] == 1
        print('PASS HTTPS inspect-replay: 256 unknown → 1 SEEN with gap → 1 SEEN and 255 QUIET after completion')
        assert check_scope(None) is None
        print('PASS inspect-source: HTTPS NO_SCOPE → registration → gap → digest-matched intake')
        manager.reload()
        expect(manager.locator('#ip')).to_have_text(ip)
        expect(manager.locator('#request')).to_be_visible()
        expect(manager.locator('#request')).to_be_enabled()
        expect(picker.locator('option')).to_have_count(253)
        expect(picker.locator(f'option[value="{seen}"]')).to_have_count(0)
        expect(picker).to_contain_text('보류 1개')
        for width in (320, 768, 1366):
            manager.set_viewport_size({'width': width, 'height': 900})
            picker.get_by_role('button', name='최근 관측 1개').press('Enter')
            expect(manager.locator('#ip')).to_have_text(seen)
            picker.get_by_role('button', name='다음 후보 IP · 172.20.32.5').press('Enter')
            expect(manager.locator('#map [data-ip="172.20.32.5"]')).to_be_focused()
            expect(picker.locator('select')).to_have_value('172.20.32.5')
            expect(manager.locator('#change')).to_be_hidden()
            assert manager.evaluate('document.documentElement.scrollWidth <= innerWidth')
        manager.locator('#show-pools').click()
        manager.get_by_role('button', name='IP 사용 등록', exact=True).press('Enter')
        expect(picker.locator('select')).to_be_focused()
        expect(picker.locator('option')).to_have_count(253)
        picker.locator('select').select_option(ip)
        picker.get_by_role('button', name='IP 선택').press('Enter')
        expect(manager.locator('#ip')).to_have_text(ip)
        expect(manager.locator('#request')).to_be_focused()
        if screenshots:
            manager.screenshot(path=str(Path(screenshots) / 'usage-map.png'), full_page=True)
        eligible = point(ip)
        assert eligible['activity'] == 'QUIET' and eligible['covered']
        print('PASS HTTPS intake: linked completion refused, checked regular file clears the hold')
        assert not db.execute('SELECT FROM ipam.rollup_head').fetchall()
        assert invoke(*verify, status=2)['status'] == 'UNPUBLISHED'
        first = invoke('publish', '--ticket', 'NOC-34')
        check_dashboard(first, 0, 253)
        inspector.locator('#show-dashboard').click()
        full = verify_panel(inspector, first, verify[-1], check_generation(first))
        expect(full.locator('.verify-delta')).to_have_count(0)
        manager.locator('[data-host="4"]').click()
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#request')).to_be_disabled()
        select(ip)
        expect(manager.locator('#request')).to_be_enabled()

        def submit():
            manager.get_by_role('button', name='이 IP 사용 등록', exact=True).click()
            expect(manager.locator('#purpose')).to_be_focused()
            expect(manager.locator('#usage-guide')).to_contain_text('승인 후')
            expect(manager.locator('#target-department')).to_have_value('HQ-ENG')
            assert manager.locator('#target-department').evaluate('e=>e.readOnly')
            for field, value in [('purpose', '본사 업무'), ('ticket', 'NOC-37'), ('reason', '사내 서비스')]:
                manager.locator('#' + field).fill(value)
            if screenshots:
                manager.locator('#change').screenshot(path=str(Path(screenshots) / 'usage-form.png'))
            with manager.expect_response('**/changes/preview') as preview:
                manager.locator('#preview').click()
            payload = preview.value.request.post_data_json
            assert (payload['action'], payload['ip'], payload['purpose'], payload['reason']) == (
                'ASSIGN', ip, '본사 업무', '사내 서비스')
            expect(manager.locator('#diff')).to_contain_text(ip)
            expect(manager.locator('#diff')).to_contain_text('본사 업무')
            expect(manager.locator('#diff .change-next')).to_contain_text('신청 전')
            manager.locator('#submit-change').click()
            expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
            expect(manager.locator('#approval-time')).to_contain_text('남은 시간')
            expect(manager.locator('#approve')).to_be_hidden()
            ident = manager.locator('#receipt').inner_text()
            manager.locator('#close').click()
            return ident

        key = submit()
        # Expire only the first pending request in this disposable DB. The
        # receipt is still retrievable; neither role should be offered approval.
        db.execute('''UPDATE ipam.change_request SET requested_at=now()-interval '15 minutes', expires_at=now()
                      WHERE change_id=%s AND audit_id IS NULL''', (key,))
        for page in (manager, approver):
            page.locator('#review').click()
            page.locator('#change-id').fill(key)
            with page.expect_response(f'**/changes/{key}') as reply:
                page.locator('#lookup').click()
            assert reply.value.ok and reply.value.headers['x-approval-remaining-ms'] == '0'
            assert reply.value.json()['status'] == 'PENDING'
            expect(page.locator('#receipt')).to_have_text(key)
            expect(page.locator('#approval-time')).to_contain_text('승인 기한 만료')
            expect(page.locator('#diff .change-next')).to_have_count(0)
            expect(page.locator('#approve')).to_be_hidden()
            page.locator('#close').click()
        assert db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s', (key,)).fetchone() == (None,)
        print('PASS HTTPS approval deadline: requester and reviewer see expired receipt without approval')
        previous, key = key, submit()
        assert previous != key
        approver.locator('#show-requests').click()
        approver.locator('#vrf').select_option(vrf)
        approver.locator('#requests-review').click()
        expect(approver.locator('#requests-items')).to_contain_text(key)
        expect(approver.locator('#requests-items')).not_to_contain_text(previous)
        approver.locator('#show-map').click()
        approver.locator('#review').click()
        approver.locator('#inbox-vrf').select_option(vrf)
        approver.locator('#inbox-review').click()
        request = approver.locator('#inbox-items button').filter(has_text=ip)
        expect(request).to_have_count(1)
        expect(request).not_to_contain_text(previous)
        with approver.expect_response(f'**/changes/{key}'):
            request.click()
        expect(approver.locator('#diff')).to_contain_text(ip)
        expect(approver.locator('#approval-time')).to_contain_text('남은 시간')
        apply('coverage', interval(clock(), scope, 'OUTAGE'), preview_at=clock().isoformat())
        with approver.expect_response(f'**/changes/{key}/approve') as refused:
            approver.locator('#approve').click()
        assert refused.value.status == 409 and refused.value.json()['code'] == 'COVERAGE_GAP'
        expect(approver.locator('#change-error')).to_contain_text('수집 공백')
        blocked = point(ip)
        assert blocked['allocation'] == 'FREE' and blocked['address_version'] == initial['address_version']
        assert blocked['coverage_reason'] == 'OUTAGE'
        fault = check_scope('OUTAGE')
        assert fault is not None
        assert db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s', (key,)).fetchone() == (None,)
        # Delayed evidence retains its observation time. Neither replay clears the outage.
        late_at = clock() - timedelta(hours=1)
        late = event(late_at, 'fixture-32-4-late', seen)
        cutoff = datetime.fromisoformat(fault['end_at']) - timedelta(hours=2)
        prefix = {**interval(clock(), scope), 'start_at': fault['start_at'], 'end_at': cutoff.isoformat()}
        recovery = path.with_suffix('.prefix')
        recovery.write_text(json.dumps(prefix) + '\n', encoding='utf-8')
        path.write_text(json.dumps(late) + '\n', encoding='utf-8')
        pair = invoke('inspect-replay', '--scope', scope, '--cidr', subnet, '--preview-at', fault['end_at'],
                      '--events', str(path), '--coverage', str(recovery), '--faults')
        projected = pair['replay_preview']
        check = ('scope-status', '--scope', scope, '--gaps', '--faults', '--as-of', fault['end_at'])
        selected = projected['scope_coverage']
        assert invoke(*check, status=2) == {'operation': 'scope-status', **selected['before']}
        check_replay_stage(projected, 'before')
        apply('events', late, replay_digest=pair['events']['sha256'])
        check_replay_stage(projected, 'after_events')
        assert invoke(*check, status=2) == {'operation': 'scope-status', **selected['before']}
        apply('events', late, duplicate=True)
        apply('coverage', baseline, duplicate=True)
        replayed = point(seen)
        assert replayed['activity'] == 'SEEN' and not replayed['covered']
        assert datetime.fromisoformat(replayed['last_seen']) == late_at
        assert point(ip)['coverage_reason'] == 'OUTAGE'
        assert check_scope('OUTAGE') == fault
        denied(point(ip), 'COVERAGE_GAP')
        # Repair only the prefix of the selected outage, then check the precise remaining tail.
        apply('coverage', prefix, preview_at=fault['end_at'], replay_digest=pair['coverage']['sha256'])
        check_replay_stage(projected, 'after_coverage')
        assert invoke(*check, status=2) == {'operation': 'scope-status', **selected['after']}
        command = ('scope-status', '--scope', scope, '--gaps')
        partial = invoke(*command, status=2)
        assert partial['fault'] == fault and not partial['gaps_more']
        assert partial['gaps'] == [{'start_at': cutoff.isoformat(), 'end_at': fault['end_at'],
                                    'start_inclusive': False, 'end_inclusive': True}]
        assert partial['coverage_reason'] == point(ip)['coverage_reason'] == 'OUTAGE'
        remaining_fault, = selected['after']['faults']
        assert remaining_fault['gaps'] == partial['gaps'] != selected['before']['gaps']
        print('PASS HTTPS inspect-replay --faults: delayed event preserves outage, prefix repair leaves exact tail')
        refresh_coverage(256, 1)
        for text in ('검토 후보 0개', '보류 254개', '수집 장애 254개', '최근 관측 1개'):
            expect(picker).to_contain_text(text)
        picker.get_by_role('button', name='최근 관측 1개').press('Enter')
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#assignment-hold')).to_contain_text('수집 장애')
        print('PASS HTTPS managed map: no scope → candidates → overlapping outage and observation')
        select('172.20.32.3')
        expect(manager.locator('#history')).to_be_hidden()
        jump.press('Enter')
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#map button[data-flag][data-gap]')).to_be_focused()
        expect(manager.locator('#assignment-hold')).to_contain_text('최근 30일 내 관측')
        expect(manager.locator('#evidence')).to_contain_text('장애 구간')
        expect(manager.locator('#request')).to_be_disabled()
        period = {key: manager.locator('#' + key).input_value() for key in ('from', 'to')}
        before = check_history(manager, db, vrf, seen, late_at, covered=False)
        visit = next(e for e in before if e['item'] is not None)
        window = {'vrf': vrf, 'from': before[0]['from'], 'to': before[-1]['to']}
        outside = manager.request.get(api + 'history', params=dict(window, ip=ip))
        forbidden = approver.request.get(api + 'history', params=dict(window, ip=seen))
        if (outside.status, forbidden.status) != (404, 403):
            raise AssertionError(('history scope', outside.status, forbidden.status))
        start = datetime.fromisoformat(visit['from']).astimezone(timezone(timedelta(hours=9)))
        kst = start.replace(tzinfo=None).isoformat(sep=' ') + ' KST'
        expect(manager.locator('#timeline summary').first).to_contain_text(kst)
        with manager.expect_response('**/addresses?*as_of=*') as replay:
            manager.get_by_role('button', name='이 시점으로 조회 · ' + kst, exact=True).press('Enter')
        page = replay.value.json()
        assert replay.value.ok and page['as_of'] == visit['from'] and page['items'] == [visit['item']]
        expect(manager.locator('#as-of')).to_have_text('과거 조회 · ' + kst + ' 기준')
        historical_args = handoff_args(seen, page['as_of'])

        def compare_coverage(entry, gaps):
            # Use the exact instant returned by the HTTPS replay, not the whole-second form.
            basis = page['as_of']
            status = 2 if gaps else 0
            address_report = invoke('address-coverage', *historical_args, status=status)
            expanded = invoke('address-coverage', *historical_args, '--gaps', status=status)
            detail = invoke('scope-status', '--scope', scope, '--gaps', '--as-of', basis, status=status)
            expected = [{**address_report['scopes'][0], 'gaps': gaps, 'gaps_more': False}]
            if expanded != {**address_report, 'scopes': expected}:
                raise AssertionError('Historical address gaps disagree with the replay window')
            assert entry['from'] == basis
            assert address_report['as_of'] == detail['as_of'] == datetime.fromisoformat(basis).isoformat()
            assert address_report['scopes'][0]['scope_id'] == scope
            for result in (address_report, detail):
                assert result['covered'] == entry['item']['covered']
                assert result['coverage_reason'] == entry['item']['coverage_reason']
            assert detail['gaps'] == gaps and not detail['gaps_more']

        assert cutoff < start < datetime.fromisoformat(fault['end_at'])
        compare_coverage(visit, [{'start_at': cutoff.isoformat(), 'end_at': start.astimezone(UTC).isoformat(),
                                  'start_inclusive': False, 'end_inclusive': True}])
        expect(manager.locator('#evidence')).to_contain_text('OUTAGE')
        expect(manager.locator('#request')).to_be_hidden()
        with manager.expect_response('**/addresses?*review=true'):
            manager.locator('#now').click()
        expect(manager.locator('#map button:enabled')).to_have_count(256)
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#request')).to_be_disabled()
        # The published snapshot still shows zero UNKNOWN. The current /24 is incomplete,
        # including one free, observed host whose activity never changed.
        with manager.expect_response('**/addresses?*review=true') as current:
            manager.locator('#show-dashboard').click()
        ledger = current.value.json()
        live = ledger['items']
        assert current.value.ok and len(live) == 256 and all(not row['covered'] for row in live)
        assert [row['ip'] for row in live if row['activity'] == 'SEEN'] == [seen]
        # The late outage corrects the generation instant. Coverage itself is
        # not published, so the observed host still agrees with its group.
        changed_ips = [row['ip'] for row in live if row['activity'] == 'UNKNOWN']
        assert len(changed_ips) == 255
        compared = check_generation(first, changed_ips)
        # The requester can read the live block but has history only for .4.
        args = {'vrf': vrf, 'cidr': verify[-1], 'generation': first['generation']}
        assert manager.request.get(api + 'dashboard/verification', params=args).status == 404
        assert approver.request.get(api + 'dashboard/verification', params=args).status == 403
        rich = {**args, 'include_matches': 'true'}
        assert manager.request.get(api + 'dashboard/verification', params=rich).status == 404
        assert approver.request.get(api + 'dashboard/verification', params=rich).status == 403
        pair_query = {'vrf': vrf, 'ip': ip, 'generation': first['generation'], 'include_timeline': 'true'}
        assert manager.request.get(api + 'dashboard/ledger-pair', params=pair_query).status == 404
        assert manager.request.get(api + 'dashboard/ledger-pair', params={**pair_query, 'ip': seen}).ok
        assert approver.request.get(api + 'dashboard/ledger-pair', params=pair_query).status == 403
        one = invoke(*verify[:-1], seen + '/32', '--details', '--expect-generation', str(first['generation']))
        single_panel = verify_panel(manager, first, seen + '/32', one['comparison'])
        expect(single_panel).to_contain_text('일치 1개')
        expect(single_panel.locator('[data-issue]')).to_have_count(0)
        single_args = verification_args(single_panel, first, seen + '/32', one['comparison'])
        verify_panel(inspector, first, verify[-1], compared, again=True)
        expect(full.locator('[data-issue]')).to_have_count(8)
        expect(full).to_contain_text('항목 차이 255개')
        expect(full).to_contain_text('차이 0개 → 255개')
        check_changes(full, '신규', changed_ips)
        verify_panel(inspector, first, verify[-1], compared, again=True, matches=True)
        expect(full).to_contain_text('차이 255개 → 255개')
        original_args = verification_args(full, first, verify[-1], compared)
        if screenshots:
            full.screenshot(path=str(Path(screenshots) / 'dashboard-verification.png'))
        width = inspector.viewport_size
        inspector.set_viewport_size({'width': 320, 'height': 720})
        check_changes(full, '지속', changed_ips)
        priority_ip = compared['details'][0]['ip']
        full.get_by_role('button', name=f'우선 점검 · 항목 차이 · {priority_ip}').press('Enter')
        focus = full.get_by_role('button', name=priority_ip + ' · 지속 차이 원장 보기')
        expect(focus).to_be_focused()
        expect(full.locator('.verify-triage [aria-pressed=true]')).to_have_text('항목 차이 255개')
        compare_times(full, first, ip, [])
        expect(full.locator('#verify-handoff textarea')).to_have_value(' '.join(original_args))
        assert inspector.evaluate('document.documentElement.scrollWidth <= innerWidth')
        assert full.evaluate('e => e.scrollWidth <= e.clientWidth')
        if screenshots:
            full.screenshot(path=str(Path(screenshots) / 'dashboard-verification-mobile.png'))
        with inspector.expect_response('**/addresses?*as_of=*') as priority_read:
            focus.press('Enter')
        response = priority_read.value
        assert response.ok and response.request.method == 'GET'
        payload = response.json()
        assert payload['vrf'] == vrf and [row['ip'] for row in payload['items']] == [priority_ip]
        assert datetime.fromisoformat(payload['as_of']) == datetime.fromisoformat(first['as_of'])
        expect(inspector.locator('#ip')).to_have_text(priority_ip)
        expect(inspector.locator('#as-of')).to_contain_text('과거 조회')
        print('PASS HTTPS persistent triage: 255 activity differences in CLI order, priority /32 at publication time')
        inspector.set_viewport_size(width)
        inspector.go_back()
        expect(full.locator('.verify-head')).to_be_visible()
        expect(full.locator('.verify-delta')).to_have_count(0)
        verify_panel(inspector, first, verify[-1], compared)
        with inspector.expect_response('**/addresses?*as_of=*') as drill:
            full.get_by_role('button', name=ip + ' · 발행 시점 원장 보기').press('Enter')
        historical = drill.value.json()
        assert drill.value.ok and len(historical['items']) == 1 and historical['items'][0]['ip'] == ip
        assert datetime.fromisoformat(historical['as_of']) == datetime.fromisoformat(first['as_of'])
        expect(inspector.locator('#as-of')).to_contain_text('과거 조회')
        inspector.go_back()
        expect(full.locator('.verify-head')).to_be_visible()
        expect(full.locator('.verify-delta')).to_have_count(0)
        expect(full.locator('[data-issue]')).to_have_count(0)
        expect(full.locator('#verify-handoff')).to_have_count(0)
        verify_panel(inspector, first, verify[-1], compared)
        verify_panel(inspector, first, verify[-1], compared, again=True, matches=True)
        full.get_by_role('button', name='지속 255개').press('Enter')
        print('PASS HTTPS dashboard verification: /32 only vs 255 real /24 changes and exact historical drill-down')
        # Keep the inspector's baseline for the later recheck. Drill down in a second tab.
        stale_tab = inspector.context.new_page()
        stale_tab.set_default_timeout(8000)
        stale_errors = []
        stale_tab.on('pageerror', lambda error: stale_errors.append(error.name))
        stale_tab.goto(inspector.url)
        old_panel = verify_panel(stale_tab, first, verify[-1], compared)
        verify_panel(stale_tab, first, verify[-1], compared, again=True, matches=True)
        old_panel.get_by_role('button', name='지속 255개').press('Enter')
        generation = f"세대 {first['generation']}"
        expect(manager.locator('#as-of')).to_contain_text(generation)
        expect(manager.locator('[data-open=UNKNOWN]')).to_be_disabled()
        expect(manager.locator('[data-signal=UNKNOWN] strong')).to_have_text('0')
        jumps = manager.locator('#dash-coverage button')
        expect(jumps).to_have_text(['수집 불완전 256개', '그중 관측 1개'])
        expect(manager.locator('#dash-grid [data-gap]')).to_have_count(256)
        expect(manager.locator('#dash-grid [data-match]')).to_have_count(0)
        handoff.locator('summary').press('Enter')
        field = handoff.get_by_role('textbox', name='운영자에게 전달할 대역 조회 조건')
        expect(field).to_be_visible()
        expect(field).not_to_be_editable()
        block_args = field.input_value().split(' ')
        if block_args != ['--vrf', vrf, '--cidr', subnet, '--as-of', ledger['as_of']]:
            raise AssertionError('Expected only the selected live block and its exact response instant')

        def check_block_handoff(gaps):
            report = invoke('block-coverage', *block_args, '--gaps', '--impact', status=2 if gaps else 0)
            goal = invoke('block-coverage', *block_args, '--gaps', '--impact', '--repair-target', '256',
                          status=2 if gaps else 0)
            assert goal.pop('recovery_target') == {
                'target': 256, 'status': 'REACHABLE' if gaps else 'ALREADY_MET',
                'current_covered_count': 0 if gaps else 256, 'maximum_covered_count': 256,
                'minimum_scope_count': 1 if gaps else 0, 'scope_ids': [scope] if gaps else [],
                'projected_covered_count': 256}
            assert goal == report
            if gaps:
                planned = invoke('block-coverage', *block_args, '--gaps', '--impact', '--assume-recovered', scope, status=2)
                assert planned.pop('recovery_preview')['remaining_incomplete_count'] == 0
                assert planned == report
                suggested = invoke('block-coverage', *block_args, '--gaps', '--impact', '--repair-budget', '2', status=2)
                assert suggested.pop('recovery_plan') == {
                    'budget': 2, 'scope_ids': [scope], 'newly_covered_count': 256, 'remaining_incomplete_count': 0}
                assert suggested == report
            assert report['impact'] == {
                'single_scope_count': 256 if gaps else 0, 'multi_scope_count': 0, 'shared_groups': [],
                'by_scope': [{'scope_id': scope, 'sole_count': 256, 'affected_count': 256}] if gaps else []}
            expected = {'first_ip': '172.20.32.0', 'last_ip': '172.20.32.255', 'scope_ids': [scope],
                        'status': 'INCOMPLETE' if gaps else 'COVERED'}
            if (datetime.fromisoformat(report['as_of']) != datetime.fromisoformat(ledger['as_of']) or
                    report['ranges'] != [expected] or report['incomplete_count'] != (256 if gaps else 0) or
                    [(s['scope_id'], s['coverage_reason'], s['gaps'], s['gaps_more']) for s in report['scopes']]
                    != [(scope, 'OUTAGE' if gaps else None, gaps, False)]):
                raise AssertionError('Dashboard handoff differs from the expected repair interval')

        check_block_handoff(partial['gaps'])
        jumps.last.press('Enter')
        observed = manager.locator('[data-host="4"]')
        expect(observed).to_be_focused()
        expect(observed).to_have_attribute('data-state', 'freeSeen')
        expect(manager.locator('#dash-hover')).to_contain_text(seen)
        # Review the same outage by department, even though no UNKNOWN was published.
        team = manager.locator('[data-team="HQ-ENG"]')
        team.click()
        inspection = manager.locator('#plan-inspection')
        reason = inspection.locator('#plan-reason')
        expect(reason).to_have_value('freeQuiet')
        department_handoff = inspection.locator('#plan-coverage-handoff')
        expect(department_handoff).to_have_count(0)
        expect(inspection.locator('#plan-live-time')).to_contain_text('KST')
        expect(reason.locator('option[value=freeUnknown]')).to_have_count(0)
        expect(inspection.locator('#plan-snapshot')).to_contain_text(generation)
        with manager.expect_response('**/addresses?*department_code=HQ-ENG&review=true') as scoped:
            reason.select_option('coverage')
        members = [row for row in live if row['department_code'] == 'HQ-ENG']
        department_page = scoped.value.json()
        assert scoped.value.ok and department_page['items'] == members
        expected = [seen] + [row['ip'] for row in members if row['ip'] != seen]
        expect(inspection.locator('#plan-addresses button')).to_have_text(expected)
        expect(inspection.locator('#plan-live-time')).to_contain_text(f'수집 불완전 {len(members)}개 · 그중 관측 1개')
        expect(inspection.locator('tbody tr').first).to_contain_text('OUTAGE')
        department_handoff.locator('summary').press('Enter')
        handoff_picker = department_handoff.get_by_role('combobox', name='점검할 IP')
        if handoff_picker.locator('option').evaluate_all('opts => opts.map(o => o.value)') != ['', *expected]:
            raise AssertionError('Department handoff must match the displayed list')
        handoff_picker.select_option(seen)
        selected = department_handoff.get_by_role('textbox', name='운영자에게 전달할 IP 조회 조건')
        review_args = selected.input_value().split(' ')
        if review_args != ['--vrf', vrf, '--ip', seen, '--as-of', department_page['as_of']]:
            raise AssertionError('Expected the individual IP and department read instant, not the outer block')

        def check_review_handoff(gaps):
            report = invoke('address-coverage', *review_args, '--gaps', status=2 if gaps else 0)
            if (report['ip'] != seen or report['vrf'] != vrf or
                    datetime.fromisoformat(report['as_of']) != datetime.fromisoformat(department_page['as_of']) or
                    report['covered'] != (not gaps) or report['coverage_reason'] != ('OUTAGE' if gaps else None) or
                    [(s['scope_id'], s['gaps'], s['gaps_more']) for s in report['scopes']] != [(scope, gaps, False)]):
                raise AssertionError('Department IP lookup disagrees with the remaining outage')

        check_review_handoff([{'start_at': cutoff.isoformat(), 'end_at': fault['end_at'],
                               'start_inclusive': False, 'end_inclusive': True}])
        approver.locator('#lookup').click()
        with approver.expect_response(f'**/changes/{key}/approve') as blocked_again:
            approver.locator('#approve').click()
        assert blocked_again.value.status == 409 and blocked_again.value.json()['code'] == 'COVERAGE_GAP'
        expect(approver.locator('#change-error')).to_contain_text('수집 공백')
        assert db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s', (key,)).fetchone() == (None,)
        apply('coverage', {**interval(clock(), scope), 'start_at': cutoff.isoformat()}, preview_at=ledger['as_of'])
        repaired = invoke(*command)
        assert repaired['covered'] and repaired['gaps'] == [] and not repaired['gaps_more']
        assert check_scope(None) is None
        assert point(seen)['covered'] and point(ip)['activity'] == 'QUIET'
        expect(selected).to_have_value(' '.join(review_args))
        check_review_handoff([])
        with manager.expect_response('**/addresses?*department_code=HQ-ENG&review=true') as reviewed:
            inspection.locator('#plan-reload').click()
        restored_rows = reviewed.value.json()['items']
        assert reviewed.value.ok and all(row['covered'] for row in restored_rows)
        assert [row['ip'] for row in restored_rows] == [row['ip'] for row in members]
        expect(inspection.locator('#plan-live-time')).to_contain_text(f'부서 주소 {len(members)}개 · 수집 불완전 0개')
        expect(department_handoff).to_have_count(0)
        print('PASS HTTPS department coverage: selected IP at dialog instant → CLI outage → same-time recovery')
        expect(inspection.locator('#plan-addresses button')).to_have_count(0)
        expect(inspection.locator('#plan-snapshot')).to_contain_text(generation)
        reason.select_option('freeSeen')
        expect(inspection.locator('#plan-addresses button')).to_have_text([seen])
        manager.keyboard.press('Escape')
        expect(team).to_be_focused()
        expect(jumps).to_have_text(['수집 불완전 256개', '그중 관측 1개'])
        expect(field).to_have_value(' '.join(block_args))
        check_block_handoff([])  # Late repair, same effective instant. Dashboard has not reloaded yet.
        print('PASS HTTPS department review: no published UNKNOWN → observed outage → independent recovery')
        with manager.expect_response('**/addresses?*review=true') as recovered:
            manager.get_by_role('button', name='원장만 새로고침').click()
        live = recovered.value.json()['items']
        assert recovered.value.ok and len(live) == 256 and all(row['covered'] for row in live)
        expect(manager.locator('[data-host="8"]')).to_have_attribute('data-state', 'check')
        expect(manager.locator('#dash-grid [data-gap]')).to_have_count(0)
        expect(manager.locator('#dash-grid [data-match]')).to_have_count(4)
        expect(jumps).to_have_count(0)
        expect(handoff).to_have_count(0)
        print('PASS HTTPS dashboard coverage: live /24 arguments → CLI outage → same-time repair → handoff retired')
        expect(manager.locator('#as-of')).to_contain_text(generation)
        expect(manager.locator('[data-open=UNKNOWN]')).to_be_disabled()
        expect(manager.locator('[data-signal=UNKNOWN] strong')).to_have_text('0')
        expect(observed).to_have_attribute('data-state', 'freeSeen')
        expect(observed).not_to_have_attribute('data-match', 'true')
        with manager.expect_response('**/addresses?*review=true') as detail:
            observed.press('Enter')
        assert detail.value.ok
        seen_row, = [row for row in detail.value.json()['items'] if row['ip'] == seen]
        assert seen_row['covered'] and seen_row['activity'] == 'SEEN'
        expect(manager.locator('#details')).to_be_visible()
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#evidence')).not_to_contain_text('OUTAGE')
        expect(manager.locator('#request')).to_be_disabled()
        expect(manager.locator('#assignment-hold')).to_contain_text('최근 30일 내 관측')
        print('PASS HTTPS dashboard: stale published UNKNOWN=0 → live gaps including SEEN → scoped recovery')
        refresh_coverage(0, 0)
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#next')).to_contain_text('미할당 관측 1개')
        expect(manager.locator('#evidence')).not_to_contain_text('수집 점검')
        expect(manager.locator('#request')).to_be_disabled()
        for field, value in period.items():
            manager.locator('#' + field).fill(value)
        after = check_history(manager, db, vrf, seen, late_at, covered=True)
        assert (after[0]['from'], after[-1]['to']) == (window['from'], window['to'])
        restored = next(e for e in after if e['item'] is not None)
        compare_coverage(restored, [])
        with manager.expect_response('**/addresses?*as_of=*') as refreshed:
            manager.get_by_role('button', name='이 시점으로 조회 · ' + kst, exact=True).press('Enter')
        corrected = refreshed.value.json()
        assert refreshed.value.ok and corrected['as_of'] == page['as_of'] and corrected['items'] == [restored['item']]
        expect(manager.locator('#as-of')).to_have_text('과거 조회 · ' + kst + ' 기준')
        expect(handoff).to_have_count(0)
        with manager.expect_response('**/addresses?*review=true'):
            manager.locator('#now').click()
        expect(manager.locator('#map button:enabled')).to_have_count(256)
        expect(manager.locator('#assignment-hold')).to_contain_text('최근 30일 내 관측')
        expect(manager.locator('#request')).to_be_disabled()
        expect(handoff).to_have_count(0)
        print('PASS HTTPS coverage --as-of: same history instant, clipped outage → corrected coverage')
        print('PASS HTTPS history: /32 grant, denied neighbors, exact outage replay and corrected ledger edges')
        select(ip)
        expect(manager.locator('#timeline')).to_be_empty()
        expect(manager.locator('#history')).to_be_hidden()
        expect(manager.locator('#request')).to_be_enabled()
        denied(point(seen), 'RECENT_EVIDENCE')
        print('PASS HTTPS map: partial recovery still flags observed IP; full recovery retains evidence hold')
        print('PASS scope-status: committed single-scope coverage matches HTTPS through outage, replay and recovery')
        print('PASS coverage: reviewed outage → late event → stale report still blocked → checked recovery')
        approver.locator('#lookup').click()
        with approver.expect_response(f'**/changes/{key}/approve') as applied:
            approver.locator('#approve').click()
        assert applied.value.ok and applied.value.json()['status'] == 'APPLIED'
        print('PASS scope-status --gaps: remaining outage matched HTTPS refusal until the second replay')
        expect(approver.locator('#diff')).to_contain_text('적용 완료')
        expect(approver.locator('#approval-time')).to_have_count(0)
        expect(approver.locator('#diff')).to_contain_text('본사 업무')
        expect(approver.locator('#diff .change-next')).to_contain_text('사용 등록이 적용')
        approver.locator('#close').click()
        row = point(ip)
        assert row['allocation'] == 'ASSIGNED' and row['using_department_code'] == 'HQ-ENG'
        assert row['purpose'] == '본사 업무'
        assert row['address_version'] == initial['address_version'] + 1
        compare_times(full, first, ip, ['using_department_code', 'allocation'], row['valid_from'])
        pending = '''SELECT requester,approver,published_at IS NOT NULL FROM ipam.change_request
                     JOIN ipam.outbox USING(audit_id) WHERE change_id=%s'''
        assert db.execute(pending, (key,)).fetchall() == [('dana', 'mina', False)]
        stale_tab.set_viewport_size({'width': 320, 'height': 720})
        old_panel.get_by_role('button', name=ip + ' · 두 시점 원장 비교').press('Enter')
        pair = old_panel.get_by_role('region', name=ip + ' 두 시점 원장')
        pair.locator('summary').press('Enter')
        filters = pair.get_by_role('group', name='변경 유형', exact=True)
        filter_reads = []

        def record_read(request):
            if '/api/v2/' in request.url:
                filter_reads.append(urlsplit(request.url).path)

        stale_tab.on('request', record_read)
        filters.get_by_role('button', name='사용 부서 1건').click()
        expect(filters.locator('[aria-pressed=true]')).to_have_text('사용 부서 1건')
        filters.get_by_role('button', name='할당 1건').press('Enter')
        expect(filters.locator('[aria-pressed=true]')).to_have_text('할당 1건')
        expect(pair.locator('.ledger-field strong')).to_have_text(['사용 부서', '할당'])
        at = row['valid_from']
        start = datetime.fromisoformat(at)
        when = start.astimezone(timezone(timedelta(hours=9))).replace(tzinfo=None).isoformat(sep=' ') + ' KST'
        link = pair.get_by_role('button', name=ip + ' · 변경 시점 상세 · ' + when)
        expect(link.locator('time')).to_have_attribute('datetime', at)
        before = start - timedelta(microseconds=1)
        pair.get_by_role('button', name='기간 · 시각 이동').press('Enter')
        earlier = before.astimezone(timezone(timedelta(hours=9))).replace(tzinfo=None).isoformat(sep=' ')
        end_field = pair.get_by_label('종료 (KST)')
        end_field.fill(earlier)
        end_field.press('Enter')
        expect(pair).to_contain_text('조건에 맞는 변경이 없습니다')
        expect(link).to_have_count(0)
        trend = pair.get_by_role('group', name='변경 추이')
        expect(trend).to_be_hidden()
        expect(pair.locator('.timeline-trend button')).to_have_count(0)
        expect(pair.locator('.timeline-zoom button')).to_have_count(0)
        pair.get_by_label('시작 (KST)').fill(when)
        end_field.fill(when)
        pair.get_by_role('button', name='기간 적용').click()
        expect(pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')).to_have_value(at)
        expect(pair.locator('.timeline-count')).to_contain_text('할당 · 기간 내 1건 / 전체 1건')
        pair.get_by_role('button', name='변경으로 이동').press('Enter')
        expect(link).to_be_focused()
        expect(trend.get_by_role('button')).to_have_count(1)
        expect(trend.locator('[data-peak=true] b')).to_have_text('1')
        zoom = pair.get_by_role('group', name='구간 탐색')
        zoom.get_by_role('button', name='구간 확대', exact=True).press('Enter')
        expect(zoom.locator('.zoom-counts b')).to_have_text(['1건', '0건', '1건', '0건', '1건', '0건'])
        expect(zoom).to_contain_text('1구간 확대 · 1건')
        expect(zoom.get_by_role('button', name='확대 해제')).to_be_focused()
        local_type = zoom.get_by_role('button', name='사용 부서 · 1건')
        local_type.press('Enter')
        expect(local_type).to_have_attribute('aria-pressed', 'true')
        expect(pair.locator('.zoom-note')).to_have_text('확대 구간 · 사용 부서 1건 / 1건')
        expect(filters.locator('[aria-pressed=true]')).to_have_text('할당 1건')
        expect(zoom.get_by_role('button', name='활동 · 0건')).to_be_disabled()
        zoom.get_by_role('button', name='구간 전체 보기').press('Enter')
        expect(local_type).to_be_focused()
        expect(local_type).to_have_attribute('aria-pressed', 'false')
        zoom.get_by_role('button', name='동시 변경 · 1건').click()
        expect(pair.get_by_role('combobox', name='이동할 변경 시각 (KST)')).to_have_value(at)
        assert zoom.evaluate('e=>e.scrollWidth<=e.clientWidth && document.documentElement.scrollWidth<=innerWidth')
        combos = pair.get_by_role('group', name='동시 변경 조합', exact=True)
        expect(combos).to_contain_text('1건 중 동시 변경 1건')
        combos.get_by_role('button', name='사용 부서 + 할당 · 1건 · 최다').press('Enter')
        combos.get_by_role('button', name='조합 시각으로 이동 · ' + when, exact=True).press('Enter')
        expect(link).to_be_focused()
        expect(link.locator('time')).to_have_attribute('datetime', at)
        expect(zoom.locator('[aria-pressed=true]')).to_have_accessible_name('동시 변경 · 1건')
        trend.get_by_role('button').click()
        expect(link).to_be_focused()
        expect(link.locator('time')).to_have_attribute('datetime', at)
        expect(pair.locator('.ledger-field strong')).to_have_text(['사용 부서', '할당'])
        stale_tab.remove_listener('request', record_read)
        assert not filter_reads, filter_reads
        print('PASS HTTPS timeline filters: one approval, two changed fields, no extra read')
        print('PASS HTTPS timeline window: excluded one tick before approval, included and focused at exact start')
        print('PASS HTTPS timeline trend: one instant, one peak, original approval focused without a read')
        print('PASS HTTPS timeline zoom: allocation and using department changed at the same approval instant')
        print('PASS HTTPS zoom type: local field and reset within allocation filter preserve approval without extra reads')
        print('PASS HTTPS zoom combinations: one exact using department + allocation jump, no extra reads')
        prior = stale_tab.request.get(api + 'addresses', params={'vrf': vrf, 'ip': ip, 'as_of': before.isoformat()})
        assert prior.ok and datetime.fromisoformat(prior.json()['as_of']) == before
        previous, = prior.json()['items']
        assert (previous['ip'], previous['allocation'], previous['using_department_code']) == (ip, 'FREE', None)
        if screenshots:
            pair.screenshot(path=str(Path(screenshots) / 'ledger-timeline-mobile.png'))
        compare = pair.get_by_role('button', name=ip + ' · 전후 관측 근거 비교 · ' + when)
        link.press('Tab')
        expect(compare).to_be_focused()
        with stale_tab.expect_response('**/api/v2/history?*') as edge:
            stale_tab.keyboard.press('Enter')
        history_response = edge.value
        assert history_response.ok and history_response.request.method == 'GET'
        assert history_response.headers['cache-control'] == 'no-store' and len(history_response.body()) < 8192
        after = start + timedelta(microseconds=1)
        edge_args = {'vrf': vrf, 'ip': ip, 'from': before.isoformat(timespec='microseconds').replace('+00:00', 'Z'),
                     'to': after.isoformat(timespec='microseconds').replace('+00:00', 'Z')}
        assert parse_qs(urlsplit(history_response.url).query) == {k: [v] for k, v in edge_args.items()}
        assert manager.request.get(api + 'history', params=edge_args).status == 404
        assert approver.request.get(api + 'history', params=edge_args).status == 403
        left, right = history_response.json()['items']
        assert left['item'] == previous and left['to'] == right['from'] == at
        result = pair.get_by_role('region', name=ip + ' 변경 전후 관측 근거')
        expect(result.locator('td')).to_have_text(['미할당', '할당', '미관측', '미관측', '기록 없음', '기록 없음',
                                                   '기록 없음', '기록 없음', '충족', '충족', '해당 없음', '없음'])
        expect(result.locator('[data-changed=true]')).to_have_count(2)
        expect(result.get_by_role('status')).to_contain_text('활동 유지 · 미관측')
        expect(result.locator('.edge-reasons strong')).to_have_text(['할당 변경'])
        expect(result.locator('.edge-reasons')).to_contain_text('미할당 → 할당')
        expect(result.locator('.edge-reasons')).not_to_contain_text('신규 관측')
        expect(compare).to_be_focused()
        assert result.evaluate('e => e.scrollWidth <= e.clientWidth && document.documentElement.scrollWidth <= innerWidth')
        if screenshots:
            result.screenshot(path=str(Path(screenshots) / 'ledger-edges-mobile.png'))
            stale_tab.set_viewport_size(width)
            pair.screenshot(path=str(Path(screenshots) / 'ledger-edges.png'))
            stale_tab.set_viewport_size({'width': 320, 'height': 720})
        with stale_tab.expect_response('**/api/v2/addresses?*as_of=*') as drill:
            link.press('Enter')
        response = drill.value
        assert response.ok and response.request.method == 'GET' and response.headers['cache-control'] == 'no-store'
        assert parse_qs(urlsplit(response.url).query) == {'vrf': [vrf], 'ip': [ip], 'as_of': [at]}
        point_data = response.json()
        assert (point_data['vrf'], point_data['as_of'], point_data['next_cursor']) == (vrf, at, None)
        item, = point_data['items']
        assert item == right['item']
        expect(stale_tab.locator('.edge-comparison')).to_have_count(0)
        print('PASS HTTPS ledger edges: both ticks match point reads; narrower history refused')
        print('PASS HTTPS evidence explanation: assignment changes while activity stays QUIET')
        for name in ('ip', 'allocation', 'managing_department_code', 'using_department_code', 'valid_from',
                     'activity', 'covered', 'last_seen', 'source'):
            assert item[name] == row[name], name
        assert (item['activity'], item['covered'], item['last_seen'], item['source']) == ('QUIET', True, None, None)
        details = stale_tab.locator('#details')
        expect(details).to_be_focused()
        expect(details.locator('#ip')).to_have_text(ip)
        expect(details.locator('.point-caption')).to_contain_text(when)
        expect(details.locator('.tags span')).to_have_text(['할당', '미관측'])
        expect(details.locator('#evidence')).to_contain_text('HQ-ENG')
        expect(details.get_by_text('충족', exact=True)).to_be_visible()
        expect(details.locator('#request')).to_be_hidden()
        expect(stale_tab.locator('#map button:enabled')).to_have_count(1)
        expect(stale_tab.locator('#as-of')).to_have_text('과거 조회 · ' + when + ' 기준')
        assert details.evaluate('e => e.scrollWidth <= e.clientWidth && document.documentElement.scrollWidth <= innerWidth')
        if screenshots:
            details.screenshot(path=str(Path(screenshots) / 'ledger-point-mobile.png'))
        stale_tab.set_viewport_size(width)
        stale_tab.go_back()
        expect(old_panel.locator('.verify-head')).to_be_visible()
        expect(old_panel.locator('.verify-report,.ledger-pair')).to_have_count(0)
        expect(stale_tab.locator('#as-of')).to_contain_text(f"세대 {first['generation']}")
        print('PASS HTTPS ledger point: FREE one microsecond before approval, ASSIGNED and QUIET at start, Back')
        final = invoke('publish', '--ticket', 'NOC-38')
        assert final['generation'] == first['generation'] + 1
        stale_pair = inspector.request.get(api + 'dashboard/ledger-pair', params=pair_query)
        assert stale_pair.status == 409 and stale_pair.json()['code'] == 'GENERATION_MISMATCH'
        assert db.execute(pending, (key,)).fetchall() == [('dana', 'mina', True)]
        check_dashboard(final, 1, 252)
        for previous_args in (original_args, single_args):
            assert invoke('verify-rollup', *previous_args, status=1) == 'GENERATION_MISMATCH'
        matched = check_generation(final)
        verify_panel(inspector, final, verify[-1], matched, again=True, matches=True)
        expect(full).to_contain_text('차이 255개 → 0개')
        check_changes(full, '해소', changed_ips)
        print('PASS HTTPS dashboard delta: all 255 new, persistent and resolved IPs in CLI order, including mobile')
        expect(full).to_contain_text('일치 256개')
        expect(full.locator('[data-issue]')).to_have_count(0)
        new_args = verification_args(full, final, verify[-1], matched)
        assert original_args[:-1] == new_args[:-1] and original_args[-1] != new_args[-1]
        if screenshots:
            full.screenshot(path=str(Path(screenshots) / 'dashboard-recheck.png'))
        with stale_tab.expect_response('**/api/v2/dashboard/verification?*') as stale:
            old_panel.get_by_role('button', name='발행 시점 대조').click()
        assert stale.value.status == 409 and stale.value.json()['code'] == 'GENERATION_MISMATCH'
        expect(old_panel).to_contain_text('상단 새로고침')
        expect(old_panel.locator('#verify-handoff')).to_have_count(0)
        verify_panel(stale_tab, final, verify[-1], matched, again=True)
        expect(old_panel).to_contain_text('일치 256개')
        expect(old_panel.locator('.verify-delta')).to_have_count(0)
        assert not stale_errors, stale_errors
        stale_tab.close()
        print('PASS HTTPS verify-rollup handoff: /32 and /24 pinned CLI, old pins refused, 255 → 0, 409 recovery')
        inspector.locator('#refresh').click()
        expect(inspector.locator('#as-of')).to_contain_text(f"세대 {final['generation']}")
        expect(full.locator('#verify-handoff')).to_have_count(0)
        verify_panel(inspector, final, verify[-1], check_generation(final))
        expect(full).to_contain_text('일치 256개')
        print('PASS HTTPS dashboard verification: stale generation refused, refreshed publication matches')
        if screenshots:
            manager.screenshot(path=str(Path(screenshots) / 'first-allocation.png'), full_page=True)
        print('PASS first IP: no scope → observed/quiet → outage refused → recovery → approved → published dashboard')

        manager.locator('[data-host="8"]').click()
        expect(manager.locator('#release-review')).to_contain_text('반납 검토')
        expect(manager.locator('#usage-card')).to_contain_text('사용 등록됨')
        expect(manager.locator('#usage-card')).to_contain_text('본사 업무')
        print('PASS HTTPS guided management: range → department → IP purpose → separate approval → stored use')
        release = review_return(manager, approver, ip)
        released_at = approve_return(approver, release, '반납 유예를 시작했습니다')
        with manager.expect_response('**/addresses?*review=true') as refreshed:
            manager.locator('#refresh').click()
        assert refreshed.value.ok
        expect(manager.locator('#release-review')).to_contain_text('반납 유예 중')
        expect(picker).to_contain_text('반납 유예 1개')
        expect(picker.locator(f'option[value="{ip}"]')).to_have_count(0)
        held = point(ip)
        assert held['allocation'] == 'BLOCKED' and held['release_hold']['release_id'] == release
        assert datetime.fromisoformat(held['release_hold']['eligible_at']) == released_at + timedelta(hours=24)
        if screenshots:
            manager.locator('#details').screenshot(path=str(Path(screenshots) / 'return-hold.png'))
        body = {k: held[k] for k in ('vrf', 'ip', 'address_version', 'policy_version')}
        early = manager.request.post(api + 'changes/preview', headers=headers, data={
            **body, 'action': 'FINALIZE', 'release_id': release, 'checks': 'ASSET_DNS_SECURITY',
            'ticket': 'NOC-39', 'reason': '유예 검증'})
        assert early.status == 409 and early.json()['code'] == 'RELEASE_GRACE'
        restore = review_return(manager, approver, ip, release)
        restored_at = approve_return(approver, restore, '반납 전 상태를 새 구간으로 복원했습니다')
        restored = point(ip)
        assert restored['allocation'] == 'ASSIGNED' and restored['purpose'] == row['purpose']
        assert restored['address_version'] == row['address_version'] + 2 and 'release_hold' not in restored
        history = '''SELECT l.state,l.valid_from,l.valid_to,l.department_code,l.purpose FROM ipam.allocation l
                     JOIN ipam.address a ON l.address_id=a.id WHERE a.vrf=%s AND a.ip=%s ORDER BY l.valid_from'''
        intervals = db.execute(history, (vrf, ip)).fetchall()
        assert [entry[:3] for entry in intervals] == [
            ('ASSIGNED', datetime.fromisoformat(row['valid_from']), released_at),
            ('BLOCKED', released_at, restored_at), ('ASSIGNED', restored_at, None)]
        assert intervals[0][3:] == intervals[-1][3:]
        for ident in (release, restore):
            assert db.execute(pending, (ident,)).fetchall() == [('dana', 'mina', False)]
        manager.locator('#refresh').click()
        expect(manager.locator('#release-review')).to_contain_text('반납 검토')
        second_release = review_return(manager, approver, ip)
        check_dashboard(final, 1, 252)
        print('PASS HTTPS return: 24-hour hold → early finalization denied → linked compensation and history')

        # New evidence does not produce an approval/outbox row. A later scheduled tick must still pick it up.
        with scheduler() as worker:
            start = publication(worker)
            assert start['generation'] == final['generation'] + 1
            for ident in (release, restore):
                assert db.execute(pending, (ident,)).fetchall() == [('dana', 'mina', True)]
            path.write_text(json.dumps(event(clock(), 'fixture-32-8', ip)) + '\n', encoding='utf-8')
            preview = invoke('inspect-events', '--scope', scope, '--activity-at', clock().isoformat(),
                             '--activity-cidr', subnet, str(path))
            check_activity_block(preview['activity_preview'], 'before', 'quiet')
            if preview['activity_preview']['newly_seen_count'] != 1:
                raise AssertionError('Expected the quiet address to become seen')
            assert preview['would_accept'] == 1 and not preview['issues'] and point(ip)['activity'] == 'QUIET'
            receipt = invoke('events', '--scope', scope, '--ticket', 'NOC-40',
                             '--expect-sha256', preview['sha256'], str(path))
            assert receipt['accepted'] == 1 and receipt['sha256'] == preview['sha256'] and not receipt['quarantined']
            assert point(ip)['activity'] == 'SEEN'
            check_activity_block(preview['activity_preview'], 'after', 'quiet')
            print('PASS HTTPS inspect-events --activity-cidr: full /24 matches both transitions at the DB preview instant')
            print('PASS HTTPS inspect-events --activity-at: UNKNOWN and QUIET become SEEN, late replay adds no IP')
            committed = clock()
            assert not db.execute('SELECT FROM ipam.outbox WHERE published_at IS NULL').fetchall()
            for _ in range(5):
                tick = publication(worker)
                if datetime.fromisoformat(tick['as_of']) >= committed:
                    break
            else:
                raise AssertionError('scheduled generation did not reach the committed event')
        latest = invoke('status')
        assert not latest['scheduler_locked'] and latest['generation'] >= tick['generation'] > start['generation']
        # The open view stays on one generation until a user requests a fresh read.
        expect(manager.locator('#as-of')).to_contain_text(f"세대 {final['generation']}")
        expect(manager.locator('#as-of')).to_contain_text('집계 지연')
        expect(manager.locator('[data-signal=assignedQuiet] strong')).to_have_text('1')
        with manager.expect_response('**/api/v2/dashboard?*') as refreshed:
            manager.locator('#refresh').click()
        data = refreshed.value.json()
        assert refreshed.value.ok and data['generation'] == latest['generation'] and data['total'] == 256
        check_generation(data)
        assert invoke(*verify, '--expect-generation', str(final['generation']), status=1) == 'GENERATION_MISMATCH'
        print('PASS HTTPS verify-rollup --details: 255 activity differences match the map, none after publication')
        print('PASS HTTPS verify-rollup: manual generation → late outage changes 255 → scheduled generation matches')
        assert [(r['activity'], r['count']) for r in data['blocks'] if r['allocation'] == 'ASSIGNED'] == [('SEEN', 1)]
        expect(manager.locator('#as-of')).to_contain_text(f"세대 {latest['generation']}")
        expect(manager.locator('[data-signal=assignedQuiet] strong')).to_have_text('0')
        expect(manager.locator('[data-host="8"]')).to_have_attribute('data-state', 'assignedSeen')
        manager.reload()
        expect(manager.locator('#as-of')).to_contain_text(f"세대 {latest['generation']}")
        expect(manager.locator('[data-host="8"]')).to_have_attribute('data-state', 'assignedSeen')
        print('PASS scheduled dashboard: read-only inspection → digest checked → automatic generation → assigned and seen')

        with approver.expect_response(f'**/changes/{second_release}/approve') as refused:
            approver.locator('#approve').click()
        assert refused.value.status == 409 and refused.value.json()['code'] == 'RECENT_EVIDENCE'
        expect(approver.locator('#change-error')).to_contain_text('최근 30일 내 관측')
        approver.locator('#close').click()
        after = point(ip)
        assert after['address_version'] == restored['address_version'] and after['allocation'] == 'ASSIGNED'
        assert db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s',
                          (second_release,)).fetchall() == [(None,)]
        assert db.execute(history, (vrf, ip)).fetchall() == intervals
        assert not db.execute("SELECT 1 FROM ipam.outbox WHERE event->>'trace_id'=%s", (second_release,)).fetchall()
        manager.locator('[data-host="8"]').click()
        expect(manager.locator('#release-review')).to_contain_text('반납 보류')
        manager.locator('#request').click()
        expect(manager.locator('#release-guide')).to_contain_text('최근 30일 내 관측')
        expect(manager.locator('#preview')).to_be_disabled()
        manager.locator('#close').click()
        print('PASS HTTPS return: evidence during approval → refused without mutation → preview held')

        # A successful /24 alone cannot clear a newly required, overlapping /32.
        neighbour = '172.20.32.9'
        extra = 'host-9'
        select(neighbour)
        expect(manager.locator('#request')).to_be_enabled()
        invoke(*registration(extra, cidr=neighbour + '/32'))
        apply('coverage', interval(clock(), extra, 'OUTAGE'), target=extra, host=neighbour)
        command = ('address-coverage', '--vrf', vrf, '--ip', neighbour)
        report = invoke(*command, status=2)
        assert [(s['scope_id'], s['coverage_reason']) for s in report['scopes']] == [(scope, None), (extra, 'OUTAGE')]
        assert report['coverage_reason'] == point(neighbour)['coverage_reason'] == 'OUTAGE'
        assert invoke('address-coverage', '--vrf', vrf, '--ip', ip)['covered']
        assert point(ip)['activity'] == 'SEEN'
        live_at = refresh_coverage(1, 0)
        select(ip)
        expect(handoff).to_have_count(0)
        jump.click()
        expect(manager.locator('#ip')).to_have_text(neighbour)
        expect(manager.locator('#request')).to_be_disabled()
        expect(manager.locator('#evidence')).to_contain_text('OUTAGE')
        live_args = handoff_args(neighbour, live_at)
        exact = invoke('address-coverage', *live_args, status=2)
        assert datetime.fromisoformat(exact['as_of']) == datetime.fromisoformat(live_at)
        assert exact['scopes'] == report['scopes'] and exact['coverage_reason'] == 'OUTAGE'
        expanded = invoke('address-coverage', *live_args, '--gaps', status=2)
        wide, host = exact['scopes']
        remaining = [{'start_at': exact['window_start'], 'end_at': host['fault']['end_at'],
                      'start_inclusive': True, 'end_inclusive': True}]
        if expanded != {**exact, 'scopes': [{**wide, 'gaps': [], 'gaps_more': False},
                                            {**host, 'gaps': remaining, 'gaps_more': False}]}:
            raise AssertionError('Expected a clipped gap only on the required /32')
        denied(point(neighbour), 'COVERAGE_GAP')
        # A more recent delay overlaps part of the outage on the same /32.
        outage_end = datetime.fromisoformat(host['fault']['end_at'])
        middle = {'start_at': (outage_end - timedelta(hours=3)).isoformat(),
                  'end_at': (outage_end - timedelta(hours=2)).isoformat()}
        delay_at = clock().astimezone(UTC)
        apply('coverage', {**interval(delay_at, extra, 'DELAYED'), **middle}, target=extra, host=neighbour,
              preview_at=live_at, faults=True)
        basis = refresh_coverage(1, 0)
        expect(manager.locator('#ip')).to_have_text(neighbour)
        expect(manager.locator('#evidence')).to_contain_text('DELAYED')
        expect(manager.locator('#request')).to_be_disabled()
        lookup = ('scope-status', '--scope', extra, '--as-of', basis, '--faults', '--gaps')
        window_start = (datetime.fromisoformat(basis) - timedelta(hours=720)).isoformat()
        outage = {**host['fault'], 'quality': 'OUTAGE', 'gaps_more': False,
                  'gaps': [dict(remaining[0], start_at=window_start)]}
        delay = {**middle, 'completed_at': delay_at.isoformat(), 'quality': 'DELAYED', 'gaps_more': False,
                 'gaps': [dict(middle, start_inclusive=True, end_inclusive=True)]}
        both = invoke(*lookup, status=2)
        if (both['faults'] != [delay, outage] or both['faults_more'] or both['gaps'] != delay['gaps'] or
                both['coverage_reason'] != point(neighbour)['coverage_reason'] or both['coverage_reason'] != 'DELAYED'):
            raise AssertionError('Expected both faults with the newer delay selected')

        def compare_replacement(host_status):
            comparison = invoke('inspect-replacement', '--vrf', vrf, '--old-scope', scope, '--new-scope', extra,
                                '--as-of', basis, status=2)
            assert comparison['overlap'] == {'relation': 'NARROWER', 'cidr': neighbour + '/32',
                                             'old_only_count': 255, 'shared_count': 1, 'new_only_count': 0}
            assert comparison['old']['covered'] and comparison['as_of'] == host_status['as_of']
            assert {'operation': 'scope-status', **comparison['new']} == host_status
            expected = ['CIDR_CHANGED'] if host_status['covered'] else ['CIDR_CHANGED', 'NEW_INCOMPLETE']
            assert comparison['review_reasons'] == expected

        compare_replacement(both)

        def marked_ips():
            return set(manager.locator('#map [data-gap]').evaluate_all('cells => cells.map(b => b.dataset.ip)'))

        def check_file_impact(predicted, previous):
            current = marked_ips()
            if (predicted['before_incomplete_count'], predicted['after_incomplete_count']) != (len(previous), len(current)):
                raise AssertionError('Predicted block totals disagree with the HTTPS map')
            for key, expected in [('newly_covered', previous - current), ('newly_incomplete', current - previous)]:
                ips = []
                for span in predicted[key + '_ranges']:
                    lo, hi = int(IPv4Address(span['first_ip'])), int(IPv4Address(span['last_ip']))
                    if not 0 <= hi - lo < 256:
                        raise AssertionError('Invalid file impact range')
                    ips.extend(str(IPv4Address(n)) for n in range(lo, hi + 1))
                if ips != sorted(expected, key=IPv4Address) or predicted[key + '_count'] != len(expected):
                    raise AssertionError('Predicted changed addresses differ from the HTTPS map')
            return current

        marked_before = marked_ips()
        partial_file = apply('coverage', {**interval(clock(), extra), **middle}, target=extra, host=neighbour,
                             preview_at=basis, block_impact=True, faults=True)
        outstanding = invoke(*lookup, status=2)
        left = dict(outage['gaps'][0], end_at=middle['start_at'], end_inclusive=False)
        right = dict(outage['gaps'][0], start_at=middle['end_at'], start_inclusive=False)
        if (outstanding['faults'] != [dict(outage, gaps=[left, right])] or outstanding['faults_more'] or
                outstanding['coverage_reason'] != 'OUTAGE' or outstanding['as_of'] != both['as_of']):
            raise AssertionError('Only the middle of the original outage was repaired')
        compare_replacement(outstanding)
        before_outage = refresh_coverage(1, 0)
        marked_before = check_file_impact(partial_file, marked_before)
        # A second outage on the /24 affects every IP, but recovering it cannot clear the /32.
        outage_file = apply('coverage', interval(clock(), scope, 'OUTAGE'), preview_at=before_outage, block_impact=True)
        outage_basis = refresh_coverage(256, 2, impact={
            'single_scope_count': 255, 'multi_scope_count': 1,
            'by_scope': [{'scope_id': scope, 'sole_count': 255, 'affected_count': 256},
                         {'scope_id': extra, 'sole_count': 0, 'affected_count': 1}],
            'shared_groups': [{'scope_ids': [scope, extra], 'address_count': 1}]})
        marked_before = check_file_impact(outage_file, marked_before)
        block_lookup = ('block-coverage', '--vrf', vrf, '--cidr', subnet, '--as-of', outage_basis, '--impact')
        wide_only = invoke(*block_lookup, '--assume-recovered', scope, status=2)['recovery_preview']
        planned = invoke(*block_lookup, '--assume-recovered', scope, '--assume-recovered', extra, status=2)
        assert not planned['covered'] and planned['incomplete_count'] == 256
        forecast = planned['recovery_preview']
        assert forecast['steps'] == [
            {'scope_id': scope, 'newly_covered_count': 255, 'remaining_incomplete_count': 1,
             'newly_covered_ranges': [{'first_ip': '172.20.32.0', 'last_ip': ip},
                                      {'first_ip': '172.20.32.10', 'last_ip': '172.20.32.255'}]},
            {'scope_id': extra, 'newly_covered_count': 1, 'remaining_incomplete_count': 0,
             'newly_covered_ranges': [{'first_ip': neighbour, 'last_ip': neighbour}]}]
        reverse = invoke(*block_lookup, '--assume-recovered', extra, '--assume-recovered', scope, status=2)
        assert [s['newly_covered_count'] for s in reverse['recovery_preview']['steps']] == [0, 256]
        # Even when the operator proposes the /32 first, optimize from the real snapshot.
        suggested = invoke(*block_lookup, '--assume-recovered', extra, '--repair-budget', '1', status=2)
        assert suggested['recovery_preview']['newly_covered_count'] == 0
        one_scope = suggested['recovery_plan']
        assert one_scope == {'budget': 1, 'scope_ids': [scope], 'newly_covered_count': 255,
                             'remaining_incomplete_count': 1}
        two_scopes = invoke(*block_lookup, '--repair-budget', '2', status=2)['recovery_plan']
        assert two_scopes == {'budget': 2, 'scope_ids': [scope, extra], 'newly_covered_count': 256,
                              'remaining_incomplete_count': 0}
        goal = invoke(*block_lookup, '--repair-target', '256', '--assume-recovered', extra, '--repair-budget', '1',
                      status=2)
        assert goal.pop('recovery_target') == {
            'target': 256, 'status': 'REACHABLE', 'current_covered_count': 0, 'maximum_covered_count': 256,
            'minimum_scope_count': 2, 'scope_ids': [scope, extra], 'projected_covered_count': 256}
        assert goal == suggested
        target_255 = invoke(*block_lookup, '--repair-target', '255', status=2)['recovery_target']
        assert target_255['minimum_scope_count'] == 1 and target_255['scope_ids'] == [scope]
        wide_file = apply('coverage', interval(clock(), scope), preview_at=outage_basis, block_impact=True)
        partial_block = invoke(*block_lookup, status=2)
        partial_target = invoke(*block_lookup, '--repair-target', '255', status=2)['recovery_target']
        assert partial_target['current_covered_count'] == target_255['projected_covered_count'] == 255
        assert partial_target['status'] == 'ALREADY_MET' and partial_target['minimum_scope_count'] == 0
        assert invoke(*block_lookup, '--repair-target', '256', status=2)['recovery_target']['scope_ids'] == [extra]
        assert partial_block['incomplete_count'] == one_scope['remaining_incomplete_count']
        assert invoke(*block_lookup, '--repair-budget', '1', status=2)['recovery_plan'] == {
            'budget': 1, 'scope_ids': [extra], 'newly_covered_count': 1, 'remaining_incomplete_count': 0}
        assert partial_block['incomplete_count'] == wide_only['remaining_incomplete_count'] == 1
        assert partial_block['impact'] == wide_only['remaining_impact']
        refresh_coverage(1, 0, impact={
            'single_scope_count': 1, 'multi_scope_count': 0, 'shared_groups': [],
            'by_scope': [{'scope_id': extra, 'sole_count': 1, 'affected_count': 1}]})
        marked_before = check_file_impact(wide_file, marked_before)
        assert outage_file['activity']['quiet_to_unknown_count'] == wide_file['activity']['unknown_to_quiet_count'] == 253
        assert outage_file['activity']['seen_newly_incomplete_count'] == wide_file['activity']['seen_newly_covered_count'] == 2
        print('PASS HTTPS block-coverage --impact: 255 sole + 1 shared → only the /32 remains')
        expect(manager.locator('#ip')).to_have_text(neighbour)
        expect(manager.locator('#evidence')).to_contain_text('OUTAGE')
        expect(manager.locator('#request')).to_be_disabled()
        denied(point(neighbour), 'COVERAGE_GAP')
        host_file = apply('coverage', interval(clock(), extra), target=extra, host=neighbour,
                          preview_at=outage_basis, block_impact=True, faults=True)
        repaired = invoke(*block_lookup)
        assert repaired['incomplete_count'] == two_scopes['remaining_incomplete_count']
        assert invoke(*block_lookup, '--repair-budget', '2')['recovery_plan']['scope_ids'] == []
        print('PASS HTTPS block-coverage --repair-budget: best single repair → last host → no repairs needed')
        assert repaired['incomplete_count'] == forecast['remaining_incomplete_count'] == 0
        assert repaired['impact'] == forecast['remaining_impact']
        print('PASS HTTPS block-coverage --assume-recovered: /24 then /32 → 255 + 1 verified at the map instant')
        cleared = invoke(*lookup)
        if (cleared['as_of'] != both['as_of'] or not cleared['covered'] or cleared['faults'] != [] or
                cleared['faults_more'] or cleared['fault'] is not None or cleared['gaps'] != []):
            raise AssertionError('Full recovery must clear both faults at the same instant')
        compare_replacement(cleared)
        print('PASS HTTPS inspect-replacement: /32 faults and gaps cleared; /24 mismatch still requires review')
        recovered = invoke('address-coverage', *live_args, '--gaps')
        if (recovered['as_of'] != exact['as_of'] or not recovered['covered'] or
                [(s['scope_id'], s['gaps'], s['gaps_more']) for s in recovered['scopes']] !=
                [(scope, [], False), (extra, [], False)]):
            raise AssertionError('Late repair did not clear the same address at the same instant')
        assert invoke(*command)['covered'] and point(neighbour)['covered']
        refresh_coverage(0, 0)
        expect(manager.locator('#ip')).to_have_text(neighbour)
        expect(manager.locator('#request')).to_be_enabled()
        check_file_impact(host_file, marked_before)
        assert host_file['activity']['unknown_to_quiet_count'] == 1 and not any(partial_file['activity'].values())
        print('PASS HTTPS inspect-coverage --activity: 253 QUIET ↔ UNKNOWN, 2 stay SEEN, 1 separate recovery')
        print('PASS HTTPS block-coverage --activity: no scope, events, overlapping gaps and recovery match all 256 rows')
        print('PASS HTTPS inspect-coverage --faults: second fault, two residual gaps, then none after checked imports')
        print('PASS HTTPS inspect-coverage --impact-cidr: no change, 255 newly blocked, then 255 + 1 recovered')
        print('PASS HTTPS inspect-coverage --preview-at: outage, partial replay and recovery match checked imports')
        full_target = invoke(*block_lookup, '--repair-target', '256')['recovery_target']
        assert full_target['status'] == 'ALREADY_MET' and full_target['current_covered_count'] == 256
        print('PASS HTTPS block-coverage --repair-target: full map requires two scopes → one → none at the same instant')
        print('PASS HTTPS coverage handoff: current and historical UI arguments → CLI, removed after recovery')
        print('PASS HTTPS address-coverage --gaps: per-scope intervals and fixed-instant recovery')
        print('PASS HTTPS block-coverage: every /24 address at no scope, partial replay, /32 fault and recovery')
        print('PASS HTTPS scope coverage --faults: delay over outage → two remaining gaps → full recovery')
        print('PASS address-coverage: /32 outage blocks one host despite healthy /24; replay restores HTTPS review')

        for host, future, delay, edit in [(neighbour, True, 10, None), ('172.20.32.10', False, 10, None),
                                          ('172.20.32.11', True, 25 * 60, unrelated_edit)]:
            select(host)
            boundary = clock().astimezone(UTC).replace(microsecond=0) + timedelta(minutes=delay)
            start = boundary if future else None
            end = boundary + timedelta(hours=2) if future else boundary
            ident, approved = reserve(manager, approver, host, start, end, capped=delay > 24 * 60, unrelated_edit=edit)
            assert db.execute('''SELECT change_id::text FROM ipam.change_request
                WHERE payload->>'action'='RESERVE' AND payload->>'vrf'=%s AND payload->>'ip'=%s''',
                              (vrf, host)).fetchall() == [(ident,)]
            effective = start or approved
            assert db.execute(history, (vrf, host)).fetchall() == [
                ('RESERVED', effective, end, 'HQ-ENG', '장비 점검')]
            (audit, event_at), = db.execute('''SELECT a.after_data, o.event->>'effective_at'
                FROM ipam.change_request c JOIN ipam.audit a ON a.id=c.audit_id
                JOIN ipam.outbox o ON o.audit_id=c.audit_id WHERE c.change_id=%s''', (ident,)).fetchall()
            assert audit['requester'] == 'dana' and audit['approver'] == 'mina' and audit['action'] == 'RESERVE'
            assert datetime.fromisoformat(audit['valid_from']) == datetime.fromisoformat(event_at) == effective
            assert datetime.fromisoformat(audit['valid_to']) == end
            before = timedelta(microseconds=1)
            for instant, state in [(effective - before, 'FREE'), (effective, 'RESERVED'),
                                   (end - before, 'RESERVED'), (end, 'FREE')]:
                assert db.execute('SELECT allocation FROM ipam.inventory_at(%s,%s,%s)',
                                  (vrf, host + '/32', instant)).fetchall() == [(state,)]
            reserved = point(host)
            assert reserved['future_reserved'] is future
            assert reserved['allocation'] == ('FREE' if future else 'RESERVED')
            denied(reserved, 'NOT_FREE')
            manager.locator('#refresh').click()
            expect(manager.locator('#ip')).to_have_text(host)
            expect(picker).to_contain_text('향후 예약' if future else '예약 중')
            expect(picker.locator(f'option[value="{host}"]')).to_have_count(0)
            if future:
                expect(manager.locator('#assignment-hold')).to_contain_text('향후 예약')
                expect(manager.locator('#request')).to_be_disabled()
            else:
                expect(manager.locator('#release-review')).to_contain_text('반납 검토')
        print('PASS HTTPS reservations: KST → separate approval → immediate/future intervals, duplicate refusal and outbox')
        print('PASS HTTPS reservation retry: lost 202 → stale revision → same receipt, one request and 24-hour cap')
