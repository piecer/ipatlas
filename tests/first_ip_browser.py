"""Continue the HTTPS account drill with explicit, operator-supplied test observations."""
import json
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.test_observation_ops import event, interval, invoke, registration
from tests.test_rollup_schedule import publication, scheduler


def exercise(manager, approver, base, screenshots):
    import psycopg
    from playwright.sync_api import expect

    ip, seen = '10.10.32.8', '10.10.32.4'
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

    def check_dashboard(published, assigned, quiet):
        with manager.expect_response('**/api/v2/dashboard?*') as reply:
            manager.locator('#show-dashboard').click()
        data = reply.value.json()
        assert reply.value.ok and data['generation'] == published['generation'] and data['total'] == 256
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

        def apply(kind, row, *, duplicate=False):
            path.write_text(json.dumps(row) + '\n', encoding='utf-8')
            address = row.get('ip', ip)
            before = point(address)
            preview = invoke('inspect-' + kind, '--scope', scope, str(path))
            assert not preview['issues'] and preview['rows'] == 1
            assert preview['would_duplicate'] == int(duplicate)
            if kind == 'coverage':
                assert preview['quality_counts'] == {row['quality']: 1}
            after = point(address)
            assert all(before[k] == after[k] for k in ('covered', 'coverage_reason', 'activity', 'last_seen'))
            receipt = invoke(kind, '--scope', scope, '--ticket', 'NOC-33',
                             '--expect-sha256', preview['sha256'], str(path))
            assert receipt['accepted'] == int(not duplicate) and receipt['duplicate'] == int(duplicate)
            assert not receipt['quarantined'] and receipt['sha256'] == preview['sha256']

        invoke('install')
        invoke(*registration(scope))
        assert point(ip)['coverage_reason'] == 'COVERAGE_GAP'
        apply('events', event(clock() - timedelta(hours=2), 'fixture-32-4'))
        denied(point(seen), 'RECENT_EVIDENCE')
        assert not point(ip)['covered']
        baseline = interval(clock(), scope)
        apply('coverage', baseline)
        manager.reload()
        expect(manager.locator('#ip')).to_have_text(ip)
        expect(manager.locator('#request')).to_be_visible()
        expect(manager.locator('#request')).to_be_enabled()
        eligible = point(ip)
        assert eligible['activity'] == 'QUIET' and eligible['covered']
        assert not db.execute('SELECT FROM ipam.rollup_head').fetchall()
        first = invoke('publish', '--ticket', 'NOC-34')
        check_dashboard(first, 0, 253)
        manager.locator('[data-host="4"]').click()
        expect(manager.locator('#ip')).to_have_text(seen)
        expect(manager.locator('#request')).to_be_disabled()
        select(ip)
        expect(manager.locator('#request')).to_be_enabled()

        def submit():
            manager.locator('#request').click()
            expect(manager.locator('#target-department')).to_have_value('HQ-ENG')
            assert manager.locator('#target-department').evaluate('e=>e.readOnly')
            for field, value in [('purpose', '본사 업무'), ('ticket', 'NOC-37'), ('reason', '사내 서비스')]:
                manager.locator('#' + field).fill(value)
            manager.locator('#preview').click()
            expect(manager.locator('#diff')).to_contain_text(ip)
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
            expect(page.locator('#approve')).to_be_hidden()
            page.locator('#close').click()
        assert db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s', (key,)).fetchone() == (None,)
        print('PASS HTTPS approval deadline: requester and reviewer see expired receipt without approval')
        previous, key = key, submit()
        assert previous != key
        approver.locator('#review').click()
        approver.locator('#change-id').fill(key)
        approver.locator('#lookup').click()
        expect(approver.locator('#diff')).to_contain_text(ip)
        expect(approver.locator('#approval-time')).to_contain_text('남은 시간')
        apply('coverage', interval(clock(), scope, 'OUTAGE'))
        with approver.expect_response(f'**/changes/{key}/approve') as refused:
            approver.locator('#approve').click()
        assert refused.value.status == 409 and refused.value.json()['code'] == 'COVERAGE_GAP'
        expect(approver.locator('#change-error')).to_contain_text('수집 공백')
        blocked = point(ip)
        assert blocked['allocation'] == 'FREE' and blocked['address_version'] == initial['address_version']
        assert blocked['coverage_reason'] == 'OUTAGE'
        assert db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s', (key,)).fetchone() == (None,)
        # Delayed evidence retains its observation time. Neither replay clears the outage.
        late_at = clock() - timedelta(hours=1)
        late = event(late_at, 'fixture-32-4-late', seen)
        apply('events', late)
        apply('events', late, duplicate=True)
        apply('coverage', baseline, duplicate=True)
        replayed = point(seen)
        assert replayed['activity'] == 'SEEN' and not replayed['covered']
        assert datetime.fromisoformat(replayed['last_seen']) == late_at
        assert point(ip)['coverage_reason'] == 'OUTAGE'
        denied(point(ip), 'COVERAGE_GAP')
        apply('coverage', interval(clock(), scope))
        assert point(seen)['covered'] and point(ip)['activity'] == 'QUIET'
        denied(point(seen), 'RECENT_EVIDENCE')
        print('PASS coverage: reviewed outage → late event → stale report still blocked → checked recovery')
        approver.locator('#lookup').click()
        with approver.expect_response(f'**/changes/{key}/approve') as applied:
            approver.locator('#approve').click()
        assert applied.value.ok and applied.value.json()['status'] == 'APPLIED'
        expect(approver.locator('#diff')).to_contain_text('적용 완료')
        expect(approver.locator('#approval-time')).to_have_count(0)
        approver.locator('#close').click()
        row = point(ip)
        assert row['allocation'] == 'ASSIGNED' and row['using_department_code'] == 'HQ-ENG'
        assert row['address_version'] == initial['address_version'] + 1
        pending = '''SELECT requester,approver,published_at IS NOT NULL FROM ipam.change_request
                     JOIN ipam.outbox USING(audit_id) WHERE change_id=%s'''
        assert db.execute(pending, (key,)).fetchall() == [('dana', 'mina', False)]
        final = invoke('publish', '--ticket', 'NOC-38')
        assert final['generation'] == first['generation'] + 1
        assert db.execute(pending, (key,)).fetchall() == [('dana', 'mina', True)]
        check_dashboard(final, 1, 252)
        if screenshots:
            manager.screenshot(path=str(Path(screenshots) / 'first-allocation.png'), full_page=True)
        print('PASS first IP: no scope → observed/quiet → outage refused → recovery → approved → published dashboard')

        # New evidence does not produce an approval/outbox row. A later scheduled tick must still pick it up.
        with scheduler() as worker:
            start = publication(worker)
            assert start['generation'] == final['generation'] + 1
            path.write_text(json.dumps(event(clock(), 'fixture-32-8', ip)) + '\n', encoding='utf-8')
            preview = invoke('inspect-events', '--scope', scope, str(path))
            assert preview['would_accept'] == 1 and not preview['issues'] and point(ip)['activity'] == 'QUIET'
            receipt = invoke('events', '--scope', scope, '--ticket', 'NOC-40',
                             '--expect-sha256', preview['sha256'], str(path))
            assert receipt['accepted'] == 1 and receipt['sha256'] == preview['sha256'] and not receipt['quarantined']
            assert point(ip)['activity'] == 'SEEN'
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
        assert [(r['activity'], r['count']) for r in data['blocks'] if r['allocation'] == 'ASSIGNED'] == [('SEEN', 1)]
        expect(manager.locator('#as-of')).to_contain_text(f"세대 {latest['generation']}")
        expect(manager.locator('[data-signal=assignedQuiet] strong')).to_have_text('0')
        expect(manager.locator('[data-host="8"]')).to_have_attribute('data-state', 'assignedSeen')
        manager.reload()
        expect(manager.locator('#as-of')).to_contain_text(f"세대 {latest['generation']}")
        expect(manager.locator('[data-host="8"]')).to_have_attribute('data-state', 'assignedSeen')
        print('PASS scheduled dashboard: read-only inspection → digest checked → automatic generation → assigned and seen')
