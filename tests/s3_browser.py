"""Exercise the real S3 UI against a disposable, seeded HTTP service."""
import csv
import hashlib
import io
import os
import re
from collections import Counter

from playwright.sync_api import expect, sync_playwright

from ops.http_test import serve
from ops.simulation import tick
from tests.test_live_read import CORE, Client

TARGET = '10.10.10.3'


def select(page, role):
    page.locator('#actor').select_option(role)
    expect(page.locator('#map button:enabled')).to_have_count(256)
    page.locator(f'#map button[data-ip="{TARGET}"]').click()
    expect(page.locator('#ip')).to_have_text(TARGET)


def submit(page, action):
    page.locator('#request').click()
    page.locator('#action').select_option(action)
    page.locator('#reason').fill('시범 원장 ' + action)
    page.locator('#ticket').fill('S3-CTRL')
    if action in ('RELEASE', 'FINALIZE'):
        page.locator('#preview').click()
        assert page.locator('#release-checks').evaluate('e => !e.validity.valid')
        expect(page.locator('#submit-change')).to_be_hidden()
        page.locator('#release-checks').check()
    page.locator('#preview').click()
    if action == 'FINALIZE':
        expect(page.locator('#change-error')).to_contain_text('RELEASE_GRACE')
        expect(page.locator('#submit-change')).to_be_hidden()
        page.locator('#close').click()
        return
    expect(page.locator('#diff')).to_contain_text('미리보기')
    page.locator('#submit-change').click()
    expect(page.locator('#diff')).to_contain_text('본인 승인 불가')
    ident = page.locator('#receipt').inner_text()
    page.locator('#close').click()
    return ident


def approve(page, ident):
    page.locator('#review').click()
    page.locator('#change-id').fill(ident)
    page.locator('#lookup').click()
    expect(page.locator('#diff')).to_contain_text('S3-CTRL')
    page.locator('#approve').click()
    expect(page.locator('#diff')).to_contain_text('적용 완료')
    expect(page.locator('#diff')).to_contain_text('감사 번호')
    page.locator('#close').click()


def lifecycle(manager, reviewer, client):
    def counts():
        result = Counter()
        for row in client.call('rollups', dict(CORE, group_by='total'))['groups']:
            result[row['allocation']] += row['count']
        return result

    tick()
    before = counts()
    select(manager, 'manager')
    select(reviewer, 'approver')
    release = submit(manager, 'RELEASE')
    approve(reviewer, release)
    manager.locator('#refresh').click()
    expect(manager.locator('#evidence')).to_contain_text('반납 유예')
    submit(manager, 'FINALIZE')
    tick()
    held = counts()
    assert held['BLOCKED'] == before['BLOCKED'] + 1
    assert held['ASSIGNED'] == before['ASSIGNED'] - 1
    restored = submit(manager, 'COMPENSATE')
    approve(reviewer, restored)
    manager.locator('#refresh').click()
    expect(manager.locator('#evidence')).not_to_contain_text('반납 유예')
    expect(manager.locator('#ip')).to_have_text(TARGET)
    tick()
    assert counts() == before
    return release, restored


def recover_export(page, first):
    import psycopg

    # B uses the same map without A's activity filter. Browser reload discards
    # both the old receipt and the in-memory idempotency key.
    page.locator('#activity').select_option('')
    with page.expect_response('**/addresses?*'):
        page.locator('#filters button').first.click()
    page.locator('#ops-export > summary').click()
    page.locator('#export-reason').fill('두 번째 작업')
    page.locator('#export-prepare-only').check()
    with page.expect_response('**/api/v2/exports') as created:
        page.locator('#export-submit').click()
    second = created.value.json()['job_id']
    assert second != first
    expect(page.locator('#export-download')).to_be_enabled(timeout=10000)
    requests = []

    def record(req):
        if '/api/v2/exports' in req.url:
            requests.append((req.method, req.url.split('/api/v2/')[1]))

    page.on('request', record)
    page.reload()
    page.locator('#ops-export > summary').press('Enter')
    expect(page.locator('#export-receipt')).to_be_empty()
    with page.expect_response('**/api/v2/exports?*') as listed:
        page.locator('#export-list').press('Enter')
    assert listed.value.ok and [r['job_id'] for r in listed.value.json()['items'][:2]] == [second, first]
    assert '두 번째 작업' not in listed.value.text() and 'S3 지점별 점검' not in listed.value.text()
    expect(page.locator('#export-download')).to_be_disabled()
    page.set_viewport_size({'width': 320, 'height': 740})
    item = page.locator(f'#export-items button[data-job="{first}"]')
    expect(item).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    with page.expect_response('**/api/v2/exports/' + first) as checked:
        item.press('Enter')
    assert checked.value.ok and checked.value.json()['status'] == 'READY'
    expect(page.locator('#export-receipt')).to_contain_text('미관측')
    expect(page.locator('#export-receipt')).to_contain_text(first)
    expect(page.locator('#export-download')).to_be_enabled()
    assert requests == [('GET', 'exports?vrf=core'), ('GET', 'exports/' + first)]
    page.remove_listener('request', record)
    with psycopg.connect() as db:
        for job in (first, second):
            assert db.execute('SELECT action FROM ipam.export_audit WHERE job_id=%s ORDER BY id', (job,)).fetchall() == [
                ('REQUESTED',), ('READY',)]
    page.set_viewport_size({'width': 1280, 'height': 800})
    print('PASS CSV: A, B → browser reload → original A via two GETs, no resubmission or download')
    return second


def invalidate_export(page, first, second):
    import psycopg

    # B is READY, but the current authorized bytes no longer match its file.
    page.locator(f'#export-items button[data-job="{second}"]').click()
    expect(page.locator('#export-receipt')).to_contain_text(second)
    save = page.locator('#export-download')
    expect(save).to_be_enabled()
    with psycopg.connect() as db:
        changed = db.execute("""UPDATE ipam.allocation SET department_code='DEV' WHERE department_code='SEC'
            AND address_id=(SELECT id FROM ipam.address WHERE vrf='core' AND ip='10.10.10.2')""")
        assert changed.rowcount == 1
        db.execute('UPDATE ipam.export_job SET expires_at=now() WHERE job_id=%s', (first,))
    with page.expect_response(f'**/exports/{second}/download') as denied:
        save.click()
    assert denied.value.status == 409 and denied.value.json()['code'] == 'EXPORT_STALE'
    expect(save).to_be_disabled()
    with page.expect_response('**/api/v2/exports/' + first) as expired:
        page.locator(f'#export-items button[data-job="{first}"]').click()
    assert expired.value.json()['status'] == 'EXPIRED'
    expect(page.locator('#export-check')).to_be_disabled()
    expect(save).to_be_disabled()
    with psycopg.connect() as db:
        assert db.execute("SELECT action FROM ipam.export_audit WHERE job_id=%s AND action='DOWNLOADED'",
                          (second,)).fetchall() == []


def operations(manager, reviewer, release, restored):
    expect(reviewer.locator('#operations')).to_be_hidden()
    manager.locator('#activity').select_option('QUIET')
    with manager.expect_response('**/addresses?*') as page:
        manager.locator('#filters button').first.click()
    expected = [entry['ip'] for entry in page.value.json()['items']]
    manager.locator('#ops-export > summary').click()
    manager.locator('#export-reason').fill('S3 지점별 점검')
    manager.locator('#export-prepare-only').check()
    accepted = []

    def lose_receipt(route):
        response = route.fetch()
        assert response.status == 202
        accepted.append((response.json()['job_id'], route.request.headers['idempotency-key']))
        route.abort('failed')

    manager.route('**/api/v2/exports', lose_receipt, times=1)
    manager.locator('#export-submit').click()
    expect(manager.locator('#export-error')).not_to_be_empty()
    # A failed reauthentication must not enable a stale UI or lose the
    # pending retry key before the same identity can be confirmed.
    manager.route('**/api/v2/session', lambda route: route.abort('failed'), times=1)
    manager.locator('#refresh').click()
    expect(manager.locator('#message')).to_contain_text('연결 상태')
    expect(manager.locator('#operations')).to_be_empty()
    with manager.expect_response('**/addresses?*'):
        manager.locator('#refresh').click()
    manager.locator('#ops-export > summary').click()
    manager.locator('#export-reason').fill('S3 지점별 점검')
    manager.locator('#export-prepare-only').check()
    with manager.expect_response('**/api/v2/exports') as created:
        manager.locator('#export-submit').click()
    job_id = created.value.json()['job_id']
    assert accepted == [(job_id, created.value.request.headers['idempotency-key'])], 'duplicate after toolbar refresh'
    expect(manager.locator('#export-download')).to_be_enabled(timeout=10000)
    second = recover_export(manager, job_id)
    with manager.expect_download() as attachment:
        manager.locator('#export-download').click()
    assert attachment.value.suggested_filename == 'ipatlas-' + job_id + '.csv'
    raw = attachment.value.path().read_bytes()
    assert [row['ip'] for row in csv.DictReader(io.StringIO(raw.decode()))] == expected
    expect(manager.locator('#export-receipt')).to_contain_text(hashlib.sha256(raw).hexdigest())
    invalidate_export(manager, job_id, second)
    select(manager, 'auditor')
    expect(manager.locator('#ops-export')).to_have_count(0)
    expect(manager.locator('body')).not_to_contain_text(second)
    expect(manager.locator('#request')).to_be_hidden()
    manager.locator('#ops-audit > summary').click()
    records = manager.locator('#audit-items details')
    expect(records).to_have_count(2)
    expect(records.first).to_contain_text('보상 변경')
    records.first.locator('summary').click()
    for text in [restored, release, 'manager', 'approver', '반납 요청 ID']:
        expect(records.first).to_contain_text(text)
    manager.locator('#ops-export-audit > summary').click()
    entry = manager.locator('#export-audit-items details').first
    expect(entry).to_contain_text('다운로드')
    entry.locator('summary').click()
    expect(entry).to_contain_text(job_id)
    expect(entry).to_contain_text('S3 지점별 점검')
    manager.set_viewport_size({'width': 360, 'height': 740})
    assert manager.evaluate('document.documentElement.scrollWidth <= innerWidth')
    manager.locator('#actor').select_option('soc')
    expect(manager.locator('#operations')).to_be_empty()
    expect(manager.locator('#operations')).to_be_hidden()
    expect(manager.locator('body')).not_to_contain_text(re.compile(job_id + '|' + release))


def delayed_export(page, client):
    import psycopg

    select(page, 'manager')
    page.locator('#ops-export > summary').click()
    page.locator('#export-reason').fill('늦은 영수증')
    submit = page.locator('#export-submit')
    requests = []

    def lose(route):
        response = route.fetch()
        requests.append((response.json()['job_id'], route.request.headers['idempotency-key']))
        route.abort()

    page.route('**/api/v2/exports', lose, times=1)
    submit.click()
    expect(page.locator('#export-error')).not_to_be_empty()
    job, key = requests[0]
    path = 'exports/' + job
    for _ in range(50):
        if client.call(path, route='exports/{id}')['status'] == 'READY':
            break
        page.wait_for_timeout(100)
    else:
        raise AssertionError('export worker did not finish')
    with psycopg.connect() as db:
        db.execute('''UPDATE ipam.export_job SET requested_at=now()-interval '14 minutes',
                    generated_at=now()-interval '838 seconds', expires_at=now()+interval '1 minute'
                    WHERE job_id=%s''', (job,))
    with page.expect_response('**/api/v2/exports') as replay:
        submit.click()
    assert replay.value.request.headers['idempotency-key'] == key and replay.value.json()['job_id'] == job
    assert 0 < int(replay.value.headers['x-export-remaining-ms']) <= 60000
    expect(page.locator('#export-download')).to_be_enabled()
    page.evaluate('''() => {
        const now = Date.now;
        Date.now = () => now() + 61000;
        document.dispatchEvent(new Event('visibilitychange'));
        Date.now = now;
    }''')
    expect(page.locator('#export-download')).to_be_disabled()
    expect(page.locator('#export-status')).to_contain_text('다시 확인')


def revision_reset(page, client):
    # An open change dialog can accept a newer directory revision without
    # reconnecting when the user's grants are unchanged. CSV jobs cannot.
    page.locator('#export-reason').fill('정책 변경 전 파일')
    with page.expect_response('**/api/v2/exports') as accepted:
        page.locator('#export-submit').click()
    job = accepted.value.json()['job_id']
    expect(page.locator('#export-download')).to_be_enabled(timeout=10000)
    page.locator('#review').click()
    revision = client.call('access', role='access')['revision']
    client.call('access', role='access', body={'op': 'create_group', 'revision': revision, 'id': 'csv-check',
                                              'name': '다른 부서', 'parent_id': None, 'reason': '변경 후 재확인'})
    with page.expect_response('**/api/v2/session'):
        page.locator('#inbox-mine').click()
    expect(page.locator('#inbox-items button').first).to_be_visible()
    page.locator('#close').click()
    expect(page.locator('#operations')).not_to_contain_text(job)
    expect(page.locator('#export-download')).to_be_disabled()
    client.call('exports/' + job + '/download', body={}, route='exports/{id}/download', status=409)


def main():
    if os.getenv('IPAM_DISPOSABLE') != 'yes' or not __debug__:
        raise SystemExit('requires disposable PG and assertions')
    with serve(writes=True) as base, sync_playwright() as pw:
        client = Client()
        client.url = base
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        try:
            errors = []
            manager, reviewer = browser.new_page(), browser.new_page()
            for page in [manager, reviewer]:
                page.on('pageerror', lambda e: errors.append(str(e)))
                page.set_default_timeout(6000)
                page.goto(base)
                expect(page.locator('#ip')).to_have_text('10.10.10.2')
            release, restored = lifecycle(manager, reviewer, client)
            operations(manager, reviewer, release, restored)
            delayed_export(manager, client)
            revision_reset(manager, client)
            assert not errors, errors
            print('PASS S3 release, grace, compensation, rollups, download bytes and audit', browser.version)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
