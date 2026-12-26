"""Standalone operations module, exercised in Chromium with deferred transport fixtures."""
import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from playwright.sync_api import sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'
JOB = '551bd860-3ade-4a61-b734-470e3f10026a'
NOW = '2026-01-02T03:04:05Z'
LATER = '2026-01-02T03:19:05Z'
MAP = dict(vrf='core', ip='10.10.10.2', cidr='10.10.10.0/24', group_by='', as_of='',
           department_code='QA', activity='UNKNOWN', allocation='FREE', mode='activity')
EXPORT = dict(actions=['export'], write_enabled=True)
HTML = '''<!doctype html><html lang="ko"><meta charset="utf-8">
<link rel="stylesheet" href="/live.css"><link rel="stylesheet" href="/operations.css">
<main class="wrap"><section id="operations" hidden></section></main>
<script type="module">
import {mountOperations} from '/operations.js';
window.calls = [];
window.downloads = [];
window.mount = (session, state, reset) => {
  window.dispose?.();
  if (reset) window.jobs = {};
  window.dispose = mountOperations(document.querySelector('#operations'), {
    session, state, jobs, stamp: value => `시각 ${value}`,
    api: async (channel, path, params, done, fail, payload, key) => {
      calls.push({channel, path, params, done, fail, payload, key});
    },
    download: (id, signal) => new Promise((resolve, reject) => {
      downloads.push({id, signal, resolve, reject});
    })
  });
};
</script></html>'''


def serve(route):
    path = urlsplit(route.request.url).path
    if path == '/':
        route.fulfill(body=HTML, content_type='text/html; charset=utf-8')
    elif path in ('/live.css', '/operations.css', '/operations.js') and (PORTAL / path[1:]).is_file():
        route.fulfill(path=PORTAL / path[1:])
    else:
        route.abort()


def mount(page, session=EXPORT, state=MAP, *, reset=True):
    page.evaluate('args => mount(...args)', [session, state, reset])


def reply(page, body, index=-1, *, remaining='900000'):
    page.evaluate('([i, body, ms]) => calls.at(i).done(body, ms)', [index, body, remaining])


def receipt(status='QUEUED', **overrides):
    body = dict(as_of=NOW, job_id=JOB, status=status, expires_at=LATER, row_count=None, sha256=None)
    if status == 'READY':
        body.update(row_count=0, sha256='b' * 64)
    return {**body, **overrides}


def check_export(page):
    mount(page, dict(actions=[], write_enabled=True))
    assert page.locator('#operations').is_hidden() and not page.locator('#operations button').count()
    for state in [dict(MAP, as_of=NOW), dict(MAP, group_by='block'), dict(MAP, cidr='10.10.0.0/16'),
                  dict(MAP, cidr='10.10.10.1/24'), dict(MAP, cidr='bad/32')]:
        mount(page, state=state)
        assert page.locator('#export-submit').is_disabled()
    mount(page, dict(EXPORT, write_enabled=False))
    assert page.locator('#export-submit').is_disabled()
    mount(page)
    assert not page.locator('#ops-audit, #ops-export-audit').count()
    page.locator('#ops-export > summary').press('Enter')
    reason = page.get_by_role('textbox', name='내보내기 사유', exact=True)
    submit = page.get_by_role('button', name='CSV 요청', exact=True)
    reason.fill('   ')
    submit.click()
    assert not page.evaluate('calls.length')
    assert '사유' in page.locator('#ops-export [role=alert]').inner_text()
    reason.fill('  월간 점검  ')
    reason.press('Enter')
    assert submit.is_disabled()
    page.evaluate('document.querySelector("#export-submit").form.requestSubmit()')
    assert page.evaluate('calls.length') == 1
    call = page.evaluate('calls[0]')
    assert call['path'] == 'exports' and call['params'] is None and UUID(call['key']).version == 4
    assert call['payload'] == dict(vrf='core', cidr=MAP['cidr'], allocation='FREE', activity='UNKNOWN',
                                   department_code='QA', reason='월간 점검')
    page.evaluate('calls[0].fail("연결 실패", "UNAVAILABLE")')
    assert '연결 실패' in page.locator('#ops-export [role=alert]').inner_text()
    submit.click()
    assert page.evaluate('calls[1].key') == call['key']
    reply(page, receipt())
    save = page.get_by_role('button', name='CSV 다운로드')
    assert save.is_disabled() and '대기' in page.locator('#ops-export').inner_text()
    page.clock.run_for(999)
    assert page.evaluate('calls.length') == 2
    page.clock.run_for(1)
    assert page.evaluate('calls.length') == 3
    assert page.evaluate('calls[2].path') == 'exports/' + JOB
    page.clock.run_for(5000)
    assert page.evaluate('calls.length') == 3  # no overlapping polls
    reply(page, receipt('READY'))
    assert save.is_enabled() and not page.evaluate('downloads.length')
    for text in (JOB, '0행', 'b' * 64, '시각 ' + LATER, MAP['cidr'], 'QA'):
        assert text in page.locator('#export-receipt').inner_text(), text
    save.click()
    assert save.is_disabled() and page.evaluate('downloads[0].id') == JOB
    with page.expect_download() as pending:
        page.evaluate('downloads[0].resolve(new Blob(["ip\\n"], {type:"text/csv"}))')
    assert pending.value.suggested_filename == f'ipatlas-{JOB}.csv'
    assert pending.value.path().read_bytes() == b'ip\n'
    assert page.evaluate('localStorage.length + sessionStorage.length') == 0


def narrow(page):
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#operations, #operations details[open], #operations dd').evaluate_all(
        'els => els.every(el => el.scrollWidth <= el.clientWidth + 1)')


def check_audit(page):
    audit = dict(actions=['audit'], write_enabled=False)
    address = page.locator('#ops-audit')
    exports = page.locator('#ops-export-audit')
    mount(page, audit, dict(MAP, ip=''))
    assert not page.locator('#ops-export').count()
    assert exports.count() and address.count(), 'audit panels missing'
    before = page.evaluate('calls.length')
    address.locator('> summary').click()
    assert '선택' in address.inner_text() and not address.locator('button:enabled').count()
    mount(page, audit)
    assert page.evaluate('calls.length') == before
    address.locator('> summary').press('Enter')
    exports.locator('> summary').click()
    page.wait_for_function('n => calls.length === n', arg=before + 2)
    first, second = page.evaluate('calls.slice(-2)')
    assert first['channel'] != second['channel']
    assert first['path'] == 'audit' and first['params'] == dict(vrf='core', ip=MAP['ip'])
    assert second['path'] == 'export-audit' and second['params'] == dict(vrf='core')
    assert not first.get('payload') and not second.get('payload')
    reason = '<img src=x onerror=alert(1)>' + 'x' * 150
    item = dict(audit_id=17, action='ASSIGN', change_id=JOB, requester='신청자A', approver='승인자B',
                requested_at=NOW, approved_at=LATER, ticket='NET-981', reason=reason, version=2,
                policy_version=4, before='FREE', after='ASSIGNED', before_department=None,
                after_department='개발', published_at=LATER, release_id=JOB)
    record = dict(id=88, job_id=JOB, actor='사용자C', action='DOWNLOADED', at=NOW,
                  cidr=MAP['cidr'], reason=reason, row_count=0)
    body = dict(vrf='core', ip=MAP['ip'], as_of=NOW, next_before=17, items=[item])
    log = dict(vrf='core', as_of=NOW, next_before=88, items=[record])
    reply(page, log)
    reply(page, body, -2)
    for section, fields in [(address, ['신청자A', '승인자B', 'NET-981', '미할당', '개발', '시각 ' + LATER]),
                            (exports, ['사용자C', '다운로드', MAP['cidr'], '0행'])]:
        entry = section.locator('details summary')
        entry.press('Enter')
        section.locator('dl').wait_for(state='visible')
        assert entry.evaluate('el => el === document.activeElement'), 'record lost keyboard focus'
        for value in fields + [reason, JOB, '시각 ' + NOW]:
            assert value in section.inner_text(), value
        assert not page.locator('img').count()
    narrow(page)
    for section, path, params in [(address, 'audit', dict(vrf='core', ip=MAP['ip'], before=17)),
                                  (exports, 'export-audit', dict(vrf='core', before=88))]:
        older = section.get_by_role('button', name='이전 기록')
        older.click()
        assert older.is_disabled()
        assert page.evaluate('calls.at(-1).params') == params
        assert page.evaluate('calls.at(-1).path') == path
        page.evaluate('calls.at(-1).fail("조회 실패", "UNAVAILABLE")')
        assert '조회 실패' in section.inner_text()
        older.click()
        assert page.evaluate('calls.at(-1).params') == params
        reply(page, dict(body if path == 'audit' else log, items=[], next_before=None))
        assert older.is_disabled() and '없습니다' in section.inner_text()
        assert '조회 실패' not in section.inner_text() and not section.locator('details').count()
    for bad in [dict(log, ip=MAP['ip']), dict(log, vrf='lab'),
                dict(log, items=[dict(record, action='UNKNOWN')])]:
        exports.get_by_role('button', name='최신 기록').click()
        reply(page, bad)
        assert exports.locator('[role=alert]').inner_text() and not exports.locator('details').count()
    refresh = address.get_by_role('button', name='최신 기록')
    for bad in [dict(body, ip='10.10.10.3'), dict(body, vrf='lab'), dict(body, next_before='17'),
                dict(body, items=[item] * 51), dict(body, items=[dict(item, before='UNKNOWN')])]:
        refresh.click()
        assert 'before' not in page.evaluate('calls.at(-1).params')
        reply(page, bad)
        assert address.locator('[role=alert]').inner_text() and not address.locator('details').count()
    refresh.click()
    reply(page, dict(body, items=[dict(item, audit_id=i, release_id=None, published_at=None)
                                  for i in range(66, 16, -1)]))
    assert address.locator('details').count() == 50
    refresh.click()
    mount(page, audit, dict(MAP, ip='10.10.10.3'), reset=False)
    reply(page, body)
    assert JOB not in page.locator('#operations').text_content()
    grant = dict(vrf='core', cidr='10.10.10.3/32', actions=['audit'], department_code=None)
    mount(page, dict(audit, grants=[grant]))
    assert exports.count() and not address.count()
    mount(page, dict(audit, grants=[grant]), dict(MAP, vrf='lab'))
    assert page.locator('#operations').is_hidden()


def check_ownership(page):
    # Remount during a submission: no automatic replay and no late mutation.
    mount(page)
    summary = page.locator('#ops-export > summary')
    submit = page.locator('#export-submit')
    reason = page.locator('#export-reason')
    save = page.locator('#export-download')
    refresh = page.locator('#export-check')
    receipt_area = page.locator('#export-receipt')
    summary.click()
    reason.fill('재시도')
    submit.click()
    key = page.evaluate('calls.at(-1).key')
    n = page.evaluate('calls.length')
    page.evaluate('window.oldDispose = dispose')
    mount(page, reset=False)
    page.evaluate('oldDispose()')
    reply(page, receipt('READY'))
    assert page.evaluate('calls.length') == n and JOB not in receipt_area.text_content()
    summary.click()
    reason.fill('재시도')
    submit.click()
    assert page.evaluate('calls.at(-1).key') == key
    reply(page, receipt('READY', job_id='../bad'))
    assert save.is_disabled() and page.locator('#export-error').inner_text()
    for bad in (receipt('READY', sha256=None), receipt('READY', row_count=257), receipt(row_count=0)):
        submit.click()
        reply(page, bad)
        assert save.is_disabled() and page.locator('#export-error').inner_text()
    reason.fill('새 요청')
    submit.click()
    assert page.evaluate('calls.at(-1).key') != key
    reply(page, receipt())
    # The poll budget belongs to the receipt rather than each map selection.
    n = page.evaluate('calls.length')
    for index in range(10):
        if index == 3:
            mount(page, state=dict(MAP, cidr='10.10.10.2/32', department_code='', allocation='',
                                   activity=''), reset=False)
            summary.click()
        page.clock.run_for(1000)
        assert page.evaluate('calls.length') == n + index + 1
        reply(page, receipt())
    page.clock.run_for(60000)
    assert page.evaluate('calls.length') == n + 10 and refresh.is_enabled()
    assert MAP['cidr'] in receipt_area.inner_text() and 'QA' in receipt_area.inner_text()
    refresh.click()
    reply(page, receipt('READY', job_id='6934205e-6551-46d3-b57d-2b3cfb493522'))
    assert save.is_disabled() and JOB in receipt_area.inner_text()
    refresh.click()
    reply(page, receipt('READY'))
    save.click()
    page.evaluate('downloads.at(-1).reject(new Error("network"))')
    assert page.locator('#export-error').inner_text() and save.is_enabled()
    save.click()
    files = []
    page.on('download', lambda event: files.append(event))
    mount(page, reset=False)
    assert page.evaluate('downloads.at(-1).signal.aborted')
    page.evaluate('downloads.at(-1).resolve(new Blob(["stale"]))')
    summary.click()
    assert save.is_enabled() and JOB in receipt_area.inner_text()
    refresh.click()
    reply(page, receipt('EXPIRED'))
    assert '만료' in receipt_area.inner_text() and save.is_disabled()
    assert refresh.is_disabled() and submit.is_enabled()
    mount(page, state=dict(MAP, cidr='10.10.10.2/32', department_code='', allocation='', activity=''))
    assert JOB not in receipt_area.text_content()
    summary.click()
    for status in ('FAILED', 'READY'):
        reason.fill('새 작업')
        submit.click()
        assert page.evaluate('calls.at(-1).payload') == dict(vrf='core', cidr='10.10.10.2/32', reason='새 작업')
        reply(page, receipt(status, expires_at='2026-01-02T03:04:07Z'), remaining='2000')
        if status == 'FAILED':
            assert '실패' in receipt_area.inner_text() and save.is_disabled()
    assert save.is_enabled()
    page.clock.run_for(2000)
    assert save.is_disabled() and '만료' in receipt_area.inner_text()
    reason.fill('정리')
    submit.click()
    reply(page, receipt())
    n = page.evaluate('calls.length')
    page.evaluate('dispose()')
    page.clock.run_for(15000)
    assert not files and page.evaluate('calls.length') == n


def check_remaining(page):
    mount(page)
    page.locator('#ops-export > summary').click()
    submit = page.locator('#export-submit')
    reason = page.locator('#export-reason')
    save = page.locator('#export-download')
    refresh = page.locator('#export-check')
    ready = receipt('READY', as_of='2026-01-02T03:04:07Z')
    reason.fill('첫 응답 유실')
    submit.click()
    key = page.evaluate('calls.at(-1).key')
    page.evaluate('calls.at(-1).fail("연결 실패")')
    page.clock.run_for(840000)
    submit.click()
    assert key == page.evaluate('calls.at(-1).key')
    page.clock.run_for(2500)  # Body still in flight.
    reply(page, ready, remaining='60000')
    assert save.is_enabled()
    page.clock.run_for(57499)
    refresh.click()
    reply(page, ready, remaining='60000')  # A poll cannot extend the first deadline.
    assert save.is_enabled()
    page.clock.run_for(1)
    assert save.is_disabled() and refresh.is_enabled()
    assert '다시 확인' in page.locator('#export-status').inner_text()
    refresh.click()
    reply(page, receipt('EXPIRED'), remaining='0')
    assert save.is_disabled() and refresh.is_disabled()

    for value in (None, '0', '1e4', '-1', '100, 100', '900001', '899000'):
        reason.fill('기한 미확인')
        submit.click()
        reply(page, ready, remaining=value)
        assert save.is_disabled() and refresh.is_enabled(), value
        assert JOB in page.locator('#export-receipt').inner_text()
    refresh.click()
    page.clock.run_for(500)
    reply(page, ready, remaining='500')
    assert save.is_disabled()

    for event in ('visibility', 'click'):
        reason.fill('절전 후 복귀')
        submit.click()
        reply(page, ready, remaining='60000')
        assert save.is_enabled()
        count = page.evaluate('downloads.length')
        page.clock.set_system_time(page.evaluate('new Date(Date.now() + 61000).toISOString()'))
        if event == 'visibility':
            page.evaluate('document.dispatchEvent(new Event("visibilitychange"))')
        else:
            save.evaluate('el => el.click()')
        assert save.is_disabled() and page.evaluate('downloads.length') == count


def check_retry_isolation(page):
    mount(page)
    page.locator('#ops-export > summary').click()
    reason, submit = page.locator('#export-reason'), page.locator('#export-submit')
    reason.fill('이전 신청')
    submit.click()
    reply(page, receipt())
    reason.fill('새 신청')
    submit.click()
    key = page.evaluate('calls.at(-1).key')
    page.evaluate('calls.at(-1).fail("새 신청 실패", "UNAVAILABLE")')
    count = page.evaluate('calls.length')
    page.clock.run_for(1100)
    if page.evaluate('calls.length') != count:
        reply(page, receipt('READY'))
    assert '새 신청 실패' in page.locator('#export-error').inner_text()
    assert page.locator('#export-download').is_disabled()
    submit.click()
    assert page.evaluate('calls.at(-1).key') == key


def check_combined(page):
    both = dict(actions=['export', 'audit'], write_enabled=True, vrfs=['core'])
    mount(page, both)
    for section in ('#ops-export', '#ops-audit', '#ops-export-audit'):
        page.locator(section + ' > summary').click()
    page.locator('#export-reason').fill('확인')
    page.locator('#export-submit').click()
    assert page.evaluate('calls.at(-1).path') == 'exports'
    reply(page, receipt())
    page.clock.run_for(1000)
    assert page.evaluate('calls.at(-1).path') == 'exports/' + JOB
    page.evaluate('calls.at(-1).fail("요청 실패", "UNAVAILABLE")')
    assert '요청 실패' in page.locator('#export-error').inner_text()
    page.locator('#export-check').click()
    reply(page, receipt('READY'))
    narrow(page)
    page.locator('#export-download').click()
    page.evaluate('downloads.at(-1).reject({code:"EXPORT_EXPIRED"})')
    assert page.locator('#export-download').is_disabled()
    assert '만료' in page.locator('#export-receipt').inner_text()
    page.locator('#export-reason').fill('범위 확인')
    page.locator('#export-submit').click()
    reply(page, receipt('READY'))
    page.locator('#export-download').click()
    page.evaluate('downloads.at(-1).reject({code:"EXPORT_STALE"})')
    assert page.locator('#export-download').is_disabled()
    assert '다시 요청' in page.locator('#export-error').inner_text()
    mount(page, both, dict(MAP, vrf='other'))
    assert page.locator('#operations').is_hidden()
    for cidr, department in [('10.10.11.0/24', None), (MAP['cidr'], 'NET')]:
        grant = dict(vrf='core', cidr=cidr, actions=['export'], department_code=department)
        mount(page, dict(both, grants=[grant]))
        assert page.locator('#export-submit').is_disabled()
        assert not page.locator('#ops-audit, #ops-export-audit').count()


def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        page = browser.new_page(locale='ko-KR', viewport={'width': 320, 'height': 780})
        errors = []
        page.on('pageerror', lambda exc: errors.append(str(exc)))
        page.set_default_timeout(3000)
        page.route('**/*', serve)
        page.clock.install(time='2026-01-02T03:04:00Z')
        page.clock.pause_at(NOW)
        page.goto('https://fixture.invalid/')
        assert page.evaluate('typeof window.mount === "function"'), 'operations module did not load'
        check_export(page)
        narrow(page)
        check_ownership(page)
        check_remaining(page)
        check_audit(page)
        check_retry_isolation(page)
        check_combined(page)
        page.evaluate('dispose()')
        assert not page.locator('#operations > *').count()
        assert not errors, errors
        browser.close()
    print('operations_console: OK')


if __name__ == '__main__':
    main()
