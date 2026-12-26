"""Real browser and API against a disposable seeded PostgreSQL service."""
import os
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import psycopg
from playwright.sync_api import expect, sync_playwright

from ops.http_test import serve


def draft_conflicts(browser, base):
    """Keep legitimate input through unrelated edits. Never retry a mutation on its own."""
    editor = browser.new_page()
    manager = browser.new_page()
    for page in [editor, manager]:
        page.goto(base)
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
    editor.locator('#actor').select_option('access')
    editor.locator('#acl-users').click()
    editor.locator('[data-user=viewer]').click()
    editor.locator('#acl-edit-user').click()
    editor.locator('#acl-name').fill('새 표시 이름')
    editor.locator('#acl-memberships [value=analysts]').check()
    editor.locator('#acl-reason').fill('소속 추가 검토')
    source = manager.request.get(base + '/api/v2/addresses', headers={'Authorization': 'Bearer demo-manager'},
                                 params={'vrf': 'core', 'cidr': '10.10.10.0/24',
                                         'allocation': 'FREE', 'activity': 'QUIET'})
    ip = next(r['ip'] for r in source.json()['items'] if not r['future_reserved'])

    def draft(page):
        page.locator(f'#map button[data-ip="{ip}"]').click()
        page.locator('#request').click()
        for field, value in [('target-department', 'DEV'), ('reason', '신청 사유'), ('ticket', 'CR-71'), ('purpose', '신청 목적')]:
            page.locator('#' + field).fill(value)

    draft(manager)
    url = base + '/api/v2/access'
    headers = {'Authorization': 'Bearer demo-access'}

    def unrelated():
        revision = editor.request.get(url, headers=headers).json()['revision']
        result = editor.request.post(url, headers=headers, data=dict(op='create_group', id='other-' + uuid4().hex[:8],
            parent_id=None, name='다른 부서', reason='별도 편집', revision=revision))
        assert result.ok
        return result.json()['revision']

    revision = unrelated()
    with editor.expect_response(lambda r: r.url == url and r.request.method == 'POST') as conflict:
        editor.locator('#acl-save').click()
    assert conflict.value.status == 409 and conflict.value.json()['code'] == 'POLICY_STALE'
    expect(editor.locator('#acl-status')).to_contain_text('POLICY_STALE')
    editor.locator('#acl-reload').click()
    expect(editor.locator('#acl-edit-user')).to_be_visible()
    with manager.expect_response('**/changes/preview') as preview:
        manager.locator('#preview').click()
    assert preview.value.ok
    expect(manager.locator('#submit-change:not([hidden]), #change:not([open])')).to_have_count(1)
    restored = editor.locator('#acl-restore').is_visible()
    preserved = manager.locator('#change').is_visible() and manager.locator('#ticket').input_value() == 'CR-71'
    assert restored and preserved, f'policy draft restored={restored}, address draft preserved={preserved}'
    editor.locator('#acl-restore').click()
    expect(editor.locator('#acl-name')).to_have_value('새 표시 이름')
    expect(editor.locator('#acl-memberships [value=analysts]')).to_be_checked()
    expect(editor.locator('#acl-reason')).to_have_value('소속 추가 검토')
    editor.locator('#acl-cancel').click()
    assert editor.request.get(url, headers=headers).json()['revision'] == revision
    expect(manager.locator('#submit-change')).to_be_visible()
    unrelated()
    with manager.expect_response('**/changes') as stale:
        manager.locator('#submit-change').click()
    assert stale.value.status == 409
    expect(manager.locator('#change-error')).to_contain_text('다시 미리보기')
    expect(manager.locator('#ticket')).to_have_value('CR-71')
    expect(manager.locator('#preview')).to_be_enabled()
    expect(manager.locator('#submit-change')).to_be_hidden()
    # A real loss of authority is different from an unrelated directory edit.
    directory = editor.request.get(url, headers=headers).json()
    current = next(u for u in directory['users'] if u['subject'] == 'manager')

    def change_manager(groups):
        revision = editor.request.get(url, headers=headers).json()['revision']
        result = editor.request.post(url, headers=headers, data={**current, 'op': 'update_user',
            'groups': groups, 'reason': '권한 축소', 'revision': revision})
        assert result.ok

    # Hold a successful map read from a newer revision until core is revoked.
    reader = browser.new_page()
    reader.goto(base)
    expect(reader.locator('#ip')).to_have_text('10.10.10.2')
    target = reader.url
    revision = unrelated()
    sent = []
    reader.on('request', lambda r: sent.append(urlsplit(r.url).path) if '/api/v2/' in r.url else None)

    def held_map(route):
        result = route.fetch()
        assert result.ok and result.headers['x-access-revision'] == str(revision)
        assert result.json()['vrf'] == 'core'
        change_manager(['observers'])
        route.fulfill(response=result)

    reader.route('**/api/v2/addresses?*', held_map, times=1)
    # A denied preview can also initiate a refresh without a toolbar click.
    bookmark = manager.url
    assert parse_qs(urlsplit(bookmark).query)['vrf'] == ['core']
    reads = []
    manager.on('request', lambda r: reads.append(urlsplit(r.url).path)
               if urlsplit(r.url).path in ('/api/v2/addresses', '/api/v2/rollups') else None)
    try:
        reader.locator('#query').press('Enter')
        expect(reader.locator('#vrf option')).to_have_text(['lab'])
        expect(reader.locator('#search-error')).to_contain_text('링크의 VRF를 조회할 수 없습니다')
        expect(reader.locator('#workspace')).to_be_hidden()
        assert reader.url == target and sent == ['/api/v2/addresses', '/api/v2/session']
        with manager.expect_response('**/changes/preview') as denied:
            manager.locator('#preview').click()
        assert denied.value.status == 403
        expect(manager.locator('#vrf option')).to_have_text(['lab'])
        expect(manager.locator('#request')).to_be_hidden()
        expect(manager.locator('#change')).to_be_hidden()
        expect(manager.locator('#ticket')).to_have_value('')
        expect(manager.locator('#search-error')).to_contain_text('링크의 VRF를 조회할 수 없습니다')
        expect(manager.locator('#workspace')).to_be_hidden()
        assert manager.url == bookmark and not reads
    finally:
        reader.close()
        change_manager(current['groups'])

    # A revision change during submission must leave a visible warning even
    # after reauthorization and a successful map read for the same VRF.
    sender = browser.new_page()
    sender.goto(base)
    expect(sender.locator('#ip')).to_have_text('10.10.10.2')
    draft(sender)
    sender.locator('#preview').click()
    expect(sender.locator('#submit-change')).to_be_visible()
    submissions = []
    sender.on('request', lambda r: submissions.append(urlsplit(r.url).path) if r.method == 'POST' else None)
    maps, revisions = [], []
    warning = sender.locator('#publish-notice')
    sender.on('request', lambda r: maps.append(parse_qs(urlsplit(r.url).query)['vrf'])
              if urlsplit(r.url).path == '/api/v2/addresses' else None)

    def second_revision(route):
        # A separate administrator commits after reauthorization and before
        # the first restored map read. Deliver the real newer response.
        revision = unrelated()
        response = route.fetch()
        assert response.ok and response.headers['x-access-revision'] == str(revision)
        assert response.json()['vrf'] == 'core'
        revisions.append(revision)
        route.fulfill(response=response)

    sender.route('**/api/v2/addresses?*', second_revision, times=1)
    try:
        change_manager(['analysts'])
        with sender.expect_response('**/api/v2/changes') as refused:
            sender.locator('#submit-change').click()
        assert refused.value.status == 403
        expect(sender.locator('#vrf option')).to_have_text(['core'])
        expect(sender.locator('#map button:enabled')).to_have_count(256)
        expect(sender.locator('#request')).to_be_hidden()
        expect(sender.locator('#change')).to_be_hidden()
        assert maps == [['core'], ['core']] and len(revisions) == 1
        expect(warning).to_be_visible()
        expect(warning).to_contain_text('변경 내역을 다시 확인하세요')
        sender.locator('#query').fill('not-an-ip')
        sender.locator('#query').press('Enter')
        expect(sender.locator('#search-error')).to_contain_text('IPv4')
        expect(warning).to_be_visible()
        sender.locator('#actor').select_option('viewer')
        expect(sender.locator('#map button:enabled')).to_have_count(128)
        expect(warning).to_be_hidden()
        sender.locator('#actor').select_option('manager')
        expect(sender.locator('#map button:enabled')).to_have_count(256)
        expect(warning).to_be_hidden()
        assert submissions == ['/api/v2/changes']
    finally:
        sender.close()
        change_manager(current['groups'])

    editor.locator('#actor').select_option('viewer')
    expect(editor.locator('#access-console')).to_be_empty()
    for page in [editor, manager]:
        page.close()


def recipient_conflicts(browser, base):
    """A second administrator changes an existing child's membership mid-edit."""
    editor = browser.new_page()
    other = browser.new_context()
    url = base + '/api/v2/access'
    headers = {'Authorization': 'Bearer demo-access'}
    writes = []
    editor.on('request', lambda r: writes.append(r.url) if r.method == 'POST' else None)

    def save(op, **fields):
        revision = other.request.get(url, headers=headers).json()['revision']
        result = other.request.post(url, headers=headers, data={**fields, 'op': op,
                                    'revision': revision, 'reason': '두 번째 관리자'})
        assert result.ok, result.status
        return result.json()

    def counters():
        with psycopg.connect() as db:
            return db.execute('SELECT revision,(SELECT count(*) FROM ipam.access_audit) FROM ipam.access_state').fetchone()

    for group, parent in [('source', None), ('dest', None), ('child', 'source')]:
        save('create_group', id=group, parent_id=parent, name=group)
    for group, vrf in [('dest', 'core'), ('source', 'lab')]:
        data = save('add_grant', group_id=group, vrf=vrf, cidr='10.10.0.0/16',
                    department_code=None, actions=['read'])
    grant, = [g['id'] for g in data['grants'] if g['group_id'] == 'source']
    editor.goto(base)
    expect(editor.locator('#ip')).to_have_text('10.10.10.2')
    editor.locator('#actor').select_option('access')
    for action in ('move', 'revoke'):
        editor.locator('[data-group=source]').click()
        if action == 'move':
            editor.locator('#acl-edit-group').click()
            editor.locator('#acl-parent').select_option('dest')
        else:
            editor.locator(f'[data-grant="{grant}"] button').click()
            editor.once('dialog', lambda dialog: dialog.accept())
        impact = editor.get_by_role('region', name='권한 변화 미리보기')
        expect(impact.get_by_role('status')).to_contain_text('활성 0명' if action == 'move' else '잃음 1명')
        if action == 'revoke':
            expect(impact.locator('li')).to_have_text('잃음 · lab · 10.10.0.0/16 · 전체 부서 · 조회·통계')
            expect(impact.locator('summary')).to_contain_text('new-move')
        editor.locator('#acl-reason').fill('이전 구성원 기준')
        revision, count = counters()
        save('create_user', subject='new-' + action, name='담당자', groups=['child'], enabled=True)
        with editor.expect_response(lambda r: r.url == url and r.request.method == 'POST') as stale:
            editor.locator('#acl-save').click()
        assert stale.value.status == 409 and stale.value.json()['code'] == 'POLICY_STALE'
        expect(editor.locator('#acl-status')).to_contain_text('POLICY_STALE')
        editor.locator('#acl-reload').click()
        editor.locator('#acl-restore').click()
        expect(editor.locator('#acl-status')).to_contain_text('이전 초안')
        expect(editor.locator('#acl-dialog')).to_have_count(0)
        assert counters() == (revision + 1, count + 1)
    assert writes == [url, url]
    editor.locator('[data-group=source]').click()
    editor.locator('#acl-edit-group').click()
    editor.locator('#acl-parent').select_option('dest')
    expect(impact.get_by_role('status')).to_contain_text('새로 받음 2명')
    expect(impact.locator('li')).to_have_text('새로 받음 · core · 10.10.0.0/16 · 전체 부서 · 조회·통계')
    revision, count = counters()
    editor.locator('#acl-reason').fill('상속 범위 확인')
    editor.locator('#acl-save').click()
    expect(editor.locator('#acl-status')).to_contain_text(f'그룹 수정 완료 · 버전 {revision + 1}')
    assert counters() == (revision + 1, count + 1)
    for user in ('new-move', 'new-revoke'):
        result = other.request.get(base + '/api/v2/session', headers={'Authorization': f'Bearer demo-{user}'})
        assert result.ok and sorted(result.json()['vrfs']) == ['core', 'lab']
    editor.locator('#acl-history-open').click()
    record = editor.locator('#acl-audit details').first
    record.locator('summary').click()
    expect(record.locator('.acl-delta')).to_have_text('상위 그룹변경 전최상위변경 후dest')
    assert writes == [url] * 3 and counters() == (revision + 1, count + 1)
    editor.close()
    other.close()


def history_journey(browser, base):
    """A concurrent edit must not shift the second page or rewrite old group names."""
    page = browser.new_page(viewport={'width': 320, 'height': 740})
    changes = browser.new_context()
    url = base + '/api/v2/access'
    headers = {'Authorization': 'Bearer demo-access'}
    revision = changes.request.get(url, headers=headers).json()['revision']
    calls, errors = [], []
    page.on('request', lambda r: calls.append(r.method) if r.url.startswith(url) else None)
    page.on('pageerror', lambda e: errors.append(e.name))

    def rename(i):
        nonlocal revision
        result = changes.request.post(url, headers=headers, data={
            'op': 'update_group' if i else 'create_group', 'id': 'archive', 'name': '운영  21' if i == 22 else f'운영 {i}',
            'parent_id': 'operations' if i else None, 'reason': '개편 <이력>', 'revision': revision})
        assert result.ok
        revision = result.json()['revision']
        return result.headers['x-request-id']

    try:
        ids = [rename(i) for i in range(22)]
        page.goto(base)
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
        page.locator('#actor').select_option('access')
        expect(page.locator('#acl-audit .acl-record')).to_have_count(20)
        assert calls == ['GET']
        page.locator('#acl-history-open').press('Enter')
        records = page.locator('#acl-audit details')
        expect(records).to_have_count(20)
        page.locator('#acl-history-op').select_option('update_group')
        page.locator('#acl-history-target').fill('archive')
        page.locator('#acl-history-target').press('Enter')
        expect(records).to_have_count(20)
        assert records.locator('code').all_text_contents() == ids[:1:-1]
        rename(22)
        page.locator('#acl-history-next').press('Enter')
        expect(records).to_have_count(1)
        expect(page.locator('#acl-history-status')).to_contain_text('새로고침')
        expect(page.locator('#acl-history-next')).to_be_hidden()
        records.locator('summary').press('Enter')
        expect(records.locator('code')).to_have_text(ids[1])
        expect(records.locator('.acl-delta')).to_have_text(['이름변경 전운영 0변경 후운영 1',
                                                          '상위 그룹변경 전최상위변경 후operations'])
        expect(records).not_to_contain_text('운영 21')
        expect(records).to_contain_text('개편 <이력>')
        for w in (320, 768, 1366):
            page.set_viewport_size({'width': w, 'height': 800})
            assert page.locator('html, #acl-audit, #acl-audit details, .acl-delta').evaluate_all(
                'els => els.every(e => e.scrollWidth <= e.clientWidth + 1)')
        page.locator('#acl-history-reset').click()
        expect(records.first.locator('summary')).to_contain_text(f'버전 {revision} ')
        records.first.locator('summary').press('Enter')
        # Text matchers normalize whitespace, but this is the entire saved change.
        values = records.first.locator('.acl-delta span').all_inner_texts()
        assert [value.splitlines()[-1] for value in values] == ['운영 21', '운영  21'], values
        page.locator('#acl-history-target').fill('archive-other')
        page.locator('#acl-history-load').click()
        expect(page.locator('#acl-history-status')).to_contain_text('없습니다')
        expect(records).to_have_count(0)
        assert calls == ['GET'] * 6 and not errors, (calls, errors)
        page.locator('#actor').select_option('manager')
        expect(page.locator('#acl-audit')).to_have_count(0)
    finally:
        changes.close()
        page.close()


def policy_journey(admin, url, headers):
    """Create a branch, inherit another VRF, switch subject and revoke a rule on the actual server."""
    suffix = uuid4().hex[:8]
    group, subject = 'desk-' + suffix, 'operator-' + suffix

    def check_scopes(data):
        assert set(data['vrf_scopes']) == set(data['vrfs'])
        assert data['vrf_scopes']['core'] == data['vrf_scopes']['lab'] == '10.10.0.0/16'

    def save(op):
        admin.locator('#acl-reason').fill('포털 통합 시험')
        with admin.expect_response(lambda r: r.url == url and r.request.method == 'POST') as submitted:
            admin.locator('#acl-save').click()
        response = submitted.value
        assert response.ok, response.text()[:150]
        data = response.json()
        assert data['audit'][0]['op'] == op
        check_scopes(data)
        expect(admin.locator('#acl-dialog')).to_have_count(0)
        return data

    with admin.expect_response(lambda r: r.url == url and r.request.method == 'GET') as loaded:
        admin.locator('#acl-reload').click()
    directory = loaded.value.json()
    check_scopes(directory)
    admin.locator('[data-group="observers"]').click()
    admin.locator('#acl-create-group').click()
    admin.locator('#acl-id').fill(group)
    admin.locator('#acl-name').fill('권한 시험팀')
    expect(admin.locator('#acl-parent')).to_have_value('observers')
    save('create_group')
    admin.locator('#acl-add-grant').click()
    admin.locator('#acl-grant-vrf').select_option('core')
    expect(admin.locator('#acl-dialog')).to_contain_text(directory['vrf_scopes']['core'])
    expect(admin.locator('#acl-cidr')).to_have_value('')
    admin.locator('#acl-cidr').fill('10.10.10.0/24')
    admin.locator('#acl-department').select_option('SEC')
    admin.locator('#acl-actions [value=history]').check()
    admin.locator('#acl-actions [value=request]').check()
    result = save('add_grant')
    grant, = [g for g in result['grants'] if g['group_id'] == group]
    admin.locator('#acl-users').click()
    admin.locator('#acl-create-user').click()
    admin.locator('#acl-id').fill(subject)
    admin.locator('#acl-name').fill('조회 담당')
    admin.locator(f'#acl-memberships [value="{group}"]').check()
    expect(admin.locator('#acl-membership-preview')).to_contain_text('적용 규칙 2건')
    save('create_user')
    admin.locator('#acl-teams').click()
    admin.locator('[data-dept=SEC]').click()
    admin.locator('#acl-team-vrf').select_option('core')
    admin.locator('#acl-team-action').select_option('request')
    admin.locator('#acl-team-specific').check()
    card = admin.locator(f'[data-effective-group="{group}"]')
    expect(card.locator('[data-rule]')).to_have_count(1)
    expect(card.locator(f'[data-rule="{grant["id"]}"]')).to_contain_text('10.10.10.0/24')
    card.locator('.acl-links button').filter(has_text=subject).click()
    expect(admin.locator('#acl-direct')).to_contain_text(group)
    expect(admin.locator('#acl-rule-summary')).to_contain_text('소속 그룹 1건 · 상속 0건')
    admin.locator('#acl-team-back').click()
    expect(admin.locator('#acl-team-specific')).to_be_checked()
    admin.locator('#acl-users').click()
    expect(admin.locator('[data-user][aria-current=true]')).to_have_attribute('data-user', subject)
    admin.locator('#acl-action').select_option('history')
    expect(admin.locator('#acl-rights [data-grant]')).to_have_count(1)
    admin.locator('#acl-action').select_option('')
    admin.locator('#acl-vrf').select_option('lab')
    expect(admin.locator('#acl-rights')).to_contain_text('상속')
    admin.locator('#acl-switch').click()
    expect(admin.locator('#actor')).to_have_value(subject)
    expect(admin.locator('#map button:enabled')).to_have_count(1)
    expect(admin.locator('#history')).to_be_visible()
    expect(admin.locator('#access-console')).to_be_empty()
    # A visible override does not give request authority over its managing department.
    expect(admin.locator('#request')).to_be_hidden(timeout=1500)
    expect(admin.locator('#evidence')).to_contain_text('비공개')
    admin.locator('#show-plan').click()
    expect(admin.locator('#plan-total')).to_have_text('1')
    admin.locator('#inspect-plan').click()
    expect(admin.locator('#plan-addresses')).to_contain_text('보호 정보 미확인')
    admin.locator('#plan-addresses button').click()
    expect(admin.locator('#ip')).to_have_text('10.10.10.2')
    expect(admin.locator('#request')).to_be_hidden()
    admin.locator('#request').evaluate('el => el.click()')
    expect(admin.locator('#change')).not_to_be_visible()
    admin.locator('#query').fill('10.10.10.0/24')
    admin.locator('#query').press('Enter')
    expect(admin.locator('#scope')).to_have_text('10.10.10.0/24')
    admin.locator('#vrf').select_option('lab')
    expect(admin.locator('#map button:enabled')).to_have_count(128)
    expect(admin.locator('#history')).to_be_hidden()
    expect(admin.locator('#time-filter')).to_be_hidden()
    admin.locator('#actor').select_option('access')
    admin.locator(f'[data-group="{group}"]').click()
    admin.locator(f'[data-grant="{grant["id"]}"] button').click()
    admin.once('dialog', lambda d: d.accept())
    save('revoke_grant')
    state = admin.request.get(url, headers=headers).json()
    assert not any(g['id'] == grant['id'] for g in state['grants'])
    admin.locator('#acl-teams').click()
    admin.locator('[data-dept=SEC]').click()
    admin.locator('#acl-team-specific').check()
    expect(card).to_have_count(0)
    admin.locator('#acl-users').click()
    admin.locator(f'[data-user="{subject}"]').click()
    admin.locator('#acl-switch').click()
    expect(admin.locator('#vrf option')).to_have_text(['lab'])
    expect(admin.locator('#map button:enabled')).to_have_count(128)


def exercise(browser, base):
    errors = []
    person = browser.new_page(viewport={'width': 1366, 'height': 920})
    admin = browser.new_page(viewport={'width': 360, 'height': 780})
    for page in [person, admin]:
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto(base)
        expect(page.locator('#ip')).to_have_text('10.10.10.2')
        expect(page.locator('#my-access')).to_be_visible()
    person.locator('#my-access summary').click()
    expect(person.locator('#my-access')).to_contain_text('네트워크 운영')
    expect(person.locator('#my-access')).to_contain_text('상속')
    person.locator('#permission-filter').select_option('history')
    expect(person.locator('#access-rules')).not_to_contain_text('신청')
    person.locator('#permission-filter').select_option('request')
    expect(person.locator('#access-rules')).not_to_contain_text('네트워크 운영')
    person.locator('#actor').select_option('viewer')
    expect(person.locator('#map button:enabled')).to_have_count(128)
    expect(person.locator('#history')).to_be_hidden()
    expect(person.locator('#my-access')).not_to_contain_text('네트워크 운영')
    admin.locator('#actor').select_option('access')
    expect(admin.locator('#access-console')).to_contain_text('네트워크 운영')
    expect(admin.locator('#views')).to_be_hidden()
    expect(admin.locator('#rail #acl-groups')).to_have_attribute('aria-pressed', 'true')
    expect(admin.locator('#rail #review')).to_be_hidden()
    admin.set_viewport_size({'width': 1366, 'height': 820})
    admin.locator('#rail-toggle').press('Enter')
    admin.get_by_role('button', name='팀별 권한', exact=True).press('Enter')
    expect(admin.locator('#acl-search')).to_be_focused()
    admin.locator('#acl-search').fill('SEC')
    expect(admin.locator('#acl-team-summary')).to_contain_text('부서 지정')
    admin.locator('#rail-toggle').press('Enter')
    expect(admin.locator('#acl-search')).to_have_value('SEC')
    expect(admin.locator('#rail #acl-teams')).to_have_attribute('aria-pressed', 'true')
    expect(admin.locator('.acl-heading h2')).to_have_text('팀별 권한')
    admin.evaluate('window.scrollTo(0, document.documentElement.scrollHeight)')
    admin.locator('#acl-users').press('Enter')
    expect(admin.locator('.acl-heading h2')).to_have_text('사용자 관리')
    expect(admin.locator('#acl-search')).to_be_in_viewport()
    admin.locator('#acl-teams').press('Enter')
    expect(admin.locator('#acl-search')).to_have_value('SEC')
    admin.set_viewport_size({'width': 360, 'height': 780})
    admin.locator('#rail #acl-groups').click()
    expect(admin.locator('.acl-heading h2')).to_have_text('그룹 관리')
    expect(admin.locator('#workspace')).to_be_hidden()
    expect(admin.locator('#map button')).to_have_count(0)
    assert admin.evaluate('document.documentElement.scrollWidth <= innerWidth')
    url = base + '/api/v2/access'
    headers = {'Authorization': 'Bearer demo-access'}
    directory = admin.request.get(url, headers=headers).json()
    viewer = next(u for u in directory['users'] if u['subject'] == 'viewer')

    def update(groups):
        revision = admin.request.get(url, headers=headers).json()['revision']
        result = admin.request.post(url, headers=headers, data={**viewer, 'op': 'update_user',
            'groups': groups, 'reason': '브라우저 격리', 'revision': revision})
        assert result.ok, result.text()[:150]

    try:
        # Refresh must not reinterpret a previously selected lab address in core.
        bookmark = person.url
        assert parse_qs(urlsplit(bookmark).query)['vrf'] == ['lab']
        reads = []

        def record_map(request):
            target = urlsplit(request.url)
            if target.path in ('/api/v2/addresses', '/api/v2/rollups'):
                reads.append((target.path, parse_qs(target.query).get('vrf')))

        person.on('request', record_map)
        update(['security-team'])
        person.locator('#refresh').click()
        expect(person.locator('#vrf option')).to_have_text(['core'])
        expect(person.locator('#search-error')).to_contain_text('링크의 VRF를 조회할 수 없습니다')
        expect(person.locator('#workspace')).to_be_hidden()
        expect(person.locator('#map button')).to_have_count(0)
        expect(person.locator('#query')).to_have_value('')
        assert person.url == bookmark and not reads
        person.locator('#query').fill('10.10.10.0/24')
        person.locator('#query').press('Enter')
        expect(person.locator('#map button:enabled')).to_have_count(1)
        expect(person.locator('#ip')).to_have_text('10.10.10.2')
        expect(person.locator('#search-error')).to_be_empty()
        assert reads == [('/api/v2/addresses', ['core'])]
        assert parse_qs(urlsplit(person.url).query)['vrf'] == ['core']
        person.remove_listener('request', record_map)
        expect(person.locator('#history')).to_be_visible()
        expect(person.locator('#request')).to_be_hidden()
        person.locator('#show-plan').click()
        expect(person.locator('#plan-total')).to_have_text('1')
        expect(person.locator('#plan-rows')).to_contain_text('SEC')
        update([])
        person.locator('[data-basis=using]').click()
        expect(person.locator('#planning')).to_be_empty()
        expect(person.locator('#plan-time')).to_be_empty()
        expect(person.locator('#views')).to_be_hidden()
        person.locator('#refresh').click()
        expect(person.locator('#message')).to_contain_text('조회 권한')
        expect(person.locator('#workspace')).to_be_hidden()
        expect(person.locator('#vrf option')).to_have_count(0)
        expect(person.locator('#access-console')).to_be_empty()
    finally:
        update(viewer['groups'])
    policy_journey(admin, url, headers)
    admin.locator('#actor').select_option('security')
    expect(admin.locator('#map button:enabled')).to_have_count(1)
    expect(admin.locator('#rail #acl-groups, #rail #acl-teams, #rail #acl-users')).to_have_count(0)
    expect(admin.locator('#rail #show-map')).to_have_attribute('aria-pressed', 'true')
    expect(admin.locator('#access-console')).to_be_empty()
    expect(admin.locator('#main')).not_to_contain_text('네트워크 운영')
    assert not errors, errors
    person.close()
    admin.close()


def main():
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise SystemExit('disposable DB required')
    with serve(writes=True) as base, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        try:
            draft_conflicts(browser, base)
            exercise(browser, base)
            recipient_conflicts(browser, base)
            history_journey(browser, base)
            print('PASS access management and isolated sessions', browser.version)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
