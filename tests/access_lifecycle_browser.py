"""Exercise the lifecycle controls after ordinary HTTPS first-use setup."""
from playwright.sync_api import expect


def exercise(page, base):
    path = base + '/api/v2/access'
    writes = []
    questions = []

    def notice(req):
        if req.method == 'POST' and req.url == path:
            writes.append(req.post_data_json['op'])

    def confirm(dialog):
        questions.append(dialog.message)
        dialog.accept()

    def save(op, *, cancel_first=False):
        dialog = page.locator('#acl-dialog')
        page.locator('#acl-reason').fill('관리 기능 인수')
        assert dialog.evaluate('d => d.scrollWidth <= d.clientWidth')
        before = len(writes)
        if cancel_first:
            page.once('dialog', lambda question: question.dismiss())
            with page.expect_event('dialog'):
                page.locator('#acl-save').click()
            expect(dialog).to_be_visible()
            assert len(writes) == before
        page.on('dialog', confirm)
        try:
            with page.expect_response(path) as reply:
                page.locator('#acl-save').click()
        finally:
            page.remove_listener('dialog', confirm)
        assert reply.value.ok and writes[before:] == [op], (op, reply.value.status)
        expect(dialog).to_have_count(0)
        return reply.value.json()

    page.on('request', notice)
    page.reload()
    page.locator('#acl-teams').click()
    page.locator('#acl-create-department').click()
    page.locator('#acl-id').fill('LIFE')
    page.locator('#acl-name').fill('검증팀')
    save('create_department')
    page.locator('[data-dept=LIFE]').click()
    expect(page.locator('#acl-edit-department')).to_be_enabled()
    page.locator('#acl-edit-department').click()
    page.locator('#acl-name').fill('운영검증팀')
    save('update_department')
    expect(page.locator('[data-dept=LIFE]')).to_contain_text('운영검증팀')
    page.locator('#acl-groups').click()
    for group, parent in [('life', ''), ('junior', 'life')]:
        page.locator('#acl-create-group').click()
        page.locator('#acl-id').fill(group)
        page.locator('#acl-name').fill('그룹 ' + group)
        page.locator('#acl-parent').select_option(parent)
        save('create_group')
    page.locator('#acl-users').click()
    page.locator('#acl-create-user').click()
    page.locator('#acl-id').fill('lifeuser')
    page.locator('#acl-name').fill('관리 기능 시험자')
    page.locator('#acl-memberships input[value=life]').check()
    save('create_user')
    page.locator('#acl-groups').click()
    page.locator('[data-group=life]').click()
    page.locator('#acl-add-grant').click()
    page.locator('#acl-grant-vrf').select_option('west-hq')
    page.locator('#acl-cidr').fill('172.20.32.4/32')
    page.locator('#acl-department').select_option('LIFE')
    state = save('add_grant')
    rule, = [g for g in state['grants'] if g['group_id'] == 'life']
    page.locator(f'#acl-rights [data-edit-grant="{rule["id"]}"]').click()
    expect(page.locator('#acl-cidr')).to_have_value(rule['cidr'])
    page.locator('#acl-actions [value=history]').check()
    state = save('update_grant')
    assert [g for g in state['grants'] if g['group_id'] == 'life'] == [rule | {'actions': ['history', 'read']}]
    page.set_viewport_size({'width': 360, 'height': 780})
    page.locator('#acl-dissolve-group').click()
    expect(page.locator('#acl-dialog')).to_contain_text('lifeuser')
    expect(page.locator('#acl-dialog')).to_contain_text('junior')
    saved = save('dissolve_group', cancel_first=True)
    assert not any(g['id'] == 'life' for g in saved['groups'])
    assert next(g for g in saved['groups'] if g['id'] == 'junior')['parent_id'] is None
    assert next(u for u in saved['users'] if u['subject'] == 'lifeuser')['groups'] == []
    assert all(g['id'] != rule['id'] for g in saved['grants'])
    page.locator('#acl-users').click()
    page.locator('[data-user=lifeuser]').click()
    page.locator('#acl-delete-user').click()
    save('delete_user', cancel_first=True)
    expect(page.locator('[data-user=lifeuser]')).to_have_count(0)
    page.locator('#acl-teams').click()
    page.locator('[data-dept=LIFE]').click()
    page.locator('#acl-delete-department').click()
    save('delete_department', cancel_first=True)
    expect(page.locator('[data-dept=LIFE]')).to_have_count(0)
    page.reload()
    with page.expect_response('**/api/v2/access/history*') as reply:
        page.locator('#acl-history-open').click()
    assert reply.value.ok
    events = reply.value.json()['items']
    assert [e['op'] for e in events[:4]] == ['delete_department', 'delete_user', 'dissolve_group', 'update_grant']
    for index, text in enumerate(['운영검증팀', 'lifeuser', 'junior', '이력']):
        row = page.locator('#acl-audit details').nth(index)
        row.locator('summary').first.click()
        expect(row).to_contain_text(text)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    state = page.request.get(path).json()
    assert all(u['subject'] != 'lifeuser' for u in state['users'])
    assert all(d['code'] != 'LIFE' for d in state['departments'])
    assert len(questions) >= 3
    page.remove_listener('request', notice)
    page.set_viewport_size({'width': 1366, 'height': 880})
    print('PASS HTTPS lifecycle: team rename, rule edit, linked group cleanup, user/team deletion, cancel, mobile and history')
