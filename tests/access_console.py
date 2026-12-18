"""Standalone Chromium fixture for the access module; no server or credentials needed."""
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'
TIME = '2026-01-02T03:04:05Z'
UNTRUSTED = '<img src=x onerror=alert(1)>'
HTML = '''<!doctype html><html lang="ko"><meta charset="utf-8">
<link rel="stylesheet" href="/live.css"><link rel="stylesheet" href="/access.css">
<main class="wrap"><section id="access-console" class="wrap"></section></main>
<script type="module">
import {mountAccess} from '/access.js';
window.calls = [];
window.switches = [];
window.dispose = mountAccess(document.querySelector('section'),
    (channel, path, params, done, fail, payload) => {
        if (channel !== 'access' || path !== 'access' || params !== null) throw Error('wrong API');
        calls.push({done, fail, payload});
    }, subject => switches.push(subject));
</script></html>'''


def snapshot():
    return dict(as_of=TIME, revision=7, write_enabled=True, groups=[
        dict(id='access-admin', name='관리자', parent_id=None, protected=True),
        dict(id='net', name='네트워크', parent_id=None, protected=False),
        dict(id='ops', name='운영팀', parent_id='net', protected=False),
        dict(id='east', name='동부', parent_id='ops', protected=False),
        dict(id='lab', name=UNTRUSTED, parent_id=None, protected=False),
    ], users=[
        dict(subject='access', name='관리자', enabled=True, groups=['access-admin']),
        dict(subject='kim', name='김담당', enabled=True, groups=['east', 'ops']),
        dict(subject='park', name='박담당', enabled=False, groups=['east']),
    ], grants=[
        dict(id=1, group_id='net', vrf='core', cidr='10.10.0.0/16', department_code=None,
             actions=['read', 'history']),
        dict(id=2, group_id='ops', vrf='lab', cidr='10.10.2.0/24', department_code='QA',
             actions=['read', 'approve']),
    ], vrfs=['core', 'lab'], departments=[dict(code='QA', name='품질')], audit=[
        dict(revision=7, actor='access', op='update_group', reason=UNTRUSTED, at=TIME, target='ops'),
    ])


def serve(route):
    path = urlsplit(route.request.url).path
    if path == '/':
        route.fulfill(body=HTML, content_type='text/html; charset=utf-8')
    elif path in ('/live.css', '/access.css', '/access.js') and (PORTAL / path[1:]).exists():
        route.fulfill(path=PORTAL / path[1:])
    else:
        route.abort()


def reply(page, data, index=-1):
    page.evaluate('([i, data]) => calls.at(i).done(data)', [index, data])


def no_overflow(page):
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#access-console, #access-console dialog[open]').evaluate_all(
        'els => els.every(el => el.scrollWidth <= el.clientWidth)')


def inspect_rights(page):
    page.locator('[data-group="ops"]').click()
    assert not page.locator('#acl-login-overview').count()
    assert not page.locator('#acl-setup').count()
    assert not page.locator('[data-group="access-admin"], [data-user="access"], img').count()
    assert UNTRUSTED in page.locator('#acl-audit').inner_text()
    assert '김담당' in page.locator('#acl-affected').inner_text()
    assert '박담당' in page.locator('#acl-affected').inner_text()
    rights = page.locator('#acl-rights')
    assert '직접' in rights.locator('[data-grant="2"]').inner_text()
    assert '상속' in rights.locator('[data-grant="1"]').inner_text()
    page.locator('#acl-vrf').select_option('lab')
    assert '10.10.0.0/16' not in rights.inner_text() and '품질' in rights.inner_text()
    page.locator('#acl-vrf').select_option('')
    page.locator('#acl-action').select_option('history')
    assert '10.10.2.0/24' not in rights.inner_text() and '전체 부서' in rights.inner_text()
    page.locator('#acl-action').select_option('')
    page.set_viewport_size({'width': 360, 'height': 780})
    no_overflow(page)
    page.locator('#acl-users').click()
    page.locator('[data-user="kim"]').click()
    assert rights.locator('[data-grant]').count() == 2  # multiple paths, each grant once
    page.locator('#acl-switch').click()
    assert page.evaluate('switches') == ['kim']
    page.locator('[data-user="park"]').click()
    assert page.locator('#acl-switch').is_disabled() and not rights.locator('[data-grant]').count()
    no_overflow(page)
    page.set_viewport_size({'width': 1280, 'height': 850})
    page.locator('#acl-groups').click()
    assert page.evaluate('calls.length') == 1


def submit(page, data, op, *, confirm=False, **fields):
    save = page.locator('#acl-save')
    page.locator('#acl-reason').fill('  조직 개편  ')
    before = page.evaluate('calls.length')
    if confirm:
        page.once('dialog', lambda dialog: dialog.dismiss())
        save.click()
        assert page.evaluate('calls.length') == before
        page.once('dialog', lambda dialog: dialog.accept())
    save.click()
    assert page.evaluate('calls.length') == before + 1
    assert page.evaluate('calls.at(-1).payload') == dict(op=op, revision=data['revision'], reason='조직 개편', **fields)
    assert save.is_disabled() and page.locator('#acl-reload').is_disabled()
    page.evaluate('document.querySelector("#acl-save").form.requestSubmit()')
    assert page.evaluate('calls.length') == before + 1


def publish(page, data):
    data['revision'] += 1
    reply(page, data)
    assert not page.locator('dialog[open]').count()
    assert f"버전 {data['revision']}" in page.locator('#access-console').inner_text()


def edit_groups(page, data):
    assert page.locator('#acl-delete-group').is_disabled()  # populated ops
    page.locator('#acl-create-group').click()
    page.locator('#acl-id').fill('west')
    page.locator('#acl-name').fill('서부')
    assert page.locator('#acl-parent').input_value() == 'ops'
    assert not page.locator('#acl-parent option[value="access-admin"]').count()
    page.locator('#acl-reason').fill('   ')
    page.locator('#acl-save').click()
    assert page.evaluate('calls.length') == 1
    new = dict(id='west', name='서부', parent_id='ops')
    submit(page, data, 'create_group', **new)
    data['groups'].append(dict(new, protected=False))
    publish(page, data)
    assert page.locator('[data-group="west"][aria-current=true]').count()
    reply(page, snapshot(), 0)  # a duplicate callback from the initial GET
    assert page.locator('[data-group="west"]').count()
    page.locator('[data-group="ops"]').click()
    page.locator('#acl-edit-group').click()
    assert page.locator('#acl-id').is_disabled()
    assert page.locator('#acl-parent option').evaluate_all('opts => opts.map(o => o.value)') == ['', 'net', 'lab']
    page.locator('#acl-parent').select_option('lab')
    page.locator('#acl-name').fill('통합운영')
    changed = dict(id='ops', name='통합운영', parent_id='lab')
    submit(page, data, 'update_group', **changed)
    data['groups'][2].update(changed)
    publish(page, data)
    assert not page.locator('[data-grant="1"]').count()
    page.locator('[data-group="west"]').click()
    page.locator('#acl-delete-group').click()
    submit(page, data, 'delete_group', confirm=True, id='west')
    data['groups'].pop()
    publish(page, data)
    assert not page.locator('[data-group="west"]').count()
    page.locator('#acl-create-group').click()
    page.locator('#acl-id').fill('new')
    page.locator('#acl-name').fill('신규')
    page.locator('#acl-parent').select_option('')
    submit(page, data, 'create_group', id='new', name='신규', parent_id=None)
    total = page.evaluate('calls.length')
    page.evaluate("calls.at(-1).fail('정보가 변경됐거나 충돌했습니다. 새로고침 후 다시 확인하세요.')")
    assert '새로고침' in page.locator('#acl-status').inner_text()
    assert not page.locator('#acl-create-group:enabled').count()
    assert page.evaluate('calls.length') == total
    page.locator('#acl-reload').click()
    assert page.evaluate('calls.length') == total + 1 and not page.evaluate('calls.at(-1).payload')
    reply(page, dict(data, write_enabled=False))
    assert page.locator('#acl-create-group').is_disabled() and page.locator('#acl-edit-group').is_disabled()
    page.locator('#acl-reload').click()
    reply(page, data)


def edit_users(page, data):
    page.locator('#acl-users').click()
    page.locator('#acl-create-user').click()
    page.locator('#acl-id').fill('access')
    page.locator('#acl-name').fill('이담당')
    page.locator('#acl-reason').fill('신규 계정')
    before = page.evaluate('calls.length')
    page.locator('#acl-save').click()
    assert page.evaluate('calls.length') == before
    page.locator('#acl-id').fill('lee_1')
    assert not page.locator('#acl-memberships [value="access-admin"]').count()
    for group in ('ops', 'lab'):
        page.locator(f'#acl-memberships [value="{group}"]').check()
    assert page.evaluate('calls.length') == before
    user = dict(subject='lee_1', name='이담당', groups=['ops', 'lab'], enabled=True)
    submit(page, data, 'create_user', **user)
    data['users'].append(user)
    publish(page, data)
    assert page.locator('[data-user="lee_1"][aria-current=true]').count()
    assert page.locator('[data-grant="2"]').count() and not page.locator('[data-grant] button').count()
    page.locator('#acl-edit-user').click()
    assert page.locator('#acl-id').is_disabled()
    page.locator('#acl-enabled').uncheck()
    user.update(enabled=False)
    submit(page, data, 'update_user', confirm=True, **user)
    publish(page, data)
    assert page.locator('#acl-switch').is_disabled() and not page.locator('[data-grant]').count()
    page.locator('#acl-edit-user').click()
    page.locator('#acl-enabled').check()
    for group in user['groups']:
        page.locator(f'#acl-memberships [value="{group}"]').uncheck()
    user.update(enabled=True, groups=[])
    submit(page, data, 'update_user', **user)
    publish(page, data)
    assert not page.locator('[data-grant]').count()
    page.locator('#acl-switch').click()
    assert page.evaluate('switches.at(-1)') == user['subject']
    page.locator('#acl-groups').click()


def edit_grants(page, data):
    page.locator('[data-group="ops"]').click()
    page.locator('#acl-add-grant').click()
    page.set_viewport_size({'width': 320, 'height': 690})
    no_overflow(page)
    read = page.locator('#acl-actions input[value="read"]')
    assert read.is_checked() and read.is_disabled()
    page.locator('#acl-grant-vrf').select_option('lab')
    page.locator('#acl-actions input[value="request"]').check()
    page.locator('#acl-reason').fill('변경')
    before = page.evaluate('calls.length')
    for cidr in ('10.11.0.0/16', '10.10.3.1/24', '10.10.0.0/15', '10.10.256.0/24'):
        page.locator('#acl-cidr').fill(cidr)
        page.locator('#acl-save').click()
        assert 'CIDR' in page.locator('#acl-error').inner_text()
    assert page.evaluate('calls.length') == before
    page.locator('#acl-cidr').fill('10.10.3.0/24')
    grant = dict(group_id='ops', vrf='lab', cidr='10.10.3.0/24', department_code=None, actions=['read', 'request'])
    submit(page, data, 'add_grant', **grant)
    data['grants'].append(dict(grant, id=3))
    publish(page, data)
    page.locator('[data-group="east"]').click()
    assert '상속' in page.locator('[data-grant="3"]').inner_text()
    assert not page.locator('[data-grant="3"] button').count()
    page.locator('[data-group="ops"]').click()
    page.locator('[data-grant="3"] button').click()
    assert '10.10.3.0/24' in page.locator('#acl-dialog').inner_text()
    submit(page, data, 'revoke_grant', confirm=True, id=3)
    data['grants'].pop()
    publish(page, data)
    assert not page.locator('[data-grant="3"]').count()
    page.locator('#acl-add-grant').click()
    page.locator('#acl-cidr').fill('10.10.3.1/32')
    page.locator('#acl-department').select_option('QA')
    grant.update(vrf='core', cidr='10.10.3.1/32', department_code='QA', actions=['read'])
    submit(page, data, 'add_grant', **grant)
    data['grants'].append(dict(grant, id=4))
    publish(page, data)
    no_overflow(page)
    page.locator('#acl-reload').click()
    reply(page, dict(data, write_enabled=False))
    assert page.locator('#acl-add-grant').is_disabled() and page.locator('[data-grant="4"] button').is_disabled()
    page.locator('#acl-users').click()
    assert page.locator('#acl-create-user').is_disabled() and page.locator('#acl-edit-user').is_disabled()


def inspect_limits(page, data):
    page.locator('#acl-reload').click()
    full = dict(data, groups=data['groups'].copy(), users=data['users'].copy(), revision=data['revision'] + 1)
    for i in range(8):
        full['groups'].append(dict(id=f'chain-{i}', parent_id=f'chain-{i-1}' if i else None,
                                   name='가' * 60, protected=False))
    full['users'].append(dict(subject='limit', name='김' * 60, enabled=True, groups=[f'chain-{i}' for i in range(8)]))
    reply(page, full)
    search = page.locator('#acl-search')
    search.fill('limit')
    page.locator('[data-user="limit"]').click()
    assert not page.locator('[data-user="kim"]').is_visible()
    page.locator('#acl-edit-user').click()
    no_overflow(page)
    assert page.locator('#acl-memberships [value="ops"]').is_disabled()
    page.locator('#acl-memberships [value="chain-0"]').uncheck()
    assert page.locator('#acl-memberships [value="ops"]').is_enabled()
    page.keyboard.press('Escape')
    page.locator('#acl-groups').click()
    search.fill('chain-7')
    assert page.locator('[data-group="chain-0"]').is_visible()  # ancestor context
    page.locator('[data-group="chain-7"]').click()
    no_overflow(page)
    page.locator('#acl-create-group').click()
    assert not page.locator('#acl-parent option[value="chain-7"]').count()
    assert page.locator('#acl-parent option[value="chain-6"]').count()
    page.locator('#acl-id').fill('Invalid ID')
    assert not page.locator('#acl-id').evaluate('field => field.checkValidity()')
    no_overflow(page)
    page.locator('#acl-cancel').click()
    search.fill('')
    page.locator('[data-group="ops"]').click()
    page.locator('#acl-edit-group').click()
    assert not page.locator('#acl-parent option[value="chain-6"]').count()  # ops has a child
    page.locator('#acl-cancel').click()
    page.locator('#acl-reload').click()
    reply(page, data)  # valid but older snapshot
    assert not page.locator('#acl-edit-group').count() and '새로고침' in page.locator('#acl-status').inner_text()


def inspect_setup(page):
    page.evaluate('''async () => {
        const {mountAccess} = await import('/access.js');
        window.dispose = mountAccess(document.querySelector('section'),
            (channel, path, params, done, fail, payload) => calls.push({done, fail, payload}), null);
    }''')
    data = snapshot()
    data['write_enabled'] = False
    data['logins'] = [{'subject': u['subject'], 'state': 'SET', 'active_sessions': 0, 'last_login_at': None}
                      for u in data['users'] if u['subject'] != 'access']
    data['grants'][0]['actions'] = ['read', 'request', 'approve']
    reply(page, data)
    page.locator('#acl-setup summary').click()
    ready = page.locator('#setup-readiness')
    assert '신청 1명 · 승인 1명' in ready.inner_text() and '별도 승인자' in ready.inner_text()
    assert page.locator('#acl-setup button:enabled').evaluate_all('els => els.map(e=>e.id)') == ['setup-copy']
    page.locator('#setup-vrf').select_option('lab')
    assert '신청 0명 · 승인 0명' in ready.inner_text()
    page.locator('#acl-reload').click()
    data['grants'][1]['cidr'] = '10.10.0.0/16'
    reply(page, data)
    assert '신청 0명 · 승인 0명' in ready.inner_text()  # still department-restricted
    for key, size in [('vrfs', 129), ('departments', 257)]:
        page.locator('#acl-reload').click()
        reply(page, {**data, key: [data[key][0]] * size})
        assert not page.locator('#acl-setup').count(), key
    page.evaluate('dispose()')


def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        page = browser.new_page(locale='ko-KR')
        errors = []
        page.on('pageerror', lambda exc: errors.append(str(exc)))
        page.set_default_timeout(3000)
        page.route('**/*', serve)
        page.goto('https://fixture.invalid/')
        assert page.evaluate('window.calls?.length === 1 && !calls[0].payload'), 'missing access GET'
        data = snapshot()
        reply(page, data)
        inspect_rights(page)
        edit_groups(page, data)
        edit_users(page, data)
        edit_grants(page, data)
        inspect_limits(page, data)
        page.locator('#acl-reload').click()
        page.evaluate('dispose()')
        reply(page, data)
        assert not page.locator('#access-console > *').count()
        inspect_setup(page)
        assert not errors, errors
        browser.close()
    print('access_console: OK')


if __name__ == '__main__':
    main()
