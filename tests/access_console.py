"""Standalone Chromium fixture for the access module; no server or credentials needed."""
import os
from ipaddress import IPv4Network
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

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
        if (channel === 'access' && path === 'access/history' && !payload) {
            calls.push({done, fail, params});
            return;
        }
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
             actions=['approve', 'read']),
    ], vrfs=['core', 'lab'], vrf_scopes={'core': '10.10.0.0/16', 'lab': '10.10.0.0/16'},
        departments=[dict(code='QA', name='품질')], audit=[
        dict(revision=7, actor='access', op='update_group', reason=UNTRUSTED, at=TIME, target='ops'),
    ])


def serve(route):
    path = urlsplit(route.request.url).path
    if path == '/':
        route.fulfill(body=HTML, content_type='text/html; charset=utf-8')
    elif path in ('/live.css', '/access.css', '/access.js', '/access_history.js', '/metrics.js') and (PORTAL / path[1:]).exists():
        route.fulfill(path=PORTAL / path[1:])
    else:
        route.abort()


def reply(page, data, index=-1):
    page.evaluate('([i, data]) => calls.at(i).done(data)', [index, data])


def no_overflow(page):
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('#access-console, #access-console dialog[open], #acl-setup[open] .setup-step, '
                        '#acl-audit details[open] .acl-delta').evaluate_all(
        'els => els.every(el => el.scrollWidth <= el.clientWidth)')


def inspect_directory_scopes(page):
    data = snapshot()
    missing = data.copy()
    scopes = missing.pop('vrf_scopes')
    reply(page, data)
    assert page.locator('#acl-add-grant').is_enabled()
    # Every prefix, including the exclusive upper bound one past the last IPv4 address.
    scopes_by_vrf = {f'v{n}': str(IPv4Network(('255.255.255.255', n), strict=False)) for n in range(33)}
    grants = [dict(data['grants'][0], id=i, vrf=v, cidr=scope)
              for i, (v, scope) in enumerate(scopes_by_vrf.items(), 1)]
    page.locator('#acl-reload').click()
    reply(page, dict(data, vrfs=list(scopes_by_vrf), vrf_scopes=scopes_by_vrf, grants=grants))
    assert page.locator('#acl-add-grant:enabled').count() == 1, '정규 IPv4 /0~32를 허용해야 합니다.'
    page.locator('#acl-add-grant').click()
    assert '0.0.0.0/0' in page.locator('#acl-dialog').inner_text()
    page.locator('#acl-grant-vrf').select_option('v32')
    assert '255.255.255.255/32' in page.locator('#acl-dialog').inner_text()
    assert '/16~32' not in page.locator('#acl-dialog').inner_text()
    page.keyboard.press('Escape')
    for bad in [missing, dict(data, vrfs=['core', 'core']), dict(data, vrfs=[], grants=[], vrf_scopes=[]),
                dict(data, vrf_scopes={'core': scopes['core']}), dict(data, vrf_scopes=dict(scopes, spare=scopes['lab'])),
                dict(data, vrf_scopes={'core': scopes['core'], 'other': scopes['lab']}),
                *(dict(data, vrf_scopes=dict(scopes, lab=value)) for value in (
                    None, [scopes['lab']], '10.10.1.0/16', '10.10.2.0/25', '010.10.0.0/16', '256.10.0.0/16',
                    '0.0.0.0/00', '1.0.0.0/0', '10.10.2.0/33', '0.0.0.0/+0', '0.0.0.0/0\n',
                    '10.10.0.0/16 ', '::/16', '172.20.0.0/16'))]:  # last case contradicts the lab grant
        page.locator('#acl-reload').click()
        reply(page, bad)
        assert '새로고침' in page.locator('#acl-status').inner_text(), bad.get('vrf_scopes')
        assert not page.locator('#acl-add-grant, #acl-create-group, #acl-history-open:visible').count()
    assert page.evaluate('calls.every(c => !c.payload)')
    page.reload()


def inspect_rights(page):
    page.locator('[data-group="ops"]').click()
    assert not page.locator('#acl-login-overview').count()
    assert not page.locator('#acl-setup').count()
    assert not page.locator('#setup-vrf-expand').count()
    assert page.locator('#access-console small').filter(has_text='VRF 등록과 관리망 확장은 계정 모드').is_visible()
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


def inspect_trace(page):
    assert '직접 부여 1건 · 상속 1건' in page.locator('#acl-rule-summary').inner_text()
    page.locator('#acl-children [data-link=east]').press('Enter')
    assert '상속 2건' in page.locator('#acl-rule-summary').inner_text()
    assert page.locator('#acl-lineage button').count() == 2
    page.locator('#acl-department-filter').select_option('*')
    assert page.locator('#acl-rights [data-grant]').count() == 1
    assert page.locator('#acl-origin-links [data-link=net]').is_visible()
    page.locator('#acl-department-filter').select_option('QA')
    assert page.locator('#acl-rights [data-grant]').count() == 2
    page.locator('#acl-specific').check()
    assert not page.locator('#acl-rights [data-grant="1"], [data-grant] button').count()
    page.locator('#acl-origin-links [data-link=ops]').click()
    assert page.locator('[data-group=ops][aria-current=true]').is_visible()
    assert page.locator('#acl-specific').is_checked()
    assert page.locator('[data-grant="2"] button').is_enabled()
    page.locator('#acl-add-grant').click()
    assert page.locator('#acl-department').input_value() == 'QA'
    page.keyboard.press('Escape')
    page.locator('#acl-affected button').filter(has_text='김담당').click()
    assert page.locator('#acl-department-filter').input_value() == 'QA' and page.locator('#acl-specific').is_checked()
    page.locator('#acl-rights-reset').click()
    assert '네트워크 › 운영팀 › 동부 · east' in page.locator('#acl-direct').inner_text()
    assert '소속 그룹 1건 · 상속 1건' in page.locator('#acl-rule-summary').inner_text()
    assert '소속 그룹' in page.locator('[data-grant="2"] .acl-source').inner_text()
    page.locator('#acl-edit-user').click()
    preview = page.locator('#acl-membership-preview')
    assert '적용 규칙 2건' in preview.inner_text()
    page.locator('#acl-memberships [value=ops]').uncheck()
    assert '적용 규칙 2건' in preview.inner_text()  # inherited through east
    preview.locator('summary').click()
    assert '10.10.2.0/24' in preview.inner_text() and '운영팀' in preview.inner_text()
    page.locator('#acl-enabled').uncheck()
    assert '적용 규칙 0건' in preview.inner_text() and '10.10.' not in preview.inner_text()
    page.locator('#acl-memberships [value=east]').uncheck()
    page.locator('#acl-enabled').check()
    assert '적용 규칙 0건' in preview.inner_text()
    page.keyboard.press('Escape')
    page.locator('#acl-action').select_option('history')
    page.locator('#acl-direct [data-link=ops]').click()
    assert page.locator('#acl-action').input_value() == 'history'
    assert page.locator('#acl-department-filter').input_value() == ''
    page.locator('#acl-lineage [data-link=net]').click()
    assert page.locator('#acl-action').input_value() == 'history'
    page.locator('#acl-children [data-link=ops]').click()
    assert page.locator('#acl-action').input_value() == 'history'
    page.locator('#acl-rights-reset').click()
    assert page.evaluate('calls.length') == 1


def inspect_teams(page):
    # One user belongs to two nested groups. Two source rules, not four;
    # a disabled teammate never contributes to the active user count.
    page.locator('#acl-reload').click()
    data = snapshot()
    data['departments'].insert(0, {'code': 'QA-OPS', 'name': '품질운영'})
    data['departments'].append({'code': 'OPS', 'name': '운영지원팀'})
    data['write_enabled'] = False
    reply(page, data)
    before = page.evaluate('calls.length')
    page.get_by_role('button', name='팀별 권한', exact=True).press('Enter')
    search = page.get_by_role('searchbox', name='부서명 또는 코드 검색')
    search.fill('qa')
    assert page.locator('[data-dept="QA"][aria-current=true]').is_visible()
    summary = page.locator('#acl-team-summary')
    assert page.locator('#acl-team-add-grant').is_disabled()  # read-only directory
    assert all(s in summary.inner_text() for s in ['대상 그룹 3개', '활성 사용자 1명', '부서 지정 1건', '전체 부서 1건'])
    group = page.locator('[data-effective-group=east]')
    assert '부서 지정 포함' in group.locator('.acl-team-head').inner_text()
    assert '전체 부서만' in page.locator('[data-effective-group=net] .acl-team-head').inner_text()
    assert '네트워크 › 운영팀 › 동부' in group.inner_text()
    assert group.locator('[data-rule]').count() == 2
    assert '운영팀' in group.locator('[data-rule="2"]').inner_text()
    assert '품질' in group.locator('[data-rule="2"]').inner_text()
    assert '전체 부서' in group.locator('[data-rule="1"]').inner_text()
    assert '직접' in page.locator('[data-effective-group=ops] [data-rule="2"]').inner_text()
    page.locator('#acl-team-action').select_option('approve')
    assert page.locator('[data-effective-group]').count() == 2
    assert not page.locator('[data-effective-group] [data-rule="1"]').count()
    page.locator('#acl-team-vrf').select_option('core')
    assert not page.locator('[data-effective-group]').count()  # never combine core with lab approval
    assert '일치하는 권한' in page.locator('#acl-team-results').inner_text()
    page.locator('#acl-team-vrf').select_option('lab')
    page.locator('#acl-team-specific').check()
    group.get_by_role('button', name='동부 · east 그룹 보기').press('Enter')
    assert page.locator('[data-group=east][aria-current=true]').is_visible()
    assert page.locator('#acl-edit-group').is_disabled()
    assert page.locator('#acl-department-filter').input_value() == 'QA' and page.locator('#acl-specific').is_checked()
    assert page.locator('#acl-action').input_value() == 'approve' and page.locator('#acl-vrf').input_value() == 'lab'
    assert page.locator('#acl-rights [data-grant]').count() == 1
    page.locator('#acl-origin-links [data-link=ops]').press('Enter')
    assert page.locator('[data-grant="2"] button').is_disabled()
    page.locator('#acl-team-back').click()
    assert search.input_value() == 'qa' and page.locator('#acl-team-specific').is_checked()
    assert page.locator('#acl-team-vrf').input_value() == 'lab'
    assert page.locator('#acl-team-action').input_value() == 'approve'
    search.fill('운영지원')
    assert not page.locator('[data-effective-group]').count()
    page.locator('#acl-team-reset').click()
    assert '부서 지정 0건' in summary.inner_text() and '전체 부서 1건' in summary.inner_text()
    assert not page.locator('[data-rule="2"]').count()
    search.fill('결과 없음')
    assert not page.locator('[data-effective-group], #acl-team-summary').count()
    assert not page.locator('#acl-team-add-grant').count()
    search.fill('qa')
    for width in (320, 768, 1366):
        page.set_viewport_size({'width': width, 'height': 800})
        no_overflow(page)
    assert page.evaluate('calls.length') == before
    # Department identifiers are case-sensitive, even though searches are not.
    data['departments'].append({'code': 'qa', 'name': '별도 부서'})
    page.locator('#acl-reload').click()
    reply(page, data)
    search.fill('')
    search.fill('qa')
    assert page.locator('[data-dept="qa"][aria-current=true]').is_visible()
    assert not page.locator('[data-rule="2"]').count()
    search.fill('QA')
    assert page.locator('[data-dept="QA"][aria-current=true]').is_visible()
    assert page.locator('[data-rule="2"]').count() == 2
    # Existing directory data need not follow the newer registration pattern.
    data['departments'].append({'code': '*', 'name': '기존 부서'})
    data['grants'].append({**data['grants'][1], 'id': 3, 'department_code': '*'})
    page.locator('#acl-reload').click()
    reply(page, data)
    search.fill('*')
    page.locator('[data-effective-group=ops] .acl-jump').click()
    page.locator('#acl-department-filter').select_option(label='전체 부서 규칙만')
    assert page.locator('[data-grant]').count() == 1
    assert page.locator('[data-grant="1"]').is_visible()
    page.locator('#acl-department-filter').select_option(label='기존 부서 · *')
    page.locator('#acl-specific').check()
    assert page.locator('[data-grant]').count() == 1 and page.locator('[data-grant="3"]').is_visible()
    page.locator('#acl-team-back').click()
    page.locator('#acl-reload').click()
    reply(page, dict(data, write_enabled=True))
    before = page.evaluate('calls.length')
    for code in ('*', 'qa'):
        search.fill(code)
        page.locator('#acl-team-add-grant').click()
        assert page.locator('#acl-department').input_value() == code
        assert page.locator('#acl-department').is_disabled()
        page.locator('#acl-cancel').click()
        assert search.input_value() == code and page.evaluate('calls.length') == before
    search.fill('QA')


def inspect_team_limits(page):
    data = snapshot()
    data['groups'].extend({'id': f'branch-{i}', 'name': '같은 이름', 'parent_id': 'net', 'protected': False}
                          for i in range(59))
    data['grants'].extend({'id': i + 3, 'group_id': 'net', 'vrf': 'core', 'cidr': f'10.10.1.{i}/32',
                           'department_code': None, 'actions': ['read']} for i in range(126))
    page.locator('#acl-reload').click()
    reply(page, data)
    before = page.evaluate('calls.length')
    assert '대상 그룹 62개' in page.locator('#acl-team-summary').inner_text()
    assert '전체 부서 127건' in page.locator('#acl-team-summary').inner_text()
    assert page.locator('#acl-team-add-grant').is_disabled()  # 128 grants
    assert page.locator('[data-effective-group]').count() == 6
    assert page.locator('[data-rule]').count() == 18
    page.get_by_role('button', name='다음 그룹').click()
    first = page.locator('[data-effective-group]').first
    key = first.get_attribute('data-effective-group')
    first.locator('summary').click()
    page.wait_for_function('document.querySelectorAll("[data-effective-group] details[open] [data-rule]").length === 124')
    page.set_viewport_size({'width': 320, 'height': 780})
    no_overflow(page)
    first.locator('.acl-jump').click()
    assert page.locator('[aria-current=true]').get_attribute('data-group') == key
    page.locator('#acl-team-back').click()
    assert first.get_attribute('data-effective-group') == key
    assert page.locator('[data-rule]').count() == 18
    assert page.evaluate('calls.length') == before


def edit_team_grant(page):
    page.reload()
    data = snapshot()
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 690})
    page.locator('[data-group=ops]').click()
    page.locator('#acl-teams').click()
    search = page.get_by_role('searchbox', name='부서명 또는 코드 검색')
    search.fill('품질')
    page.locator('[data-dept=QA]').click()
    page.locator('#acl-team-vrf').select_option('lab')
    page.locator('#acl-team-action').select_option('request')
    page.locator('#acl-team-specific').check()
    assert not page.locator('[data-effective-group]').count()
    add = page.get_by_role('button', name='이 부서에 권한 추가')
    assert add.is_visible(), '팀별 권한에서 기존 권한이 없는 그룹에도 권한을 추가할 수 있어야 합니다.'
    no_overflow(page)
    add.press('Enter')
    dialog = page.get_by_role('dialog', name='권한 추가')
    target = dialog.get_by_role('combobox', name='대상 그룹')
    assert target.input_value() == '' and target.evaluate('el => el === document.activeElement')
    assert target.locator('option').evaluate_all('opts => opts.map(o => o.value)') == ['', 'net', 'ops', 'east', 'lab']
    assert page.locator('#acl-department').input_value() == 'QA'
    assert not page.locator('#acl-department option[value=""]').count()
    assert page.locator('#acl-grant-vrf').input_value() == 'lab'
    assert not page.locator('#acl-cidr').input_value()
    assert page.locator('#acl-actions input:checked').evaluate_all('els => els.map(e => e.value)') == ['read']
    assert page.locator('#acl-actions [value=read]').is_disabled()
    page.locator('#acl-cidr').fill('10.10.3.0/24')
    page.locator('#acl-reason').fill('조직 개편')
    page.locator('#acl-save').click()
    assert target.evaluate('el => el.validity.valueMissing') and page.evaluate('calls.length') == 1
    target.select_option('lab')  # No direct or inherited permissions for this group.
    assert UNTRUSTED in dialog.inner_text() and not dialog.locator('img').count()
    assert f'{UNTRUSTED} · lab' in page.locator('#acl-grant-impact').inner_text()
    no_overflow(page)
    page.locator('#acl-actions [value=request]').check()
    assert page.evaluate('calls.length') == 1
    grant = {'group_id': 'lab', 'vrf': 'lab', 'cidr': '10.10.3.0/24',
             'department_code': 'QA', 'actions': ['read', 'request']}
    submit(page, data, 'add_grant', **grant)
    data['grants'].append(dict(grant, id=3))
    publish(page, data)
    assert search.input_value() == '품질' and page.locator('[data-dept=QA][aria-current=true]').is_visible()
    assert page.locator('#acl-team-vrf').input_value() == 'lab'
    assert page.locator('#acl-team-action').input_value() == 'request' and page.locator('#acl-team-specific').is_checked()
    assert page.locator('[data-effective-group=lab] [data-rule="3"]').is_visible()
    assert page.evaluate('calls.length') == 2
    no_overflow(page)

    # Changing the target under a team drill-down must not broaden the proposed grant.
    page.locator('[data-effective-group=lab] .acl-jump').click()
    page.locator('[data-group=net]').click()
    assert page.locator('#acl-department-filter').input_value() == 'QA', '그룹 이동 후 담당 부서가 초기화되었습니다.'
    assert page.locator('#acl-vrf').input_value() == 'lab'
    assert page.locator('#acl-action').input_value() == 'request' and page.locator('#acl-specific').is_checked()
    page.locator('#acl-vrf').select_option('core')
    page.locator('#acl-search').fill('east')
    page.locator('#acl-add-grant').click()
    assert page.locator('#acl-grant-vrf').input_value() == 'core'
    assert page.locator('#acl-department').input_value() == 'QA'
    page.keyboard.press('Escape')
    page.locator('#acl-team-back').click()
    assert page.locator('#acl-team-vrf').input_value() == 'lab'

    # A stale write must reopen in the same narrow editor for manual review.
    add.click()
    assert target.input_value() == ''
    target.select_option('ops')
    page.locator('#acl-cidr').fill('10.10.3.1/32')
    scoped = dict(grant, group_id='ops', cidr='10.10.3.1/32', actions=['read'])
    submit(page, data, 'add_grant', **scoped)
    page.evaluate("calls.at(-1).fail('다른 변경이 먼저 저장됐습니다.', 'POLICY_STALE')")
    page.locator('#acl-reload').click()
    data['revision'] += 1
    reply(page, data)
    page.locator('#acl-team-reset').click()
    page.locator('#acl-groups').click()
    page.locator('#acl-restore').click()
    assert page.locator('#acl-teams').get_attribute('aria-pressed') == 'true', '팀 초안이 그룹 관리로 이동했습니다.'
    assert target.input_value() == 'ops' and '네트워크 › 운영팀 · ops' in page.locator('#acl-grant-impact').inner_text()
    assert page.locator('#acl-department').is_disabled() and page.locator('#acl-department').input_value() == 'QA'
    assert page.locator('#acl-grant-vrf').input_value() == 'lab' and page.locator('#acl-cidr').input_value() == scoped['cidr']
    assert page.evaluate('calls.length') == 4
    submit(page, data, 'add_grant', **scoped)
    data['grants'].append(dict(scoped, id=4))
    publish(page, data)
    assert search.input_value() == '품질' and page.locator('#acl-team-specific').is_checked()
    assert page.locator('#acl-team-vrf').input_value() == 'lab' and page.locator('#acl-team-action').input_value() == 'request'
    assert not page.locator('[data-rule="4"]').count() and '필터' in page.locator('#acl-status').inner_text()
    page.locator('#acl-team-reset').click()
    assert page.locator('[data-effective-group=ops] [data-rule="4"]').is_visible()
    no_overflow(page)

    for missing in [{'vrfs': [], 'vrf_scopes': {}, 'grants': []},
                    {'groups': data['groups'][:1], 'users': data['users'][:1], 'grants': []}]:
        page.locator('#acl-reload').click()
        reply(page, dict(data, **missing))
        assert add.is_disabled()


def submit(page, data, op, *, confirm=False, **fields):
    save = page.locator('#acl-save')
    page.locator('#acl-reason').fill('  조직 개편  ')
    before = page.evaluate('calls.length')
    if confirm:
        page.once('dialog', lambda dialog: dialog.dismiss())
        with page.expect_event('dialog') as question:
            save.click()
        assert page.evaluate('calls.length') == before
        page.once('dialog', lambda dialog: dialog.accept())
    save.click()
    assert page.evaluate('calls.length') == before + 1
    assert page.evaluate('calls.at(-1).payload') == dict(op=op, revision=data['revision'], reason='조직 개편', **fields)
    assert save.is_disabled() and page.locator('#acl-reload').is_disabled()
    page.evaluate('document.querySelector("#acl-save").form.requestSubmit()')
    assert page.evaluate('calls.length') == before + 1
    if confirm:
        return question.value.message


def publish(page, data):
    data['revision'] += 1
    reply(page, data)
    assert not page.locator('dialog[open]').count()
    assert f"버전 {data['revision']}" in page.locator('#access-console').inner_text()


def check_edit_targets(page):
    search = page.locator('#acl-search')
    current = page.locator('.acl-directory [aria-current=true]')
    search.fill('EAST')
    assert page.locator('[data-group="ops"]').is_visible()  # ancestor, not the target
    assert current.get_attribute('data-group') == 'east'
    page.locator('#acl-create-group').click()
    assert page.locator('#acl-parent').input_value() == 'east'
    page.keyboard.press('Escape')
    search.fill('없는 그룹')
    assert not current.count() and not page.locator('.acl-detail button').count()
    assert '조건에 맞는 그룹' in page.locator('.acl-detail').inner_text()
    search.fill('ops')
    page.locator('#acl-edit-group').click()
    page.locator('#acl-reason').fill('조직 개편')
    page.locator('#acl-name').fill('  운영팀  ')
    page.locator('#acl-save').click()
    assert '변경된 내용' in page.locator('#acl-error').inner_text()
    page.keyboard.press('Escape')
    page.locator('#acl-users').click()
    search.fill('박담당')
    assert current.get_attribute('data-user') == 'park'
    assert page.locator('#acl-switch').is_disabled()
    search.fill('없는 사람')
    assert not current.count() and not page.locator('.acl-detail button').count()
    search.fill('kim')
    page.locator('#acl-edit-user').click()
    page.locator('#acl-reason').fill('소속 변경')
    page.locator('#acl-save').click()
    assert '변경된 내용' in page.locator('#acl-error').inner_text()
    page.locator('#acl-memberships [value=lab]').check()
    page.locator('#acl-name').fill('김\u200b담당')
    page.locator('#acl-save').click()
    assert '이름' in page.locator('#acl-error').inner_text()
    assert page.locator('#acl-memberships [value=lab]').is_checked()
    page.keyboard.press('Escape')
    page.locator('#acl-groups').click()
    assert search.input_value() == '' and current.get_attribute('data-group') == 'ops'
    assert page.evaluate('calls.length') == 1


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
    assert page.locator('[data-group="ops"][aria-current=true]').is_visible()
    page.locator('#acl-create-group').click()
    assert page.locator('#acl-parent').input_value() == 'ops'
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
    page.locator('#acl-vrf').select_option('lab')
    page.locator('#acl-search').fill('ops')
    page.locator('#acl-add-grant').click()
    assert page.locator('#acl-grant-vrf').input_value() == 'lab'
    page.locator('#acl-cidr').fill('10.10.2.0/24')
    page.locator('#acl-department').select_option('QA')
    page.locator('#acl-actions [value=approve]').check()
    page.locator('#acl-reason').fill('조직 개편')
    before = page.evaluate('calls.length')
    page.locator('#acl-save').click()
    assert page.evaluate('calls.length') == before
    assert '이미' in page.locator('#acl-error').inner_text()
    assert page.locator('#acl-reason').input_value() == '조직 개편'
    # Grants on the same scope with different actions are distinct.
    page.locator('#acl-actions [value=approve]').uncheck()
    page.locator('#acl-actions [value=request]').check()
    other = {'group_id': 'ops', 'vrf': 'lab', 'cidr': '10.10.2.0/24', 'department_code': 'QA', 'actions': ['read', 'request']}
    submit(page, data, 'add_grant', **other)
    data['grants'].append(dict(other, id=3))
    publish(page, data)
    assert '승인' in page.locator('[data-grant="2"] button').get_attribute('aria-label')
    revoke = page.locator('[data-grant="3"] button')
    assert '변경 요청' in revoke.get_attribute('aria-label')
    revoke.click()
    preview = page.get_by_role('region', name='권한 변화 미리보기')
    assert preview.is_visible(), '회수 확인 전에 사용자별 권한 변화가 필요합니다.'
    counts = preview.get_by_role('status').inner_text()
    assert '활성 1명' in counts and '비활성 1명 제외' in counts
    assert '새로 받음 0명' in counts and '잃음 1명' in counts and '다른 경로로 유지 1명' in counts
    assert preview.locator('summary').all_text_contents() == ['김담당 · kim', '비활성 사용자 보기']
    assert preview.locator('li').all_inner_texts() == [
        '잃음 · lab · 10.10.2.0/24 · 품질 · QA · 변경 요청',
        '다른 경로로 유지 · lab · 10.10.2.0/24 · 품질 · QA · 조회·통계',
    ]
    preview.locator('summary').last.press('Enter')
    assert '박담당 · park' in preview.inner_text()
    assert page.evaluate('calls.length') == before + 1  # only the prior add_grant
    submit(page, data, 'revoke_grant', confirm=True, id=3)
    data['grants'].pop()
    publish(page, data)
    assert page.locator('[data-grant="2"]').is_visible()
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


def preview_revoke(page):
    page.set_viewport_size({'width': 320, 'height': 690})
    data = snapshot()
    data['departments'].append({'code': 'qa', 'name': '검사'})
    data['grants'] = []

    def rule(group, cidr, dept, *actions, vrf='core'):
        data['grants'].append({'id': len(data['grants']) + 1, 'group_id': group, 'vrf': vrf, 'cidr': cidr,
                               'department_code': dept, 'actions': ['read', *actions]})

    def preview():
        page.reload()
        reply(page, data)
        page.locator('[data-grant="1"] button').click()
        rows = page.locator('#acl-impact li').all_inner_texts()
        no_overflow(page)
        page.keyboard.press('Escape')
        assert page.evaluate('calls.length') == 1
        return sorted(rows)

    rule('net', '10.10.2.0/24', 'QA', 'history', 'request', 'approve')
    rule('ops', '10.10.0.0/16', None)  # wider, but only for read
    rule('ops', '10.10.2.0/25', 'QA', 'history')
    rule('east', '10.10.2.128/25', 'QA', 'request')
    rule('east', '10.10.2.0/24', 'qa', 'approve')  # case-sensitive
    rule('ops', '10.10.2.0/24', 'QA', 'approve', vrf='lab')
    assert preview() == sorted([
        '잃음 · core · 10.10.2.128/25 · 품질 · QA · 이력',
        '잃음 · core · 10.10.2.0/25 · 품질 · QA · 변경 요청',
        '잃음 · core · 10.10.2.0/24 · 품질 · QA · 승인',
        '다른 경로로 유지 · core · 10.10.2.0/24 · 품질 · QA · 조회·통계',
        '다른 경로로 유지 · core · 10.10.2.0/25 · 품질 · QA · 이력',
        '다른 경로로 유지 · core · 10.10.2.128/25 · 품질 · QA · 변경 요청',
    ])
    data['grants'].clear()
    rule('net', '10.10.255.254/31', None)
    rule('ops', '10.10.255.255/32', 'QA')
    assert preview() == sorted([
        '잃음 · core · 10.10.255.254/32 · 전체 부서 · 조회·통계',
        '잃음 · core · 10.10.255.255/32 · 전체 부서(미지정 포함) 중 품질 · QA 제외 · 조회·통계',
        '다른 경로로 유지 · core · 10.10.255.255/32 · 품질 · QA · 조회·통계',
    ])
    data['grants'].clear()
    data['vrf_scopes']['core'] = '255.255.0.0/16'
    rule('net', '255.255.0.0/16', None)
    rule('ops', '255.255.255.255/32', None)
    rule('ops', '10.10.0.0/16', None, vrf='lab')
    assert preview() == sorted([
        '잃음 · core · 255.255.0.0–255.255.255.254 · 전체 부서 · 조회·통계',
        '다른 경로로 유지 · core · 255.255.255.255/32 · 전체 부서 · 조회·통계',
    ])
    data['grants'].clear()
    data['vrf_scopes']['core'] = '0.0.0.0/0'
    rule('net', '0.0.0.0/0', None, 'history')
    rule('ops', '128.0.0.0/1', None)
    rule('east', '0.0.0.0/32', None)
    assert preview() == sorted([
        '잃음 · core · 0.0.0.0/0 · 전체 부서 · 이력',
        '잃음 · core · 0.0.0.1–127.255.255.255 · 전체 부서 · 조회·통계',
        '다른 경로로 유지 · core · 0.0.0.0/32 · 전체 부서 · 조회·통계',
        '다른 경로로 유지 · core · 128.0.0.0/1 · 전체 부서 · 조회·통계',
    ])


def preview_expanded_probe_grants(page):
    page.reload()
    data = account_directory(page)
    current = '10.10.0.0/15'
    data['vrf_scopes']['core'] = current
    data['grants'][0]['actions'] = ['read', 'manage_probes']
    data['grants'].append(dict(data['grants'][0], id=3, group_id='ops', cidr=current))
    reply(page, data)
    page.locator('#acl-groups').click()
    page.locator('[data-group=ops]').click()
    page.locator('[data-revoke-grant="3"]').click()
    rows = page.locator('#acl-impact li').all_inner_texts()
    assert [row for row in rows if 'Probe 관리' in row] == [f'잃음 · core · {current} · 전체 부서 · Probe 관리'], rows
    assert '다른 경로로 유지 · core · 10.10.0.0/16 · 전체 부서 · 조회·통계' in rows
    no_overflow(page)
    page.keyboard.press('Escape')
    assert '재위임 필요' in page.locator('[data-grant="1"]').inner_text()
    page.locator('#acl-action').select_option('manage_probes')
    assert page.locator('[data-grant]').evaluate_all('els => els.map(e => e.dataset.grant)') == ['3']
    page.locator('#acl-action').select_option('')
    page.locator('[data-group=net]').click()
    page.locator('[data-revoke-grant="1"]').click()
    assert 'Probe 관리' not in page.locator('#acl-impact').inner_text()
    assert page.evaluate('calls.every(c => !c.payload)')
    page.keyboard.press('Escape')
    page.evaluate('dispose()')


def preview_move(page):
    page.reload()
    data = snapshot()
    data['grants'].append({'id': 3, 'group_id': 'lab', 'vrf': 'core', 'cidr': '10.10.0.0/16',
                           'department_code': 'QA', 'actions': ['read', 'approve']})
    data['users'].extend([
        {'subject': 'lee', 'name': '이담당', 'groups': ['east', 'net'], 'enabled': True},
        {'subject': 'cho', 'name': '조담당', 'groups': ['east', 'lab'], 'enabled': True},
        {'subject': 'moon', 'name': '문담당', 'groups': ['lab'], 'enabled': True},
    ])
    reply(page, data)
    page.locator('[data-group=ops]').click()
    page.locator('#acl-edit-group').click()
    preview = page.get_by_role('region', name='권한 변화 미리보기')
    assert not preview.is_visible()
    parent = page.get_by_role('combobox', name='상위 그룹')
    parent.select_option('lab')
    assert preview.is_visible(), '상위 그룹 변경 시 저장 전에 미리보기가 필요합니다.'
    counts = preview.get_by_role('status').inner_text()
    assert '활성 3명' in counts and '비활성 1명 제외' in counts
    assert '새로 받음 2명' in counts and '잃음 2명' in counts and '다른 경로로 유지 3명' in counts
    assert '문담당' not in preview.text_content() and not preview.locator('img').count()
    assert preview.locator('summary').count() == 4
    assert sorted(preview.locator('li:visible').all_inner_texts()) == sorted([
        '새로 받음 · core · 10.10.0.0/16 · 품질 · QA · 승인',
        '잃음 · core · 10.10.0.0/16 · 전체 부서 · 이력',
        '잃음 · core · 10.10.0.0/16 · 전체 부서(미지정 포함) 중 품질 · QA 제외 · 조회·통계',
        '다른 경로로 유지 · core · 10.10.0.0/16 · 품질 · QA · 조회·통계',
    ])
    # Another direct membership keeps the old parent's grant or already supplies the new one.
    preview.locator('summary').filter(has_text='이담당').press('Enter')
    preview.locator('details[open]').filter(has_text='이담당').locator('li').first.wait_for()
    rows = preview.locator('li:visible').all_inner_texts()
    assert len(rows) == 3 and not any('잃음' in row for row in rows)
    assert '다른 경로로 유지 · core · 10.10.0.0/16 · 전체 부서 · 이력' in rows
    preview.locator('summary').filter(has_text='조담당').press('Space')
    preview.locator('details[open]').filter(has_text='조담당').locator('li').first.wait_for()
    rows = preview.locator('li:visible').all_inner_texts()
    assert len(rows) == 4 and not any('새로 받음' in row for row in rows)
    assert '다른 경로로 유지 · core · 10.10.0.0/16 · 품질 · QA · 승인' in rows
    no_overflow(page)
    parent.select_option('')
    assert '새로 받음 0명' in preview.inner_text() and '승인' not in preview.locator('details[open]').inner_text()
    parent.select_option('net')
    assert not preview.is_visible() and page.evaluate('calls.length') == 1
    page.keyboard.press('Escape')


def preview_limits(page):
    page.reload()
    data = snapshot()
    data['users'].extend({'subject': f'user{i}', 'name': '가' * 60, 'enabled': True, 'groups': ['ops', 'east']}
                         for i in range(125))
    data['grants'] = [{'id': i + 1, 'group_id': 'lab', 'vrf': 'core', 'cidr': f'10.10.2.{2 * i}/32',
                       'department_code': None, 'actions': ['read']} for i in range(128)]
    reply(page, data)
    page.locator('[data-group=ops]').click()
    page.locator('#acl-edit-group').click()
    parent = page.locator('#acl-parent')
    parent.select_option('lab')
    preview = page.locator('#acl-impact')
    assert '새로 받음 126명' in preview.inner_text()
    assert preview.locator('li').count() == 6, '펼친 사용자 한 명의 현재 범위 페이지만 표시합니다.'
    assert preview.locator('details:not([open]) li').count() == 0
    preview.get_by_role('button', name='다음 범위').press('Enter')
    assert '10.10.2.12/32' in preview.inner_text() and '10.10.2.0/32' not in preview.inner_text()
    preview.get_by_role('button', name='이전 범위').press('Enter')
    assert preview.get_by_role('button', name='다음 범위').evaluate('el => el === document.activeElement')
    assert '10.10.2.0/32' in preview.inner_text()
    preview.locator('summary').filter(has_text='user124').click()
    page.wait_for_function('document.querySelectorAll("#acl-impact details[open] li").length === 6')
    assert preview.locator('li').count() == 6
    assert preview.locator('.acl-impact-list').evaluate('el => el.scrollWidth <= el.clientWidth')
    no_overflow(page)
    parent.select_option('')
    assert '권한 변화가 없습니다' in preview.inner_text() and not preview.locator('li').count()
    assert page.evaluate('calls.length') == 1
    page.keyboard.press('Escape')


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
    page.locator('#acl-id').fill('sibling')
    page.locator('#acl-name').fill('새 그룹')
    page.locator('#acl-reason').fill('조직 개편')
    before = page.evaluate('calls.length')
    page.locator('#acl-save').click()
    assert page.evaluate('calls.length') == before
    assert '8단계' in page.locator('#acl-error').inner_text()
    page.locator('#acl-parent').select_option('chain-6')
    assert page.locator('#acl-id').input_value() == 'sibling'
    page.locator('#acl-cancel').click()
    search.fill('')
    page.locator('[data-group="ops"]').click()
    page.locator('#acl-edit-group').click()
    assert not page.locator('#acl-parent option[value="chain-6"]').count()  # ops has a child
    page.locator('#acl-cancel').click()
    page.locator('#acl-reload').click()
    reply(page, data)  # valid but older snapshot
    assert not page.locator('#acl-edit-group').count() and '새로고침' in page.locator('#acl-status').inner_text()


def review_conflicts(page):
    page.reload()
    data = snapshot()
    reply(page, data)

    def conflict():
        before = page.evaluate('calls.length')
        page.evaluate("calls.at(-1).fail('다른 변경이 먼저 저장됐습니다.', 'POLICY_STALE')")
        page.locator('#acl-reload').click()
        assert page.evaluate('calls.length') == before + 1 and not page.evaluate('calls.at(-1).payload')
        data['revision'] += 1
        reply(page, data)
        page.locator('#acl-groups').click()
        page.locator('#acl-search').fill('lab')
        page.locator('#acl-restore').click()
        assert page.evaluate('calls.length') == before + 1

    page.locator('#acl-users').click()
    page.locator('[data-user=kim]').click()
    page.locator('#acl-edit-user').click()
    page.locator('#acl-memberships [value=lab]').check()
    user = dict(data['users'][1], groups=['ops', 'east', 'lab'])
    submit(page, data, 'update_user', **user)
    data['users'][2]['name'] = '다른 사용자'
    conflict()
    assert page.locator('[data-user=kim][aria-current=true]').count()
    assert page.locator('#acl-memberships [value=lab]').is_checked()
    assert page.locator('#acl-reason').input_value() == '조직 개편'
    submit(page, data, 'update_user', **user)
    # Same IDs, but lab would now confer net's inherited rights.
    data['groups'][-1]['parent_id'] = 'net'
    conflict()
    assert not page.locator('dialog[open]').count()
    assert '이전 초안' in page.locator('#acl-status').inner_text()

    restored = []
    for change in ('sibling', 'new child', 'empty child', 'membership', 'enabled'):
        page.reload()
        data = snapshot()
        data['users'].append({'subject': 'lee', 'name': '이담당', 'enabled': True, 'groups': ['net']})
        reply(page, data)
        team = change in ('sibling', 'new child', 'empty child')
        if team:
            page.locator('#acl-teams').click()
            page.locator('#acl-team-add-grant').click()
            page.locator('#acl-grant-group').select_option('ops')
        else:
            page.locator('[data-group=ops]').click()
            page.locator('#acl-add-grant').click()
        page.locator('#acl-grant-vrf').select_option('lab')
        page.locator('#acl-cidr').fill('10.10.3.0/24')
        submit(page, data, 'add_grant', group_id='ops', vrf='lab', cidr='10.10.3.0/24',
               department_code='QA' if team else None, actions=['read'])
        if change == 'membership':
            data['users'][1]['groups'] = ['ops']  # Leaves east but still receives the grant.
        elif change == 'enabled':
            data['users'][2]['enabled'] = True
        else:
            parent = 'net' if change == 'sibling' else 'east'
            data['groups'].append({'id': 'new', 'name': '신설', 'parent_id': parent, 'protected': False})
            if change != 'empty child':
                data['users'][-1]['groups'] = ['new']
        conflict()
        if page.locator('dialog[open]').count():
            assert page.locator('#acl-cidr').input_value() == '10.10.3.0/24'
            restored.append(change)
        else:
            assert '이전 초안' in page.locator('#acl-status').inner_text()
    assert restored == ['sibling'], restored

    # A wider VRF can change the effect of a revoke without changing any rule ID or field.
    page.reload()
    data = account_directory(page)
    data['grants'][0]['actions'].append('manage_probes')
    reply(page, data)
    page.locator('#acl-groups').click()
    page.locator('[data-group=net]').click()
    page.locator('[data-revoke-grant="1"]').click()
    assert 'Probe 관리' in page.locator('#acl-impact').inner_text()
    submit(page, data, 'revoke_grant', confirm=True, id=1)
    data['vrf_scopes']['core'] = '10.10.0.0/15'
    conflict()
    assert not page.locator('dialog[open]').count()
    assert '이전 초안' in page.locator('#acl-status').inner_text()

    for operation in ('revoke', 'move', 'rename'):
        restored = []
        for change in ('join', 'leave', 'disable', 'subtree', 'sibling', 'new parent grant', 'alternate path',
                       'alternate rename', 'alternate move'):
            page.reload()
            data = snapshot()
            data['users'].append({'subject': 'lee', 'name': '이담당', 'enabled': True, 'groups': ['lab']})
            if change.startswith('alternate'):
                data['groups'].append({'id': 'west', 'name': '서부', 'parent_id': None, 'protected': False})
                data['users'][1]['groups'].append('west')
            reply(page, data)
            page.locator('[data-group=ops]').click()
            if operation == 'revoke':
                page.locator('[data-grant="2"] button').click()
                submit(page, data, 'revoke_grant', confirm=True, id=2)
            else:
                page.locator('#acl-edit-group').click()
                parent = 'lab' if operation == 'move' else 'net'
                page.locator('#acl-parent').select_option(parent)
                page.locator('#acl-name').fill('운영 본부')
                submit(page, data, 'update_group', id='ops', name='운영 본부', parent_id=parent)
            if change == 'join':
                data['users'][-1]['groups'] = ['east']
            elif change == 'leave':
                data['users'][1]['groups'] = ['lab']
            elif change == 'disable':
                data['users'][1]['enabled'] = False
            elif change == 'subtree':
                data['groups'][3]['parent_id'] = 'net'
            elif change == 'sibling':
                data['groups'].append({'id': 'west', 'name': '서부', 'parent_id': 'net', 'protected': False})
            elif change == 'alternate path':
                covered = data['grants'][1 if operation == 'revoke' else 0]
                data['grants'].append({**covered, 'id': 3, 'group_id': 'west'})
            elif change == 'alternate rename':
                data['groups'][-1]['name'] = '서부 본부'
            elif change == 'alternate move':
                data['groups'][-1]['parent_id'] = 'net'
            else:
                data['grants'].append({**data['grants'][0], 'id': 3, 'group_id': 'lab'})
            conflict()
            if page.locator('dialog[open]').count():
                restored.append(change)
                assert page.locator('#acl-reason').input_value() == '조직 개편'
                if operation == 'rename':
                    assert not page.locator('#acl-impact').is_visible()
                else:
                    assert '잃음 1명' in page.locator('#acl-impact').inner_text()
                    assert ('10.10.0.0/16' if operation == 'move' else '10.10.2.0/24') in page.locator('#acl-impact').inner_text()
            else:
                assert '이전 초안' in page.locator('#acl-status').inner_text()
        expected = {'move': ['sibling', 'alternate rename'], 'revoke': ['sibling', 'new parent grant', 'alternate rename'],
                    'rename': ['join', 'leave', 'disable', 'subtree', 'sibling', 'new parent grant', 'alternate path',
                               'alternate rename', 'alternate move']}
        assert restored == expected[operation], (operation, restored)


def inspect_history(page):
    data = snapshot()
    group = data['groups'][2]
    event = {**data['audit'][0], 'request_id': '7b91dfab-e3a7-4a64-b38a-cf7eba900555',
             'before': group, 'after': {**group, 'name': UNTRUSTED}}
    history = {'revision': 7, 'as_of': TIME, 'items': [event], 'next_before': None}
    audit = page.locator('#acl-audit')
    load = page.locator('#acl-history-load')
    load.click()
    target = page.locator('#acl-history-target')
    target.fill('ops')
    target.press('Enter')
    assert page.evaluate('calls.at(-1).params') == {'target': 'ops'}
    reply(page, history)
    audit.locator('summary').click()
    assert UNTRUSTED in audit.locator('.acl-delta').inner_text()
    assert not audit.locator('img').count()
    page.evaluate('calls.at(-2).fail("지연된 실패")')
    assert '지연된 실패' not in audit.inner_text()
    target.fill('net')
    assert not audit.locator('details').count()
    load.click()
    reply(page, history)
    assert not audit.locator('details').count() and '다시' in audit.inner_text()
    target.fill('ops')
    for bad in ({'before': None}, {'after': {**group, 'id': 'east'}}, {'at': None}, {'revision': 8},
                {'at': '2026-02-30T03:00:00Z'}):
        load.click()
        reply(page, {**history, 'items': [{**event, **bad}]})
        assert not audit.locator('details').count() and '다시' in audit.inner_text(), bad
    load.click()
    reply(page, history)
    assert audit.locator('details').count() == 1
    target.fill('')
    # Older records have no scope. Never infer one from the current directory.
    old = dict(event, revision=5, op='create_vrf', target='lab', before=None,
               after={'vrf': 'lab', 'policy_version': 1})
    saved = {'vrf': 'core', 'policy_version': 1, 'scope': '128.0.0.0/1'}
    new = dict(event, revision=6, op='create_vrf', target='core', before=None, after=saved)
    saved_grant = dict(data['grants'][0], cidr='203.0.255.255/32')
    grant = dict(event, op='add_grant', target='1', before=None, after=saved_grant)
    load.click()
    reply(page, dict(history, items=[grant, new, old]))
    records = audit.locator('details')
    assert records.count() == 3
    assert records.nth(1).locator('.acl-delta').all_text_contents() == [
        'VRF변경 전없음변경 후core', 'VRF 정책 버전변경 전없음변경 후1', '관리 대역변경 전없음변경 후128.0.0.0/1']
    assert records.nth(2).locator('.acl-delta').all_text_contents() == [
        'VRF변경 전없음변경 후lab', 'VRF 정책 버전변경 전없음변경 후1']
    assert '203.0.255.255/32' in records.first.text_content() and '10.10.0.0/16' not in audit.text_content()
    pool = dict(event, op='create_pool', target='core', before=None, after={
        'vrf': 'core', 'policy_version': 2, 'cidr': '255.255.255.255/32', 'name': '관리망', 'ticket': 'NET-1'})
    load.click()
    reply(page, dict(history, items=[pool, new, old]))
    assert records.count() == 3 and '255.255.255.255/32' in records.first.text_content()
    malformed = [dict(saved, scope=x) for x in [None, ['203.0.0.0/16'], '203.0.1.0/16', '203.0.0.0/33']]
    malformed.extend([dict(saved, extra='unexpected'), dict(saved, policy_version='1')])
    for bad in [*(dict(new, after=item) for item in malformed),
                dict(pool, after=dict(pool['after'], cidr='1.0.0.0/0')),
                dict(grant, after=dict(saved_grant, cidr='203.0.255.255/24'))]:
        load.click()
        reply(page, dict(history, items=[bad, old]))
        assert not records.count() and '다시' in audit.inner_text(), bad
    page.set_viewport_size({'width': 320, 'height': 690})
    op = page.locator('#acl-history-op')
    op.select_option('expand_vrf')
    target.fill('core')
    before = dict(saved, scope='255.255.255.255/32', policy_version=0)
    after = dict(saved, scope='0.0.0.0/0')
    expanded = dict(event, op='expand_vrf', target='core', before=before, after=after)
    load.click()
    assert page.evaluate('calls.at(-1).params') == {'op': 'expand_vrf', 'target': 'core'}
    reply(page, dict(history, items=[expanded]))
    assert records.count() == 1, '관리망 확장의 저장 당시 버전과 범위를 확인할 수 없습니다.'
    assert '관리망 확장' in records.locator('summary').inner_text()
    records.locator('summary').press('Enter')
    assert records.locator('.acl-delta').all_text_contents() == [
        'VRF 정책 버전변경 전0변경 후1', '관리 대역변경 전255.255.255.255/32변경 후0.0.0.0/0']
    no_overflow(page)
    for changes in [{'before': None}, {'after': None}, {'before': {'vrf': 'core', 'policy_version': 0}},
                    {'after': {'vrf': 'core', 'policy_version': 1}}, {'before': dict(before, extra=True)},
                    {'after': dict(after, extra=True)}, {'before': dict(before, vrf='lab')},
                    {'after': dict(after, vrf='lab')}, {'before': dict(before, policy_version=False)},
                    {'after': dict(after, policy_version=2)}, {'before': dict(before, policy_version=-1)},
                    {'after': dict(after, scope=before['scope'])}, {'before': after, 'after': dict(before, policy_version=2)},
                    {'after': dict(after, scope='0.0.0.0/1')}, {'before': dict(before, scope='255.255.255.255/31')}]:
        load.click()
        reply(page, dict(history, items=[dict(expanded, **changes)]))
        assert not records.count() and '다시' in audit.inner_text(), changes
    op.select_option('')
    target.fill('')
    load.click()
    page.locator('#acl-reload').click()
    reply(page, data)
    reply(page, history, -2)
    assert not audit.locator('details').count()
    load.click()
    page.evaluate('dispose()')
    reply(page, history)
    assert not audit.count()


def account_directory(page):
    page.evaluate('''async () => {
        const {mountAccess} = await import('/access.js');
        window.dispose = mountAccess(document.querySelector('section'),
            (channel, path, params, done, fail, payload) => calls.push({done, fail, payload}), null);
    }''')
    data = snapshot()
    data['logins'] = [{'subject': u['subject'], 'state': 'SET', 'active_sessions': 0, 'last_login_at': None}
                      for u in data['users'] if u['subject'] != 'access']
    return data


def inspect_vrf_registration(page):
    data = account_directory(page)
    data.update(vrfs=[], vrf_scopes={}, grants=[])
    reply(page, {k: v for k, v in data.items() if k != 'vrf_scopes'})
    assert not page.locator('#acl-setup, #acl-add-grant').count()
    page.locator('#acl-reload').click()
    reply(page, data)
    assert page.locator('#setup-request').is_disabled() and not page.locator('#setup-handoff').input_value()
    page.set_viewport_size({'width': 320, 'height': 690})
    page.locator('#setup-vrf-add').click()
    page.locator('#acl-id').fill('west')
    scope = page.locator('#acl-scope')
    assert scope.count() == 1 and scope.evaluate('e => e.required && e.validity.valueMissing')
    assert scope.input_value() == '' and scope.get_attribute('placeholder') == '10.10.0.0/16'
    assert page.get_by_role('textbox', name='관리 대역').is_visible()
    page.locator('#acl-reason').fill('신규 등록')
    before = page.evaluate('calls.length')
    page.locator('#acl-save').click()
    for invalid in ['172.21.0.0/15', '172.20.0.1/24', '172.20.1.0/16', '172.20.0.1/16', '172.020.0.0/16',
                    '0.0.0.0/00', '128.0.0.0/0', '255.255.255.255/320', '0.0.0.0/33', '0.0.0.0/-1',
                    '256.20.0.0/16', '1.256.0.0/16', '::/16', '192.0.0.0/016', ' 172.20.0.0/16']:
        scope.fill(invalid)
        page.locator('#acl-save').click()
        assert '/0~32' in page.locator('#acl-error').inner_text(), invalid
    assert page.evaluate('calls.length') == before
    no_overflow(page)
    network = '192.0.0.0/8'
    scope.fill(network)
    submit(page, data, 'create_vrf', vrf='west', scope=network)
    page.evaluate("calls.at(-1).fail('다른 변경이 먼저 저장됐습니다.', 'POLICY_STALE', 409)")
    page.locator('#acl-reload').click()
    data['revision'] += 1
    reply(page, data)
    page.locator('#acl-restore').click()
    assert scope.input_value() == network and page.locator('#acl-id').input_value() == 'west'
    assert page.evaluate('calls.length') == before + 2
    submit(page, data, 'create_vrf', vrf='west', scope=network)
    data.update(vrfs=['west'], vrf_scopes={'west': network})
    publish(page, data)
    assert page.locator('#setup-vrf').input_value() == 'west' and network in page.locator('#acl-setup').inner_text()
    assert not page.locator('#setup-cidr').input_value() and page.locator('#setup-copy').is_disabled()
    assert not page.locator('[data-grant]').count() and page.evaluate('calls.length') == before + 3
    page.locator('#setup-cidr').fill('192.0.1.0/24')
    page.locator('#setup-approve').click()
    assert page.locator('#acl-cidr').input_value() == network
    submit(page, data, 'add_grant', group_id='net', vrf='west', cidr=network,
           department_code=None, actions=['read', 'approve'])
    page.evaluate("calls.at(-1).fail('다른 변경이 먼저 저장됐습니다.', 'POLICY_STALE')")
    page.locator('#acl-reload').click()
    data['revision'] += 1
    data['vrf_scopes']['west'] = '128.0.0.0/1'  # Still contains the grant, but it no longer covers the whole VRF.
    reply(page, data)
    page.locator('#acl-restore').click()
    assert not page.locator('#acl-dialog').count() and '이전 초안' in page.locator('#acl-status').inner_text()
    assert not page.locator('#setup-cidr').input_value() and not page.locator('#setup-handoff').input_value()
    no_overflow(page)
    # A different, well-formed network in the acknowledgement is not the submitted choice.
    page.locator('#setup-vrf-add').click()
    assert scope.input_value() == ''
    page.locator('#acl-id').fill('south')
    scope.fill('0.0.0.0/0')
    submit(page, data, 'create_vrf', vrf='south', scope='0.0.0.0/0')
    reply(page, dict(data, revision=data['revision'] + 1, vrfs=['west', 'south'],
                     vrf_scopes=dict(data['vrf_scopes'], south='10.10.0.0/16')))
    assert '새로고침' in page.locator('#acl-status').inner_text() and not page.locator('#acl-setup').count()
    page.evaluate('dispose()')


def inspect_vrf_deletion(page):
    page.set_viewport_size({'width': 320, 'height': 690})
    for case in ('missing-version', 'readonly', 'lost', 'wrong-target', 'changed-grant', 'busy', 'stale', 'success'):
        data = account_directory(page)
        data['pool_versions'] = {'core': 1, 'lab': 4}
        data['grants'].pop()
        if case == 'missing-version':
            del data['pool_versions']['lab']
        data['write_enabled'] = case != 'readonly'
        reply(page, data)
        page.locator('#acl-setup summary').click()
        remove = page.locator('#setup-vrf-delete')
        assert remove.is_disabled()  # core has a grant
        page.locator('#setup-vrf').select_option('lab')
        if case in ('missing-version', 'readonly'):
            assert remove.is_disabled()
        else:
            page.locator('#setup-cidr').fill('10.10.2.0/24')
            remove.click()
            page.locator('#acl-confirm-vrf').fill('lab')
            no_overflow(page)
            prompt = submit(page, data, 'delete_vrf', confirm=True, vrf='lab', scope='10.10.0.0/16', policy_version=4)
            assert 'lab' in prompt and '재사용' in prompt
            before = page.evaluate('calls.length')
            if case == 'lost':
                page.evaluate("calls.at(-1).fail('서버 오류', 'VRF_IN_USE', 503)")
            elif case in ('busy', 'stale'):
                page.evaluate("code => calls.at(-1).fail('삭제 거절', code, 409)",
                              'VRF_IN_USE' if case == 'busy' else 'POLICY_STALE')
            else:
                data['vrfs'].remove('lab')
                del data['vrf_scopes']['lab'], data['pool_versions']['lab']
                data['audit'].insert(0, {'revision': 8, 'op': 'delete_vrf', 'actor': 'access', 'at': TIME,
                                         'target': 'core' if case == 'wrong-target' else 'lab', 'reason': '조직 개편'})
                if case == 'changed-grant':
                    data['grants'][0]['actions'] = ['read']
                data['revision'] += 1
                reply(page, data)
            text = page.locator('#acl-status').inner_text()
            if case == 'success':
                assert 'VRF 삭제 완료' in text and 'lab' in text
                assert page.locator('#setup-vrf').input_value() == ''
                assert not page.locator('#setup-cidr').input_value() and not page.locator('#setup-handoff').input_value()
                assert remove.is_disabled()
                page.locator('#setup-vrf').select_option('core')
                assert page.locator('#setup-cidr').is_enabled() and remove.is_disabled()
            elif case in ('busy', 'stale'):
                assert '삭제 거절' in text
            else:
                assert 'lab' in text and '다시 제출하지 말고' in text
            assert not page.locator('#acl-restore').is_visible() and page.evaluate('calls.length') == before
        page.evaluate('dispose()')


def inspect_vrf_expansion(page):
    data = account_directory(page)
    data['pool_versions'] = {'core': 1, 'lab': 4}
    old, new = '192.0.2.0/24', '0.0.0.0/0'
    data['vrf_scopes']['lab'] = old
    data['grants'][1].update(group_id='net', cidr=old, department_code=None)
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 690})
    setup = page.locator('#acl-setup')
    setup.locator('summary').click()
    page.locator('#setup-vrf').select_option('lab')
    ready = page.locator('#setup-readiness')
    assert '승인 1명' in ready.inner_text()
    expand = setup.get_by_role('button', name='관리망 확장', exact=True)
    assert expand.is_visible() and expand.is_enabled()
    assert setup.locator('.setup-step').first.get_by_text(old, exact=False).is_visible()
    before = page.evaluate('calls.length')
    cidr = page.locator('#setup-cidr')
    cidr.fill(new)  # Out-of-scope registration must never propose or submit an expansion.
    assert page.locator('#setup-pool-add').is_disabled() and not page.locator('#setup-handoff').input_value()
    cidr.fill('192.0.2.5/32')
    assert page.locator('#setup-handoff').input_value()
    expand.press('Enter')
    dialog = page.get_by_role('dialog', name='관리망 확장')
    text = dialog.inner_text()
    for term in ['lab', old, '버전 4', '축소', '기존 권한', '새 관리망 전체', '승인 대기']:
        assert term in text, term
    field = dialog.get_by_role('textbox', name='새 관리망')
    assert field.evaluate('e => e.required && e.validity.valueMissing && e === document.activeElement')
    field.fill(new)
    page.locator('#acl-save').click()
    assert page.locator('#acl-reason').evaluate('e => e.validity.valueMissing')
    page.locator('#acl-reason').fill('관리 범위 조정')
    prompts = []

    def unexpected(prompt):
        prompts.append(prompt.message)
        prompt.dismiss()

    page.on('dialog', unexpected)
    for invalid in [old, '192.0.2.0/25', '192.0.2.0/32', '192.0.4.0/23', '0.0.0.0/1', '192.0.2.0/16',
                    '192.00.0.0/8', '0.0.0.0/00', '128.0.0.0/0', '::/0']:
        field.fill(invalid)
        page.locator('#acl-save').click()
        assert '상위망' in page.locator('#acl-error').inner_text(), invalid
    page.remove_listener('dialog', unexpected)
    assert not prompts and page.evaluate('calls.length') == before
    no_overflow(page)
    field.fill(new)
    prompt = submit(page, data, 'expand_vrf', confirm=True, vrf='lab', scope=new, policy_version=4)
    assert all(term in prompt for term in ('lab', old, new, '축소', 'IPv4 전체'))
    data['vrf_scopes']['lab'] = new
    data['pool_versions']['lab'] = 5
    publish(page, data)
    notice = page.locator('#acl-status').inner_text()
    assert '관리망 확장 완료' in notice and new in notice and '정책 버전 5' in notice
    assert page.locator('#setup-vrf').input_value() == 'lab' and expand.is_disabled()
    assert not cidr.input_value() and not page.locator('#setup-handoff').input_value()
    assert new in ready.inner_text() and '승인 0명' in ready.inner_text()
    assert old in page.locator('[data-grant="2"]').inner_text()
    assert page.evaluate('calls.length') == before + 1
    no_overflow(page)
    page.locator('#setup-approve').click()
    assert page.locator('#acl-cidr').input_value() == new
    page.keyboard.press('Escape')
    cidr.fill('255.255.255.255/32')
    page.locator('#setup-pool-add').click()
    assert '대역 정책 버전 5' in page.locator('#acl-dialog').inner_text()
    page.keyboard.press('Escape')
    assert page.evaluate('calls.length') == before + 1
    page.locator('#setup-vrf').select_option('core')
    assert expand.is_enabled()
    for version in [None, '1', True, -1, 2**53 - 1]:
        page.locator('#acl-reload').click()
        reply(page, dict(data, pool_versions={'core': version}))
        assert expand.is_disabled(), version
    page.evaluate('dispose()')


def inspect_expansion_recovery(page):
    fields = {'vrf': 'core', 'scope': '10.0.0.0/8', 'policy_version': 1}
    status = page.locator('#acl-status')
    restore = page.locator('#acl-restore')
    for case in ('unrelated', 'version', 'scope', 'selection', 'lost', 'gateway', 'version-conflict', 'protected',
                 'wrong-scope', 'wrong-version', 'wrong-revision', 'missing-version', 'changed-grant'):
        data = account_directory(page)
        data['pool_versions'] = {'core': 1, 'lab': 2}
        reply(page, data)
        page.locator('#acl-setup summary').click()
        page.locator('#setup-vrf-expand').click()
        page.locator('#acl-scope').fill(fields['scope'])
        submit(page, data, 'expand_vrf', confirm=True, **fields)
        before = page.evaluate('calls.length')
        data['revision'] += 1
        stale = case in ('unrelated', 'version', 'scope', 'selection')
        if stale:
            page.evaluate("calls.at(-1).fail('동시 수정', 'POLICY_STALE', 409)")
            if case == 'version':
                data['pool_versions']['core'] += 1
            if case == 'scope':
                data['vrf_scopes']['core'] = '10.10.0.0/15'
        elif case == 'version-conflict':
            page.evaluate("calls.at(-1).fail('충돌', 'VERSION_CONFLICT', 409)")
            assert '대역 정책' in status.inner_text()
        elif case == 'protected':
            page.evaluate("calls.at(-1).fail('충돌', 'POOL_CONFLICT', 409)")
            assert '기존 원장' in status.inner_text() and '결과를 확인하지 못했습니다' not in status.inner_text()
        else:
            data['pool_versions']['core'] += 1
            data['vrf_scopes']['core'] = fields['scope']
            if case == 'lost':
                page.evaluate("calls.at(-1).fail('다시 시도하세요.')")
            elif case == 'gateway':
                page.evaluate("calls.at(-1).fail('다시 시도하세요.', 'POLICY_STALE', 503)")
            else:
                bad = {
                    'wrong-scope': {'vrf_scopes': dict(data['vrf_scopes'], core='0.0.0.0/0')},
                    'wrong-version': {'pool_versions': {'core': 3, 'lab': 2}},
                    'wrong-revision': {'revision': data['revision'] + 1},
                    'missing-version': {'pool_versions': {'lab': 2}},
                    'changed-grant': {'grants': [dict(data['grants'][0], cidr=fields['scope']), data['grants'][1]]},
                }[case]
                reply(page, {**data, **bad})
            notice = status.inner_text()
            assert '다시 제출하지 말고' in notice and '변경 이력' in notice and '다시 시도' not in notice, (case, notice)
        assert not page.locator('#acl-setup, #acl-dialog').count()
        page.locator('#acl-reload').click()
        assert page.evaluate('!calls.at(-1).payload')
        reply(page, data)
        if stale:
            if case == 'selection':
                page.locator('#setup-vrf').select_option('lab')
            restore.click()
            if case == 'unrelated':
                assert page.locator('#acl-scope').input_value() == fields['scope']
                assert page.locator('#acl-reason').input_value() == '조직 개편'
                submit(page, data, 'expand_vrf', confirm=True, **fields)
                before += 1
            else:
                assert not page.locator('#acl-dialog').count() and '복원할 수 없습니다' in status.inner_text(), case
        else:
            assert restore.is_hidden() and not page.locator('#acl-dialog').count()
        assert page.evaluate('calls.length') == before + 1, case
        page.evaluate('dispose()')


def inspect_pool_boundaries(page):
    data = account_directory(page)
    data.update(grants=[], vrf_scopes={'core': '0.0.0.0/0', 'lab': '255.255.255.255/32'},
                pool_versions={'core': 1, 'lab': 2})
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 690})
    page.locator('#acl-setup summary').click()
    cidr, link = page.locator('#setup-cidr'), page.locator('#setup-handoff')
    direct, copy = page.locator('#setup-pool-add'), page.locator('#setup-copy')
    for vrf, scope in data['vrf_scopes'].items():
        page.locator('#setup-vrf').select_option(vrf)
        assert not cidr.input_value() and not link.input_value() and direct.is_disabled()
        if vrf == 'lab':
            assert '/0~32' not in page.locator('#setup-guidance').inner_text()
        invalid = ['0.0.0.0/00', '128.0.0.0/0', '255.255.255.255/320', '255.255.255.255/31']
        if vrf == 'lab':
            invalid += ['0.0.0.0/0', '255.255.255.254/31', '255.255.255.254/32']
        before = page.evaluate('calls.length')
        for value in invalid:
            cidr.fill(value)
            assert direct.is_disabled() and copy.is_disabled() and not link.input_value(), value
        cidr.fill(scope)
        assert direct.is_enabled() and copy.is_enabled(), scope
        assert parse_qs(urlsplit(link.input_value()).query) == {'view': ['pools'], 'vrf': [vrf], 'register': [scope]}
        direct.press('Enter')
        assert page.evaluate('calls.length') == before
        fields = {'vrf': vrf, 'cidr': scope, 'name': '경계', 'ticket': 'NET-1', 'policy_version': data['pool_versions'][vrf]}
        page.locator('#acl-name').fill(fields['name'])
        page.locator('#acl-ticket').fill(fields['ticket'])
        no_overflow(page)
        submit(page, data, 'create_pool', confirm=True, **fields)
        data['pool_versions'][vrf] += 1
        data['revision'] += 1
        reply(page, dict(data, registered_pool=dict(fields, policy_version=data['pool_versions'][vrf])))
        assert scope in page.locator('#acl-status').inner_text()
        assert not cidr.input_value() and not link.input_value() and direct.is_disabled()
        no_overflow(page)
    page.evaluate('dispose()')


def inspect_pool_registration(page):
    data = account_directory(page)
    data['pool_versions'] = {'core': 1, 'lab': 4}
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 720})
    page.locator('#acl-setup summary').click()
    page.locator('#setup-vrf').select_option('lab')
    direct = page.get_by_role('button', name='CIDR 직접 등록', exact=True)
    assert direct.count() == 1 and direct.is_disabled()
    cidr = '10.10.224.0/20'
    fields = {'vrf': 'lab', 'cidr': cidr, 'name': '관리망', 'ticket': 'QA-2', 'policy_version': 4}
    page.locator('#setup-cidr').fill(cidr)
    direct.click()
    assert '대기 중' in page.locator('#acl-dialog').inner_text()
    assert page.locator('#acl-name').evaluate('e=>e.required && e.validity.valueMissing')
    page.locator('#acl-name').fill(fields['name'])
    page.locator('#acl-ticket').fill(fields['ticket'])
    no_overflow(page)
    submit(page, data, 'create_pool', confirm=True, **fields)
    page.evaluate("calls.at(-1).fail('다른 변경이 먼저 저장됐습니다.', 'POLICY_STALE', 409)")
    page.locator('#acl-reload').click()
    data['revision'] += 1
    reply(page, data)
    page.locator('#acl-restore').click()
    assert page.locator('#acl-ticket').input_value() == fields['ticket']
    assert page.locator('#acl-name').input_value() == fields['name']
    submit(page, data, 'create_pool', confirm=True, **fields)
    page.evaluate("calls.at(-1).fail('동시 수정', 'POLICY_STALE', 409)")
    page.locator('#acl-reload').click()
    data['revision'] += 1
    data['pool_versions']['lab'] = 5
    reply(page, data)
    page.locator('#acl-restore').click()
    assert not page.locator('#acl-dialog').count() and '복원할 수 없습니다' in page.locator('#acl-status').inner_text()
    direct.click()
    page.locator('#acl-name').fill(fields['name'])
    page.locator('#acl-ticket').fill(fields['ticket'])
    fields['policy_version'] = 5
    submit(page, data, 'create_pool', confirm=True, **fields)
    data['pool_versions']['lab'] = 6
    reply(page, data | {'revision': data['revision'] + 1, 'registered_pool': fields | {
        'policy_version': 6, 'cidr': '10.10.240.0/20'}})
    assert '새로고침' in page.locator('#acl-status').inner_text() and not page.locator('#acl-setup').count()
    page.evaluate('dispose()')


def inspect_setup_failure(page, op):
    data = account_directory(page)
    reply(page, data)
    page.locator('#acl-setup summary').click()
    if op == 'create_vrf':
        page.locator('#setup-vrf-add').click()
        page.locator('#acl-id').fill('west')
        page.locator('#acl-scope').fill('192.0.0.0/16')
        submit(page, data, op, vrf='west', scope='192.0.0.0/16')
    else:
        page.locator('#setup-department-add').click()
        page.locator('#acl-id').fill('OPS')
        page.locator('#acl-name').fill('운영팀')
        submit(page, data, op, code='OPS', name='운영팀')
    page.evaluate("calls.at(-1).fail('다시 시도하세요.', 'UPSTREAM_TIMEOUT', 503)")
    notice = page.locator('#acl-status').inner_text()
    assert '다시 시도' not in notice and '변경 이력' in notice and '목록' in notice, notice
    page.evaluate('dispose()')


def inspect_registration_feedback(page, case):
    data = account_directory(page)
    data.update(departments=[], grants=[], pool_versions={'core': 1})
    reply(page, data)
    direct = page.locator('#setup-pool-add')
    cidr = page.locator('#setup-cidr')
    assert direct.is_disabled() and not cidr.input_value(), '전체 /16이 직접 등록 기본값입니다.'
    fields = {'vrf': 'core', 'cidr': '10.10.0.0/16', 'name': '예비망', 'ticket': 'QA-3', 'policy_version': 1}
    cidr.fill(fields['cidr'])
    direct.click()
    page.locator('#acl-name').fill(fields['name'])
    page.locator('#acl-ticket').fill(fields['ticket'])
    submit(page, data, 'create_pool', confirm=True, **fields)
    status = page.locator('#acl-status')
    if case == 'no-department':
        data['pool_versions']['core'] = 2
        publish(page, dict(data, registered_pool=dict(fields, policy_version=2)))
        notice = status.inner_text()
        assert 'CIDR 직접 등록 완료' in notice
        assert '부서 등록' in notice and '신청할 수 있습니다' not in notice, notice
    else:
        count = page.evaluate('calls.length')
        if case == 'conflict':
            page.evaluate("calls.at(-1).fail('충돌 (VERSION_CONFLICT)', 'VERSION_CONFLICT', 409)")
            assert '대역 정책' in status.inner_text() and 'VERSION_CONFLICT' in status.inner_text()
        elif case == 'overlap':
            page.evaluate("calls.at(-1).fail('겹칩니다. (POOL_OVERLAP)', 'POOL_OVERLAP', 409)")
            assert '겹칩니다' in status.inner_text() and '변경 이력' not in status.inner_text()
        else:
            if case == 'lost':
                page.evaluate("calls.at(-1).fail('연결 상태를 확인하고 다시 시도하세요.')")
            elif case == 'clock':
                page.evaluate("calls.at(-1).fail('DB 시각 확인 (CLOCK_SKEW)', 'CLOCK_SKEW', 503)")
                assert 'DB 시각' in status.inner_text()
            else:
                page.evaluate("pair => calls.at(-1).fail('다시 시도하세요.', ...pair)", case)
            notice = status.inner_text()
            assert '다시 시도' not in notice and '변경 이력' in notice and '티켓' in notice, notice
        assert '새로고침' in status.inner_text() and not page.locator('#acl-setup').count()
        page.locator('#acl-reload').click()
        assert page.evaluate('calls.length') == count + 1 and page.evaluate('!calls.at(-1).payload')
        data['pool_versions']['core'] = 2
        reply(page, data)
        assert page.locator('#acl-restore').is_hidden()
        assert not cidr.input_value() and direct.is_disabled()
    no_overflow(page)
    page.evaluate('dispose()')


def inspect_scope_setup(page):
    data = account_directory(page)
    scope = '172.20.0.0/16'
    data['vrf_scopes']['core'] = scope
    data['grants'][0].update(cidr=scope, actions=['read', 'request'])
    data['grants'].append(dict(data['grants'][0], id=3, group_id='ops', actions=['read', 'approve'],
                               department_code='QA'))
    reply(page, data)
    page.locator('#acl-setup summary').click()
    setup_cidr = page.locator('#setup-cidr')
    handoff = page.locator('#setup-handoff')
    assert not setup_cidr.input_value() and setup_cidr.get_attribute('placeholder') == scope
    assert scope in page.locator('#acl-setup').inner_text() and not handoff.input_value()
    setup_cidr.fill(scope)
    assert parse_qs(urlsplit(handoff.input_value()).query)['register'] == [scope]
    assert '신청 1명 · 승인 0명' in page.locator('#setup-readiness').inner_text()
    before = page.evaluate('calls.length')
    for invalid in ['10.10.0.0/16', '172.21.0.0/16', '172.20.0.0/15', '172.20.1.0/20']:
        setup_cidr.fill(invalid)
        assert handoff.input_value() == '' and page.locator('#setup-copy').is_disabled()
    setup_cidr.fill('172.20.32.0/25')
    assert parse_qs(urlsplit(handoff.input_value()).query)['register'] == ['172.20.32.0/25']
    setup_cidr.fill('172.20.32.0/20')
    assert parse_qs(urlsplit(handoff.input_value()).query) == {
        'view': ['pools'], 'vrf': ['core'], 'register': ['172.20.32.0/20']}
    page.locator('#setup-vrf').select_option('lab')
    assert not setup_cidr.input_value() and not handoff.input_value()
    page.locator('#setup-vrf').select_option('core')
    assert not setup_cidr.input_value() and not handoff.input_value()
    cidr = page.locator('#acl-cidr')
    for action in ['request', 'approve']:
        page.locator('#setup-' + action).click()
        assert page.locator('#acl-grant-vrf').input_value() == 'core' and cidr.input_value() == scope
        assert page.locator('#acl-actions input:checked').evaluate_all('els => els.map(e => e.value)') == ['read', action]
        assert page.locator('#acl-department').input_value() == ''
        page.keyboard.press('Escape')
    page.locator('#acl-add-grant').click()
    assert cidr.input_value() == '' and scope in page.locator('#acl-dialog').inner_text()
    cidr.fill('172.20.0.1/32')
    page.locator('#acl-grant-vrf').select_option('lab')
    assert cidr.input_value() == '' and scope not in page.locator('#acl-dialog').inner_text()
    page.locator('#acl-grant-vrf').select_option('core')
    page.locator('#acl-reason').fill('범위 확인')
    for invalid in ['10.10.2.0/24', '172.19.255.255/32', '172.21.0.0/32', '172.20.0.1/24', '172.20.01.0/24']:
        cidr.fill(invalid)
        page.locator('#acl-save').click()
        assert scope in page.locator('#acl-error').inner_text()
    page.locator('#acl-grant-vrf').select_option('lab')
    assert scope not in page.locator('#acl-dialog').inner_text() and not cidr.input_value()
    page.locator('#acl-grant-vrf').select_option('core')
    assert page.evaluate('calls.length') == before
    cidr.fill('172.20.255.255/32')
    page.locator('#acl-department').select_option('QA')
    grant = {'group_id': 'net', 'vrf': 'core', 'cidr': '172.20.255.255/32', 'department_code': 'QA', 'actions': ['read']}
    submit(page, data, 'add_grant', **grant)
    data['grants'].append(dict(grant, id=4))
    publish(page, data)
    assert page.locator('[data-grant="4"]').is_visible()
    page.evaluate('dispose()')


def inspect_setup(page):
    data = account_directory(page)
    data['pool_versions'] = {'core': 1, 'lab': 1}
    data['write_enabled'] = False
    data['grants'][0]['actions'] = ['read', 'request', 'approve']
    reply(page, data)
    page.locator('#acl-setup summary').click()
    ready = page.locator('#setup-readiness')
    assert '신청 1명 · 승인 1명' in ready.inner_text() and '별도 승인자' in ready.inner_text()
    assert not page.locator('#setup-cidr').input_value() and page.locator('#setup-copy').is_disabled()
    page.locator('#setup-cidr').fill(data['vrf_scopes']['core'])
    assert page.locator('#acl-setup button:enabled').evaluate_all('els => els.map(e=>e.id)') == [
        'setup-team-rights', 'setup-copy']
    before = page.evaluate('calls.length')
    page.locator('#setup-team-rights').click()
    assert page.locator('[data-dept="QA"][aria-current=true]').is_visible()
    assert page.evaluate('calls.length') == before
    page.locator('#acl-groups').click()
    page.locator('[data-group="ops"]').click()
    assert page.locator('#setup-group').input_value() == 'ops'
    page.locator('#setup-group').select_option('east')
    assert page.locator('[aria-current=true][data-group]').get_attribute('data-group') == 'east'
    page.locator('#setup-cidr').fill('10.10.32.0/20')
    page.locator('#setup-vrf').select_option('lab')
    assert not page.locator('#setup-handoff').input_value()
    assert page.locator('#setup-copy').is_disabled()
    assert '신청 0명 · 승인 0명' in ready.inner_text()
    page.locator('#acl-reload').click()
    data['grants'][1]['cidr'] = '10.10.0.0/16'
    reply(page, data)
    assert '신청 0명 · 승인 0명' in ready.inner_text()  # still department-restricted
    data['write_enabled'] = True
    page.locator('#acl-reload').click()
    data['revision'] = 20
    data['audit'] = [dict(data['audit'][0], revision=i) for i in range(1, 21)]
    reply(page, data)
    assert page.locator('#acl-audit .acl-record').count() == 20
    page.locator('#acl-search').fill('없는 그룹')
    assert not page.locator('#setup-group').input_value()
    assert page.locator('#setup-request').is_disabled() and page.locator('#setup-user-add').is_disabled()
    page.locator('#setup-group').select_option('ops')
    assert page.locator('#acl-search').input_value() == ''
    assert page.locator('#setup-request').is_enabled() and page.locator('#setup-user-add').is_enabled()
    page.locator('#acl-add-grant').click()
    assert page.locator('#acl-grant-vrf').input_value() == 'lab'
    page.keyboard.press('Escape')
    # Unlike the setup presets, a team grant needs an explicit VRF and group.
    before = page.evaluate('calls.length')
    page.locator('#setup-team-rights').click()
    add = page.locator('#acl-team-add-grant')
    assert add.is_visible(), '선택한 부서에서 권한 편집을 시작할 수 없습니다.'
    add.click()
    dialog = page.get_by_role('dialog', name='권한 추가')
    group = dialog.get_by_role('combobox', name='대상 그룹')
    assert group.input_value() == ''
    group.select_option('ops')
    vrf = page.locator('#acl-grant-vrf')
    assert vrf.input_value() == '' and vrf.evaluate('el => el.validity.valueMissing')
    page.locator('#acl-cidr').fill('10.10.0.0/16')
    page.locator('#acl-actions [value=approve]').check()
    page.locator('#acl-reason').fill('조직 개편')
    page.locator('#acl-save').click()
    assert page.evaluate('calls.length') == before
    vrf.select_option('lab')
    assert page.locator('#acl-cidr').input_value() == ''
    page.locator('#acl-cidr').fill('10.10.0.0/16')
    page.locator('#acl-save').click()
    assert '이미' in page.locator('#acl-error').inner_text()
    page.keyboard.press('Escape')
    assert add.evaluate('el => el === document.activeElement') and page.evaluate('calls.length') == before
    assert page.locator('#setup-group').input_value() == 'ops'
    page.locator('#acl-groups').click()
    page.locator('#setup-department-add').click()
    page.locator('#acl-id').fill('HQ-ENG')
    page.locator('#acl-name').fill('본사 개발팀')
    page.locator('#acl-reason').fill('조직 개편\n부서 신설')
    before = page.evaluate('calls.length')
    page.locator('#acl-save').click()
    assert page.evaluate('calls.length') == before and '한 줄' in page.locator('#acl-error').inner_text()
    assert page.locator('#acl-id').input_value() == 'HQ-ENG'
    page.keyboard.press('Escape')
    for key, size in [('vrfs', 129), ('departments', 257)]:
        page.locator('#acl-reload').click()
        reply(page, {**data, key: [data[key][0]] * size})
        assert not page.locator('#acl-setup').count(), key
    page.evaluate('dispose()')


def dissolve_group(page):
    data = snapshot()
    data['groups'].append({'id': 'branch', 'name': UNTRUSTED, 'parent_id': 'east', 'protected': False})
    data['users'].append({'subject': 'lee', 'name': '이담당', 'groups': ['branch', 'net'], 'enabled': True})
    data['grants'].append(dict(data['grants'][0], id=33, group_id='east', actions=['read']))
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 690})
    page.locator('[data-group=lab]').click()
    dissolve = page.locator('#acl-dissolve-group')
    assert not dissolve.count() and page.locator('#acl-delete-group').is_enabled()
    page.locator('[data-group=ops]').click()
    assert page.locator('#acl-delete-group').is_disabled()
    assert dissolve.is_visible(), '사용 중인 그룹을 정리 후 삭제할 수 없습니다.'
    dissolve.press('Enter')
    dialog = page.get_by_role('dialog', name='그룹 정리 후 삭제')
    assert dialog.evaluate('d => d.scrollTop === 0'), '제목과 삭제 대상이 가려졌습니다.'
    text = dialog.inner_text()
    for part in ('운영팀 · ops', '직접 소속 1명', '김담당 · kim', '직속 하위 1개', '동부 · east', '최상위', '상속',
                 '직접 권한 1건', '#2', '10.10.2.0/24', '품질 · QA', '승인', '삭제하지 않', '박담당 · park', '이담당 · lee'):
        assert part in text, part
    assert '#33' not in text and not page.locator('img').count()
    # The same person can be reached via a direct membership and a descendant.
    # A separate membership still grants the parent rule after detachment.
    preview = dialog.locator('#acl-impact')
    assert '활성 2명' in preview.inner_text() and '비활성 1명 제외' in preview.inner_text()
    preview.locator('summary').filter(has_text='이담당').click()
    preview.locator('details[open] li').first.wait_for()
    assert '다른 경로로 유지 · core' in preview.inner_text() and '잃음 · lab' in preview.inner_text()
    no_overflow(page)
    page.locator('#acl-cancel').click()
    assert page.evaluate('calls.length') == 1 and dissolve.evaluate('e => e === document.activeElement')
    dissolve.click()
    question = submit(page, data, 'dissolve_group', confirm=True, id='ops')
    assert all(s in question for s in ('운영팀 · ops', '직접 소속 1명', '직접 권한 1건', '직속 하위 1개', '최상위'))
    data['groups'].pop(2)
    data['groups'][2]['parent_id'] = None
    data['grants'].pop(1)
    data['users'][1]['groups'].remove('ops')
    publish(page, data)
    assert not page.locator('[data-group=ops]').count() and page.locator('[data-group=net][aria-current=true]').count()
    page.locator('[data-group=east]').click()
    assert '최상위' in page.locator('#acl-lineage').inner_text()
    assert page.locator('[data-grant]').count() == 1 and page.locator('[data-grant="33"]').is_visible()
    assert '김담당' in page.locator('#acl-affected').inner_text() and '이담당' in page.locator('#acl-affected').inner_text()
    page.locator('#acl-reload').click()
    reply(page, dict(data, write_enabled=False))
    assert dissolve.is_disabled()
    page.reload()


def delete_user(page):
    page.evaluate('dispose()')
    data = account_directory(page)
    data['logins'][0]['active_sessions'] = 2
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 690})
    page.locator('#acl-users').click()
    page.locator('[data-user=access]').click()
    assert '보호 계정' in page.locator('.acl-detail').inner_text()
    assert not page.locator('#acl-edit-user,#acl-delete-user,#acl-login,#acl-login-detail').count()
    no_overflow(page)
    page.locator('#acl-login-overview [data-state=ALL]').click()
    assert not page.locator('[data-user=access]').count()
    page.locator('#acl-view-admin').click()
    assert page.locator('[data-user=access][aria-current=true]').is_visible()
    assert 'access-admin' in page.locator('.acl-detail').inner_text()
    page.locator('[data-user=kim]').click()
    remove = page.locator('#acl-delete-user')
    assert remove.is_visible(), '비활성화와 별도로 사용자를 삭제할 수 없습니다.'
    remove.click()
    text = page.get_by_role('dialog', name='사용자 삭제').inner_text()
    for part in ('김담당 · kim', '직접 소속 2개', '동부 · east', '운영팀 · ops', '비활성화', '로그인', '세션 2개', '종료',
                 '이력', 'ID', '재사용'):
        assert part in text, part
    no_overflow(page)
    page.locator('#acl-reason').fill('   ')
    before = page.evaluate('calls.length')
    page.locator('#acl-save').click()
    page.keyboard.press('Escape')
    assert page.evaluate('calls.length') == before
    remove.click()
    question = submit(page, data, 'delete_user', confirm=True, subject='kim')
    assert all(s in question for s in ('김담당 · kim', '세션', 'ID', '재사용'))
    data['users'].pop(1)
    data['logins'].pop(0)
    publish(page, data)
    assert not page.locator('[data-user=kim]').count()
    assert '활성 세션 0개' in page.locator('#acl-login-overview').inner_text()
    assert page.locator('[data-user=park][aria-current=true]').is_visible() and remove.is_enabled()
    page.locator('#acl-reload').click()
    reply(page, dict(data, write_enabled=False))
    assert remove.is_disabled()
    page.reload()


def manage_departments(page):
    page.set_viewport_size({'width': 320, 'height': 690})
    reply(page, snapshot())
    page.locator('#acl-teams').click()
    edit, remove = page.locator('#acl-edit-department'), page.locator('#acl-delete-department')
    assert not edit.count() and not remove.count()  # demo, not practice
    page.evaluate('dispose()')
    data = account_directory(page)
    data['departments'].append({'code': 'qa', 'name': '별도 팀'})
    imported = '7.:' + 'a' * 61
    data['departments'].append({'code': imported, 'name': '가' * 128})
    reply(page, data)
    page.locator('#acl-teams').click()
    page.locator('#acl-search').fill(imported)
    edit.click()
    assert page.locator('#acl-name').input_value() == '가' * 128
    assert page.locator('#acl-id').input_value() == imported
    page.locator('#acl-name').fill('나' * 61)
    page.locator('#acl-reason').fill('정리')
    page.locator('#acl-save').click()
    assert '60' in page.locator('#acl-error').inner_text()
    page.locator('#acl-name').fill('새 이름')
    submit(page, data, 'update_department', confirm=True, code=imported, name='새 이름')
    data['departments'][-1]['name'] = '새 이름'
    publish(page, data)
    page.locator('#acl-history-target').fill(imported)
    assert page.locator('#acl-history-target').input_value() == imported
    remove.click()
    submit(page, data, 'delete_department', confirm=True, code=imported)
    data['departments'].pop()
    publish(page, data)
    page.locator('#acl-search').fill('품질')
    assert edit.is_visible() and remove.is_visible(), '부서 수정과 삭제가 필요합니다.'
    edit.press('Enter')
    assert page.locator('#acl-id').is_disabled() and page.locator('#acl-id').input_value() == 'QA'
    name = page.locator('#acl-name')
    assert name.input_value() == '품질'
    before = page.evaluate('calls.length')
    page.locator('#acl-reason').fill('조직 개편')
    page.locator('#acl-save').click()
    assert '변경된 내용' in page.locator('#acl-error').inner_text() and page.evaluate('calls.length') == before
    name.fill('검사  연구소')
    question = submit(page, data, 'update_department', confirm=True, code='QA', name='검사  연구소')
    assert all(s in question for s in ('품질', 'QA', '검사  연구소'))
    data['departments'][0]['name'] = '검사  연구소'
    publish(page, data)
    assert page.locator('[data-dept=QA][aria-current=true]').is_visible()
    assert '검사  연구소 · QA' in page.locator('.acl-detail h3').inner_text()
    assert '검사  연구소' in page.locator('#setup-department option:checked').text_content()
    # Do not compute deletion blockers from the currently filtered rules.
    page.locator('#acl-team-vrf').select_option('core')
    remove.click()
    text = page.get_by_role('dialog', name='부서 삭제').inner_text()
    for part in ('검사  연구소 · QA', '부서 지정 1건', '운영팀 · ops', '#2', '미결', '현재', '예정', '하위 부서', '전체 부서', '유지', '이력', '재사용'):
        assert part in text, part
    no_overflow(page)
    page.locator('#acl-cancel').click()
    page.locator('[data-dept=qa]').click()
    remove.click()
    assert '부서 지정 0건' in page.locator('#acl-dialog').inner_text()
    question = submit(page, data, 'delete_department', confirm=True, code='qa')
    assert '별도 팀 · qa' in question and '재사용' in question
    data['departments'].pop()
    publish(page, data)
    assert not page.locator('[data-dept=qa], #setup-department option[value=qa]').count()
    assert page.locator('[data-dept=QA][aria-current=true]').is_visible()
    page.locator('#acl-reload').click()
    reply(page, dict(data, write_enabled=False))
    assert edit.is_disabled() and remove.is_disabled()
    page.evaluate('''async () => {
        dispose();
        const {mountAccess} = await import('/access.js');
        window.dispose = mountAccess(document.querySelector('section'),
            (channel, path, params, done, fail, payload) => calls.push({done, fail, payload}),
            subject => switches.push(subject), null, null, true);
    }''')
    reply(page, snapshot())
    page.locator('#acl-teams').click()
    assert edit.is_enabled() and remove.is_enabled()
    edit.click()
    assert not page.locator('#acl-reason').evaluate('el => el.required')
    page.keyboard.press('Escape')
    page.reload()


def manage_grants(page):
    data = snapshot()
    data['departments'].append({'code': 'qa', 'name': '개발'})
    data['grants'].append(dict(data['grants'][1], id=3, actions=['read']))
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 690})
    page.locator('[data-group=ops]').click()
    edit = page.locator('#acl-rights [data-edit-grant="2"]')
    assert edit.is_visible(), '직접 부여한 권한의 편집 버튼이 필요합니다.'
    assert '#2' in edit.get_attribute('aria-label') and '승인' in edit.get_attribute('aria-label')
    assert not page.locator('[data-edit-grant="1"]').count()  # inherited
    revoke = page.locator('[data-grant="2"] button')
    assert revoke.inner_text() == '회수'
    for width in (1280, 780, 320):
        page.set_viewport_size({'width': width, 'height': 690})
        no_overflow(page)
        assert abs(edit.bounding_box()['y'] - revoke.bounding_box()['y']) < 2, '권한 편집/회수 버튼이 한 줄에 있어야 합니다.'
        assert page.locator('#acl-rights .acl-grant').evaluate_all('rows => rows.every(r => r.scrollWidth <= r.clientWidth)')
    edit.press('Enter')
    dialog = page.get_by_role('dialog', name='권한 수정')
    assert '운영팀 · ops' in dialog.inner_text() and '#2' in dialog.inner_text()
    assert not dialog.locator('#acl-grant-group').count()
    vrf, cidr, dept = (page.locator('#acl-' + key) for key in ('grant-vrf', 'cidr', 'department'))
    assert (vrf.input_value(), cidr.input_value(), dept.input_value()) == ('lab', '10.10.2.0/24', 'QA')
    assert page.locator('#acl-actions input:checked').evaluate_all('els => els.map(e => e.value)') == ['read', 'approve']
    assert page.locator('#acl-actions [value=read]').is_disabled()
    page.locator('#acl-reason').fill('검토')
    page.locator('#acl-save').click()
    assert '변경된 내용' in page.locator('#acl-error').inner_text()
    page.locator('#acl-actions [value=approve]').uncheck()
    page.locator('#acl-save').click()
    assert '이미' in page.locator('#acl-error').inner_text()
    vrf.select_option('core')
    assert cidr.input_value() == ''
    cidr.fill('10.0.0.0/8')
    page.locator('#acl-save').click()
    assert '/16' in page.locator('#acl-error').inner_text() and page.evaluate('calls.length') == 1
    dept.select_option('qa')
    cidr.fill('10.10.5.0/24')
    page.locator('#acl-actions [value=request]').check()
    no_overflow(page)
    changed = {'id': 2, 'vrf': 'core', 'cidr': '10.10.5.0/24', 'department_code': 'qa', 'actions': ['read', 'request']}
    question = submit(page, data, 'update_grant', confirm=True, **changed)
    assert all(s in question for s in ('#2', '운영팀 · ops', '품질 · QA', '승인', '개발 · qa', '변경 요청', '10.10.5.0/24'))
    data['grants'][1].update(changed)
    publish(page, data)
    assert '10.10.5.0/24' in page.locator('[data-grant="2"]').inner_text()
    page.locator('#acl-users').click()
    assert not page.locator('#acl-rights [data-edit-grant]').count()
    page.locator('#acl-teams').click()
    page.locator('[data-dept=qa]').click()
    team = page.locator('[data-effective-group=ops] [data-rule="2"]')
    inherited = page.locator('[data-effective-group=east] [data-rule="2"]')
    assert not inherited.locator('[data-edit-grant], [data-revoke-grant]').count()
    assert not page.locator('[data-rule="1"] [data-edit-grant], [data-rule="1"] [data-revoke-grant]').count()
    inherited.get_by_role('button', name='원본 그룹', exact=False).click()
    assert page.locator('[data-group=ops][aria-current=true]').count() and edit.is_visible()
    assert edit.evaluate('el => el === document.activeElement'), '상속 출처를 따라가면 같은 번호의 원본 규칙을 찾아야 합니다.'
    page.locator('#acl-team-back').click()
    page.locator('#acl-team-specific').check()
    page.locator('#acl-team-action').select_option('request')
    no_overflow(page)
    assert team.evaluate('r => r.scrollWidth <= r.clientWidth')
    team.locator('[data-revoke-grant="2"]').click()
    assert '#2' in page.get_by_role('dialog', name='권한 회수').inner_text()
    page.keyboard.press('Escape')
    team.locator('[data-edit-grant="2"]').click()
    assert dept.input_value() == 'qa' and cidr.input_value() == '10.10.5.0/24'
    dept.select_option('')
    changed['department_code'] = None
    question = submit(page, data, 'update_grant', confirm=True, **changed)
    assert '전체 부서' in question
    data['grants'][1].update(changed)
    publish(page, data)
    assert page.locator('#acl-team-specific').is_checked() and not team.count()
    assert page.locator('[data-dept=qa][aria-current=true]').count() and '필터' in page.locator('#acl-status').inner_text()
    page.locator('#acl-reload').click()
    reply(page, dict(data, write_enabled=False))
    page.locator('#acl-team-reset').click()
    page.locator('[data-dept=QA]').click()
    assert page.locator('[data-edit-grant="3"]').is_disabled() and page.locator('[data-revoke-grant="3"]').is_disabled()
    page.locator('#acl-groups').click()
    assert edit.is_disabled()
    page.locator('#acl-reload').click()
    reply(page, data)
    page.locator('#acl-teams').click()
    page.locator('#acl-team-specific').check()
    page.locator('[data-revoke-grant="3"]').click()
    question = submit(page, data, 'revoke_grant', confirm=True, id=3)
    assert '운영팀 · ops' in question and '#3' in question and '품질 · QA' in question
    data['grants'].pop()
    publish(page, data)
    assert page.locator('#acl-team-specific').is_checked() and not page.locator('[data-rule]').count()
    assert '부서 지정 0건' in page.locator('#acl-team-summary').inner_text()
    page.reload()


def lifecycle_history(page):
    page.set_viewport_size({'width': 320, 'height': 690})
    data = snapshot()
    reply(page, data)
    saved = dict(data['grants'][1], id=41, cidr='192.0.2.0/24', department_code='archived')
    old = dict(data['groups'][2], name='과거  운영', members=['old-a', 'old-b'], children=['old-east'],
               grants=[saved, dict(saved, id=57, department_code=None, actions=['read', 'request'])])
    dept = {'code': 'OLD', 'name': '기존  부서'}
    events = [
        ('dissolve_group', 'ops', old, None, '그룹 정리 후 삭제'),
        ('delete_user', 'gone', {'subject': 'gone', 'name': UNTRUSTED, 'groups': ['old-east'], 'enabled': False},
         None, '사용자 삭제'),
        ('delete_department', 'OLD', dept, None, '부서 삭제'),
        ('update_department', 'OLD', dict(dept, name='기존 부서'), dept, '부서명 수정'),
        ('update_grant', '41', saved, dict(saved, cidr='192.0.2.128/25', actions=['read'], department_code=None), '권한 수정'),
    ]
    rows = [{'revision': 7 - i, 'at': TIME, 'actor': 'access', 'op': op, 'target': target, 'reason': f'개편  사유 {i}',
             'request_id': f'7b91dfab-e3a7-4a64-b38a-cf7eba90055{i}', 'before': before, 'after': after}
            for i, (op, target, before, after, _) in enumerate(events)]
    history = {'revision': 7, 'as_of': TIME, 'items': rows, 'next_before': None}
    audit = page.locator('#acl-audit')
    records = audit.locator('details')
    load = page.locator('#acl-history-load')
    page.locator('#acl-history-open').click()
    reply(page, history)
    assert records.count() == len(rows), '그룹 정리 내역과 새 작업도 한 페이지에서 조회해야 합니다.'
    for i, (op, target, _, _, label) in enumerate(events):
        summary = records.nth(i).locator('summary')
        assert f'{label} · {target}' in summary.inner_text() and f'개편  사유 {i}' in summary.inner_text()
        summary.press('Enter')
        assert rows[i]['request_id'] in records.nth(i).inner_text()
    text = records.first.inner_text()
    for part in ('과거  운영', '직접 소속 2명', 'old-a', 'old-b', '직속 하위 1개', 'old-east', '최상위',
                 '직접 권한 2건', '#41', '#57', 'lab', '192.0.2.0/24', 'archived', '전체 부서', '승인', '변경 요청'):
        assert part in text, part
    assert '운영팀' not in text and '김담당' not in text and '품질' not in text
    assert UNTRUSTED in records.nth(1).inner_text() and not audit.locator('img').count()
    assert 'old-east' in records.nth(1).inner_text() and '비활성' in records.nth(1).inner_text()
    assert '기존  부서' in records.nth(2).inner_text()
    assert records.nth(3).locator('.acl-delta span').all_inner_texts() == ['변경 전\n기존 부서', '변경 후\n기존  부서']
    text = records.nth(4).inner_text()
    assert all(s in text for s in ('ops', '192.0.2.0/24', '192.0.2.128/25', '승인', '전체 부서', 'archived'))
    no_overflow(page)
    for row in rows:
        page.locator('#acl-history-op').select_option(row['op'])
        page.locator('#acl-history-target').fill(row['target'])
        load.click()
        assert page.evaluate('calls.at(-1).params') == {'op': row['op'], 'target': row['target']}
        reply(page, dict(history, items=[row]))
        assert records.count() == 1
    page.locator('#acl-history-op').select_option('')
    page.locator('#acl-history-target').fill('')
    for bad in [dict(rows[0], after=old), dict(rows[-1], after=dict(saved, group_id='east')),
                *(dict(rows[0], before=dict(old, **fields)) for fields in [
                    {'members': None}, {'children': ['old-east', 'old-east']}, {'grants': [saved, saved]},
                    {'grants': [dict(saved, group_id='east')]}, {'grants': [dict(saved, cidr='192.0.2.1/24')]},
                    {'grants': [dict(saved, actions=['approve'])]}, {'grants': [dict(saved, id='41')]}])]:
        load.click()
        reply(page, dict(history, items=sorted([rows[2], bad], key=lambda r: -r['revision'])))
        assert not records.count() and '다시' in audit.inner_text(), bad
    page.reload()


def lifecycle_recovery(page):
    page.set_viewport_size({'width': 360, 'height': 740})
    page.evaluate('dispose()')
    data = account_directory(page)
    data['departments'].append({'code': 'OLD', 'name': '별도 팀'})
    reply(page, data)
    cases = [
        ('delete_user', '#acl-users', '[data-user=kim]', '#acl-delete-user', {'subject': 'kim'}),
        ('dissolve_group', '#acl-groups', '[data-group=ops]', '#acl-dissolve-group', {'id': 'ops'}),
        ('update_department', '#acl-teams', '[data-dept=QA]', '#acl-edit-department', {'code': 'QA', 'name': '검사'}),
        ('delete_department', '#acl-teams', '[data-dept=OLD]', '#acl-delete-department', {'code': 'OLD'}),
        ('update_grant', '#acl-groups', '[data-group=ops]', '[data-edit-grant="2"]',
         {'id': 2, 'cidr': '10.10.3.0/24', 'vrf': 'lab', 'actions': ['read', 'approve'], 'department_code': 'QA'}),
    ]
    for op, tab, item, control, fields in cases:
        for outcome in ('lost', 'stale', 'wrong-receipt'):
            page.locator(tab).click()
            page.locator(item).click()
            page.locator(control).click()
            if op == 'update_department':
                page.locator('#acl-name').fill(fields['name'])
            if op == 'update_grant':
                page.locator('#acl-cidr').fill(fields['cidr'])
            submit(page, data, op, confirm=True, **fields)
            calls = page.evaluate('calls.length')
            if outcome == 'wrong-receipt':
                reply(page, dict(data, revision=data['revision'] + 1))  # target unchanged
            elif outcome == 'stale':
                page.evaluate("calls.at(-1).fail('다른 변경이 먼저 저장됐습니다.', 'POLICY_STALE', 409)")
            elif op == 'update_grant':
                page.evaluate("calls.at(-1).fail('다시 시도하세요.', 'POLICY_STALE', 503)")
            else:
                page.evaluate("calls.at(-1).fail('응답을 확인하지 못했습니다. 다시 시도하세요.')")
            status = page.locator('#acl-status').inner_text()
            if outcome == 'stale':
                assert '다른 변경' in status and '새로고침' in status
            else:
                assert '다시 제출하지 말고' in status and '변경 이력' in status and '다시 시도' not in status, (op, outcome, status)
            assert page.evaluate('calls.length') == calls and not page.locator('#acl-dialog, .acl-detail').count()
            page.locator('#acl-reload').click()
            assert page.evaluate('calls.length') == calls + 1 and not page.evaluate('calls.at(-1).payload')
            data['revision'] += 1
            reply(page, data)
            assert not page.locator('#acl-restore:visible, #acl-dialog').count(), (op, outcome)
            assert page.evaluate('calls.length') == calls + 1
    page.reload()


def review_large_group(page):
    data = snapshot()
    data['groups'].extend({'id': f'branch-{i}', 'parent_id': 'ops', 'name': '가' * 60, 'protected': False}
                          for i in range(59))
    data['users'].extend({'subject': f'member-{i}', 'name': '나' * 60, 'enabled': True, 'groups': ['ops']}
                         for i in range(125))
    data['grants'].extend(dict(data['grants'][1], id=i + 3, cidr=f'10.10.1.{i}/32') for i in range(126))
    reply(page, data)
    page.set_viewport_size({'width': 320, 'height': 660})
    page.locator('[data-group=ops]').click()
    page.locator('#acl-dissolve-group').press('Enter')
    dialog = page.locator('#acl-dialog')
    assert dialog.evaluate('d => d.scrollTop === 0'), '정리할 목록이 길어도 삭제 대상을 먼저 확인해야 합니다.'
    text = dialog.inner_text()
    for part in ('직접 소속 126명', 'member-124', '직속 하위 60개', 'branch-58', '직접 권한 127건', '#128', '10.10.1.125/32'):
        assert part in text, part
    no_overflow(page)
    page.keyboard.press('Escape')
    assert page.evaluate('calls.length') == 1
    assert page.locator('#acl-add-grant').is_disabled()
    page.locator('[data-edit-grant="128"]').click()
    assert page.locator('#acl-cidr').input_value() == '10.10.1.125/32'
    no_overflow(page)
    page.keyboard.press('Escape')
    page.reload()


def grant_edit_boundaries(page):
    # Neither missing department options nor unknown actions may silently widen a saved rule.
    data = snapshot()
    first, second = data['grants']
    for bad in (dict(second, department_code='missing'), dict(second, id=first['id']),
                dict(second, id=9007199254740992), dict(second, actions=['approve']),
                dict(second, actions=['read', 'other'])):
        reply(page, dict(data, grants=[first, bad]))
        assert not page.locator('#acl-edit-group, [data-edit-grant]').count(), bad
        assert '새로고침' in page.locator('#acl-status').inner_text(), bad
        page.locator('#acl-reload').click()
    reply(page, data)
    page.locator('[data-group=ops]').click()
    assert page.locator('[data-edit-grant="2"]').is_enabled() and page.evaluate('calls.every(c => !c.payload)')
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
        inspect_directory_scopes(page)
        data = snapshot()
        reply(page, data)
        inspect_rights(page)
        inspect_trace(page)
        check_edit_targets(page)
        edit_groups(page, data)
        edit_users(page, data)
        edit_grants(page, data)
        inspect_limits(page, data)
        page.locator('#acl-reload').click()
        page.evaluate('dispose()')
        reply(page, data)
        assert not page.locator('#access-console > *').count()
        inspect_vrf_registration(page)
        inspect_vrf_deletion(page)
        inspect_vrf_expansion(page)
        inspect_expansion_recovery(page)
        inspect_pool_boundaries(page)
        inspect_pool_registration(page)
        for op in ('create_vrf', 'create_department'):
            inspect_setup_failure(page, op)
        for case in ('lost', 'clock', 'no-department', 'conflict', 'overlap', ['UPSTREAM_TIMEOUT', 503],
                     ['POLICY_STALE', 503], ['UNKNOWN', 409]):
            inspect_registration_feedback(page, case)
        inspect_scope_setup(page)
        inspect_setup(page)
        preview_revoke(page)
        preview_expanded_probe_grants(page)
        preview_move(page)
        preview_limits(page)
        review_conflicts(page)
        page.reload()
        reply(page, snapshot())
        inspect_teams(page)
        inspect_team_limits(page)
        edit_team_grant(page)
        page.reload()
        reply(page, snapshot())
        inspect_history(page)
        page.reload()
        dissolve_group(page)
        delete_user(page)
        manage_departments(page)
        manage_grants(page)
        lifecycle_history(page)
        lifecycle_recovery(page)
        review_large_group(page)
        grant_edit_boundaries(page)
        assert not errors, errors
        browser.close()
    print('access_console: OK')


if __name__ == '__main__':
    main()
