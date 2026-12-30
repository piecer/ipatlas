"""Fresh account profile: use only visible forms for setup, allocation and approval."""
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit


def exercise(admin, browser, base, errors, first_login, screenshots):
    from playwright.sync_api import expect

    def save():
        admin.locator('#acl-reason').fill('본사 최초 운영 설정')
        with admin.expect_response('**/api/v2/access') as receipt:
            admin.locator('#acl-save').click()
        assert receipt.value.status == 200
        expect(admin.locator('#acl-dialog')).to_have_count(0)

    setup = admin.locator('#acl-setup')
    expect(setup).to_be_visible()
    expect(admin.locator('#setup-vrf-add')).to_be_enabled()
    remove = admin.locator('#setup-vrf-delete')
    expect(remove).to_be_disabled()
    admin.locator('#setup-vrf-add').click()
    admin.locator('#acl-id').fill('test-empty')
    admin.locator('#acl-scope').fill('192.0.2.0/24')
    save()
    expect(remove).to_be_enabled()
    admin.locator('#setup-cidr').fill('192.0.2.0/25')
    remove.press('Enter')
    confirm = admin.locator('#acl-confirm-vrf')
    expect(admin.locator('#acl-dialog')).to_contain_text('192.0.2.0/24')
    admin.locator('#acl-reason').fill('등록 실수')
    confirm.fill('test-wrong')
    admin.locator('#acl-save').click()
    expect(admin.locator('#acl-error')).to_contain_text('ID')
    confirm.fill('test-empty')
    admin.once('dialog', lambda d: d.dismiss())
    admin.locator('#acl-save').click()
    expect(admin.locator('#acl-dialog')).to_be_visible()
    admin.once('dialog', lambda d: d.accept())
    save()
    expect(admin.locator('#acl-status')).to_contain_text('VRF 삭제 완료')
    expect(admin.locator('#setup-vrf option[value=test-empty]')).to_have_count(0)
    expect(admin.locator('#setup-cidr')).to_have_value('')
    expect(remove).to_be_disabled()
    admin.reload()
    expect(admin.locator('#setup-vrf option[value=test-empty]')).to_have_count(0)
    expect(admin.locator('#setup-vrf-add')).to_be_enabled()
    admin.locator('#acl-history-op').select_option('delete_vrf')
    admin.locator('#acl-history-load').click()
    removal = admin.locator('#acl-audit details')
    expect(removal).to_have_count(1)
    removal.locator('summary').click()
    expect(removal).to_contain_text('VRF 삭제 · test-empty')
    expect(removal).to_contain_text('192.0.2.0/24')
    expect(removal).to_contain_text('없음')
    direct = setup.get_by_role('button', name='CIDR 직접 등록', exact=True)
    expect(direct).to_be_disabled()
    expect(admin.locator('#setup-team-rights')).to_be_disabled()
    expect(admin.locator('#setup-request')).to_be_disabled()
    expect(admin.locator('#setup-handoff')).to_have_value('')
    expect(admin.locator('#show-pools')).to_be_hidden()
    admin.locator('#setup-vrf-add').click()
    admin.locator('#acl-id').fill('west-hq')
    expect(admin.locator('#acl-scope')).to_have_value('')
    admin.locator('#acl-scope').fill('172.20.0.0/15')
    save()
    expect(admin.locator('#setup-vrf')).to_have_value('west-hq')
    assert admin.request.get(base + '/api/v2/access').json()['vrf_scopes'] == {'west-hq': '172.20.0.0/15'}
    assert admin.request.get(base + '/api/v2/session').json()['vrf_scopes'] == {}
    admin.locator('#setup-department-add').click()
    admin.locator('#acl-id').fill('HQ-ENG')
    admin.locator('#acl-name').fill('본사 개발팀')
    save()
    expect(setup).to_contain_text('본사 개발팀')
    expect(admin.locator('#acl-audit')).to_contain_text('부서 등록')
    with admin.expect_response('**/api/v2/access/history*') as history:
        admin.locator('#acl-history-open').click()
    assert history.value.status == 200 and history.value.request.method == 'GET'
    record = admin.locator('#acl-audit details').first
    record.locator('summary').click()
    expect(record).to_contain_text('본사 개발팀')
    expect(record.locator('code')).to_have_text(history.value.json()['items'][0]['request_id'])
    admin.locator('#setup-vrf-add').click()
    admin.locator('#acl-id').fill('west-hq')
    admin.locator('#acl-scope').fill('10.10.0.0/16')
    admin.locator('#acl-reason').fill('중복 확인')
    admin.locator('#acl-save').click()
    expect(admin.locator('#acl-error')).to_contain_text('이미')
    admin.keyboard.press('Escape')

    # No users, groups or ordinary change requests are needed to register a root.
    cidr = '172.20.64.0/20'
    admin.locator('#setup-cidr').fill(cidr)
    direct.press('Enter')
    dialog = admin.get_by_role('dialog', name='CIDR 직접 등록')
    expect(dialog).to_contain_text('west-hq')
    expect(dialog).to_contain_text(cidr)
    expect(dialog).to_contain_text('별도 승인 없이')
    dialog.get_by_label('대역 이름').fill('본사 예비망')
    dialog.get_by_label('티켓 번호').fill('HQ-200')
    admin.once('dialog', lambda prompt: prompt.accept())
    save()
    expect(admin.locator('#acl-status')).to_contain_text(cidr)
    expect(admin.locator('#acl-status')).to_contain_text('신청자')
    expect(admin.locator('#acl-status')).to_contain_text('미배정 구간')
    expect(admin.locator('#acl-status')).to_contain_text('활성 부서')
    expect(admin.locator('#setup-cidr')).to_have_value('')
    expect(admin.locator('#setup-handoff')).to_have_value('')
    expect(admin.locator('#setup-request')).to_be_disabled()
    expect(admin.locator('#show-pools')).to_be_hidden()
    admin.reload()
    with admin.expect_response('**/api/v2/access/history*'):
        admin.locator('#acl-history-open').click()
    record.locator('summary').click()
    for text in ['CIDR 직접 등록', 'west-hq', cidr, '본사 예비망', 'HQ-200']:
        expect(record).to_contain_text(text)
    admin.locator('#acl-setup summary').click()
    print('PASS HTTPS admin: direct CIDR before provisioning any users, reload and audit')

    def provision(role, group, subject):
        admin.locator('#setup-group-add').click()
        admin.locator('#acl-id').fill(group)
        admin.locator('#acl-name').fill('대역 ' + group)
        expect(admin.locator('#acl-parent')).to_have_value('')
        save()
        expect(admin.locator('#setup-group')).to_have_value(group)
        if role == 'history':
            admin.locator('#acl-groups').click()
            admin.locator(f'[data-group="{group}"]').click()
            admin.locator('#acl-add-grant').click()
            admin.locator('#acl-cidr').fill('172.20.32.0/24')
            admin.locator('#acl-actions [value=history]').check()
        else:
            admin.locator('#setup-' + role).click()
            expect(admin.locator('#acl-cidr')).to_have_value('172.20.0.0/15')
        expect(admin.locator('#acl-grant-vrf')).to_have_value('west-hq')
        expect(admin.locator('#acl-department')).to_have_value('')
        assert admin.locator('#acl-actions input:checked').evaluate_all('els=>els.map(e=>e.value)') == ['read', role]
        save()
        admin.locator('#setup-user-add').click()
        admin.locator('#acl-id').fill(subject)
        admin.locator('#acl-name').fill('담당 ' + subject)
        expect(admin.locator(f'#acl-memberships input[value="{group}"]')).to_be_checked()
        save()
        expect(admin.locator('[aria-current=true][data-user]')).to_have_attribute('data-user', subject)
        admin.locator('#acl-login').click()
        temp = token_urlsafe(24)
        admin.locator('#account-reset-password').fill(temp)
        admin.locator('#account-reset-confirm').fill(temp)
        with admin.expect_response('**/api/v2/access'):
            admin.locator('#account-reset-submit').click()
        expect(admin.locator('#acl-login-detail')).to_contain_text('변경 대기')
        admin.keyboard.press('Escape')
        return temp

    applicant = provision('request', 'writers', 'dana')
    reviewer = provision('approve', 'reviewers', 'mina')
    # Independent of the /15 request grant: permit history for just one observed host.
    admin.locator('#acl-groups').click()
    admin.locator('[data-group="writers"]').click()
    expect(admin.locator('#setup-group')).to_have_value('writers')
    admin.locator('#acl-add-grant').click()
    admin.locator('#acl-grant-vrf').select_option('west-hq')
    admin.locator('#acl-cidr').fill('172.20.32.4/32')
    admin.locator('#acl-actions [value=history]').check()
    save()
    expect(admin.locator('#setup-readiness')).to_contain_text('신청 0명 · 승인 0명 · 비밀번호 발급 또는 변경 필요 2명')
    # A separate inspector, without expanding either original user's history rights.
    inspection = provision('history', 'inspectors', 'iris')
    admin.locator('#setup-team-rights').click()
    expect(admin.locator('[data-dept][aria-current=true]')).to_have_attribute('data-dept', 'HQ-ENG')
    expect(admin.locator('#practice-guide')).to_have_count(0)
    expect(admin.locator('#practice-recover')).to_have_count(0)
    admin.locator('#acl-create-department').click()
    expect(admin.locator('#acl-reason')).to_have_js_property('required', True)
    admin.keyboard.press('Escape')
    for action, group in [('request', 'writers'), ('approve', 'reviewers')]:
        admin.locator('#acl-team-action').select_option(action)
        expect(admin.locator('[data-effective-group]')).to_have_attribute('data-effective-group', group)
        expect(admin.locator('#acl-team-summary')).to_contain_text('전체 부서 1건')
    admin.locator('#acl-team-specific').check()
    expect(admin.locator('[data-effective-group]')).to_have_count(0)
    # With setup expanded, the directory is well below the mobile navigation.
    size = admin.viewport_size
    admin.set_viewport_size({'width': 640, 'height': 360})
    expect(setup).to_have_js_property('open', True)
    for tab, row in [('groups', 'group'), ('users', 'user')]:
        admin.locator('#acl-' + tab).press('Enter')
        expect(admin.locator('#acl-search')).to_be_in_viewport()
        expect(admin.locator('#acl-search')).to_be_focused()
        admin.keyboard.press('Tab')
        expect(admin.locator(f'.acl-directory [data-{row}]').first).to_be_focused()
    admin.set_viewport_size(size)
    for invalid in ['172.20.21.0/20', '172.20.32.1/25', '172.20.0.0/14', '172.22.0.0/16', '10.10.0.0/16']:
        admin.locator('#setup-cidr').fill(invalid)
        expect(direct).to_be_disabled()
        expect(admin.locator('#setup-handoff')).to_have_value('')
        expect(admin.locator('#setup-copy')).to_be_disabled()
    admin.locator('#setup-cidr').fill('172.20.32.0/20')
    link = admin.locator('#setup-handoff').input_value()
    assert link.startswith(base + '/?')
    assert parse_qs(urlsplit(link).query) == {'view': ['pools'], 'vrf': ['west-hq'], 'register': ['172.20.32.0/20']}
    for width in [320, 360, 768, 1366]:
        admin.set_viewport_size({'width': width, 'height': 950})
        admin.evaluate('window.scrollTo(0, 0)')
        assert admin.evaluate('document.documentElement.scrollWidth <= innerWidth')
        assert setup.evaluate('e=>e.scrollWidth <= e.clientWidth')
        if screenshots:
            admin.screenshot(path=str(Path(screenshots) / f'setup{width}.png'), full_page=True)
    manager, approver = (browser.new_page(ignore_https_errors=True) for _ in range(2))
    assert len({admin.context, manager.context, approver.context}) == 3
    changes = []
    manager.on('request', lambda req: changes.append(req.method) if '/api/v2/changes' in req.url else None)
    for page, subject, temp in [(manager, 'dana', applicant), (approver, 'mina', reviewer)]:
        page.on('pageerror', lambda exc: errors.append(type(exc).__name__))
        page.set_default_timeout(8000)
        page.goto(link if page is manager else base + '/?view=pools&vrf=west-hq')
        first_login(page, subject, temp)
        expect(page.locator('#pool-meta')).to_contain_text('west-hq')
        assert page.request.get(base + '/api/v2/session').json()['vrf_scopes'] == {'west-hq': '172.20.0.0/15'}
        expect(page.locator('#acl-setup')).to_have_count(0)
        proof = page.request.get(base + '/api/v2/auth/me').json()['csrf_token']
        denied = page.request.post(base + '/api/v2/access', headers={'Origin': base, 'X-CSRF-Token': proof},
                                   data={'op': 'create_vrf', 'vrf': 'extra', 'scope': '172.20.0.0/15',
                                         'reason': '권한 확인', 'revision': 1})
        assert denied.status == 403 and denied.json()['code'] == 'FORBIDDEN'
        denied = page.request.post(base + '/api/v2/access', headers={'Origin': base, 'X-CSRF-Token': proof},
                                   data={'op': 'create_pool', 'vrf': 'west-hq', 'cidr': '172.20.32.0/20',
                                         'name': '업무망', 'ticket': 'HQ-201', 'policy_version': 2,
                                         'reason': '권한 확인', 'revision': admin.request.get(base + '/api/v2/access').json()['revision']})
        assert denied.status == 403 and denied.json()['code'] == 'FORBIDDEN'
        denied = page.request.post(base + '/api/v2/access', headers={'Origin': base, 'X-CSRF-Token': proof},
                                   data={'op': 'expand_vrf', 'vrf': 'west-hq', 'scope': '0.0.0.0/0', 'policy_version': 2,
                                         'reason': '권한 확인', 'revision': admin.request.get(base + '/api/v2/access').json()['revision']})
        assert denied.status == 403 and denied.json()['code'] == 'FORBIDDEN'
        ledger = page.request.get(base + '/api/v2/pools?vrf=west-hq').json()
        assert ledger['history'] == [] and ledger['policy_version'] == 2
        root, = ledger['pools']
        assert (root['cidr'], root['name'], root['leaves'][0]['state']) == (cidr, '본사 예비망', 'FREE')
    admin.locator('#acl-reload').click()
    expect(admin.locator('#setup-readiness')).to_contain_text('신청 1명 · 승인 1명')
    expect(admin.locator('#setup-readiness')).to_contain_text('서로 다른 계정')
    expect(manager.locator('#pool-cidr')).to_have_value('172.20.32.0/20')
    # A failed initial ledger read must not consume the link or broaden the draft.
    manager.route('**/api/v2/pools?vrf=west-hq',
                  lambda route: route.fulfill(status=503, json={'code': 'UNAVAILABLE'}), times=1)
    manager.goto(link)
    expect(manager.locator('#message')).to_contain_text('UNAVAILABLE')
    expect(manager.locator('#pool-edit')).not_to_be_visible()
    manager.reload()
    expect(manager.locator('#pool-cidr')).to_have_value('172.20.32.0/20')
    manager.reload()
    expect(manager.locator('#pool-cidr')).to_have_value('172.20.32.0/20')
    expect(manager.locator('#pool-action')).to_have_value('POOL_REGISTER')
    expect(manager.locator('#pool-steps')).to_be_visible()
    manager.get_by_role('button', name='관리 대역 추가', exact=True).click()
    expect(manager.locator('#pool-cidr')).to_have_value('172.20.32.0/20')
    expect(manager.locator('#pool-cidr')).to_be_focused()
    assert not changes
    expect(manager.locator('#pool-history [data-pool-change]')).to_have_count(0)
    expect(approver.locator('#pool-preview')).not_to_be_visible()

    def submit_and_approve(label):
        manager.locator('#pool-reason').fill('본사 대역 운영')
        manager.locator('#pool-ticket').fill('HQ-201')
        manager.locator('#pool-preview').click()
        expect(manager.locator('#diff')).to_contain_text(label)
        manager.locator('#submit-change').click()
        expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
        expect(manager.locator('#practice-review')).to_have_count(0)
        key = manager.locator('#receipt').inner_text()
        manager.locator('#close').click()
        pending = manager.request.get(base + f'/api/v2/changes/{key}').json()
        assert pending['status'] == 'PENDING'
        proof = admin.request.get(base + '/api/v2/auth/me').json()['csrf_token']
        denied = admin.request.post(base + f'/api/v2/changes/{key}/approve',
                                    headers={'Origin': base, 'X-CSRF-Token': proof}, data={'diff_hash': pending['diff_hash']})
        assert denied.status == 403 and denied.json()['code'] == 'FORBIDDEN'
        assert manager.request.get(base + f'/api/v2/changes/{key}').json()['status'] == 'PENDING'
        approver.reload()
        approver.locator(f'[data-pool-change="{key}"]').click()
        expect(approver.locator('#diff')).to_contain_text(label)
        with approver.expect_response(f'**/changes/{key}/approve') as response:
            approver.locator('#approve').click()
        assert response.value.status == 200
        expect(approver.locator('#diff')).to_contain_text('적용 완료')
        next_step = '부서 배정' if label == '상위 대역 등록' else 'IP 사용 등록'
        handoff = approver.locator('#diff .change-next')
        expect(handoff).to_contain_text('신청자')
        expect(handoff).to_contain_text(next_step)
        expect(approver.locator('#pool-steps')).to_be_hidden()
        approver.locator('#close').click()
        manager.reload()
        expect(manager.locator(f'[data-pool-change="{key}"]')).to_contain_text('적용 완료')

    manager.locator('#pool-name').fill('본사 상위 대역')
    submit_and_approve('상위 대역 등록')
    assert 'register' not in parse_qs(urlsplit(manager.url).query)
    manager.get_by_role('combobox', name='미배정 구간', exact=True).select_option('172.20.32.0/20')
    manager.get_by_role('button', name='부서 배정', exact=True).press('Enter')
    expect(manager.locator('#pool-action')).to_have_value('POOL_ALLOCATE')
    expect(manager.locator('#pool-cidr')).to_be_focused()
    manager.locator('#pool-cidr').fill('172.20.32.0/24')
    manager.locator('#pool-team').select_option('HQ-ENG')
    manager.locator('#pool-ticket').fill('HQ-201')
    # A second department is added while the requester has an unsent draft.
    admin.locator('#setup-department-add').click()
    admin.locator('#acl-id').fill('HQ-OPS')
    admin.locator('#acl-name').fill('본사 운영팀')
    save()
    expect(admin.locator('#setup-department')).to_have_value('HQ-OPS')
    admin.locator('#acl-groups').click()
    admin.locator('[data-group="writers"]').click()
    admin.locator('#acl-add-grant').click()
    expect(admin.locator('#acl-department option[value="HQ-OPS"]')).to_contain_text('본사 운영팀')
    admin.keyboard.press('Escape')
    manager.locator('#pool-suggest').click()
    expect(manager.locator('#pool-adopt')).to_be_visible()
    expect(manager.locator('#pool-meta')).to_contain_text('west-hq')
    expect(manager.locator('#pool-team option[value="HQ-OPS"]')).to_contain_text('본사 운영팀')
    expect(manager.locator('#pool-team')).to_have_value('HQ-ENG')
    expect(manager.locator('#pool-cidr')).to_have_value('172.20.32.0/24')
    expect(manager.locator('#pool-ticket')).to_have_value('HQ-201')
    submit_and_approve('부서 배정')
    assigned = manager.get_by_role('combobox', name='부서 배정 대역', exact=True)
    expect(assigned.locator('option:checked')).to_contain_text('HQ-ENG')
    expect(assigned).to_have_value('172.20.32.0/24')
    expect(manager.locator('#pool-owner')).to_contain_text('본사 개발팀 · HQ-ENG')
    expect(manager.locator('#pool-steps [aria-current=step] button')).to_have_text('IP 사용 등록')
    for width in (320, 768, 1366):
        manager.set_viewport_size({'width': width, 'height': 910})
        assert manager.evaluate('document.documentElement.scrollWidth<=innerWidth')
        if screenshots:
            manager.locator('#pool-steps').screenshot(path=str(Path(screenshots) / f'pool-steps-{width}.png'))
    manager.get_by_role('button', name='IP 사용 등록', exact=True).press('Enter')
    expect(manager.locator('#map button.FREE')).to_have_count(254)
    expect(manager.locator('#map button.BLOCKED')).to_have_count(2)
    guide = manager.get_by_role('group', name='IP 사용 등록', exact=True)
    expect(guide).to_be_focused()
    expect(guide).to_contain_text('필수 관측 범위')
    expect(guide).to_contain_text('운영자')
    expect(guide.locator('select')).to_have_count(0)

    def unrelated_edit():
        # Advance the directory revision without changing either user's grants.
        admin.locator('#setup-group-add').click()
        admin.locator('#acl-id').fill('other-team')
        admin.locator('#acl-name').fill('다른 부서')
        save()
        expect(admin.locator('#setup-group')).to_have_value('other-team')

    from tests.first_ip_browser import exercise as first_ip
    # Two tabs share this inspector's session, separate from the requester and approver.
    inspection_context = browser.new_context(ignore_https_errors=True)
    inspection_context.on('page', lambda page: page.on('pageerror', lambda exc: errors.append(type(exc).__name__)))
    inspector = inspection_context.new_page()
    inspector.set_default_timeout(8000)
    inspector.goto(base)
    first_login(inspector, 'iris', inspection)
    expect(inspector.locator('#show-dashboard')).to_be_visible()
    first_ip(manager, approver, base, screenshots, unrelated_edit, inspector)
    for page, bad in [(approver, link), (manager, link.replace('west-hq', 'wrong-vrf')),
                      (manager, link.replace('172.20.32.0', '172.20.33.0')),
                      (manager, link.replace('172.20.32.0', '10.10.32.0')),
                      (manager, link + '&vrf=west-hq')]:
        page.goto(bad)
        expect(page.locator('#message')).to_contain_text('등록 링크')
        expect(page.locator('#pool-edit')).not_to_be_visible()
    manager.goto(link)
    expect(manager.locator('#pool-impact')).to_contain_text('겹칩니다')
    expect(manager.locator('#pool-preview')).to_be_disabled()
    # The directly registered root also needs a normal allocation and a different approver.
    for page in (manager, approver):
        page.goto(base + '/?view=pools&vrf=west-hq')
        expect(page.locator('#pool-meta')).to_contain_text('west-hq')
    manager.get_by_role('combobox', name='미배정 구간', exact=True).select_option(cidr)
    manager.get_by_role('button', name='부서 배정', exact=True).click()
    manager.locator('#pool-cidr').fill('172.20.64.0/24')
    manager.locator('#pool-team').select_option('HQ-OPS')
    submit_and_approve('부서 배정')
    assigned.select_option('172.20.64.0/24')
    expect(manager.locator('#pool-owner')).to_contain_text('본사 운영팀 · HQ-OPS')
    print('PASS HTTPS admin root → ordinary request → separate approval → department readback')

    # The last approval advanced the pool policy, not the administrator directory.
    def submit_root(octet):
        admin.locator('#setup-cidr').fill(f'172.20.{octet}.0/24')
        direct.click()
        dialog.get_by_label('대역 이름').fill('추가 예비망')
        dialog.get_by_label('티켓 번호').fill(f'HQ-{octet}')
        admin.locator('#acl-reason').fill('추가 구축')
        admin.once('dialog', lambda prompt: prompt.accept())
        admin.locator('#acl-save').click()

    status = admin.locator('#acl-status')
    with admin.expect_response('**/api/v2/access') as stale:
        submit_root(240)
    assert stale.value.status == 409 and stale.value.json()['code'] == 'VERSION_CONFLICT'
    expect(status).to_contain_text('대역 정책')
    admin.locator('#acl-reload').click()
    expect(admin.locator('#setup-cidr')).to_have_value('')
    expect(admin.locator('#acl-restore')).to_be_hidden()

    # Lose the actual committed response. Recovery is read-only, not a second registration.
    writes = []
    admin.on('request', lambda request: writes.append(request.method)
             if request.url == base + '/api/v2/access' and request.method == 'POST' else None)

    for octet, gateway_error in [(240, False), (241, True)]:
        def lose_receipt(route, *, replace=gateway_error):
            result = route.fetch()
            assert route.request.method == 'POST' and result.status == 200
            if replace:
                route.fulfill(status=503, json={'code': 'UPSTREAM_TIMEOUT'})
            else:
                route.abort()

        writes.clear()
        admin.route('**/api/v2/access', lose_receipt, times=1)
        submit_root(octet)
        for text in ['새로고침', '변경 이력', '티켓']:
            expect(status).to_contain_text(text)
        expect(status).not_to_contain_text('다시 시도')
        admin.locator('#acl-reload').click()
        expect(admin.locator('#setup-cidr')).to_have_value('')
        expect(direct).to_be_disabled()
        expect(admin.locator('#acl-restore')).to_be_hidden()
        with admin.expect_response('**/api/v2/access/history*') as history:
            admin.locator('#acl-history-open').click()
        assert history.value.request.method == 'GET'
        record.locator('summary').click()
        expect(record).to_contain_text(f'172.20.{octet}.0/24')
        expect(record).to_contain_text(f'HQ-{octet}')
        assert writes == ['POST']
    print('PASS HTTPS admin: pool policy conflict, lost committed response → history without resubmission')

    old = admin.request.get(base + '/api/v2/access').json()
    admin.locator('#setup-vrf-expand').click()
    admin.locator('#acl-scope').fill('0.0.0.0/0')
    admin.once('dialog', lambda prompt: prompt.accept())
    save()
    expect(status).to_contain_text('관리망 확장 완료')
    expect(admin.locator('#setup-vrf-expand')).to_be_disabled()
    current = admin.request.get(base + '/api/v2/access').json()
    assert current['vrf_scopes']['west-hq'] == '0.0.0.0/0' and current['grants'] == old['grants']
    assert current['pool_versions']['west-hq'] == old['pool_versions']['west-hq'] + 1
    # The previous /15 remains a read grant, but no longer covers the whole management network.
    session = manager.request.get(base + '/api/v2/session').json()
    assert session['vrf_scopes']['west-hq'] == '0.0.0.0/0' and not session.get('pool_vrfs')
    assert manager.request.get(base + '/api/v2/pools?vrf=west-hq').status == 404
    assert manager.request.get(base + '/api/v2/addresses?vrf=west-hq&ip=172.20.32.8').status == 200
    admin.locator('#setup-cidr').fill('255.255.255.255/32')
    direct.click()
    dialog.get_by_label('대역 이름').fill('단일 주소')
    dialog.get_by_label('티켓 번호').fill('HQ-255')
    admin.once('dialog', lambda prompt: prompt.accept())
    save()
    expect(status).to_contain_text('255.255.255.255/32')
    with admin.expect_response('**/api/v2/access/history*') as history:
        admin.locator('#acl-history-open').click()
    assert history.value.status == 200
    saved, expanded = history.value.json()['items'][:2]
    assert saved['after']['cidr'] == '255.255.255.255/32' and expanded['op'] == 'expand_vrf'
    assert expanded['before']['scope'] == '172.20.0.0/15' and expanded['after']['scope'] == '0.0.0.0/0'
    print('PASS HTTPS expansion: /15 → /0 → /32 root, grants unchanged, history verified')
    assert not errors, errors
    print('PASS HTTPS setup: empty directory → west-hq 172.20.0.0/15 → separate roles → /20 registration → /24 delegation')
