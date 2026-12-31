"""Manual return and reclaim with no observation source, on a private HTTPS ledger."""
import os
from secrets import token_urlsafe
from uuid import uuid4

import psycopg
from playwright.sync_api import expect, sync_playwright

import workflow
from auth.policy import resolve
from auth.single_operator import inventory_actor
from ops import accounts
from tests.accounts_browser import first_login, sign_in
from tests.test_account_tls import tls_material
from tests.test_accounts import private_db, server

CIDR = '192.0.2.0/28'
IP = '192.0.2.4'


def seed(db, secret, users):
    accounts.install(db)
    accounts.bootstrap(db, secret)
    # Only the fixture writer sees yesterday. The web app always uses real time.
    db.execute("""CREATE SCHEMA fixture;
        CREATE FUNCTION fixture.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$
            SELECT pg_catalog.clock_timestamp() - interval '25 hours' $$;
        SET LOCAL search_path=fixture,pg_catalog,public;
        INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('hq','192.0.2.0/24');
        INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('hq',1,'2020-01-01Z');
        INSERT INTO ipam.department(code,name) VALUES ('OPS','운영팀');
        INSERT INTO ipam.department_history(code,name,valid_from) VALUES ('OPS','운영팀','2020-01-01Z')""")
    owner = inventory_actor(db, resolve(db, 'access'), local=False)

    def apply(**fields):
        payload = dict(vrf='hq', ticket='OPS-1', reason='장비 폐기 확인', **fields)
        plan = workflow.preview(db, owner, payload)
        workflow.apply_direct(db, owner, payload, str(uuid4()), plan['diff_hash'])

    apply(action='POOL_REGISTER', policy_version=1, cidr=CIDR, name='시험망')
    apply(action='POOL_ALLOCATE', policy_version=2, cidr=CIDR, department_code='OPS')
    db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
                  SELECT id,'ASSIGNED','OPS','서버',clock_timestamp() FROM ipam.address WHERE ip=%s""", (IP,))
    apply(action='RELEASE', policy_version=3, ip=IP, address_version=0, checks='ASSET_DNS_SECURITY',
          force='MANUAL_UNUSED', confirm_target='hq/' + IP)
    db.execute('RESET search_path')
    for name, action in [('maker', 'request'), ('checker', 'approve')]:
        db.execute('INSERT INTO ipam.access_group(id,name) VALUES (%s,%s)', (name, name))
        db.execute('INSERT INTO ipam.access_user(subject,name,enabled) VALUES (%s,%s,true)', (name, name))
        db.execute('INSERT INTO ipam.access_member VALUES (%s,%s)', (name, name))
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                      VALUES (%s,'hq','192.0.2.0/24',%s)""", (name, ['read', action]))
        accounts.reset(db, name, users[name])


def confirm(page, button, target, path):
    # Cancel once and require an explicit second decision. No POST on cancel.
    decisions, writes = [], []

    def decide(dialog):
        decisions.append(dialog.message)
        if len(decisions) == 1:
            dialog.dismiss()
        else:
            dialog.accept()

    def record(req):
        if req.url.endswith(path) and req.method == 'POST':
            writes.append(req.post_data_json)

    page.on('request', record)
    page.on('dialog', decide)
    try:
        page.locator(button).click()
        assert len(decisions) == 1 and target in decisions[0] and '강제' in decisions[0] and not writes
        with page.expect_response('**/' + path) as response:
            page.locator(button).press('Enter')
        assert response.value.ok and len(writes) == 1 and writes[0]['force'] == 'MANUAL_UNUSED'
        return response.value.json()
    finally:
        page.remove_listener('dialog', decide)
        page.remove_listener('request', record)


def manual_ip(page, ip, action):
    page.locator('#query').fill(ip)
    page.locator('#query').press('Enter')
    expect(page.locator('#ip')).to_have_text(ip)
    expect(page.locator('#release-review')).to_contain_text('강제')
    page.locator('#request').click()
    expect(page.locator('#action')).to_have_value(action)
    page.locator('#release-checks').check()
    expect(page.locator('#preview')).to_be_disabled()
    page.locator('#force-return').check()
    page.locator('#force-target').fill('hq/' + ip + '0')
    page.locator('#reason').fill('장비 철거와 미사용 확인')
    expect(page.locator('#preview')).to_be_disabled()
    page.locator('#force-target').fill('hq/' + ip)
    if action == 'RELEASE':
        # The legacy address still supports a separate delegation draft.
        expect(page.locator('#action option[value="DELEGATE"]')).to_be_enabled()
        page.locator('#action').select_option('DELEGATE')
        expect(page.locator('#release-guide')).to_be_hidden()
        expect(page.locator('#force-return')).to_be_hidden()
        page.locator('#action').select_option(action)
        expect(page.locator('#release-guide')).to_be_visible()
        expect(page.locator('#force-return')).not_to_be_checked()
        expect(page.locator('#release-checks')).not_to_be_checked()
        expect(page.locator('#force-target')).to_have_value('')
        page.locator('#release-checks').check()
        page.locator('#force-return').check()
        page.locator('#force-target').fill('hq/' + ip)
    if page.locator('#ticket').evaluate('el => el.required'):
        page.locator('#ticket').fill('OPS-77')
    expect(page.locator('#preview')).to_be_enabled()
    page.locator('#reason').fill(' ')
    expect(page.locator('#preview')).to_be_disabled()
    page.locator('#reason').fill('서버 철거\n미사용 확인')
    with page.expect_response('**/changes/preview') as response:
        page.locator('#preview').click()
    assert response.value.ok and response.value.json()['payload']['force'] == 'MANUAL_UNUSED'
    assert response.value.json()['payload']['reason'] == '서버 철거 미사용 확인'
    expect(page.locator('#diff')).to_contain_text('수동 확인')
    assert page.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth')


def finish_and_reclaim(page):
    page.locator('#pool-use').click()
    manual_ip(page, IP, 'FINALIZE')
    expect(page.locator('#usage-card')).to_contain_text('반납 확정 대기')
    expect(page.locator('#release-review')).to_contain_text('KST')
    result = confirm(page, '#operator-apply', 'hq/' + IP, 'operator/apply')
    assert result['payload']['action'] == 'FINALIZE'
    page.locator('#close').click()
    expect(page.locator('#assignment-hold')).to_be_visible()
    expect(page.locator('#request')).to_be_disabled()
    page.locator('#ops-audit > summary').click()
    expect(page.locator('#audit-items details summary').first).to_contain_text('강제')
    page.locator('#show-pools').click()
    page.locator('#pool-maintain').click()
    page.locator('#pool-action').select_option('POOL_RECLAIM')
    page.locator('#pool-force').check()
    page.locator('#pool-force-target').fill('hq/' + CIDR)
    page.locator('#pool-maintain').click()
    page.locator('#pool-maintain').click()
    expect(page.locator('#pool-force')).not_to_be_checked()
    expect(page.locator('#pool-force-target')).to_have_value('')
    page.locator('#pool-force').check()
    page.locator('#pool-action').select_option('POOL_MOVE')
    expect(page.locator('#pool-force')).to_be_hidden()
    page.locator('#pool-action').select_option('POOL_RECLAIM')
    expect(page.locator('#pool-force')).not_to_be_checked()
    page.locator('#pool-force').check()
    expect(page.locator('#pool-force-target')).to_have_value('')
    page.locator('#pool-force-target').fill('hq/' + CIDR)
    expect(page.locator('#pool-preview')).to_be_disabled()
    page.locator('#pool-reason').fill('전 구간 의존성 및 미사용 확인')
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
    page.locator('#pool-preview').click()
    expect(page.locator('#diff')).to_contain_text('강제')
    expect(page.locator('#diff')).to_contain_text('개별 IP 감사')
    result = confirm(page, '#operator-apply', 'hq/' + CIDR, 'operator/apply')
    assert result['payload']['action'] == 'POOL_RECLAIM'
    page.locator('#close').click()
    expect(page.locator('#pool-history button').first).to_contain_text('강제')
    expect(page.locator('#pool-free')).to_have_value(CIDR)
    # Retired IPs are not visible in the current-IP audit. The underlying
    # records and the subnet receipt remain in the ledger.
    assert page.evaluate("async () => (await fetch('/api/v2/audit?vrf=hq&ip=192.0.2.4')).status") == 404
    items = page.evaluate("async () => (await (await fetch('/api/v2/changes?vrf=hq&box=mine')).json()).items")
    assert items == []


def separate_review(maker, checker):
    ip = '192.0.2.20'
    maker.locator('#show-map').click()
    manual_ip(maker, ip, 'RELEASE')
    # A new scope between preview and submit changes the reason for the gap.
    with psycopg.connect() as db:
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                      VALUES ('new','ARP','hq','192.0.2.20/32')""")
    maker.once('dialog', lambda dialog: dialog.accept())
    with maker.expect_response('**/api/v2/changes') as stale:
        maker.locator('#submit-change').click()
    assert stale.value.status == 409 and stale.value.json()['code'] == 'DIFF_MISMATCH'
    expect(maker.locator('#change-error')).to_contain_text('다시 미리보기')
    expect(maker.locator('#submit-change')).to_be_hidden()
    expect(maker.locator('#force-return')).not_to_be_checked()
    expect(maker.locator('#preview')).to_be_disabled()
    maker.locator('#force-return').check()
    maker.locator('#preview').click()
    expect(maker.locator('#diff')).to_contain_text('수동 확인')
    pending = confirm(maker, '#submit-change', 'hq/' + ip, 'api/v2/changes')
    assert pending['status'] == 'PENDING'
    maker.locator('#close').click()
    checker.locator('#review').click()
    checker.locator('#inbox-review').click()
    checker.locator('#inbox-items button').filter(has_text='강제').click()
    expect(checker.locator('#diff')).to_contain_text('수동 확인')
    applied = confirm(checker, '#approve', 'hq/' + ip, 'changes/' + pending['change_id'] + '/approve')
    assert applied['status'] == 'APPLIED'
    maker.locator('#refresh').click()
    expect(maker.locator('#release-review')).to_contain_text('유예')
    maker.locator('#request').click()
    expect(maker.locator('#force-return')).to_be_hidden()
    expect(maker.locator('#preview')).to_be_disabled()


def main():
    with private_db(), tls_material() as tls, sync_playwright() as pw:
        secret = token_urlsafe(32)
        users = {name: token_urlsafe(24) for name in ('maker', 'checker')}
        with psycopg.connect() as db:
            seed(db, secret, users)
        with server(tls=tls, single_operator=True) as base:
            browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
            errors = []
            try:
                def login(name):
                    page = browser.new_page(ignore_https_errors=True, viewport={'width': 320, 'height': 780})
                    page.set_default_timeout(6000)
                    page.on('pageerror', lambda e: errors.append(type(e).__name__))
                    page.goto(base)
                    if name == 'access':
                        sign_in(page, name, secret)
                    else:
                        first_login(page, name, users[name])
                    expect(page.locator('#review')).to_be_visible()
                    return page

                owner = login('access')
                finish_and_reclaim(owner)
                print('PASS HTTPS manual finalize and reclaim, zero sources, 320px, cancellation and audit')
                # A separate active reservation, not part of the reclaimed block.
                with psycopg.connect() as db:
                    db.execute("""INSERT INTO ipam.address(vrf,ip) VALUES ('hq','192.0.2.20');
                        INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                            SELECT id,now() FROM ipam.address WHERE ip='192.0.2.20';
                        INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
                            SELECT id,'RESERVED','OPS','예약',now() FROM ipam.address WHERE ip='192.0.2.20'""")
                separate_review(login('maker'), login('checker'))
                assert not errors, errors
                with psycopg.connect() as db:
                    assert db.execute("""SELECT c.payload->>'action',c.approver FROM ipam.change_request c
                        JOIN ipam.audit a ON a.id=c.audit_id JOIN ipam.outbox o ON o.audit_id=a.id
                        WHERE a.after_data->>'force'='MANUAL_UNUSED' ORDER BY c.audit_id""").fetchall() == [
                            ('RELEASE', 'single:direct'), ('FINALIZE', 'single:direct'),
                            ('POOL_RECLAIM', 'single:direct'), ('RELEASE', 'checker')]
                    assert db.execute('SELECT count(*) FROM ipam.coverage_interval').fetchone() == (0,)
            finally:
                browser.close()
    print('PASS HTTPS manual reservation return, separate requester and approver, grace protected')


if __name__ == '__main__':
    main()
