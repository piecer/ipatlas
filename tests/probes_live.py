"""Opt-in, real Go probes + private PostgreSQL + account portal. No external traffic."""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit

import psycopg
from playwright.sync_api import expect, sync_playwright

from contracts.check_v2 import validate
from ops import accounts
from ops.probes import deadline
from tests.accounts_browser import first_login, sign_in
from tests.test_accounts import Browser, private_db, server
from tests.test_probe_access import seed_hosts


@contextmanager
def probe(binary):
    env = dict(PATH=os.environ['PATH'], CHECKNETWORK_ADDR='127.0.0.1:0', CHECKNETWORK_MODE='trusted-local',
               CHECKNETWORK_WEB_UI='off', CHECKNETWORK_GEOIP='off')
    with subprocess.Popen([str(binary)], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            with deadline(12, TimeoutError):
                assert proc.stdout
                origin = next(r['address'] for r in map(json.loads, proc.stdout) if r['msg'] == 'server started')
            assert origin.startswith('127.0.0.1:')
            yield 'http://' + origin
        finally:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def cycle(folder):
    subprocess.run([sys.executable, '-B', '-m', 'ops.probes', '--local-accounts', '--probe-dir', str(folder)],
                   check=True, timeout=85)
    data = (folder / 'latest.json').read_text()
    assert all(k not in data for k in ('message', 'local_address', 'analysis', 'origin', 'authorization'))
    before = (folder / 'latest.json').stat().st_mtime_ns
    result = subprocess.run([sys.executable, '-B', '-m', 'ops.probes', '--local-accounts', '--probe-dir',
                             str(folder), '--review'], check=False, capture_output=True, text=True, timeout=15)
    assert result.returncode == 3 and 'site=east vrf=edge local_cidr=127.0.0.0/24 review=partial' in result.stdout
    assert before == (folder / 'latest.json').stat().st_mtime_ns
    print(result.stdout.rstrip())


def check(user, west):
    result = user.api('probes?vrf=edge')
    validate('/api/v2/probes', 'get', 200, result)
    assert result['snapshot'] == 'fresh'
    assert [s['id'] for s in result['sites']] == ['east', 'west']
    assert len(result['services']) == 2
    outcomes = [[x['outcome'] for x in s['observations']] for s in result['services']]
    assert outcomes == [['ok', west[0]], ['failed', west[1]]], outcomes
    assert [s['local_cidr'] for s in result['sites']] == ['127.0.0.0/24', '127.0.0.128/25']
    sources = [[x['source_check'] for x in s['observations']] for s in result['services']]
    assert sources == [['match', 'mismatch' if west[0] == 'ok' else 'unknown'], ['unknown', 'unknown']], sources
    print('readback:', [s['state'] for s in result['sites']], outcomes, sources)


def locations(base, secret, admin, evidence):
    with sync_playwright() as pw, closing(pw.chromium.launch()) as browser:
        page = browser.new_page(viewport={'width': 1440, 'height': 900})
        errors = []
        page.on('pageerror', lambda exc: errors.append(type(exc).__name__))
        page.on('request', lambda r: errors.append('external') if not r.url.startswith(base+'/') else None)
        page.clock.install()
        page.goto(base + '/?vrf=edge&view=probes')
        sign_in(page, 'access', secret)
        expect(page.locator('#show-probes')).to_be_visible()
        if page.locator('#vrf').input_value() != 'edge':
            page.locator('#vrf').select_option('edge')
        page.locator('#show-probes').click()
        root = page.locator('#probes')
        expect(root.locator('[data-outcome=ok]')).to_have_count(2)
        panel = root.get_by_role('region', name='RevealNetwork 설치 위치 검토')
        expect(panel).to_be_visible()
        expect(panel).to_contain_text('등록 VRF · edge')
        expect(panel.locator('[data-review=partial]')).to_contain_text('127.0.0.0/24')
        expect(panel.locator('[data-review=mismatch]')).to_contain_text('127.0.0.128/25')
        expect(root.locator('[data-outcome=ok]').nth(1)).to_contain_text('출발지 불일치')
        for width in (1440, 320):
            page.set_viewport_size({'width': width, 'height': 900})
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            assert panel.evaluate('e => e.scrollWidth <= e.clientWidth')
            if evidence:
                page.screenshot(path=evidence / f'locations-{width}.png', full_page=True)
        root.locator('#probe-ip').select_option('127.0.0.2')
        expect(panel.locator('[data-review=unknown]')).to_have_count(2)
        expect(root).not_to_contain_text('출발지 불일치')
        # A point response cannot supply the other visible targets; re-open the full list.
        root.locator('#probe-ip').select_option('')
        expect(panel.locator('[data-review=partial]')).to_have_count(1)
        root.locator('#probe-ip').select_option('127.0.0.1')
        expect(panel.locator('[data-review=match]')).to_have_count(1)
        expect(panel.locator('[data-review=mismatch]')).to_have_count(1)
        page.clock.fast_forward(211000)
        expect(root).to_have_attribute('data-snapshot', 'expired')
        expect(panel.locator('[data-review=unknown]')).to_have_count(2)
        expect(root).not_to_contain_text('출발지 불일치')
        expect(root.locator('[data-outcome=ok]')).to_have_count(0)
        root.locator('#probe-refresh').click()
        expect(panel.locator('[data-review=mismatch]')).to_have_count(1)
        with page.expect_response(lambda r: '/api/v2/addresses?' in r.url) as response:
            panel.get_by_role('link', name='127.0.0.0/24', exact=True).click()
        params = parse_qs(urlsplit(response.value.url).query)
        assert response.value.status == 200 and params['vrf'] == ['edge'] and params['cidr'] == ['127.0.0.0/24']
        expect(root).to_be_hidden()
        # Same publication, separate cookies: the SEC reader sees only the assigned
        # service. Neither site's installation network is authorized by that grant.
        temporary = token_urlsafe(25)
        admin.api('auth/admin/reset', {'subject': 'security', 'password': temporary})
        reader = browser.new_page(viewport={'width': 320, 'height': 900})
        reader.on('pageerror', lambda exc: errors.append(type(exc).__name__))
        reader.on('request', lambda r: errors.append('external') if not r.url.startswith(base+'/') else None)
        reader.goto(base)
        first_login(reader, 'security', temporary)
        expect(reader.locator('#show-probes')).to_be_visible()
        reader.locator('#vrf').select_option('edge')
        reader.locator('#show-probes').click()
        limited = reader.locator('#probes')
        expect(limited.locator('[data-outcome=ok]')).to_have_count(2)
        expect(limited.locator('tbody tr')).to_have_count(1)
        expect(limited.locator('.probe-cards article')).to_have_count(2)
        expect(limited.locator('.probe-cards a, [data-review], .probe-warning')).to_have_count(0)
        expect(limited).not_to_contain_text('127.0.0.128/25')
        expect(limited.locator('tbody')).not_to_contain_text('출발지')
        assert not errors, errors
        print('Chromium: installation review, mixed sources, IP filter, expiry, network link, restricted reader and 320px OK')


def portal(base, secret, folder, evidence):
    with sync_playwright() as pw, closing(pw.chromium.launch()) as browser:
        page = browser.new_page(viewport={'width': 1440, 'height': 900})
        errors = []
        page.on('pageerror', lambda exc: errors.append(type(exc).__name__))
        page.on('request', lambda r: errors.append('external') if not r.url.startswith(base+'/') else None)
        page.set_default_timeout(8000)
        page.goto(base + '/?vrf=edge&view=probes')
        sign_in(page, 'access', secret)
        page.locator('#show-probes').wait_for(state='attached')
        expect(page.locator('#show-probes')).to_be_visible()
        if page.locator('#vrf').input_value() != 'edge':
            page.locator('#vrf').select_option('edge')
        page.locator('#show-probes').click()
        root = page.locator('#probes')
        for outcome, count in [('ok', 1), ('failed', 1), ('unknown', 2)]:
            expect(root.locator(f'[data-outcome="{outcome}"]')).to_have_count(count)
        expect(root).to_contain_text('동부')
        expect(root).to_contain_text('서부')
        expect(root.locator('[data-review=unknown]')).to_contain_text('서부')
        expect(root).not_to_contain_text('출발지 불일치')
        assert root.locator('#probe-auto').count() == 1, 'missing opt-in live monitoring'
        auto = root.locator('#probe-auto')
        expect(auto).to_have_attribute('aria-pressed', 'false')
        before = (folder / 'latest.json').stat().st_mtime_ns
        with page.expect_response(lambda r: '/api/v2/probes?' in r.url):
            page.locator('#probe-refresh').click()
        expect(root.locator('[data-outcome="ok"]')).to_have_count(1)
        assert before == (folder / 'latest.json').stat().st_mtime_ns
        for width in (1440, 375):
            page.set_viewport_size({'width': width, 'height': 900})
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            if evidence:
                page.screenshot(path=evidence / f'probes-{width}.png', full_page=True)
        page.set_viewport_size({'width': 1280, 'height': 900})
        # Re-read the central snapshot, without a new collection or an idle keepalive.
        with page.expect_response(lambda r: '/api/v2/probes?' in r.url, timeout=40000) as update:
            auto.click()
            expect(auto).to_have_attribute('aria-pressed', 'true')
            # The first assignment ends while the user is focused on the next one.
            root.locator('tbody a').nth(1).focus()
            with psycopg.connect() as db:
                changed = db.execute("""UPDATE ipam.allocation SET valid_to=clock_timestamp()
                                        WHERE address_id=(SELECT id FROM ipam.address
                                                          WHERE vrf='edge' AND ip='127.0.0.1')""")
                assert changed.rowcount == 1
        assert update.value.request.method == 'GET' and update.value.status == 200
        assert before == (folder / 'latest.json').stat().st_mtime_ns
        expect(root.locator('tbody a')).to_have_count(1)
        expect(root.locator('[data-review=unknown]')).to_have_count(2)
        expect(root.locator('tbody a')).to_be_focused()
        page.keyboard.press('Enter')
        expect(page.locator('#probe-ip-link')).to_be_visible()
        page.locator('#probe-ip-link').click()
        expect(root.locator('[data-outcome="failed"]')).to_have_count(1)
        expect(auto).to_have_attribute('aria-pressed', 'false')
        assert 'ip=127.0.0.2' in page.url
        page.locator('#vrf').select_option('isolated')
        expect(root).to_have_attribute('data-snapshot', 'empty')
        expect(root.locator('[data-outcome]')).to_have_count(0)
        expect(root).not_to_contain_text('동부')
        assert not errors, errors
        print('Chromium: account, VRF, authorized point, refresh and phone OK')


def managed(binary, folder, evidence):
    """Use the real directory editor, two operators and an actual Go report, not a route fixture."""
    from tests.test_probe_settings import policy

    password = token_urlsafe(24)
    with psycopg.connect() as db:
        accounts.install(db, local=True)
        accounts.bootstrap(db, password, local=True)
        seed_hosts(db)
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,evidence_type)
                      VALUES ('office','arp1','edge','127.0.0.0/24','ARP'),
                             ('zzlast','dhcp2','edge','127.0.0.0/24','LEASE'),
                             ('leases','dhcp1','isolated','127.0.0.0/24','LEASE')""")
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,evidence_type)
                      SELECT 'y' || i::text,'arp2','edge',('127.0.0.' || i::text || '/32')::cidr,'ARP'
                      FROM generate_series(1,255) AS i""")
    with socket.socket() as good, probe(binary) as origin:
        good.bind(('127.0.0.1', 0))
        good.listen()
        cfg = policy(urlsplit(origin).port, good.getsockname()[1])
        (folder / 'config.json').write_text(json.dumps(cfg))
        with (server(probe_dir=folder) as base, closing(Browser(base)) as admin,
              sync_playwright() as pw, closing(pw.chromium.launch()) as browser):
            admin.login('access', password)
            errors = []

            def tab():
                page = browser.new_page(viewport={'width': 1366, 'height': 900})
                page.set_default_timeout(8000)
                page.on('pageerror', lambda exc: errors.append(type(exc).__name__))
                page.on('request', lambda r: errors.append('external') if not r.url.startswith(base + '/') else None)
                page.on('dialog', lambda dialog: dialog.accept())
                page.goto(base)
                return page

            owner = tab()
            sign_in(owner, 'access', password)
            for group, vrf in [('managers', 'edge'), ('approvers', 'isolated')]:
                owner.locator('#acl-groups').click()
                owner.locator(f'[data-group="{group}"]').click()
                owner.locator('#acl-add-grant').click()
                owner.locator('#acl-grant-vrf').select_option(vrf)
                owner.locator('#acl-actions [value=manage_probes]').check()
                owner.locator('#acl-cidr').fill('127.0.0.0/25')
                owner.locator('#acl-reason').fill('VRF 운영 위임')
                owner.locator('#acl-save').click()
                expect(owner.locator('#acl-error')).to_contain_text('관리망 전체')
                owner.locator('#acl-cidr').fill('127.0.0.0/24')
                with owner.expect_response(lambda r: r.url == base + '/api/v2/access' and r.request.method == 'POST') as post:
                    owner.locator('#acl-save').click()
                assert post.value.ok
                expect(owner.locator('#acl-dialog')).to_have_count(0)

            def login(name, vrf):
                temp = token_urlsafe(26)
                admin.api('auth/admin/reset', {'subject': name, 'password': temp})
                p = tab()
                first_login(p, name, temp)
                expect(p.locator('#vrf')).to_be_enabled()
                p.locator('#vrf').select_option(vrf)
                p.locator('#show-probe-settings').click()
                expect(p.locator('#ps-add')).to_be_enabled()
                return p

            def save(p):
                p.locator('#ps-reason').fill('지점 운영 변경')
                with p.expect_response(lambda r: r.url == base + '/api/v2/probe-settings' and r.request.method == 'POST') as post:
                    p.locator('#ps-save').click()
                assert post.value.ok, post.value.status
                result = post.value.json()
                validate('/api/v2/probe-settings', 'post', 200, result)
                return result

            east = login('manager', 'edge')
            west = login('approver', 'isolated')
            for page, kind, name in [(east, 'revealnetwork', '서울 지점'), (west, 'lease', '부산 임대')]:
                page.locator('#ps-add').click()
                page.locator('#ps-kind').select_option(kind)
                page.locator('#ps-id').fill('office')
                page.locator('#ps-name').fill(name)
                if kind == 'revealnetwork':
                    page.locator('#ps-origin').fill(origin)
                    page.locator('#ps-cidr').fill('127.0.0.0/24')
                else:
                    page.locator('#ps-scope').select_option('leases')
                page.locator('#ps-enabled').check()
                result = save(page)
                assert [item['kind'] for item in result['items']] == [kind]
                expect(page.locator('[data-edit=office]')).to_be_visible()
            assert not (folder / 'latest-edge.json').exists()
            assert west.request.get(base + '/api/v2/probe-settings?vrf=edge').status == 404
            expect(west.locator('#probe-settings')).not_to_contain_text('서울 지점')
            cmd = [sys.executable, '-B', '-m', 'ops.probes', '--local-accounts', '--probe-dir', str(folder)]
            for flag in (['--check'], [], ['--status'], ['--review']):
                subprocess.run(cmd + flag, check=True, timeout=85)
            raw = (folder / 'latest-edge.json').read_text()
            assert 'local_address' not in raw and 'sealed' not in raw and 'origin' not in raw
            east.locator('#show-probes').click()
            expect(east.locator('#probes [data-review=match]')).to_contain_text('서울 지점')
            east.locator('#show-probe-settings').click()
            # An unrelated access edit must neither replay the save nor silently abandon this VRF.
            east.locator('[data-edit=office]').click()
            east.locator('#ps-name').fill('이 이름은 저장하지 않음')
            east.locator('#ps-reason').fill('동시 변경')
            admin.api('access', {'op': 'create_department', 'code': 'NEWOPS', 'name': '별도 팀',
                                 'reason': '업무 분리', 'revision': admin.api('access')['revision']})
            with east.expect_response(lambda r: r.url == base + '/api/v2/probe-settings' and r.request.method == 'POST') as refused:
                east.locator('#ps-save').click()
            assert refused.value.status == 409 and refused.value.json()['code'] == 'POLICY_STALE'
            expect(east.locator('#ps-status')).to_contain_text('저장되지 않았습니다')
            expect(east.locator('[data-edit=office]')).to_be_visible()
            expect(east.locator('#probe-settings')).to_contain_text('서울 지점')
            expect(east.locator('#ps-editor')).to_have_count(0)
            east.locator('#ps-refresh').click()
            for key, kind, label, source in [('sensor', 'arp', '사내망 ARP', 'office'),
                                              ('tenant', 'lease', '임대 기록', 'zzlast')]:
                east.locator('#ps-add').click()
                east.locator('#ps-kind').select_option(kind)
                east.locator('#ps-id').fill(key)
                east.locator('#ps-name').fill(label)
                if kind == 'lease':
                    east.locator('#ps-next').click()
                east.locator('#ps-scope').select_option(source)
                east.locator('#ps-enabled').check()
                result = save(east)
                assert result['items'][0]['state'] == 'ready'
                expect(east.locator(f'[data-edit={key}]')).to_be_visible()
            assert [i['kind'] for i in result['items']] == ['revealnetwork', 'arp', 'lease']
            for width in (1366, 320):
                east.set_viewport_size({'width': width, 'height': 900})
                expect(east.locator('[data-edit=office]')).to_be_visible()
                assert east.evaluate('document.documentElement.scrollWidth <= innerWidth')
                if evidence:
                    east.screenshot(path=evidence / f'registry-{width}.png', full_page=True)
            east.locator('[data-edit=office]').click()
            east.locator('#ps-enabled').uncheck()
            east.locator('#ps-reason').fill('수집 중지')
            submitted = []

            def lose_reply(route):
                response = route.fetch()
                submitted.append((route.request.method, response.status))
                route.abort()

            east.route(base + '/api/v2/probe-settings', lose_reply)
            east.locator('#ps-save').click()
            expect(east.locator('#ps-status')).to_contain_text('저장 여부')
            east.locator('#ps-refresh').click()
            expect(east.locator('[data-state=disabled]')).to_have_count(1)
            assert submitted == [('POST', 200)]
            east.unroute(base + '/api/v2/probe-settings', lose_reply)
            east.reload()
            east.locator('[data-delete=office]').click()
            gone = save(east)
            assert [(r['id'], r['state']) for r in gone['items']] == [('sensor', 'pending'), ('tenant', 'pending')]
            assert len(gone['history']) == 5
            assert west.request.get(base + '/api/v2/probe-settings?vrf=isolated').json()['items'][0]['name'] == '부산 임대'
            # Revoke only the western delegation while its editor is open.
            west.locator('[data-edit=office]').click()
            west.locator('#ps-name').fill('철회 후 수정 거부')
            west.locator('#ps-reason').fill('권한 회수')
            policy_now = admin.api('access')
            grant, = [g for g in policy_now['grants'] if g['vrf'] == 'isolated' and 'manage_probes' in g['actions']]
            admin.api('access', {'op': 'revoke_grant', 'id': grant['id'], 'revision': policy_now['revision'], 'reason': '업무 인계'})
            with west.expect_response(lambda r: r.url == base + '/api/v2/probe-settings' and r.request.method == 'POST') as rejected:
                west.locator('#ps-save').click()
            assert rejected.value.status == 401
            expect(west.locator('#login-submit')).to_be_enabled()
            assert east.request.get(base + '/api/v2/probe-settings?vrf=edge').ok
            with psycopg.connect() as db:
                assert db.execute("SELECT name FROM ipam.probe WHERE vrf='isolated'").fetchall() == [('부산 임대',)]
                assert db.execute("SELECT op FROM ipam.probe_audit WHERE vrf='isolated'").fetchall() == [('create',)]
            assert not errors, errors
            print('PASS managed: grants, two owners, 3 kinds, 257 scopes, Go, stale policy, lost reply, delete, revocation, mobile')


def exercise(binary, folder, evidence, api_only):
    secret = token_urlsafe(26)
    with psycopg.connect() as db:
        accounts.install(db, local=True)
        accounts.bootstrap(db, secret, local=True)
        seed_hosts(db)
        (before,), = db.execute('SELECT count(*) FROM ipam.observation_event').fetchall()
    with socket.socket() as good, socket.socket() as refused, probe(binary) as east:
        good.bind(('127.0.0.1', 0))
        refused.bind(('127.0.0.2', 0))
        good.listen()
        with probe(binary) as west:
            config = dict(version=1, generation='proof1', sites=[
                {'id': 'east', 'name': '동부', 'vrf': 'edge', 'origin': east, 'local_cidr': '127.0.0.0/24'},
                {'id': 'west', 'name': '서부', 'vrf': 'edge', 'origin': west, 'local_cidr': '127.0.0.128/25'}], services=[
                dict(vrf='edge', ip=sock.getsockname()[0], port=sock.getsockname()[1]) for sock in (good, refused)])
            (folder / 'config.json').write_text(json.dumps(config))
            cycle(folder)
            with server(probe_dir=folder, single_operator=True) as base, closing(Browser(base)) as user:
                user.login('access', secret)
                check(user, ('ok', 'failed'))
                if not api_only:
                    locations(base, secret, user, evidence)
        cycle(folder)
        with server(probe_dir=folder, single_operator=True) as base, closing(Browser(base)) as user:
            user.login('access', secret)
            check(user, ('unknown', 'unknown'))
            if not api_only:
                portal(base, secret, folder, evidence)
    with psycopg.connect() as db:
        assert db.execute('SELECT count(*) FROM ipam.observation_event').fetchall() == [(before,)]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--evidence', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--api-only', action='store_true')
    mode.add_argument('--managed-only', action='store_true')
    args = parser.parse_args()
    if args.evidence:
        args.evidence.mkdir()
    if not args.managed_only:
        with private_db(synthetic=True), tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(strict=True), Path(directory), args.evidence, args.api_only)
    if not args.api_only:
        with private_db(synthetic=True), tempfile.TemporaryDirectory() as directory:
            managed(args.binary.resolve(strict=True), Path(directory), args.evidence)
