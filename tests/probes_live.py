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

import psycopg
from playwright.sync_api import expect, sync_playwright

from contracts.check_v2 import validate
from ops import accounts
from ops.probes import deadline
from tests.accounts_browser import sign_in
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


def check(user, west):
    result = user.api('probes?vrf=edge')
    validate('/api/v2/probes', 'get', 200, result)
    assert result['snapshot'] == 'fresh'
    assert [s['id'] for s in result['sites']] == ['east', 'west']
    assert len(result['services']) == 2
    outcomes = [[x['outcome'] for x in s['observations']] for s in result['services']]
    assert outcomes == [['ok', west[0]], ['failed', west[1]]], outcomes
    print('readback:', [s['state'] for s in result['sites']], outcomes)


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
                dict(id='east', name='동부', vrf='edge', origin=east),
                dict(id='west', name='서부', vrf='edge', origin=west)], services=[
                dict(vrf='edge', ip=sock.getsockname()[0], port=sock.getsockname()[1]) for sock in (good, refused)])
            (folder / 'config.json').write_text(json.dumps(config))
            cycle(folder)
            with server(probe_dir=folder, single_operator=True) as base, closing(Browser(base)) as user:
                user.login('access', secret)
                check(user, ('ok', 'failed'))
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
    parser.add_argument('--api-only', action='store_true')
    args = parser.parse_args()
    if args.evidence:
        args.evidence.mkdir()
    with private_db(synthetic=True), tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(strict=True), Path(directory), args.evidence, args.api_only)
