"""Manual CSV downloads through Chromium's HTTP decoder and the real account app."""
import csv
import gzip
import io
import os
from hashlib import sha256
from ipaddress import ip_network
from secrets import token_urlsafe
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import psycopg
from playwright.sync_api import expect, sync_playwright

from api.live import create_app
from ops import accounts
from tests.accounts_browser import sign_in
from tests.test_accounts import private_db, server


class Transport:
    """Change framing only after the app authorizes and audits the selected file."""
    mode = 'plain'
    path: str
    digest: str
    oversize_digest: str
    original: bytes
    sent: bytes | None = None

    def create(self, **options):
        app = create_app(**options)

        async def proxy(scope, receive, send):
            mode = self.mode
            if mode == 'plain' or scope['type'] != 'http' or scope['path'] not in (self.path, self.path + '/download'):
                return await app(scope, receive, send)

            messages = []

            async def capture(message):
                messages.append(message)

            await app(scope, receive, capture)
            start, *parts = messages
            if start['status'] != 200:
                for message in messages:
                    await send(message)
                return
            body = b''.join(part.get('body', b'') for part in parts)
            headers = [(k, v) for k, v in start['headers'] if k.lower() != b'content-length']
            if scope['path'] == self.path:
                if mode == 'no-budget':
                    headers = [(k, v) for k, v in headers if k.lower() != b'x-export-remaining-ms']
                if mode == 'gzip-oversize':
                    # A matching digest isolates the decoded limit from hash rejection.
                    body = body.replace(self.digest.encode(), self.oversize_digest.encode())
            else:
                assert body == self.original
                if mode == 'gzip-oversize':
                    body = body.ljust(65537, b' ')
                if mode == 'modified':
                    body = body.replace(b'10.10.10.0,', b'10.10.11.0,', 1)
                if mode.startswith('gzip'):
                    headers.append((b'content-encoding', b'gzip'))
                    body = gzip.compress(body, mtime=0)
                self.sent = body
            chunked = mode.endswith('chunked')
            if not chunked:
                headers.append((b'content-length', str(len(body)).encode()))
            await send({**start, 'headers': headers})
            if chunked:
                middle = len(body) // 2
                await send({'type': 'http.response.body', 'body': body[:middle], 'more_body': True})
                body = body[middle:]
            await send({'type': 'http.response.body', 'body': body})

        return proxy


def select_job(page, base, secret):
    page.goto(base)
    sign_in(page, 'access', secret)
    expect(page.locator('#pool-meta')).to_be_visible()
    page.locator('#show-map').click()
    expect(page.locator('#stats:visible, #workspace:visible')).to_have_count(1)
    cidr = '10.10.10.0/24'
    page.locator('#query').fill(cidr)
    with page.expect_response('**/api/v2/addresses?*') as result:
        page.locator('#find button').click()
    assert result.value.ok and parse_qs(urlsplit(result.value.url).query)['cidr'] == [cidr]
    rows = result.value.json()['items']
    assert [(r['vrf'], r['ip']) for r in rows] == [('core', str(ip)) for ip in ip_network(cidr)]
    page.locator('#ops-export > summary').click()
    reason = 'CSV 전송 확인'
    page.locator('#export-reason').fill(reason)
    exports = base + '/api/v2/exports'
    accepted = []

    def submit(route):
        # Lose only the acknowledgement, so submit-time auto-save cannot race
        # the manual downloads. The real POST carries the browser's CSRF proof.
        assert route.request.post_data_json == {'vrf': 'core', 'cidr': cidr, 'reason': reason}
        response = route.fetch()
        assert response.status == 202
        accepted.append(response.json()['job_id'])
        route.abort()

    page.route(exports, submit, times=1)
    page.locator('#export-submit').click()
    expect(page.locator('#export-error')).not_to_be_empty()
    job, = accepted
    with page.expect_response(exports + '?*') as listed:
        page.locator('#export-list').click()
    assert [item['job_id'] for item in listed.value.json()['items']] == [job]
    with page.expect_response(exports + '/' + job) as checked:
        page.locator(f'#export-items button[data-job="{job}"]').click()
    assert checked.value.ok and checked.value.request.method == 'GET'
    expect(page.locator('#export-download')).to_be_enabled(timeout=12500)
    with psycopg.connect() as db:
        job_row = db.execute("""SELECT content,sha256,row_count FROM ipam.export_job
            WHERE job_id=%s AND status='READY' AND owner='access'""", (job,)).fetchone()
        assert job_row is not None
        original, digest, count = job_row
    assert count == len(rows) and sha256(original).hexdigest() == digest
    expect(page.locator('#export-receipt')).to_contain_text(digest)
    assert [(r['vrf'], r['ip']) for r in csv.DictReader(io.StringIO(original.decode()))] == [
        (r['vrf'], r['ip']) for r in rows]
    return job, original, digest


def exercise(page, base, secret, transport):
    files, errors, rejected = [], [], []
    page.on('download', files.append)
    page.on('pageerror', lambda exc: errors.append(type(exc).__name__))
    job, original, digest = select_job(page, base, secret)
    transport.path = '/api/v2/exports/' + job
    transport.original, transport.digest = original, digest
    transport.oversize_digest = sha256(original.ljust(65537, b' ')).hexdigest()
    button = page.locator('#export-download')
    alert = page.locator('#export-error[role=alert]')
    attempts, saved = [], []

    def download(mode, *, valid=True):
        transport.mode = mode
        transport.sent = None
        attempts.append(mode)
        with page.expect_response(base + transport.path + '/download') as received:
            button.click()
        reply = received.value
        assert reply.status == 200 and reply.request.method == 'POST'
        headers = reply.headers
        encoded = mode.startswith('gzip')
        assert headers.get('content-encoding') == ('gzip' if encoded else None)
        wire = original if mode == 'plain' else transport.sent
        assert isinstance(wire, bytes)
        if mode.endswith('chunked'):
            assert 'content-length' not in headers and headers['transfer-encoding'] == 'chunked'
        else:
            assert headers['content-length'] == str(len(wire))
        decoded = gzip.decompress(wire) if encoded else wire
        if valid:
            # The portal may reject headers without reading the body. Check the
            # emitted bytes independently, then the actual file on success.
            assert decoded == original
        elif mode == 'gzip-oversize':
            assert len(wire) < 65536 and len(decoded) == 65537
            assert sha256(decoded).hexdigest() == transport.oversize_digest
        else:
            assert len(decoded) == len(original) and sha256(decoded).hexdigest() != digest
        expect(button).to_be_enabled()
        if not valid or alert.inner_text().strip():
            expect(alert).to_be_visible()
            expect(alert).not_to_be_empty()
            assert len(files) == len(saved), mode
            if valid:
                rejected.append(mode)
            else:
                expect(alert).to_contain_text('크기' if mode == 'gzip-oversize' else '무결성')
            print('FAIL:' if valid else 'PASS', mode, 'HTTP 200, wire/decoded', len(wire), len(decoded),
                  'alert, no file, retry enabled')
            return
        if len(files) == len(saved):
            page.wait_for_event('download')
        saved.append(mode)
        assert len(files) == len(saved), mode
        file = files[-1]
        assert file.failure() is None and file.suggested_filename == f'ipatlas-{job}.csv'
        raw = file.path().read_bytes()
        assert raw == original and sha256(raw).hexdigest() == digest
        print('PASS', mode, 'wire/decoded', len(wire), len(raw), 'file, SHA-256 and /24 scope match')

    def refresh(mode, expected):
        transport.mode = mode
        with page.expect_response(base + transport.path) as checked:
            page.locator('#export-check').click()
        assert checked.value.ok and checked.value.json()['sha256'] == expected
        expect(page.locator('#export-receipt')).to_contain_text(expected)
        expect(page.locator('#export-check')).to_be_enabled()
        if mode == 'no-budget':
            assert 'x-export-remaining-ms' not in checked.value.headers
            expect(button).to_be_disabled()
        else:
            expect(button).to_be_enabled()

    download('plain')
    assert saved == ['plain']
    for mode in ('gzip-sized', 'gzip-chunked', 'raw-chunked'):
        download(mode)
    download('modified', valid=False)
    download('plain')
    refresh('gzip-oversize', transport.oversize_digest)
    download('gzip-oversize', valid=False)
    refresh('no-budget', digest)
    refresh('plain', digest)
    download('plain')
    with psycopg.connect() as db:
        audit = db.execute('SELECT action FROM ipam.export_audit WHERE job_id=%s ORDER BY id', (job,)).fetchall()
    assert audit == [('REQUESTED',), ('READY',)] + [('DOWNLOADED',)] * len(attempts)
    assert not errors and len(files) == len(saved)
    assert not rejected, 'Valid CSV rejected by #export-download: ' + ', '.join(rejected)


def main():
    chromium = os.getenv('IPATLAS_CHROMIUM')
    with private_db(synthetic=True), sync_playwright() as pw:
        secret = token_urlsafe(32)
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            accounts.bootstrap(db, secret, local=True)
        transport = Transport()
        with patch('api.live.create_app', transport.create), server(single_operator=True) as base:
            browser = pw.chromium.launch(executable_path=chromium)
            try:
                page = browser.new_page(accept_downloads=True)
                page.set_default_timeout(7500)
                exercise(page, base, secret, transport)
            finally:
                browser.close()


if __name__ == '__main__':
    main()
