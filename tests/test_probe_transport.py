"""Collector boundary tests with an owned local TLS responder and ephemeral test inputs."""
import fcntl
import json
import os
import ssl
import tempfile
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from secrets import token_urlsafe
from threading import Thread
from unittest.mock import patch

from tests.test_account_tls import tls_material
from tests.test_probes import config


@contextmanager
def responder():
    seen = []
    token = token_urlsafe(24)
    responses = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get('Authorization') == 'Bearer ' + token))
            status, headers, content = responses.pop(0)
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(content)))
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(content)

    with tls_material() as (cert, key), ThreadingHTTPServer(('127.0.0.1', 0), Handler) as http:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        http.socket = context.wrap_socket(http.socket, server_side=True)
        worker = Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            yield http.server_port, cert, token, seen, responses
        finally:
            http.shutdown()
            worker.join(5)


class Transport(unittest.TestCase):
    def test_verified_tls_no_retry_no_redirect_and_bounded_readiness(self):
        from api.probes import Site
        from ops.probes import exchange, observe

        with responder() as (port, cert, token, seen, responses):
            # Exercise the TLS client directly; production config excludes loopback.
            site = Site('test', '테스트', 'edge', '127.0.0.1', port)
            with self.assertRaises(ssl.SSLCertVerificationError):
                exchange(site, token)
            self.assertEqual(seen, [])
            with patch.dict(os.environ, SSL_CERT_FILE=str(cert)):
                for status, headers, raw, expected in [
                    (200, {}, b'{"status":"ready"}'.ljust(1024), 'ready'),
                    (200, {}, b'{"status":"ready"}'.ljust(1025), 'invalid'),
                    (200, {}, b'{"status":"other","status":"ready"}', 'invalid'),
                    (200, {'Content-Encoding': 'gzip'}, b'{"status":"ready"}', 'invalid'),
                    (302, {'Location': f'https://127.0.0.1:{port}/other'}, b'{}', 'invalid'),
                    (403, {}, b'private failure', 'denied')
                ]:
                    responses.append((status, headers, raw))
                    self.assertEqual(observe(site, {}, token), dict(state=expected, checks={}))
            self.assertEqual(seen, [('/readyz', True)] * 6)

    def test_overlap_and_missing_credentials_never_connect(self):
        from api.probes import Plan
        from ops.probes import collect
        with tempfile.TemporaryDirectory() as d, patch('ops.probes.psycopg.connect') as connect:
            folder = Path(d)
            cfg = config()
            (folder / 'config.json').write_text(json.dumps(cfg))
            lock = os.open(folder, os.O_DIRECTORY)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    collect(folder, local=True)
            finally:
                os.close(lock)
            for site in cfg['sites']:
                site['origin'] = site['origin'].replace('http://127.0.0.1', 'https://192.0.2.10')
            cfg['services'][0]['ip'] = '10.0.0.1'
            (folder / 'config.json').write_text(json.dumps(cfg))
            self.assertEqual(Plan.load(folder, local=False).sites[0].host, '192.0.2.10')
            with patch.dict(os.environ, IPATLAS_PROBE_EAST=''), self.assertRaises(ValueError):
                collect(folder)
            connect.assert_not_called()
            self.assertFalse((folder / 'latest.json').exists())
