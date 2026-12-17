"""Ephemeral loopback certificate; exercise the non-demo HTTPS profile across restarts."""
import os
import ssl
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from secrets import token_urlsafe
from unittest.mock import patch

from tests.test_accounts import DOCKER, Browser, private_db, server


@contextmanager
def tls_material():
    with tempfile.TemporaryDirectory(prefix='atlas-cert-') as directory:
        cert, key = (Path(directory) / name for name in ('cert.pem', 'key.pem'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
        yield cert, key


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class TLS(unittest.TestCase):
    def cli(self, *command, secret=None):
        from ops import accounts

        with (patch.object(sys, 'argv', ['ops.accounts', *command]),
              patch.object(sys.stdin, 'isatty', return_value=True),
              patch('getpass.getpass', side_effect=[secret, secret] if secret else []) as prompt):
            accounts.main()
            self.assertEqual(2 if secret else 0, prompt.call_count)

    def test_secure_profile_persistence_and_recovery(self):
        with private_db(), tls_material() as tls:
            password = token_urlsafe(32)
            self.cli('install')
            self.cli('bootstrap', secret=password)
            context = ssl.create_default_context(cafile=str(tls[0]))
            with server(tls=tls) as url, closing(Browser(url, verify=context)) as admin:
                reply = admin.client.get('/')
                self.assertEqual(200, reply.status_code)
                self.assertIn('login-submit', reply.text)
                self.assertIn('strict-transport-security', reply.headers)
                admin.api('auth/csrf')
                response = admin.client.post('/api/v2/auth/login', headers=admin.headers,
                                             json={'username': 'access', 'password': password})
                self.assertEqual(200, response.status_code)
                flags = response.headers.get_list('set-cookie')[0].split('; ')
                self.assertTrue(flags[0].startswith('__Host-ipatlas='))
                self.assertTrue({'Path=/', 'HttpOnly', 'Secure', 'SameSite=strict'} <= set(flags[1:]))
                self.assertNotIn('체험 사용자', admin.client.get('/').text)
                self.assertNotIn('합성 데이터', admin.client.get('/').text)
                self.assertEqual('INVALID_CSRF', admin.api('session', status=403)['code'])
                admin.headers['X-CSRF-Token'] = response.json()['csrf_token']
                self.assertEqual(['manage_access'], admin.api('session')['actions'])
                admin.api('auth/me')
                self.assertEqual([], admin.api('access')['vrfs'])
                self.assertEqual(403, admin.client.get('/api/v2/session', headers={'Authorization': 'Bearer demo-access'}).status_code)
                saved = admin.client.cookies
            with server(tls=tls) as again, closing(Browser(again, verify=context)) as resumed:
                resumed.client.cookies.update(saved)
                self.assertEqual('access', resumed.api('auth/me')['subject'])
                new = token_urlsafe(24)
                self.cli('reset-password', 'access', secret=new)
                resumed.api('session', status=401)
                resumed.login('access', password, 401)
                self.assertFalse(resumed.login('access', new)['must_change'])
                resumed.api('auth/logout', {})
            self.assertNotIn('IPAM_DISPOSABLE', os.environ)
