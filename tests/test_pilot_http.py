"""HTTP acceptance of the isolated one-VRF pilot. No real accounts or external calls."""

from http.client import HTTPConnection
from importlib.util import find_spec
import json
from secrets import token_hex
import unittest
from urllib.parse import urlsplit

from tests.test_live_read import LIVE


class PilotContracts(unittest.TestCase):
    @unittest.skipUnless(find_spec('jsonschema') and find_spec('yaml'), 'requires contract dependencies')
    def test_pilot_closed_contract(self):
        import jsonschema
        if not hasattr(jsonschema, 'Draft202012Validator'):
            self.skipTest('requires JSON Schema 2020-12')
        from contracts.check_v2 import SPEC, validate_request, validate
        nonce = 'a' * 64
        for path, request in [('ticket', {'nonce': nonce}), ('exchange', {'nonce': nonce, 'ticket': 'a' * 100}),
                              ('logout', {})]:
            route = '/api/v2/pilot/' + path
            self.assertIn(route, SPEC['paths'])
            validate_request(route, request)
            for invalid in (dict(request, subject='soc'), dict(request, nonce='x'), [], None):
                with self.assertRaises(jsonschema.ValidationError):
                    validate_request(route, invalid)
        data = {'as_of': '2026-12-15T12:00:00Z', 'vrf': 'core', 'cidr': '10.10.10.0/24',
                'visible': 1, 'uncovered': 0, 'departments': [{'code': 'SEC', 'name': '정보보안팀', 'parent_code': None}],
                'comparison': None}
        validate('/api/v2/pilot/status', 'get', 200, data)
        for invalid in (dict(data, vrf='lab'), dict(data, visible=257), dict(data, source_path='forbidden')):
            with self.assertRaises(jsonschema.ValidationError):
                validate('/api/v2/pilot/status', 'get', 200, invalid)


@unittest.skipUnless(LIVE, 'needs seeded isolated PostgreSQL')
class PilotHTTP(unittest.TestCase):
    def start(self, subject):
        from ops.http_test import serve
        self.base = self.enterContext(serve(pilot=subject))

    def call(self, path, *, authorization=None, data=None, status=200, origin=None):
        from contracts.check_v2 import validate
        request = HTTPConnection(urlsplit(self.base).netloc, timeout=6)
        headers = {'Content-Type': 'application/json'}
        if authorization:
            headers['Authorization'] = authorization
        if data is not None:
            headers['Origin'] = self.base if origin is None else origin
        try:
            method = 'POST' if data is not None else 'GET'
            request.request(method, '/api/v2/' + path, None if data is None else json.dumps(data), headers=headers)
            response = request.getresponse()
            self.assertEqual(response.status, status, path)
            self.assertEqual(response.getheader('Cache-Control'), 'no-store')
            self.assertIsNone(response.getheader('Set-Cookie'))
            result = json.load(response)
            validate('/api/v2/' + path.partition('?')[0], method.lower(), status, result)
            return result
        finally:
            request.close()

    def sign_in(self):
        nonce = token_hex(32)
        assertion = self.call('pilot/ticket', data={'nonce': nonce})
        body = {'ticket': assertion['ticket'], 'nonce': nonce}
        token = self.call('pilot/exchange', data=body)['session']
        self.call('pilot/exchange', data=body, status=401)
        return 'Bearer ' + token

    def test_server_selected_identity_and_closed_write_surface(self):
        self.start('security')
        self.call('session', status=401)
        self.call('session', authorization='Bearer demo-manager', status=401)
        self.call('pilot/ticket', data={'subject': 'soc', 'nonce': token_hex(32)}, status=422)
        self.call('pilot/ticket', data={'nonce': token_hex(32)}, origin='http://127.0.0.1:1', status=403)
        self.call('pilot/ticket', data={'nonce': 'invalid'}, status=422)
        self.call('pilot/ticket?subject=soc', data={'nonce': token_hex(32)}, status=422)
        auth = self.sign_in()
        info = self.call('session', authorization=auth)
        self.assertNotIn('followup', info)
        self.call('followup', authorization=auth, status=403)
        self.call('exports?vrf=core', authorization=auth, status=403)
        self.call('dashboard/verification?vrf=core&cidr=10.10.10.0/24&generation=1', authorization=auth, status=403)
        self.call('dashboard/ledger-pair?vrf=core&ip=10.10.10.2&generation=1', authorization=auth, status=403)
        report = self.call('pilot/status', authorization=auth)
        self.assertIsNone(report['comparison'])
        self.assertEqual(1, report['visible'])
        self.assertEqual(['SEC'], [r['code'] for r in report['departments']])
        self.assertNotIn('IDC', str(report))
        self.assertNotIn('NET', str(report))
        self.assertEqual(('security', ['core'], ['history', 'read'], False),
                         (info['subject'], info['vrfs'], info['actions'], info['write_enabled']))
        result = self.call('addresses?vrf=core&cidr=10.10.0.0/16', authorization=auth)
        self.assertEqual(['10.10.10.2'], [r['ip'] for r in result['items']])
        self.assertNotIn('IDC', str(result))
        self.assertEqual(1, self.call('rollups?vrf=core', authorization=auth)['total'])
        for path in ('addresses?vrf=lab&cidr=10.10.10.0/24', 'rollups?vrf=lab',
                     'addresses?vrf=core&ip=10.10.10.1', 'addresses?vrf=core&ip=10.10.11.2'):
            self.call(path, authorization=auth, status=404)
        for path in ('access', 'changes', 'changes/preview', 'exports'):
            self.call(path, authorization=auth, data={}, status=403)
        for path in ('access', 'audit?vrf=core&ip=10.10.10.2', 'export-audit?vrf=core'):
            self.call(path, authorization=auth, status=403)
        self.call('pilot/logout', data={}, authorization=auth)
        self.call('session', authorization=auth, status=401)

    def test_current_policy_narrows_before_returning_any_comparison(self):
        import psycopg
        self.start('soc')
        auth = self.sign_in()
        report = self.call('pilot/status', authorization=auth)
        self.assertEqual(256, report['visible'])
        self.assertGreaterEqual(report['uncovered'], 16)
        self.assertIsNotNone(report['comparison'])
        self.assertNotIn('LAB', str(report['departments']))
        self.assertNotIn('QA', str(report['departments']))
        self.call('pilot/status?vrf=lab', authorization=auth, status=422)
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.access_state SET revision=revision+1")
            db.execute("UPDATE ipam.access_member SET group_id='security-team' WHERE subject='soc'")
        try:
            narrow = self.call('pilot/status', authorization=auth)
            self.assertEqual(1, narrow['visible'])
            self.assertIsNone(narrow['comparison'])
            self.assertNotIn('IDC', str(narrow))
            self.call('addresses?vrf=core&ip=10.10.10.8', authorization=auth, status=404)
            with psycopg.connect() as db:
                db.execute('UPDATE ipam.access_state SET revision=revision+1')
                db.execute("UPDATE ipam.access_user SET enabled=false WHERE subject='soc'")
            self.call('session', authorization=auth, status=401)
        finally:
            with psycopg.connect() as db:
                db.execute('UPDATE ipam.access_state SET revision=revision+1')
                db.execute("UPDATE ipam.access_member SET group_id='analysts' WHERE subject='soc'")
                db.execute("UPDATE ipam.access_user SET enabled=true WHERE subject='soc'")
        self.call('session', authorization=auth, status=401)

    def test_sessions_and_tickets_cannot_cross_instances_or_change_identity(self):
        self.start('soc')
        first = self.base
        auth = self.sign_in()
        nonce = token_hex(32)
        ticket = self.call('pilot/ticket', data={'nonce': nonce})['ticket']
        self.start('security')
        self.call('session', authorization=auth, status=401)
        self.call('pilot/exchange', data={'nonce': nonce, 'ticket': ticket}, status=401)
        self.base = first
        self.call('pilot/exchange', data={'nonce': nonce, 'ticket': ticket, 'subject': 'access'}, status=422)
        self.call('pilot/ticket', data={'nonce': nonce}, authorization=auth, status=401)
        self.call('pilot/logout', authorization=auth, data={'role': 'soc'}, status=422)
        self.call('pilot/logout', authorization=auth, data={}, origin='null', status=403)
        self.assertEqual('soc', self.call('session', authorization=auth)['subject'])

    def test_revoke_during_read_discards_the_in_flight_response(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from unittest.mock import patch
        from api import pilot

        self.start('soc')
        auth = self.sign_in()
        ready, resume = Event(), Event()
        original = pilot.status

        def held(*args):
            report = original(*args)
            ready.set()
            self.assertTrue(resume.wait(4))
            return report

        with patch.object(pilot, 'status', held), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(self.call, 'pilot/status', authorization=auth, status=401)
            try:
                self.assertTrue(ready.wait(4))
                self.call('pilot/logout', authorization=auth, data={})
            finally:
                resume.set()
            self.assertEqual('UNAUTHENTICATED', pending.result(timeout=6)['code'])

    def test_ticket_capacity_and_input_boundaries(self):
        from unittest.mock import patch

        self.start('security')
        nonce = token_hex(32)
        for invalid in ('', 'a' * 31, 'a' * 2049):
            self.call('pilot/exchange', data={'nonce': nonce, 'ticket': invalid}, status=422)
        with patch('auth.pilot._CAPACITY', 1):
            auth = self.sign_in()
            self.assertEqual('BUSY', self.call('pilot/ticket', data={'nonce': nonce}, status=429)['code'])
            self.call('pilot/logout', authorization=auth, data={})
            self.call('pilot/ticket', data={'nonce': nonce})

    def test_pilot_no_fallback_or_mixed_mode(self):
        from api.live import create_app
        from ops.http_test import serve
        with self.assertRaises(ValueError):
            create_app(writes=True, pilot='soc')
        with self.assertRaises(ValueError):
            create_app(pilot='manager')
        self.base = self.enterContext(serve())
        self.call('pilot/ticket', data={'nonce': token_hex(32)}, status=404)
        self.call('pilot/status', authorization='Bearer demo-soc', status=404)
