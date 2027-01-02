"""Receipt stability and approval deadlines on a private v2 HTTP server."""
import os
import unittest
from datetime import datetime, timedelta
from uuid import uuid4

from contracts.check_v2 import SPEC, validate

HEADER = 'X-Approval-Remaining-Ms'


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class ApprovalTime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import httpx

        from ops.http_test import serve
        from tests.test_pools import sandbox

        cls.enterClassContext(sandbox())
        base = cls.enterClassContext(serve(writes=True))
        cls.client = cls.enterClassContext(httpx.Client(base_url=base + '/api/v2/', trust_env=False, timeout=10))

    def change(self, path, status, *, role='manager', payload=None, key=None):
        headers = {'Authorization': 'Bearer demo-' + role}
        if key is not None:
            headers['Idempotency-Key'] = key
        method = 'get' if payload is None else 'post'
        result = self.client.request(method, path, headers=headers, json=payload)
        self.assertEqual(result.status_code, status)
        self.assertEqual(result.headers['cache-control'], 'no-store')
        route = path.split('?')[0].split('/')
        if len(route) > 1 and route[1] != 'preview':
            route[1] = '{id}'
        data = result.json()
        validate('/api/v2/' + '/'.join(route), method, status, data)
        if data.get('status') != 'PENDING':
            self.assertNotIn(HEADER, result.headers)
            return data, None
        self.assertIn(HEADER, result.headers)
        raw = result.headers[HEADER]
        self.assertRegex(raw, r'^(0|[1-9][0-9]{0,7})$')
        self.assertLessEqual(int(raw), 86_400_000)
        return data, int(raw)

    def test_expired_receipt_keeps_its_request_time_and_cannot_be_approved(self):
        import psycopg

        payload = {'action': 'RELEASE', 'ip': '10.10.10.3', 'vrf': 'core', 'address_version': 0,
                   'policy_version': 1, 'ticket': 'IP-22', 'reason': '반납', 'checks': 'ASSET_DNS_SECURITY'}
        key = str(uuid4())
        self.change('changes/preview', 200, payload=payload)
        pending, remaining = self.change('changes', 202, payload=payload, key=key)
        self.assertGreater(remaining, 23 * 3600 * 1000)
        self.assertEqual(datetime.fromisoformat(pending['expires_at']) - datetime.fromisoformat(pending['as_of']),
                         timedelta(hours=24))
        path = 'changes/' + pending['change_id']
        reviewed, left = self.change(path, 200, role='approver')
        self.assertEqual(reviewed, pending)
        self.assertLess(left, remaining)
        self.change(path, 403, role='viewer')
        self.change(path + '?as_of=2026-12-15T23:00:00Z', 422, role='approver')
        with psycopg.connect(autocommit=True) as db:
            (requested_at, expires_at), = db.execute('''
                UPDATE ipam.change_request SET requested_at = now() - interval '15 minutes',
                    expires_at = now() WHERE change_id=%s RETURNING requested_at, expires_at
            ''', (pending['change_id'],)).fetchall()
            expired, left = self.change(path, 200, role='approver')
            self.assertEqual(left, 0)
            self.assertEqual(expired['status'], 'PENDING')
            mine, _ = self.change('changes?box=mine&vrf=core', 200)
            review, _ = self.change('changes?box=review&vrf=core', 200, role='approver')
            self.assertEqual({r['change_id']: r['status'] for r in mine['items']}[pending['change_id']], 'EXPIRED')
            self.assertNotIn(pending['change_id'], [r['change_id'] for r in review['items']])
            self.assertEqual(datetime.fromisoformat(expired['as_of']), requested_at)
            self.assertEqual(datetime.fromisoformat(expired['expires_at']), expires_at)
            self.assertLess(datetime.fromisoformat(expired['as_of']), datetime.fromisoformat(expired['expires_at']))
            self.assertEqual(self.change('changes', 202, payload=payload, key=key), (expired, 0))
            error, _ = self.change(path + '/approve', 409, payload={'diff_hash': expired['diff_hash']}, role='approver')
            self.assertEqual(error['code'], 'APPROVAL_EXPIRED')
            self.assertEqual(db.execute('SELECT audit_id FROM ipam.change_request WHERE change_id=%s',
                                        (pending['change_id'],)).fetchone(), (None,))

    def test_reservation_start_shortens_the_window_and_applied_replays_have_no_clock(self):
        import psycopg

        with psycopg.connect() as db:
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
        start = (at + timedelta(minutes=3)).isoformat().replace('+00:00', 'Z')
        end = (at + timedelta(days=2)).isoformat().replace('+00:00', 'Z')
        payload = {'action': 'RESERVE', 'ip': '10.10.10.8', 'vrf': 'core', 'department_code': 'DEV',
                   'purpose': '장비', 'address_version': 0, 'policy_version': 1, 'ticket': 'IP-23',
                   'reason': '예약', 'valid_from': start, 'valid_to': end}
        key = str(uuid4())
        request, left = self.change('changes', 202, payload=payload, key=key)
        self.assertEqual(request['expires_at'], start)
        self.assertTrue(0 < left <= 180000)
        path = 'changes/' + request['change_id']
        applied, _ = self.change(path + '/approve', 200, role='approver', payload={'diff_hash': request['diff_hash']})
        self.assertEqual(applied['status'], 'APPLIED')
        self.assertEqual(self.change(path, 200), (applied, None))
        self.assertEqual(self.change('changes', 202, payload=payload, key=key), (applied, None))


class ApprovalContract(unittest.TestCase):
    def test_change_header(self):
        definition = SPEC['components']['responses']['Change']
        self.assertIn(HEADER, definition.get('headers', {}))
        self.assertEqual(definition['headers'][HEADER]['schema'], {'type': 'integer', 'minimum': 0, 'maximum': 86_400_000})
