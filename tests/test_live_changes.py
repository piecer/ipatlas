"""Exercise request receipt, scope, approval, conflict and readback via real HTTP."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
import json
from select import select
import unittest
from urllib.parse import urlsplit
from uuid import uuid4

from .test_live_read import CORE, LIVE, SeededHTTP


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class LiveChanges(SeededHTTP):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        super().setUpClass()
        cls.url = cls.enterClassContext(serve(writes=True))

    def test_preview(self):
        payload = {'action': 'DELEGATE', **CORE, 'department_code': 'NET', 'policy_version': 1,
                   'ticket': 'CR-42', 'reason': '관리 부서 변경'}
        result = self.call('changes/preview', body=payload)
        self.assertEqual(126, result['affected_count'])
        self.assertEqual('PREVIEW', result['status'])
        self.call('changes/preview', role='soc', body=payload, status=403)

    def test_split_post_body_is_consumed_before_returning_a_key_error(self):
        conn = HTTPConnection(urlsplit(self.url).netloc, timeout=3)
        self.addCleanup(conn.close)
        conn.putrequest('POST', '/api/v2/changes')
        conn.putheader('Connection', 'close')
        conn.putheader('Authorization', 'Bearer demo-manager')
        conn.putheader('Content-Type', 'application/json')
        conn.putheader('Content-Length', '2')
        conn.endheaders()
        self.assertEqual([], select([conn.sock], [], [], 0.15)[0])
        conn.send(b'{}')
        with conn.getresponse() as response:
            self.assertEqual(422, response.status)
            self.assertEqual('INVALID_INPUT', json.load(response)['code'])

    def test_reject_unsafe_or_ambiguous(self):
        payload = {'action': 'ASSIGN', 'ip': '10.10.10.4', 'vrf': 'core', 'address_version': 0,
                   'department_code': 'NET', 'policy_version': 1, 'purpose': '시험',
                   'ticket': 'CR-25', 'reason': '할당'}
        self.call('changes', body=payload, status=422)
        self.call('changes', body=payload, headers={'Idempotency-Key': str(uuid4())}, status=409)
        self.call('changes', body={**payload, 'actor': 'manager'},
                  headers={'Idempotency-Key': str(uuid4())}, status=422)
        unknown = self.call('addresses', {**CORE, 'allocation': 'FREE', 'activity': 'UNKNOWN'})['items'][0]
        self.call('changes', body={**payload, 'ip': unknown['ip']},
                  headers={'Idempotency-Key': str(uuid4())}, status=409)

    def test_two_pending_one_commit_and_approved_release(self):
        import psycopg
        row = self.call('addresses', {**CORE, 'allocation': 'FREE', 'activity': 'QUIET'})['items'][-1]
        params = {'vrf': 'core', 'ip': row['ip']}
        payload = {**params, 'action': 'ASSIGN', 'address_version': row['address_version'],
                   'policy_version': row['policy_version'], 'department_code': 'DEV',
                   'purpose': '시험', 'ticket': 'CR-55', 'reason': '승인 시험'}
        key = {'Idempotency-Key': str(uuid4())}
        request = self.call('changes', body=payload, headers=key, status=202)
        self.assertEqual('PENDING', request['status'])
        self.assertEqual(request['change_id'], self.call('changes', body=payload, headers=key,
                                                         status=202)['change_id'])
        self.call('changes', body={**payload, 'reason': 'changed'}, headers=key, status=409)
        other = self.call('changes', body=payload, headers={'Idempotency-Key': str(uuid4())}, status=202)
        path = 'changes/' + request['change_id']
        ident = request['change_id']
        for spelling in (ident, ident.upper(), ident[:18].upper() + ident[18:]):
            receipt = self.call('changes/' + spelling, route='changes/{id}', role='approver')
            self.assertEqual(request, receipt)
            self.assertEqual(payload, receipt['payload'])
        self.call(path[:-1], route='changes/{id}', role='approver', status=422)
        route = 'changes/{id}/approve'
        self.call(path + '/approve', body={'diff_hash': request['diff_hash']}, route=route, status=403)
        self.call(path + '/approve', body={'diff_hash': '0' * 64}, role='approver', route=route, status=409)

        def approve(change):
            return self.call('changes/' + change['change_id'] + '/approve', role='approver',
                             body={'diff_hash': change['diff_hash']}, route=route, status=(200, 409))

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(approve, [request, other]))
        applied, = [r for r in results if r.get('status') == 'APPLIED']
        self.assertEqual(applied['audit_id'], approve(applied)['audit_id'])
        mine = self.call('changes', {'vrf': 'core', 'box': 'mine'})
        self.assertEqual({r['change_id']: r['status'] for r in mine['items']}[applied['change_id']], 'APPLIED')
        review = self.call('changes', {'vrf': 'core', 'box': 'review'}, role='approver')
        self.assertNotIn(applied['change_id'], [r['change_id'] for r in review['items']])
        assigned = self.call('addresses', params)['items'][0]
        self.assertEqual(('ASSIGNED', 'DEV', 1), (assigned['allocation'], assigned['department_code'],
                                                 assigned['address_version']))
        with psycopg.connect() as db:
            self.assertEqual((1,), db.execute('''SELECT count(*) FROM ipam.audit a
                JOIN ipam.address s ON s.id=a.address_id JOIN ipam.outbox o ON o.audit_id=a.id
                WHERE s.vrf='core' AND s.ip=%s''', (row['ip'],)).fetchone())
        release = {**params, 'action': 'RELEASE', 'address_version': 1, 'policy_version': row['policy_version'],
                   'reason': '반납 시험', 'ticket': 'CR-56', 'checks': 'ASSET_DNS_SECURITY'}
        result = self.call('changes', body=release, headers={'Idempotency-Key': str(uuid4())}, status=202)
        self.assertEqual('APPLIED', approve(result)['status'])
        end = datetime.now(UTC)
        timeline = self.call('history', {**params, 'from': (end - timedelta(days=1)).isoformat(),
                                         'to': end.isoformat()})['items']
        self.assertIn('ASSIGNED', [item['item']['allocation'] for item in timeline])
        self.assertEqual('BLOCKED', timeline[-1]['item']['allocation'])
        self.assertEqual(result['change_id'], timeline[-1]['item']['release_hold']['release_id'])
