"""Individual changes: real HTTP visibility, page boundaries and scope drift."""
import os
import unittest
from datetime import datetime, timedelta
from uuid import uuid4

from tests.test_live_read import CORE, Client

MINE = {'vrf': 'core', 'box': 'mine'}
REVIEW = {'vrf': 'core', 'box': 'review'}
APPROVED = {'vrf': 'core', 'box': 'approved'}
ASSIGN = {'action': 'ASSIGN', 'vrf': 'core', 'ip': '10.10.10.8', 'department_code': 'DEV',
          'address_version': 0, 'policy_version': 1, 'ticket': 'BOX-8', 'reason': '내부 사유', 'purpose': '업무'}


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires disposable PostgreSQL')
class ChangeInbox(Client):
    def setUp(self):
        import psycopg

        from ops.http_test import serve
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        self.db = self.enterContext(psycopg.connect(autocommit=True))
        self.url = self.enterContext(serve(writes=True))

    def submit(self, body):
        return self.call('changes', body=body, headers={'Idempotency-Key': str(uuid4())}, status=202)

    def edit(self, op, **fields):
        policy = self.call('access', role='access')
        return self.call('access', role='access', body={'op': op, 'revision': policy['revision'],
                                                        'reason': '대기함 범위', **fields})

    def grant(self, code, ip='10.10.10.8'):
        after = self.edit('add_grant', group_id='observers', vrf='core', cidr=ip + '/32',
                          department_code=code, actions=['read', 'approve'])
        return after['grants'][-1]['id']

    def check_detail(self, request, allowed):
        key = request['change_id']
        self.call('changes/' + key, role='viewer', route='changes/{id}', status=200 if allowed else 404)
        page = self.call('changes', REVIEW, role='viewer')
        self.assertEqual([item['change_id'] for item in page['items']], [key] if allowed else [])

    def test_two_boxes_ties_and_cursor_identity(self):
        for params in ({}, {'box': 'mine'}, {**MINE, 'box': 'all'}, {**MINE, 'limit': '99'},
                       {**MINE, 'cursor': ''}, {**MINE, 'requester': 'manager'}):
            self.call('changes', params, status=422)
        self.call('changes', MINE, role=None, status=401)
        self.call('changes', MINE, role='approver', status=403)
        self.call('changes', REVIEW, role='viewer', status=403)
        self.call('changes', {**MINE, 'vrf': 'missing'}, status=404)
        self.submit({**CORE, 'action': 'DELEGATE', 'department_code': 'NET', 'policy_version': 1,
                     'ticket': 'BOX-0', 'reason': '대역은 ID로 조회'})
        self.assertEqual([], self.call('changes', MINE)['items'])
        first = self.submit(ASSIGN)
        ident = first['change_id']
        self.assertEqual([], self.call('changes', REVIEW)['items'])  # manager also has approve
        single = self.call('changes', REVIEW, role='approver')
        self.assertIsNone(single['next_cursor'])
        self.assertEqual(single['items'], [{'change_id': ident, 'action': 'ASSIGN', 'ip': ASSIGN['ip'],
                                            'requester': 'manager', 'status': 'PENDING',
                                            'requested_at': first['as_of'], 'expires_at': first['expires_at']}])
        # Clone a valid receipt with independent keys at the exact same DB microsecond.
        def copies(count):
            rows = self.db.execute('''INSERT INTO ipam.change_request
                (requester,request_key,payload,original_departments,diff_hash,affected_count,requested_at,expires_at)
                SELECT requester,gen_random_uuid(),payload,original_departments,diff_hash,affected_count,
                       requested_at,expires_at FROM ipam.change_request CROSS JOIN generate_series(1,%s)
                WHERE change_id=%s RETURNING change_id::text''', (count, ident))
            return [key for key, in rows]

        keys = [ident, *copies(19)]
        exactly = self.call('changes', MINE)
        self.assertEqual(len(exactly['items']), 20)
        self.assertIsNone(exactly['next_cursor'])
        keys += copies(1)
        # Only visible rows may consume page slots or determine whether a next page exists.
        self.grant('IDC')
        self.grant('DEV')
        self.submit({**ASSIGN, 'department_code': 'SEC'})
        self.submit({**ASSIGN, 'ip': '10.10.10.16'})
        self.db.execute("""INSERT INTO ipam.change_request
            (requester,request_key,payload,original_departments,diff_hash,affected_count,requested_at,expires_at)
            SELECT requester,gen_random_uuid(),jsonb_set(payload,'{vrf}','"lab"'),original_departments,
                   diff_hash,affected_count,requested_at,expires_at FROM ipam.change_request WHERE change_id=%s""", (ident,))
        self.assertEqual(len(self.call('changes', {**MINE, 'vrf': 'lab'})['items']), 1)
        page = self.call('changes', REVIEW, role='viewer')
        self.assertEqual(len(page['items']), 20)
        more = {**REVIEW, 'cursor': page['next_cursor']}
        for role, params in [('approver', more), ('viewer', {**more, 'vrf': 'lab'}), ('viewer', {**more, 'box': 'mine'})]:
            self.assertEqual(self.call('changes', params, role=role, status=409)['code'], 'CURSOR_STALE')
        self.submit(ASSIGN)
        last = self.call('changes', more, role='viewer')
        self.assertIsNone(last['next_cursor'])
        self.assertEqual([r['change_id'] for r in page['items'] + last['items']], sorted(keys, reverse=True))
        self.edit('create_group', id='new-group', name='새 그룹', parent_id=None)
        self.assertEqual(self.call('changes', more, role='viewer', status=409)['code'], 'CURSOR_STALE')
        refreshed = self.call('changes', REVIEW, role='viewer')
        self.assertEqual(len(refreshed['items']), 20)
        self.db.execute("UPDATE ipam.policy_history SET version=version+1 WHERE vrf='core'")
        stale = self.call('changes', {**REVIEW, 'cursor': refreshed['next_cursor']}, role='viewer', status=409)
        self.assertEqual(stale['code'], 'CURSOR_STALE')

    def test_personal_history_is_scoped_to_decision_maker_and_current_grants(self):
        first = self.submit(ASSIGN)
        path = 'changes/' + first['change_id']
        # Age the receipt without changing the duration set by the real submission.
        self.db.execute("""UPDATE ipam.change_request SET requested_at=requested_at-interval '1 hour',
                           expires_at=expires_at-interval '1 hour' WHERE change_id=%s""", (first['change_id'],))
        aged = self.call(path, route='changes/{id}')
        self.assertEqual(datetime.fromisoformat(aged['as_of']), datetime.fromisoformat(first['as_of']) - timedelta(hours=1))
        self.grant('IDC')
        grant = self.grant('DEV')
        self.assertEqual([r['change_id'] for r in self.call('changes', REVIEW, role='viewer')['items']],
                         [first['change_id']])
        self.assertEqual(self.call('changes', APPROVED, role='viewer')['items'], [])
        result = self.call(path + '/approve', role='viewer', route='changes/{id}/approve',
                           body={'diff_hash': first['diff_hash']})
        decision = {'approver': 'viewer', 'approved_at': result['as_of'], 'audit_id': result['audit_id']}
        item, = self.call('changes', {**MINE, 'status': 'APPLIED'})['items']
        self.assertEqual(item['decision'], decision)
        self.assertEqual(item['requested_at'], aged['as_of'])
        self.assertEqual(item['expires_at'], aged['expires_at'])
        self.assertNotIn('ticket', item)
        self.assertNotIn('reason', item)
        self.assertEqual(self.call('changes', APPROVED, role='viewer')['items'], [item])
        self.assertFalse(self.call('changes', APPROVED, role='approver')['items'])
        self.assertFalse(self.call('changes', APPROVED)['items'])  # requester also has approval rights
        self.assertFalse(self.call('changes', REVIEW, role='viewer')['items'])
        self.edit('revoke_grant', id=grant)
        self.assertFalse(self.call('changes', APPROVED, role='viewer')['items'])
        self.call(path, role='viewer', route='changes/{id}', status=404)

    def test_history_filters_precede_paging_and_bind_cursor(self):
        row = self.submit(ASSIGN)
        start = row['as_of']
        end = (datetime.fromisoformat(start) + timedelta(microseconds=1)).isoformat().replace('+00:00', 'Z')
        ids = self.db.execute('''INSERT INTO ipam.change_request
            (requester,request_key,payload,original_departments,diff_hash,affected_count,requested_at,expires_at)
            SELECT requester,gen_random_uuid(),payload,original_departments,diff_hash,affected_count,requested_at,expires_at
            FROM ipam.change_request CROSS JOIN generate_series(1,20) WHERE change_id=%s RETURNING change_id::text''',
                              (row['change_id'],)).fetchall()
        self.submit({**ASSIGN, 'ip': '10.10.10.16'})
        query = {**MINE, 'ip': ASSIGN['ip'], 'action': 'ASSIGN', 'status': 'PENDING', 'from': start, 'to': end}
        page = self.call('changes', query)
        self.assertEqual(len(page['items']), 20)
        self.assertIsNotNone(page['next_cursor'])
        more = {**query, 'cursor': page['next_cursor']}
        for field in ('ip', 'action', 'status', 'from', 'to'):
            with self.subTest(field=field):
                changed = {k: v for k, v in more.items() if k != field}
                self.assertEqual(self.call('changes', changed, status=409)['code'], 'CURSOR_STALE')
        rest = self.call('changes', more)
        self.assertIsNone(rest['next_cursor'])
        self.assertEqual([r['change_id'] for r in page['items'] + rest['items']],
                         sorted([row['change_id'], *(key for key, in ids)], reverse=True))
        for exclude in ({'ip': '10.10.10.9'}, {'action': 'RESERVE'}, {'to': start}, {'status': 'EXPIRED'}):
            self.assertEqual(self.call('changes', MINE | exclude)['items'], [])
        self.db.execute("UPDATE ipam.change_request SET expires_at=clock_timestamp() WHERE change_id=%s",
                        (row['change_id'],))
        expired, = self.call('changes', MINE | {'status': 'EXPIRED'})['items']
        self.assertEqual(expired['change_id'], row['change_id'])
        self.assertNotIn('decision', expired)
        for field in ('from', 'to'):
            self.call('changes', MINE | {field: '2027-01-01T00:00:00.123456Z'})
            self.call('changes', MINE | {field: '2027-01-01T00:00:00.1234567Z'}, status=422)
        for bad in ({'status': 'ALL'}, {'action': 'DELEGATE'}, {'ip': '10.10.10.0/24'}, {'from': 'yesterday'},
                    {'to': start, 'from': start}, {'box': 'review', 'status': 'EXPIRED'},
                    {'box': 'approved', 'status': 'PENDING'}, {'approver': 'viewer'}):
            self.call('changes', MINE | bad, status=422)

    def test_current_target_and_original_departments_must_all_match_one_ip(self):
        request = self.submit(ASSIGN)
        self.grant('IDC')
        self.grant('DEV', '10.10.10.9')
        self.check_detail(request, False)  # No target department on .8.
        grant = self.grant('DEV')
        self.check_detail(request, True)
        self.db.execute("UPDATE ipam.change_request SET original_departments=ARRAY['SEC'] WHERE change_id=%s",
                        (request['change_id'],))
        self.check_detail(request, False)
        self.grant('SEC')
        self.check_detail(request, True)
        self.db.execute("UPDATE ipam.prefix SET department_code='NET' WHERE vrf='core' AND network='10.10.10.0/24'")
        self.check_detail(request, False)
        self.grant('NET')
        self.check_detail(request, True)
        self.edit('revoke_grant', id=grant)
        self.check_detail(request, False)

    def test_compensation_requires_the_linked_release_scope(self):
        ip = '10.10.10.3'
        release = self.submit({'vrf': 'core', 'ip': ip, 'action': 'RELEASE', 'address_version': 0,
                               'policy_version': 1, 'reason': '반납', 'ticket': 'BOX-3', 'checks': 'ASSET_DNS_SECURITY'})
        self.call('changes/' + release['change_id'] + '/approve', route='changes/{id}/approve',
                  role='approver', body={'diff_hash': release['diff_hash']})
        request = self.submit({'vrf': 'core', 'ip': ip, 'action': 'COMPENSATE', 'address_version': 1,
                               'policy_version': 1, 'reason': '보상', 'ticket': 'BOX-4', 'release_id': release['change_id']})
        self.grant('IDC', ip)
        self.grant('DEV', ip)
        self.check_detail(request, True)
        self.db.execute("UPDATE ipam.change_request SET original_departments=ARRAY['SEC'] WHERE change_id=%s",
                        (release['change_id'],))
        self.check_detail(request, False)
        self.grant('SEC', ip)
        self.check_detail(request, True)
