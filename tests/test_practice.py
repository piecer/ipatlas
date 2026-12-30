"""The convenience profile must stay separate from ordinary demo and account policy."""
import os
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import patch
from urllib.request import ProxyHandler, build_opener
from uuid import uuid4

from tests.test_live_read import Client


class PracticeProfile(unittest.TestCase):
    def test_quick_apply_route_is_opt_in_and_never_returns_a_pending_receipt(self):
        from jsonschema import ValidationError

        from api.live import create_app
        from api.signin import Origin
        from contracts.check_v2 import SPEC, validate

        path = '/api/v2/practice/apply'
        lookup = '/api/v2/practice/receipt'
        with patch.dict(os.environ, IPAM_DISPOSABLE='yes'):
            for options in ({}, {'writes': True}, {'writes': True, 'practice': True},
                            {'pilot': 'soc'}, {'writes': True, 'accounts': Origin('https://portal.example')}):
                self.assertFalse({path, lookup}.intersection(r.path for r in create_app(**options).routes))
            app = create_app(writes=True, practice=True, quick_apply=True)
            self.assertEqual([{'POST'}], [r.methods for r in app.routes if r.path == path])
            self.assertEqual([{'GET'}], [r.methods for r in app.routes if r.path == lookup])
        preview = {'as_of': '2026-01-01T00:00:00Z', 'change_id': None, 'status': 'PREVIEW',
                   'diff_hash': 'a' * 64, 'affected_count': 256, 'requester': 'manager', 'expires_at': None,
                   'audit_id': None, 'payload': self.root()}
        validate('/api/v2/changes/preview', 'post', 200, preview)
        self.assertIn(path, SPEC['paths'])
        with self.assertRaises(ValidationError):
            validate(path, 'post', 200, preview)
        pending = {**preview, 'status': 'PENDING', 'change_id': str(uuid4()), 'expires_at': '2026-01-01T00:15:00Z'}
        validate('/api/v2/changes', 'post', 202, pending)
        with self.assertRaises(ValidationError):
            validate(path, 'post', 200, pending)
        with self.assertRaises(ValidationError):
            validate(lookup, 'get', 200, pending)

    @staticmethod
    def root():
        return {'action': 'POOL_REGISTER', 'vrf': 'lab', 'cidr': '10.10.48.0/24', 'name': '시험망',
                'policy_version': 1, 'ticket': 'QA-1', 'reason': '기능 확인'}

    def test_quick_apply_requires_explicit_practice_at_both_entrypoints(self):
        from api import live
        from api.signin import Origin
        from ops import local

        for module, args in [(local, ['demo']), (live, ['--enable-writes'])]:
            with patch('sys.argv', ['test', *args, '--quick-apply']), patch.object(local, 'private_postgres') as pg:
                with redirect_stderr(StringIO()) as error, self.assertRaises(SystemExit):
                    module.main()
                pg.assert_not_called()
                self.assertIn('--quick-apply requires --practice', error.getvalue())
        with patch.dict(os.environ, IPAM_DISPOSABLE='yes'):
            for options in [{'writes': True}, {'practice': True}, {'writes': True, 'practice': True, 'pilot': 'soc'},
                            {'writes': True, 'practice': True, 'accounts': Origin('https://portal.example')},
                            {'writes': True, 'practice': True, 'shared_cursors': object()}]:
                with self.subTest(options=options), self.assertRaises(ValueError):
                    live.create_app(quick_apply=True, **options)

    def test_practice_cannot_be_combined_with_other_profiles(self):
        from api.live import create_app
        from api.signin import Origin
        from ops import local

        with patch.dict(os.environ, IPAM_DISPOSABLE='yes'):
            for config in [{'writes': False}, {'writes': True, 'accounts': Origin('https://portal.example')},
                           {'writes': True, 'pilot': 'soc'}, {'writes': True, 'shared_cursors': object()}]:
                with self.subTest(config=config), self.assertRaises(ValueError):
                    create_app(practice=True, **config)
        for option in (['--accounts'], ['--read-workers', '2']):
            with patch('sys.argv', ['local', 'demo', '--practice', *option]), patch.object(local, 'private_postgres') as pg:
                with redirect_stderr(StringIO()) as error, self.assertRaises(SystemExit):
                    local.main()
                pg.assert_not_called()
                self.assertIn('cannot', error.getvalue())


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class PracticeHTTP(Client):
    def test_delegation_recovers_its_own_applied_receipt_without_resubmission(self):
        from concurrent.futures import ThreadPoolExecutor

        import psycopg

        from ops import mixed
        from ops.http_test import serve
        from tests.test_pools import sandbox

        with sandbox():
            with psycopg.connect() as db:
                mixed.populate(db)
            with serve(writes=True, practice=True, quick_apply=True) as self.url:
                payload = {'action': 'DELEGATE', 'vrf': 'edge', 'cidr': '10.10.11.8/32', 'department_code': 'DEV',
                           'policy_version': self.call('pools', {'vrf': 'edge'})['policy_version'],
                           'ticket': 'QA-2', 'reason': '위임 확인'}
                draft = self.call('changes/preview', body=payload)
                key = {'Idempotency-Key': str(uuid4())}
                headers = {**key, 'X-Preview-Hash': draft['diff_hash'],
                           'X-Access-Revision': str(self.call('session')['revision'])}
                with ThreadPoolExecutor(max_workers=2) as workers:
                    sends = [workers.submit(self.call, 'practice/apply', body=payload, headers=headers) for _ in range(2)]
                    first, replay = (f.result() for f in sends)
                self.assertEqual(first, replay)
                self.assertEqual(self.call('practice/receipt', headers=key), first)
                self.call('practice/receipt', status=422)
                self.call('practice/receipt', headers={'Idempotency-Key': str(uuid4())}, status=404)
                self.call('practice/receipt', headers=key, role='approver', status=403)
                with psycopg.connect() as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM ipam.audit WHERE actor='practice:auto'").fetchone(), (1,))
                    db.execute("UPDATE ipam.access_grant SET actions='{read}' WHERE group_id='managers' AND vrf='edge'")
                self.call('practice/receipt', headers=key, status=404)

    def test_quick_apply_rechecks_scope_and_demo_markers_before_writing(self):
        import psycopg

        from ops import mixed
        from ops.http_test import serve
        from tests.test_pools import sandbox

        with sandbox():
            with psycopg.connect() as db:
                mixed.populate(db)
            with serve(writes=True, practice=True, quick_apply=True) as self.url:
                payload = PracticeProfile.root()
                payload['policy_version'] = self.call('pools', {'vrf': 'lab'})['policy_version']
                draft = self.call('changes/preview', body=payload)
                key = str(uuid4())
                headers = {'Idempotency-Key': key, 'X-Preview-Hash': draft['diff_hash'],
                           'X-Access-Revision': str(self.call('session')['revision'])}
                with psycopg.connect() as db:
                    db.execute("UPDATE ipam.access_grant SET actions='{read}' WHERE group_id='approvers' AND vrf='lab'")
                self.call('practice/apply', body=payload, headers=headers, status=404)
                with psycopg.connect() as db:
                    db.execute("UPDATE ipam.access_grant SET actions='{read,approve}' WHERE group_id='approvers' AND vrf='lab'")
                    db.execute('''CREATE FUNCTION ipam_demo.reject_event() RETURNS trigger LANGUAGE plpgsql
                                  AS $$ BEGIN RETURN NULL; END $$''')
                    db.execute('''CREATE TRIGGER reject_event BEFORE INSERT ON ipam.outbox
                                  FOR EACH ROW EXECUTE FUNCTION ipam_demo.reject_event()''')
                failed = self.call('practice/apply', body=payload, headers=headers, status=503)
                self.assertEqual(failed['code'], 'WRITE_FAILED')
                with psycopg.connect() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM ipam.change_request WHERE request_key=%s',
                                                (key,)).fetchone(), (0,))
                    self.assertEqual(db.execute("SELECT count(*) FROM ipam.audit WHERE actor='practice:auto'").fetchone(), (0,))
                    db.execute('DROP TRIGGER reject_event ON ipam.outbox')
                    db.execute('CREATE TABLE ipam_demo.read_pilot AS SELECT synthetic FROM ipam_demo.v2_marker')
                self.assertEqual(self.call('changes/preview', body=payload)['diff_hash'], draft['diff_hash'])
                self.call('practice/apply', body=payload, headers=headers, status=403)
                with psycopg.connect() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM ipam.change_request WHERE request_key=%s',
                                                (key,)).fetchone(), (0,))

    def test_quick_apply_is_atomic_and_only_applies_a_fresh_manager_preview(self):
        import psycopg

        from ops import mixed
        from ops.http_test import serve
        from tests.test_pools import sandbox

        path = 'practice/apply'
        with sandbox():
            with psycopg.connect() as db:
                mixed.populate(db)
            with serve(writes=True, practice=True, quick_apply=True) as self.url:
                payload = PracticeProfile.root()
                payload['policy_version'] = self.call('pools', {'vrf': 'lab'})['policy_version']
                draft = self.call('changes/preview', body=payload)
                headers = {'Idempotency-Key': str(uuid4()), 'X-Preview-Hash': draft['diff_hash'],
                           'X-Access-Revision': str(self.call('session')['revision'])}
                for role in ('viewer', 'access', 'approver'):
                    self.call(path, role=role, body=payload, headers=headers, status=403)
                for missing in headers:
                    self.call(path, body=payload, headers={k: v for k, v in headers.items() if k != missing}, status=422)
                self.call(path, body=payload, headers={**headers, 'X-Access-Revision': '0'}, status=409)
                self.call(path, body={**payload, 'approver': 'manager'}, headers=headers, status=422)
                mismatch = self.call(path, body={**payload, 'name': '다른 이름'}, headers=headers, status=409)
                self.assertEqual(mismatch['code'], 'DIFF_MISMATCH')
                with psycopg.connect() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM ipam.change_request WHERE request_key=%s',
                                                (headers['Idempotency-Key'],)).fetchone(), (0,))
                manual = self.call('changes', body=payload, headers={'Idempotency-Key': str(uuid4())}, status=202)
                self.assertEqual(manual['status'], 'PENDING')
                with psycopg.connect() as db:
                    (key,), = db.execute('SELECT request_key FROM ipam.change_request WHERE change_id=%s',
                                         (manual['change_id'],)).fetchall()
                self.call(path, body=payload, headers={**headers, 'Idempotency-Key': str(key)}, status=409)
                self.call('practice/receipt', headers={'Idempotency-Key': str(key)}, status=404)
                refusal = self.call('changes/' + manual['change_id'] + '/approve', route='changes/{id}/approve',
                                    body={'diff_hash': manual['diff_hash']}, status=403)
                self.assertEqual(refusal['code'], 'SELF_APPROVAL')
                receipt = self.call(path, body=payload, headers=headers)
                self.assertEqual(receipt['status'], 'APPLIED')
                self.assertEqual(receipt['diff_hash'], draft['diff_hash'])
                self.assertEqual(self.call(path, body=payload, headers=headers), receipt)
                self.call('practice/receipt', headers={'Idempotency-Key': headers['Idempotency-Key']}, status=404)
                self.call(path, body=payload, headers={**headers, 'X-Preview-Hash': '0' * 64}, status=409)
                self.call(path, body={**payload, 'ticket': 'QA-2'}, headers=headers, status=409)
                with psycopg.connect() as db:
                    rows = db.execute('''SELECT c.requester, c.approver, a.actor, a.after_data->>'approver', o.audit_id
                          FROM ipam.change_request c JOIN ipam.audit a ON a.id=c.audit_id
                          JOIN ipam.outbox o ON o.audit_id=a.id WHERE c.request_key=%s''',
                                      (headers['Idempotency-Key'],)).fetchall()
                    self.assertEqual(rows, [('manager', 'practice:auto', 'practice:auto', 'practice:auto', receipt['audit_id'])])
                self.assertEqual(self.call('changes/' + manual['change_id'], route='changes/{id}')['status'], 'PENDING')
            for practice in (False, True):
                with serve(writes=True, practice=practice) as self.url:
                    self.call(path, body=payload, headers=headers, status=404)

    def test_department_registration_requires_practice_and_admin(self):
        import psycopg

        from ops import mixed
        from ops.http_test import serve
        from tests.test_pools import sandbox

        with sandbox():
            with psycopg.connect() as db:
                mixed.populate(db)
            for practice in (False, True):
                with serve(writes=True, practice=practice) as self.url:
                    with build_opener(ProxyHandler({})).open(self.url + '/?practice=true', timeout=5) as response:
                        self.assertEqual(b'data-practice="true"' in response.read(), practice)
                    state = self.call('access', role='access')
                    self.assertNotIn('logins', state)
                    self.assertNotIn('pool_versions', state)
                    self.call('access', role='access', status=403, body={
                        'op': 'create_pool', 'vrf': 'lab', 'cidr': '10.10.64.0/20', 'name': '연습망',
                        'policy_version': 1, 'revision': state['revision'], 'ticket': 'QA', 'reason': '등록 확인'})
                    data = {'op': 'create_department', 'code': 'OPS2', 'name': '시험 운영팀',
                            'revision': state['revision'], 'reason': '등록 확인'}
                    self.call('access', role='manager', body=data, status=403)
                    self.call('access', role='access', body={'op': 'create_vrf', 'vrf': 'north',
                              'revision': state['revision'], 'reason': '등록 확인'}, status=403)
                    self.call('access', role='access', body={'op': 'expand_vrf', 'vrf': 'lab', 'scope': '10.0.0.0/8',
                              'revision': state['revision'], 'policy_version': 1, 'reason': '확장 확인'}, status=403)
                    self.call('access', role='access', body={'op': 'delete_vrf', 'vrf': 'lab', 'scope': '10.10.0.0/16',
                              'revision': state['revision'], 'policy_version': 1, 'reason': '삭제 확인'}, status=403)
                    result = self.call('access', role='access', body=data, status=200 if practice else 403)
                    if not practice:
                        self.call('access', role='access', body={**data, 'op': 'update_department'}, status=403)
                        self.call('access', role='access', body={'op': 'delete_department', 'code': 'DEV',
                                  'revision': state['revision'], 'reason': '삭제 확인'}, status=403)
                    if practice:
                        self.assertIn({'code': 'OPS2', 'name': '시험 운영팀'}, result['departments'])
                        self.assertEqual(result['audit'][0]['target'], 'OPS2')
                        self.call('access', role='access', body=data, status=409)
                        self.call('access', role='access', body={**data, 'revision': result['revision'],
                                  'code': 'OPS3', 'reason': ''}, status=422)
                        renamed = self.call('access', role='access', body={**data, 'op': 'update_department',
                                            'revision': result['revision'], 'name': '새 운영팀'})
                        self.assertIn({'code': 'OPS2', 'name': '새 운영팀'}, renamed['departments'])
                        remove = {'op': 'delete_department', 'revision': renamed['revision'],
                                  'code': 'OPS2', 'reason': '정리'}
                        self.call('access', role='manager', body=remove, status=403)
                        removed = self.call('access', role='access', body=remove)
                        self.assertNotIn('OPS2', [d['code'] for d in removed['departments']])
                        events = self.call('access/history', {'target': 'OPS2'}, role='access')
                        self.assertEqual([r['op'] for r in events['items']],
                                         ['delete_department', 'update_department', 'create_department'])
