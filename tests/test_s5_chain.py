"""S5 approval evidence against an invocation-owned, disposable seed."""
import os
import sys
import unittest
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import workflow
from auth.policy import resolve
from ops import local
from ops.s5_chain import approved


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class ApprovalChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.enterClassContext(local.private_engine())
        config = cls.enterClassContext(local.private_postgres())
        local.install(config)
        local.run(config, sys.executable, '-B', '-m', 'ops.seed')
        cls.db = psycopg.connect(host=config['PGHOST'], port=config['PGPORT'],
                                 dbname=config['PGDATABASE'], user=config['PGUSER'])
        cls.addClassCleanup(cls.db.close)

    def setUp(self):
        self.enterContext(self.db.transaction(force_rollback=True))

    def submit(self, ip, **fields):
        body = {'action': 'ASSIGN', 'vrf': 'lab', 'ip': ip, 'address_version': 0, 'policy_version': 1,
                'department_code': 'DEV', 'purpose': '복귀 확인', 'ticket': 'S5-1', 'reason': 'drill'}
        body.update(fields)
        return workflow.submit(self.db, resolve(self.db, 'manager'), body, str(uuid4()))

    def apply(self, ip='10.10.10.131', **fields):
        request = self.submit(ip, **fields)
        result = workflow.approve(self.db, resolve(self.db, 'approver'), request['change_id'],
                                  request['diff_hash'])
        self.assertEqual(result['status'], 'APPLIED')
        return {'audit_id': result['audit_id'], 'change_id': UUID(request['change_id']), 'ip': ip,
                'version': 1, 'department_code': request['payload']['department_code'],
                'purpose': request['payload']['purpose'], 'valid_from': datetime.fromisoformat(result['as_of'])}

    def test_replay_requires_exact_acknowledgement(self):
        from ops import cutover
        from projections.worker import refresh

        request = self.submit('10.10.10.131')
        self.assertEqual(datetime.fromisoformat(request['expires_at']) - datetime.fromisoformat(request['as_of']),
                         timedelta(hours=24))
        ack = workflow.approve(self.db, resolve(self.db, 'approver'), request['change_id'], request['diff_hash'])
        refresh(self.db, datetime.fromisoformat(ack['as_of']))
        self.assertEqual(cutover._confirmed(self.db, [ack]), approved(self.db))
        for edit in ({'as_of': ack['expires_at']}, {'expires_at': None}, {'affected_count': True},
                     {'payload': {**ack['payload'], 'address_version': False}}, {'unexpected': 1}):
            with self.subTest(field=next(iter(edit))), self.assertRaises(RuntimeError):
                cutover._confirmed(self.db, [{**ack, **edit}])

    def test_only_approvals_in_audit_order(self):
        self.db.execute("UPDATE ipam.address SET version=1 WHERE vrf='lab' AND ip='10.10.10.129'")
        self.assertEqual(self.submit('10.10.10.137')['status'], 'PENDING')
        self.assertEqual(approved(self.db), [])
        first = self.apply('10.10.10.142', department_code='QA')
        self.db.execute('UPDATE ipam.outbox SET published_at=clock_timestamp()')
        second = self.apply()
        self.assertEqual(approved(self.db), [first, second])

    def check_corruptions(self, cases):
        expected = self.apply()
        self.assertEqual(approved(self.db), [expected])
        for name, statement in cases.items():
            with self.subTest(name=name), self.db.transaction(force_rollback=True):
                self.assertEqual(self.db.execute(statement).rowcount, 1)
                with self.assertRaises(RuntimeError):
                    approved(self.db)
        self.assertEqual(approved(self.db), [expected])

    def test_evidence_must_be_complete_and_one_to_one(self):
        self.check_corruptions({
            'missing outbox': 'DELETE FROM ipam.outbox',
            'orphan audit and event': 'DELETE FROM ipam.change_request',
            'extra audit': '''INSERT INTO ipam.audit(address_id, version, actor, reason, before_data, after_data)
                              SELECT address_id, 2, actor, reason, before_data, after_data FROM ipam.audit''',
            'actor': "UPDATE ipam.audit SET actor='other'",
            'requester': "UPDATE ipam.change_request SET requester='other'",
            'approver': "UPDATE ipam.change_request SET approver='other'",
            'original': "UPDATE ipam.change_request SET original_departments=ARRAY['DEV']",
            'affected': 'UPDATE ipam.change_request SET affected_count=2',
            'expiry': "UPDATE ipam.change_request SET expires_at=expires_at + interval '1 second'",
            'shortened expiry': "UPDATE ipam.change_request SET expires_at=requested_at + interval '15 minutes'",
            'effective': "UPDATE ipam.audit SET changed_at=changed_at - interval '1 second'",
            'version': 'UPDATE ipam.audit SET version=2',
            'current version': 'UPDATE ipam.address SET version=2 WHERE id IN (SELECT address_id FROM ipam.audit)',
            'missing allocation': 'DELETE FROM ipam.allocation WHERE address_id IN (SELECT address_id FROM ipam.audit)',
            'allocation state': """UPDATE ipam.allocation SET state='RESERVED'
                                   WHERE address_id IN (SELECT address_id FROM ipam.audit)""",
            'allocation end': """UPDATE ipam.allocation SET valid_to=clock_timestamp()+interval '1 hour'
                                 WHERE address_id IN (SELECT address_id FROM ipam.audit)""",
        })

    def test_assignment_surviving_loss_of_all_three_receipts_is_not_an_empty_queue(self):
        self.apply()
        for table in ('change_request', 'outbox', 'audit'):
            self.assertEqual(self.db.execute(f'DELETE FROM ipam.{table}').rowcount, 1)
        with self.assertRaises(RuntimeError):
            approved(self.db)

    def test_reject_otherwise_valid_out_of_scope_approvals(self):
        for ip, vrf in [('10.10.10.8', 'core'), ('10.10.10.145', 'lab')]:
            with self.subTest(vrf=vrf), self.db.transaction(force_rollback=True):
                self.apply(ip, vrf=vrf)
                with self.assertRaises(RuntimeError):
                    approved(self.db)

    def test_request_audit_and_event_are_bound_to_the_same_assignment(self):
        self.check_corruptions({
            'trace': """UPDATE ipam.outbox SET event=event || '{"trace_id":"incorrect"}'""",
            'event id': """UPDATE ipam.outbox SET event=event || '{"event_id":0}'""",
            'subject': """UPDATE ipam.outbox SET event=event || '{"subject_id":0}'""",
            'version type': """UPDATE ipam.outbox SET event=event || '{"version":true}'""",
            'null event': 'UPDATE ipam.outbox SET event=NULL',
            'effective': "UPDATE ipam.outbox SET event=event - 'effective_at'",
            'recorded': """UPDATE ipam.outbox SET event=event || '{"recorded_at":"2020-01-01T00:00:00Z"}'""",
            'bad time': """UPDATE ipam.outbox SET event=event || '{"recorded_at":"bad"}'""",
            'payload': """UPDATE ipam.change_request SET payload=payload || '{"purpose":"drift"}'""",
            'unexpected field': """UPDATE ipam.change_request SET payload=payload || '{"valid_to":null}'""",
            'before': """UPDATE ipam.audit SET before_data=before_data || '{"version":false}'""",
            'after': """UPDATE ipam.audit SET after_data=after_data || '{"approver":"other"}'""",
            'request time': "UPDATE ipam.audit SET after_data=after_data - 'requested_at'",
            'reason': "UPDATE ipam.audit SET reason='different'",
            'assignment': """UPDATE ipam.allocation SET purpose='drift'
                             WHERE address_id IN (SELECT address_id FROM ipam.audit)""",
            'coordinated ticket drift': '''WITH edited AS (
                UPDATE ipam.change_request SET payload=payload || '{"ticket":"changed"}' RETURNING audit_id
            ) UPDATE ipam.audit SET after_data=after_data || '{"ticket":"changed"}'
              WHERE id IN (SELECT audit_id FROM edited)''',
        })
