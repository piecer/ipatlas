"""Synthetic handover under the real v2 app, never a caller-provided database."""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from threading import Event
from unittest.mock import patch
from uuid import uuid4

from tests.test_live_read import Client


@contextmanager
def sandbox():
    import psycopg

    from ops import cutover, local, recovery
    from ops.seed import seed

    with local.private_engine(), local.private_postgres() as config:
        recovery._private_container(config)
        local.install(config)
        os.environ.update(config)
        with psycopg.connect() as db:
            seed(db)
        cutover.install()
        yield


def payload(host=131):
    return {'action': 'ASSIGN', 'vrf': 'lab', 'ip': f'10.10.10.{host}', 'address_version': 0,
            'policy_version': 1, 'department_code': 'DEV', 'purpose': '합성 시험',
            'reason': '복귀 검증', 'ticket': 'S5-test'}


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires disposable Docker')
class Cutover(Client):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve

        stack = cls.enterClassContext(ExitStack())
        stack.enter_context(sandbox())
        cls.url = stack.enter_context(serve(writes=True))

    def request(self, body, status):
        return self.call('changes', headers={'Idempotency-Key': str(uuid4())}, body=body, status=status)

    def approve(self, pending, status):
        return self.call('changes/' + pending['change_id'] + '/approve', role='approver',
                         body={'diff_hash': pending['diff_hash']}, route='changes/{id}/approve', status=status)

    def test_handover_and_fencing(self):
        import psycopg

        from ops import cutover
        from ops.simulation import tick

        self.assertFalse(self.call('session')['write_enabled'])
        self.request(payload(), 403)
        cutover.legacy_assign('10.10.10.129')
        cutover.freeze()
        with self.assertRaises(RuntimeError):
            cutover.legacy_assign('10.10.10.131')
        self.request(payload(), 403)
        with psycopg.connect() as db:
            db.execute("UPDATE ipam_demo.legacy SET purpose='drift' WHERE ip='10.10.10.129'")
        with self.assertRaises(RuntimeError):
            cutover.activate()
        self.assertEqual(cutover.phase(), 'FROZEN')
        self.assertFalse(self.call('session')['write_enabled'])
        with psycopg.connect() as db:
            db.execute('UPDATE ipam_demo.legacy l SET purpose=b.purpose FROM ipam_demo.backup b WHERE b.ip=l.ip')
        self.assertEqual(cutover.activate(), 1)
        self.assertTrue(self.call('session')['write_enabled'])
        with self.assertRaises(RuntimeError):
            cutover.legacy_assign('10.10.10.131')
        self.request(payload(144), 404)
        self.request({**payload(), 'vrf': 'core'}, 404)
        self.request({**payload(), 'action': 'RESERVE', 'valid_to': '2099-01-01T00:00:00Z'}, 403)
        self.call('access', role='access', status=403, body={})
        import workflow

        pending = self.request(payload(134), 202)
        first = self.approve(self.request(payload(), 202), 200)
        second = self.request(payload(132), 202)
        writing, release = Event(), Event()
        apply = workflow.apply

        def hold(*args):
            result = apply(*args)
            writing.set()
            if not release.wait(6):
                raise RuntimeError('release timeout')
            return result

        with patch.object(workflow, 'apply', hold), ThreadPoolExecutor(max_workers=2) as pool:
            approval = pool.submit(self.approve, second, 200)
            try:
                self.assertTrue(writing.wait(5))
                halt = pool.submit(cutover.stop)
                with psycopg.connect(autocommit=True) as monitor:
                    for _ in range(1000):
                        if monitor.execute("""SELECT 1 FROM pg_stat_activity
                             WHERE query LIKE 'SELECT revision FROM ipam.access_state FOR UPDATE%'
                               AND cardinality(pg_blocking_pids(pid))>0""").fetchone():
                            break
                    else:
                        self.fail('stop never waited for an admitted approval')
                self.assertFalse(halt.done())
            finally:
                release.set()
            receipts = [first, approval.result(timeout=5)]
            halt.result(timeout=5)
        self.assertEqual(cutover.phase(), 'STOPPED')
        self.assertFalse(self.call('session')['write_enabled'])
        self.request(payload(), 403)
        self.approve(pending, 403)
        with self.assertRaises(RuntimeError):
            cutover.activate()
        with self.assertRaisesRegex(RuntimeError, 'publication'):
            cutover.replay(receipts)
        self.assertEqual(cutover.phase(), 'STOPPED')
        with psycopg.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM ipam_demo.replayed').fetchone(), (0,))
            self.assertEqual(db.execute('UPDATE ipam.outbox SET published_at=clock_timestamp()').rowcount, 2)
        # An acknowledgement alone cannot stand in for a generation covering both approvals.
        with self.assertRaisesRegex(RuntimeError, 'publication'):
            cutover.replay(receipts)
        with psycopg.connect() as db:
            db.execute('UPDATE ipam.outbox SET published_at=NULL')
        tick()
        with self.assertRaises(RuntimeError):
            cutover.replay([first])
        with self.assertRaises(RuntimeError):
            cutover.replay([first, first])
        # A failure on the second receipt must not leave even the first write.
        with psycopg.connect() as db:
            db.execute("ALTER TABLE ipam_demo.replayed ADD CONSTRAINT injected CHECK (ip <> '10.10.10.132')")
        with self.assertRaises(psycopg.errors.CheckViolation):
            cutover.replay(receipts)
        self.assertEqual(cutover.phase(), 'STOPPED')
        with psycopg.connect() as db:
            self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam_demo.replayed').fetchone())
            self.assertEqual((0,), db.execute("SELECT version FROM ipam_demo.legacy WHERE ip='10.10.10.131'").fetchone())
            db.execute('ALTER TABLE ipam_demo.replayed DROP CONSTRAINT injected')
        self.assertEqual(cutover.replay(receipts), 2)
        self.assertEqual(cutover.replay(receipts), 0)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('UPDATE ipam.outbox SET published_at=NULL WHERE audit_id=%s',
                                        (first['audit_id'],)).rowcount, 1)
        with self.assertRaisesRegex(RuntimeError, 'publication'):
            cutover.replay(receipts)
        with self.assertRaisesRegex(RuntimeError, 'publication'):
            cutover.reopen(receipts)
        self.assertEqual(cutover.phase(), 'REPLAYED')
        self.assertFalse(self.call('session')['write_enabled'])
        with self.assertRaises(RuntimeError):
            cutover.legacy_assign('10.10.10.137')
        tick()
        with psycopg.connect() as db:
            db.execute("UPDATE ipam_demo.legacy SET purpose='drift' WHERE ip='10.10.10.132'")
        with self.assertRaises(RuntimeError):
            cutover.reopen(receipts)
        self.assertEqual(cutover.phase(), 'REPLAYED')
        with self.assertRaises(RuntimeError):
            cutover.legacy_assign('10.10.10.137')
        with psycopg.connect() as db:
            db.execute("UPDATE ipam_demo.legacy SET purpose='합성 시험' WHERE ip='10.10.10.132'")
            db.execute("""INSERT INTO ipam.allocation(address_id,state,valid_from)
                          SELECT id,'RESERVED',clock_timestamp()+interval '1 day'
                          FROM ipam.address WHERE vrf='lab' AND ip='10.10.10.134'""")
        with self.assertRaises(RuntimeError):
            cutover.reopen(receipts)
        self.assertEqual(cutover.phase(), 'REPLAYED')
        with psycopg.connect() as db:
            self.assertEqual(db.execute("""DELETE FROM ipam.allocation WHERE valid_from>clock_timestamp()
                             AND address_id=(SELECT id FROM ipam.address WHERE vrf='lab' AND ip='10.10.10.134')""").rowcount, 1)
        cutover.reopen(receipts)
        self.assertEqual(cutover.phase(), 'RETURNED')
        self.approve(pending, 403)
        self.assertEqual(cutover.legacy_assign('10.10.10.137'), 2)
        with self.assertRaises(RuntimeError):
            cutover.replay(receipts)
