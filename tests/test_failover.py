"""Offline evidence and safety checks. Never start Docker during discovery."""
import json
import os
import subprocess
import sys
import unittest
from importlib.util import find_spec
from unittest.mock import Mock, patch

from ops import failover


class Reconciliation(unittest.TestCase):
    def test_only_exact_rows_with_multiplicity_survive(self):
        source = {'change_request': ['request'], 'audit': ['approval'], 'outbox': ['unpublished']}
        self.assertEqual(0, failover._reconcile(source, source))
        for name, rows, error in [('audit', [], 'lost=1'), ('outbox', ['published'], 'lost=1'),
                                  ('change_request', ['request', 'request'], 'extra=1')]:
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, error):
                failover._reconcile(source, {**source, name: rows})


class Isolation(unittest.TestCase):
    def test_cleanup_requires_missing_exact_container(self):
        cid = 'a' * 64
        with patch('subprocess.run') as run:
            for status, message in [(0, ''), (1, 'daemon unavailable'),
                                    (1, 'Error: No such container: ' + 'b' * 64)]:
                run.return_value = subprocess.CompletedProcess([], status, '', message)
                with self.subTest(message=message), self.assertRaises(RuntimeError):
                    failover._verify_cleanup(cid)
            for kind in ('container', 'object'):
                run.return_value = subprocess.CompletedProcess([], 1, '', f'Error: No such {kind}: {cid}\n')
                failover._verify_cleanup(cid)
                self.assertEqual(cid, run.call_args.args[0][-1])

    def test_missing_image_never_starts_container(self):
        with patch('ops.local.private_postgres') as private, \
                patch('ops.recovery._docker', side_effect=RuntimeError('not cached')):
            with self.assertRaisesRegex(RuntimeError, 'not cached'):
                failover._drill()
            private.assert_not_called()

    def test_decline_foreign_container_before_bootstrap(self):
        with patch('ops.local.private_postgres') as private, patch('ops.local.install') as install, \
                patch('ops.recovery._docker') as docker:
            private.return_value.__enter__.return_value = {'PGHOST': 'remote'}
            with self.assertRaisesRegex(RuntimeError, 'disposable'):
                failover._drill()
            install.assert_not_called()
            self.assertFalse(any('exec' in c.args for c in docker.call_args_list))

    def test_marker_must_be_unique_true_and_bound_to_node(self):
        db = Mock()
        for result in ([], [(False,)], [(True,), (True,)]):
            db.execute.return_value.fetchall.return_value = result
            with self.subTest(rows=result), self.assertRaisesRegex(RuntimeError, 'synthetic'):
                failover._verify_node(db, '/var/lib/postgresql/data', False)
        sql = db.execute.call_args.args[0]
        for guard in ('v2_marker', 'server_version_num', 'inet_server_addr', 'listen_addresses',
                      'data_directory', 'pg_is_in_recovery'):
            self.assertIn(guard, sql)

    def test_refuse_promotion_when_stop_or_status_is_inconclusive(self):
        for codes in ([1], [0, 0], [0, 4], [0, 125], [0, 3, 0]):
            with self.subTest(codes=codes), patch('subprocess.run') as run:
                run.side_effect = [subprocess.CompletedProcess([], code, b'') for code in codes]
                if codes == [0, 3, 0]:
                    failover._promote('a' * 64, '/var/lib/postgresql/drill')
                else:
                    with self.assertRaises(RuntimeError):
                        failover._promote('a' * 64, '/var/lib/postgresql/drill')
                calls = [call.args[0] for call in run.call_args_list]
                self.assertEqual(len(codes), len(calls))
                for command, verb in zip(calls, ['stop', 'status', 'promote']):
                    self.assertIn(verb, command)
                    self.assertIn('postgres', command)
                    self.assertIn('a' * 64, command)
                    self.assertIn('/var/lib/postgresql/drill/' + (
                        'standby' if verb == 'promote' else 'primary'), command)

    def test_timeout_unless_streaming_and_replayed(self):
        db = Mock()
        for row in (None, ('catchup', '0/FF', True), ('streaming', '0/F', False),
                    ('streaming', None, None)):
            db.execute.return_value.fetchone.return_value = row
            with self.subTest(row=row), patch('ops.failover.monotonic', side_effect=[0, 1, 60]), \
                    patch('ops.failover.sleep'), self.assertRaisesRegex(RuntimeError, 'replay'):
                failover._wait_for_replay(db, '0/FF')
        db.execute.return_value.fetchone.return_value = ('streaming', '0/FF', True)
        self.assertEqual('0/FF', failover._wait_for_replay(db, '0/FF'))


@unittest.skipUnless(os.getenv('IPATLAS_FAILOVER_TEST') == 'yes' and find_spec('psycopg'),
                     'opt in to a new isolated PostgreSQL failover drill with psycopg')
class LiveFailover(unittest.TestCase):
    def test_standalone_module(self):
        result = subprocess.run([sys.executable, '-B', '-m', 'ops.failover'], text=True,
                                stdout=subprocess.PIPE, env={**os.environ, 'PGHOSTADDR': 'invalid',
                                                             'PGSERVICE': 'invalid'},
                                check=True, timeout=240)
        report = json.loads(result.stdout)
        print(result.stdout.strip(), file=sys.stderr)
        self.assertIs(report['container_removed'], True)
        for key in ('verified', 'streaming', 'primary_stopped', 'promoted', 'writable', 'idempotent'):
            self.assertIs(report[key], True)
        self.assertEqual(0, report['lost_rows'])
        self.assertEqual(1, report['recovered_approvals'])
        self.assertEqual(2, report['pending_outbox'])
        self.assertEqual(2, report['linked_audits'])
        self.assertGreaterEqual(report['rpo_ms'], 0)
        self.assertGreater(report['rto_ms'], 0)
        self.assertGreater(report['elapsed_ms'], report['rto_ms'])
