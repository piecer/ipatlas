"""Offline controls for the private physical recovery drill."""
import json
import os
import subprocess
import sys
import unittest
from contextlib import nullcontext
from unittest.mock import patch

from ops import local, recovery


class TargetTests(unittest.TestCase):
    def test_exact_named_stop_between_backup_and_later_commit(self):
        from ops import pitr

        point = {'backup_lsn': '0/FF', 'target_lsn': '0/100', 'later_lsn': '0/200',
                 'replay_lsn': '0/100', 'recovery_target_name': 'ipatlas_after_assignment',
                 'promoted': True}
        pitr._verify_target(point)
        for field, bad in [('backup_lsn', '0/100'), ('later_lsn', '0/100'),
                           ('replay_lsn', '0/FF'), ('replay_lsn', '0/101'),
                           ('replay_lsn', None), ('recovery_target_name', 'other'),
                           ('promoted', False)]:
            with self.subTest(field=field, bad=bad), self.assertRaises(RuntimeError):
                pitr._verify_target({**point, field: bad})


class ReceiptTests(unittest.TestCase):
    def test_target_requires_only_the_assignment_and_its_linked_receipt(self):
        from ops import pitr

        first = {'change_id': 'a', 'request_key': 'first', 'action': 'ASSIGN',
                 'diff_hash': '1' * 64, 'audit_id': 1}
        later = dict(first, change_id='b', request_key='later', action='RELEASE', audit_id=2)
        target = {'ip': '10.10.10.8', 'version': 1, 'allocation': 'ASSIGNED', 'department': 'DEV',
                  'audit': 1, 'outbox': 1, 'receipts': 1, 'holds': 0, 'chain': [first]}
        released = dict(target, version=2, allocation='BLOCKED', audit=2, outbox=2,
                        receipts=2, holds=1, chain=[first, later])
        pitr._verify_state(target, [first])
        pitr._verify_state(released, [first, later])
        for bad in [released, {'ip': '10.10.10.9'}, {'version': 0}, {'allocation': 'FREE'},
                    {'department': 'NET'}, {'audit': 0}, {'outbox': 2}, {'receipts': 2},
                    {'holds': 1}, {'chain': [later]}, {'chain': [first, later]},
                    {'chain': [dict(first, request_key='wrong')]}, {'chain': []}]:
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                pitr._verify_state({**target, **bad}, [first])
        with self.assertRaises(RuntimeError):
            pitr._verify_state(target, [first, later])


class OwnershipTests(unittest.TestCase):
    def test_started_copy_is_stopped_if_not_ready_after_pg_ctl_returns(self):
        from ops import pitr

        def command(cid, *args, **kwargs):
            if 'pg_isready' in ' '.join(args):
                raise RuntimeError('not ready')

        with patch.object(pitr, '_exec', side_effect=command) as execute:
            with self.assertRaisesRegex(RuntimeError, 'not ready'):
                with pitr._restore('a' * 64):
                    self.fail('Do not read before promotion')
            self.assertEqual('stop', execute.call_args.args[-1])
            self.assertIn(pitr.COPY, execute.call_args.args)

    def test_refuse_wrong_container_or_non_synthetic_primary_before_backup(self):
        from ops import pitr

        owned = {'IPATLAS_PRIVATE_CID': 'a' * 64}
        with (patch.object(local, 'private_postgres', return_value=nullcontext(owned)),
              patch.object(local, 'install') as install, patch.object(subprocess, 'run'),
              patch.object(recovery, '_private_container') as private,
              patch.object(recovery, '_docker') as docker):
            private.side_effect = RuntimeError('mismatch')
            with self.assertRaisesRegex(RuntimeError, 'mismatch'):
                pitr.drill()
            install.assert_not_called()
            private.assert_called_once_with(owned)
            private.side_effect = None
            private.return_value = owned['IPATLAS_PRIVATE_CID']
            for marker in (b'f\n', b'', b't\nt\n'):
                docker.return_value = marker
                with self.subTest(marker=marker), self.assertRaisesRegex(RuntimeError, 'synthetic'):
                    pitr.drill()
            for call in docker.call_args_list:
                if call.args[0] == 'exec':
                    self.assertIn('psql', call.args)
                    self.assertIn('ipam_demo.v2_marker', call.args[-1])


@unittest.skipUnless(os.getenv('IPATLAS_PITR_TEST') == 'yes', 'opt in to a new private PostgreSQL')
class PhysicalRecoveryTests(unittest.TestCase):
    def test_physical_replay_cli(self):
        result = subprocess.check_output([sys.executable, '-B', '-m', 'ops.pitr'],
                                         cwd=local.ROOT, timeout=180)
        report = json.loads(result)
        self.assertIs(report['verified'], True)
        self.assertEqual(report['target_lsn'], report['replay_lsn'])
        self.assertEqual('ipatlas_after_assignment', report['recovery_target_name'])
        self.assertEqual('ASSIGNED', report['restored']['allocation'])
        self.assertEqual('BLOCKED', report['primary']['allocation'])
        self.assertEqual(report['primary']['chain'][:1], report['restored']['chain'])
        self.assertEqual(['ASSIGN', 'RELEASE'], [r['action'] for r in report['primary']['chain']])
        self.assertGreater(report['backup_ms'], 0)
        self.assertGreater(report['restore_ms'], 0)
        self.assertTrue(report['wal_segments'])
