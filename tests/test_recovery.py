"""The restore drill must fail closed without touching a caller's Docker resources."""
import json
import os
import stat
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ops import local

TABLES = (
    'vrf', 'department', 'prefix', 'address', 'allocation', 'last_observation', 'audit', 'outbox',
    'command_receipt', 'address_lifecycle', 'department_history', 'policy_history', 'import_quarantine',
    'observation_scope', 'observation_event', 'observation_quarantine', 'observation_legacy',
    'coverage_interval', 'feed_checkpoint', 'rollup_head', 'rollup', 'change_request',
    'access_state', 'access_user', 'access_group', 'access_member', 'access_grant', 'access_audit',
    'release_hold', 'release_blocker', 'export_job', 'export_audit', 'rollup_region', 'pool', 'pool_leaf',
)
CID = 'a' * 64
HOST = '/private/ipa-example/pg'
CONFIG = {'PGHOST': HOST, 'PGPORT': '5432', 'PGUSER': 'postgres', 'PGDATABASE': 'ipatlas',
          'IPAM_DISPOSABLE': 'yes', 'IPATLAS_PRIVATE_CID': CID}
MOUNT = {'Type': 'bind', 'Source': HOST, 'Destination': '/var/run/postgresql', 'RW': True}


class Recovery(unittest.TestCase):
    def setUp(self):
        from ops import recovery
        self.verify = recovery.verify_restore
        self.docker_run = self.enterContext(patch.object(subprocess, 'run'))
        self.metadata = [CID, local.IMAGE, 'none', True, [MOUNT]]

        def stat_path(path, **kwargs):
            mode = stat.S_IFSOCK if path.name == '.s.PGSQL.5432' else stat.S_IFDIR | 0o700
            return SimpleNamespace(st_uid=os.getuid(), st_mode=mode)

        self.enterContext(patch.object(Path, 'stat', stat_path))

    def test_invalid_config_does_not_reach_docker(self):
        for key, value in [('IPATLAS_PRIVATE_CID', bad) for bad in ('', None, CID[:12], CID + '0',
                                                                   'z' * 64, CID + '\n')] + [
                ('PGDATABASE', 'legacy'), ('PGHOST', 'localhost'), ('PGHOST', '/var/run/postgresql'),
                ('PGUSER', 'other'), ('PGPORT', '5555'), ('IPAM_DISPOSABLE', 'no')]:
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                self.verify({**CONFIG, key: value})
        self.docker_run.assert_not_called()

    def test_mismatched_container_never_executes(self):
        for index, value in [(0, 'b' * 64), (1, 'postgres:17'), (2, 'bridge'), (3, False),
                             (4, []), (4, [{**MOUNT, 'Source': HOST + 'x'}]),
                             (4, [{**MOUNT, 'Destination': '/other'}]),
                             (4, [{**MOUNT, 'Type': 'volume'}]), (4, [MOUNT, MOUNT])]:
            with self.subTest(index=index, value=value):
                metadata = self.metadata.copy()
                metadata[index] = value
                self.docker_run.reset_mock()
                self.docker_run.return_value = subprocess.CompletedProcess([], 0, json.dumps(metadata).encode())
                with self.assertRaises(RuntimeError):
                    self.verify(CONFIG)
                self.docker_run.assert_called_once()
                argv = self.docker_run.call_args.args[0]
                self.assertIn('inspect', argv)
                self.assertEqual(CID, argv[-1])

    def drill(self, *, marker=b't\n', bad_table=None, linked=1, collision=False, imports=0, counted=None):
        archive = b'PGDMP\x00unit-test-only'
        self.calls = []

        def command(argv, **kwargs):
            self.assertEqual(['docker', '--host=unix:///var/run/docker.sock'], argv[:2])
            self.assertTrue(kwargs['check'])
            self.assertGreater(kwargs['timeout'], 0)
            if argv[2] == 'inspect':
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.metadata).encode())
            self.assertEqual('exec', argv[2])
            self.assertIn(CID, argv)
            self.assertNotIn(HOST, argv)
            self.assertIn('/var/run/postgresql', argv)
            self.assertNotIn('--clean', argv)
            tool, = [x for x in argv if x in ('psql', 'pg_dump', 'createdb', 'pg_restore')]
            self.calls.append(tool)
            output = b''
            if tool == 'createdb':
                self.target = argv[-1]
                self.assertRegex(self.target, r'^ipatlas_restore_[0-9a-f]{32}$')
                self.assertIn('--template=template0', argv)
                if collision:
                    raise subprocess.CalledProcessError(1, argv, stderr=b'private diagnostic')
            else:
                db = argv[argv.index('-d') + 1]
                restored = 'createdb' in self.calls
                self.assertEqual(self.target if restored else 'ipatlas', db)
                if tool == 'pg_dump':
                    self.assertIn('--format=custom', argv)
                    output = archive
                elif tool == 'pg_restore':
                    self.assertIn('-i', argv[:argv.index(CID)])
                    self.assertIn('--exit-on-error', argv)
                    self.assertIn('--single-transaction', argv)
                    self.assertEqual(archive, kwargs['input'])
                elif 'ipam_demo.v2_marker' in argv[-1]:
                    output = marker
                else:
                    sql = argv[-1]
                    self.assertIn('sha256', sql)
                    self.assertIn('ORDER BY', sql)
                    self.assertIn('trace_id', sql)
                    self.assertIn('event_id', sql)
                    tables = {name: [1, 'c' * 64] for name in TABLES}
                    for table in ('audit', 'outbox'):
                        tables[table] = [1 + imports, 'c' * 64]
                    for name in tables:
                        self.assertIn('ipam.' + name + ' ', sql)
                    if restored and bad_table:
                        tables[bad_table][1] = 'd' * 64
                    output = json.dumps({'linked': linked, 'imports': imports if counted is None else counted,
                                         'pending': 1, 'tables': tables}).encode()
            return subprocess.CompletedProcess(argv, 0, output)

        self.docker_run.side_effect = command
        return self.verify(CONFIG)

    def test_restore_to_new_database_only_and_compare(self):
        report = self.drill()
        self.assertEqual(['psql', 'psql', 'pg_dump', 'createdb', 'pg_restore', 'psql', 'psql'],
                         self.calls)
        self.assertEqual(1, report['counts']['audit'])
        self.assertEqual(1, report['counts']['outbox'])
        self.assertEqual(1, report['pending_outbox'])
        self.assertGreater(report['dump_bytes'], 0)
        self.assertGreaterEqual(report['elapsed_ms'], 0)
        self.assertNotIn(CID, json.dumps(report))
        first = self.target
        self.drill()
        self.assertNotEqual(first, self.target)

    def test_false_or_ambiguous_marker_stops_before_dump(self):
        for marker in (b'f\n', b'', b't\nt\n'):
            with self.subTest(marker=marker), self.assertRaises(RuntimeError):
                self.drill(marker=marker)
            self.assertEqual(['psql'], self.calls)

    def test_incomplete_audit_chain_stops_before_dump(self):
        with self.assertRaisesRegex(RuntimeError, 'audit'):
            self.drill(linked=0)
        self.assertNotIn('pg_dump', self.calls)

    def test_csv_receipts_are_separate_from_approvals_and_not_optional(self):
        report = self.drill(imports=8852)
        self.assertEqual((8852, 1), (report['import_audits'], report['linked_audits']))
        with self.assertRaisesRegex(RuntimeError, 'audit'):
            self.drill(imports=8852, counted=8851)
        with self.assertRaisesRegex(RuntimeError, 'audit'):
            self.drill(imports=8852, linked=0, counted=8853)

    def test_database_collision_does_not_attempt_restore(self):
        with self.assertRaises(RuntimeError) as error:
            self.drill(collision=True)
        self.assertNotIn('private diagnostic', str(error.exception))
        self.assertEqual('createdb', self.calls[-1])

    def test_equal_counts_cannot_hide_modified_rows(self):
        for name in TABLES:
            with self.subTest(table=name), self.assertRaisesRegex(RuntimeError, name):
                self.drill(bad_table=name)
