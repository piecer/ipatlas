"""Exercise the public rehearsal command, including rollback and cleanup."""
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch


class DrillCLI(unittest.TestCase):
    def test_no_external_parameters_or_optimized_assertions(self):
        for args in (['--database', 'external'], ['--vrf', 'core'], ['--enable-writes'], ['--b'], []):
            result = subprocess.run([sys.executable, '-B', '-m', 'ops.s5', *args], capture_output=True,
                                    env={**os.environ, 'PYTHONOPTIMIZE': '1'} if not args else None,
                                    timeout=10, check=False)
            self.assertEqual(2, result.returncode, args)
            self.assertEqual(b'', result.stdout)

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires disposable Docker')
    def test_drill_has_no_authority_over_external_database(self):
        from ops import s5

        with patch.dict(os.environ, PGHOST='/unusable', PGDATABASE='forbidden', IPAM_DISPOSABLE='no'):
            report = s5.drill(browser=False)
            self.assertEqual('forbidden', os.environ['PGDATABASE'])
        self.assertTrue(report['verified'])
        self.assertFalse(report['production_ready'])
        self.assertEqual('lab', report['vrf'])
        self.assertEqual('10.10.10.128/28', report['cidr'])
        self.assertEqual(16, report['addresses'])
        self.assertEqual(1, report['forwarded'])
        self.assertEqual(2, report['approved'])
        self.assertEqual(2, report['replayed'])
        self.assertEqual(1, report['pending_excluded'])
        for stage in ('before', 'activated', 'before_reopen'):
            self.assertEqual(16, sum(report['departments'][stage].values()))
        self.assertEqual(report['departments']['before'].get('DEV', 0) + 3,
                         report['departments']['before_reopen']['DEV'])
        self.assertEqual(0, report['lost'])
        self.assertEqual(0, report['duplicate_replays'])
        self.assertEqual(['LEGACY', 'FROZEN', 'ATLAS', 'STOPPED', 'REPLAYED', 'RETURNED'], report['phases'])
        self.assertTrue(report['legacy_writable'] and report['container_removed'])
        self.assertNotIn('PGHOST', json.dumps(report))
