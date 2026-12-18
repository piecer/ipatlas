"""Verify live HTTP and browser provisioning after expiry in the discovery fixture."""
import os
import unittest
from unittest.mock import patch

from ops import local


class BrowserSeed(unittest.TestCase):
    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_discovery_http_seed_does_not_change_or_reuse_expired_evidence(self):
        import psycopg

        from tests.test_live_read import SeededHTTP
        from tests.test_pools import sandbox

        def status():
            with psycopg.connect() as db:
                return db.execute('''SELECT activity,coverage_reason FROM
                    ipam.inventory_at('core','10.10.10.14/32',now())''').fetchone()

        # Exercise unittest's real class setup and teardown without recursive discovery.
        class Probe(SeededHTTP):
            def runTest(self):
                self.assertEqual(os.environ['PGHOST'] == original['PGHOST'], docker == 'no')
                self.assertEqual(status(), ('QUIET', None) if docker == 'yes' else ('UNKNOWN', 'STALE'))

        with sandbox() as original:
            with psycopg.connect() as db:
                db.execute("""UPDATE ipam.coverage_interval SET end_at=now()-interval '301 seconds'
                    WHERE scope_id IN ('coreIPFIX','coreARP')""")
            self.assertEqual(status(), ('UNKNOWN', 'STALE'))
            for docker in ('no', 'yes'):
                with self.subTest(docker=docker), patch.dict(os.environ, IPATLAS_TEST_DOCKER=docker):
                    result = unittest.TestResult()
                    unittest.TestSuite([Probe()]).run(result)
                    self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
                    self.assertEqual((result.testsRun, result.skipped), (1, []))
                    self.assertEqual(os.environ['PGHOST'], original['PGHOST'])
                    self.assertEqual(status(), ('UNKNOWN', 'STALE'))

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_browser_checks_do_not_inherit_expired_discovery_evidence(self):
        import psycopg

        from tests.test_pools import sandbox

        def eligible(settings):
            with psycopg.connect(dbname=settings['PGDATABASE']) as db:
                return db.execute('''SELECT 1 FROM ipam.inventory_at('core','10.10.10.0/24',now())
                    WHERE history_complete AND allocation='FREE' AND activity='QUIET'
                    AND NOT future_reserved AND address_version=0 LIMIT 1''').fetchone()

        with sandbox() as config:
            self.assertIsNotNone(eligible(config))
            with psycopg.connect() as db:
                db.execute("""UPDATE ipam.coverage_interval SET end_at=now()-interval '301 seconds'
                    WHERE scope_id IN ('coreIPFIX','coreARP')""")
            self.assertIsNone(eligible(config))
            run = local.run
            browsers = []

            def probe(settings, *args):
                # Run real DB provisioning, but observe the browser launch points instead of recursing into discovery.
                if args[0] in ('createdb', 'psql') or args[-1] in ('ops.seed', 'projections.worker'):
                    run(settings, *args)
                elif args[-1] in ('ops.browser_test', 'tests.access_browser', 'tests.s3_browser'):
                    self.assertEqual(settings['PGHOST'], config['PGHOST'])
                    self.assertIsNotNone(eligible(settings), args[-1])
                    browsers.append((args[-1], settings['PGDATABASE']))

            with patch.object(local, 'run', probe):
                local.check(config, browser=True)
            self.assertEqual([name for name, _ in browsers], ['ops.browser_test', 'tests.access_browser', 'tests.s3_browser'])
            self.assertEqual(len({name for _, name in browsers}), 1)
            self.assertIsNone(eligible(config))
