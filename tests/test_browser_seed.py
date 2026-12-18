"""Verify real browser test provisioning after expiry in the discovery fixture."""
import os
import unittest
from unittest.mock import patch

from ops import local


class BrowserSeed(unittest.TestCase):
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
