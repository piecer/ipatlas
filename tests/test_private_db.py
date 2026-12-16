"""Local runner must not modify or connect to a caller-supplied database."""
import os
import sys
from pathlib import Path
import unittest


class PrivateCluster(unittest.TestCase):
    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_fresh_migrations(self):
        from ops.local import install, private_postgres, run
        import psycopg
        with private_postgres() as config:
            install(config)
            with psycopg.connect(host=config['PGHOST'], dbname=config['PGDATABASE'],
                                 user=config['PGUSER'], port=config['PGPORT']) as db:
                self.assertEqual((0,), db.execute("""SELECT count(*) FROM
                    ipam.inventory_at('core','10.10.10.0/24',now())""").fetchone())
                run(config, sys.executable, '-m', 'ops.seed')
                run(config, sys.executable, '-m', 'projections.worker')
                before = db.execute('SELECT max(end_at) FROM ipam.coverage_interval').fetchone()[0]
                run(config, sys.executable, '-m', 'ops.simulation')
                self.assertGreater(db.execute('SELECT max(end_at) FROM ipam.coverage_interval').fetchone()[0],
                                   before)
                self.assertEqual((2,), db.execute('SELECT generation FROM ipam.rollup_head').fetchone())
                self.assertEqual((8,), db.execute("""SELECT sum(count) FROM ipam.rollup
                    WHERE vrf='core' AND activity='UNKNOWN'""").fetchone())

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_private_socket_and_cleanup_on_failure(self):
        import psycopg
        from ops.local import private_postgres
        with self.assertRaisesRegex(RuntimeError, 'inside test'):
            with private_postgres() as config:
                socket = Path(config['PGHOST']) / '.s.PGSQL.5432'
                self.assertTrue(socket.is_socket())
                self.assertEqual(0, socket.parent.parent.stat().st_mode & 0o077)
                with psycopg.connect(host=config['PGHOST'], dbname=config['PGDATABASE'],
                                     user=config['PGUSER'], port=config['PGPORT']) as db:
                    self.assertEqual((None, 'ipatlas'), db.execute(
                        'SELECT inet_server_addr(), current_database()').fetchone())
                raise RuntimeError('inside test')
        self.assertFalse(socket.exists())
