"""Upgrade an existing synthetic ledger without replacing grants or published evidence."""
import os
import unittest
from datetime import timedelta

from tests.test_live_read import CORE, Client


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class ReplayUpgrade(Client):
    def test_upgrade_preserves_acl_and_map_across_dense_recovery(self):
        import psycopg

        from ops import local, recovery
        from ops.http_test import serve
        from ops.seed import seed
        from projections.worker import refresh

        end = local.MIGRATIONS.index('db/015_pools.sql') + 1
        upgrade = ('db/018_evidence_replay.sql', 'db/019_bulk_replay.sql')
        self.assertEqual(local.MIGRATIONS[end:end + len(upgrade)], upgrade)
        with local.private_engine(), local.private_postgres() as config:
            recovery._private_container(config)
            os.environ.update(config)
            local.install(config, local.MIGRATIONS[:end])
            with psycopg.connect() as db:
                seed(db)
                db.execute('CREATE ROLE evidence_reader')
                db.execute('REVOKE EXECUTE ON FUNCTION ipam.evidence_at(bigint,timestamptz) FROM PUBLIC')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.evidence_at(bigint,timestamptz) TO evidence_reader')
                db.execute('CREATE ROLE bulk_writer')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.refresh_rollup_bulk(timestamptz) TO bulk_writer')
                (now,), = db.execute('SELECT transaction_timestamp()').fetchall()
                at = now - timedelta(hours=1)
                generation = refresh(db, at, bulk=True)

            def snapshot(db):
                functions = db.execute('''SELECT oid,proowner,proacl,prosecdef,provolatile,proconfig
                    FROM pg_proc WHERE oid IN ('ipam.evidence_at(bigint,timestamptz)'::regprocedure,
                                              'ipam.refresh_rollup_bulk(timestamptz)'::regprocedure)
                    ORDER BY oid''').fetchall()
                self.assertEqual(len(functions), 2)
                self.assertEqual(db.execute('SELECT * FROM ipam.rollup_head').fetchall(), [(generation, at)])
                return functions, db.execute('SELECT * FROM ipam.rollup ORDER BY 1,2,3,4,5,6,7,8').fetchall()

            params = {**CORE, 'as_of': at.isoformat()}
            with psycopg.connect(autocommit=True) as db, serve() as self.url:
                original = snapshot(db)
                expected = self.call('addresses', params)
                self.assertEqual(len(expected['items']), 256)
                local.install(config, upgrade)
                self.assertEqual(snapshot(db), original)
                self.assertEqual(self.call('addresses', params), expected)
                # A newly added, fully recovered scope must leave every map row unchanged.
                with db.transaction():
                    db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        VALUES ('dense','dense','core','10.10.10.0/24')""")
                    db.execute("""INSERT INTO ipam.coverage_interval
                            (scope_id,start_at,end_at,completed_at,quality,reason)
                        SELECT 'dense', %s::timestamptz - interval '720 hours' - i * interval '1 microsecond',
                               %s, %s::timestamptz + i * interval '1 microsecond',
                               CASE WHEN i < 5000 THEN 'OUTAGE' ELSE 'COMPLETE' END,
                               CASE WHEN i < 5000 THEN 'FAULT' ELSE 'OK' END
                        FROM generate_series(0,9999) i""", (at, at, at))
                self.assertEqual(self.call('addresses', params), expected)
                self.assertEqual(snapshot(db), original)
