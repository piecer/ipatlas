"""Upgrade an existing synthetic ledger without replacing grants or published evidence."""
import os
import unittest
from datetime import timedelta

from tests.test_live_read import CORE, Client


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class ReplayUpgrade(Client):
    def test_replacement_needs_managed_validator_and_accepts_new_network(self):
        import psycopg

        from ops import local
        from tests.test_observation_ops import (
            invoke,
            operator_env,
            registration,
            replacement_pair,
            replacement_signer,
        )

        db = replacement_pair(self)
        local.install(operator_env(), ('db/025_scope_replacement.sql',))
        old = ('--vrf', 'west-hq', '--old-scope', 'original', '--new-scope', 'successor')
        self.assertEqual(invoke('request-replacement', *old, '--ticket', 'OLD-1', status=1),
                         'REPLACEMENT_NOT_INSTALLED')
        self.assertEqual(db.execute('TABLE ipam.scope_replacement_request').fetchall(), [])
        oid, = db.execute("SELECT 'ipam.validate_replacement()'::regprocedure::oid").fetchone()
        local.install(operator_env(), ('db/027_replacement_network.sql',))
        self.assertEqual(db.execute("SELECT 'ipam.validate_managed_replacement()'::regprocedure::oid").fetchone(), (oid,))
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('east','172.20.0.0/16')")
        db.execute("INSERT INTO ipam.pool VALUES ('east','172.20.0.0/24','test')")
        db.execute("INSERT INTO ipam.pool_leaf VALUES ('east','172.20.0.0/24','172.20.0.0/24','DELEGATED','HQ-ENG')")
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('east','172.20.0.1')")
        for scope in ('east-old', 'east-new'):
            invoke(*registration(scope, vrf='east', cidr='172.20.0.0/24'))
        db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                      VALUES ('east-new',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        pair = ('--vrf', 'east', '--old-scope', 'east-old', '--new-scope', 'east-new')
        pending = invoke('request-replacement', *pair, '--ticket', 'EAST-1')
        replacement_signer(db)
        db.execute('GRANT INSERT ON ipam.scope_replacement TO signer')
        with psycopg.connect(user='signer') as signer:
            signer.execute('''INSERT INTO ipam.scope_replacement(request_id,vrf,old_scope,new_scope,ticket)
                              VALUES (%s,'east','east-old','east-new','EAST-2')''', (pending['request_id'],))
        self.assertEqual(db.execute('SELECT vrf,old_scope,new_scope,approver FROM ipam.scope_replacement').fetchall(),
                         [('east', 'east-old', 'east-new', 'signer')])

    def _covered_pair(self):
        from tests.test_observation_ops import replacement_pair

        db = replacement_pair(self)
        db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
            SELECT scope_id,now()-interval '31 days',now(),now(),'COMPLETE','OK' FROM ipam.observation_scope""")
        return db

    def test_replacement_opt_in_preserves_published_evidence(self):
        from ops import local
        from tests.test_observation_ops import invoke, operator_env

        db = self._covered_pair()
        self.assertEqual(db.execute("""SELECT to_regclass('ipam.scope_replacement_request'),
            to_regclass('ipam.scope_replacement')""").fetchone(), (None, None))
        db.execute("""INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
            SELECT id,'branch-flow','prior',now(),'original' FROM ipam.address""")
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.5')")
        at = invoke('publish', '--ticket', 'NOC-100', '--bulk')['as_of']

        def snapshot():
            points = db.execute('''SELECT e.* FROM ipam.address a CROSS JOIN LATERAL
                ipam.evidence_at(a.id,%s) e ORDER BY a.ip''', (at,)).fetchall()
            self.assertEqual([p[2:] for p in points], [(True, 'SEEN', None), (True, 'QUIET', None)])
            inventory = db.execute("SELECT * FROM ipam.inventory_at('west-hq','10.10.32.0/24',%s) ORDER BY ip",
                                   (at,)).fetchall()
            self.assertEqual(len(inventory), 2)
            report = invoke('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.5', '--gaps', '--as-of', at)
            return (points, inventory, report,
                    db.execute('SELECT * FROM ipam.observation_scope ORDER BY scope_id').fetchall(),
                    db.execute('TABLE ipam.observation_event').fetchall(),
                    db.execute('SELECT * FROM ipam.coverage_interval ORDER BY scope_id').fetchall(),
                    db.execute('SELECT * FROM ipam.observation_audit ORDER BY id').fetchall(),
                    db.execute('TABLE ipam.rollup_head').fetchall(),
                    db.execute('SELECT * FROM ipam.rollup ORDER BY activity').fetchall())

        before = snapshot()
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        self.assertEqual(db.execute('TABLE ipam.scope_replacement_request').fetchall(), [])
        self.assertEqual(db.execute('TABLE ipam.scope_replacement').fetchall(), [])
        self.assertEqual(snapshot(), before)

    def test_replacement_serializes_reverse_approval_registration_and_intake(self):
        import json
        from argparse import Namespace
        from concurrent.futures import ThreadPoolExecutor
        from time import monotonic, sleep

        import psycopg

        from connectors.ingest import ingest_batch
        from ops import local, observations
        from tests.test_observation_ops import (
            invoke,
            operator_env,
            registration,
            replacement_signer,
        )

        db = self._covered_pair()
        at, = db.execute('SELECT now()').fetchone()
        history = ('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.4', '--as-of', at.isoformat())
        before = invoke(*history)
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        replacement_signer(db)
        db.execute('GRANT INSERT ON ipam.scope_replacement TO signer')

        def request(old, new):
            pending = invoke('request-replacement', '--vrf', 'west-hq', '--old-scope', old, '--new-scope', new,
                             '--ticket', 'request-' + old)
            return Namespace(operation='approve-replacement', vrf='west-hq', old_scope=old, new_scope=new,
                             request_id=pending['request_id'], ticket='approve-' + old)

        # Opposite directions don't collide on either UNIQUE column. The second
        # approval must recheck the first decision after it acquires the lock.
        forward = request('original', 'successor')
        reverse = request('successor', 'original')

        def compete():
            with psycopg.connect(user='signer') as other:
                return observations._execute(other, reverse)

        db.execute("SET lock_timeout='5s'")
        with ThreadPoolExecutor(max_workers=3) as pool:
            with psycopg.connect(user='signer') as signer:
                applied = observations._execute(signer, forward)
                self.assertEqual(applied['status'], 'APPLIED')
                cut = applied['effective_at']
                fault = {'scope_id': 'successor', 'start_at': cut, 'end_at': cut, 'completed_at': cut,
                         'quality': 'OUTAGE', 'reason': 'LINK_DOWN'}
                competing = pool.submit(compete)
                registering = pool.submit(invoke, *registration('parallel', cidr='10.10.32.5/32'))
                importing = pool.submit(ingest_batch, db, json.dumps(fault).encode(), scope_id='successor',
                                        kind='coverage', bound_coverage=True)
                deadline = monotonic() + 4
                while signer.execute('''SELECT count(DISTINCT pid) FROM pg_locks WHERE NOT granted
                        AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone() != (3,):
                    self.assertLess(monotonic(), deadline, 'expected three writers blocked by approval')
                    sleep(.01)
            with self.assertRaisesRegex(observations.Refused, '^REPLACEMENT_CONFLICT$'):
                competing.result(timeout=6)
            receipt = registering.result(timeout=6)
            self.assertEqual(importing.result(timeout=6)['accepted'], 1)
        self.assertEqual(db.execute('''SELECT scope_id,mandatory FROM ipam.observation_scope
            JOIN ipam.observation_audit USING (scope_id) WHERE operation='register' AND id=%s''',
                                    (receipt['audit_id'],)).fetchall(), [('parallel', True)])
        self.assertEqual(db.execute('SELECT request_id::text,approver FROM ipam.scope_replacement').fetchall(),
                         [(forward.request_id, 'signer')])
        self.assertEqual(invoke(*history), before)
        self.assertEqual(invoke('scope-status', '--scope', 'successor', '--as-of', cut, status=2)['coverage_reason'],
                         'OUTAGE')

    def test_operator_preview_across_upgrade_with_different_row_factories(self):
        import psycopg
        from psycopg import sql
        from psycopg.rows import dict_row, tuple_row

        from ops import local, observations, recovery

        queries = []

        class Capture(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                result = super().execute(query, params, **kwargs)
                if self.description and {'scope_id', 'issue', 'completed_at'} <= {c.name for c in self.description}:
                    queries.append((query, params))
                return result

        def visits(node):
            rows = node['Actual Rows'] + node.get('Rows Removed by Filter', 0)
            return rows * node['Actual Loops'] + sum(visits(child) for child in node.get('Plans', []))

        def connect(factory):
            return psycopg.connect(row_factory=factory, cursor_factory=Capture)

        end = local.MIGRATIONS.index('db/020_mixed_replay.sql')
        with local.private_engine(), local.private_postgres() as config:
            recovery._private_container(config)
            os.environ.update(config)
            local.install(config, (*local.MIGRATIONS[:end], 'db/017_observation_audit.sql'))
            with psycopg.connect() as db:
                db.execute("INSERT INTO ipam.vrf VALUES ('old')")
                db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                    VALUES ('old','old','old','10.10.10.0/24')""")
                db.execute("INSERT INTO ipam.observation_audit(ticket,operation,scope_id) VALUES ('T','register','old')")
                (at,), = db.execute("SELECT transaction_timestamp() - interval '1 day'").fetchall()
            start, pivot = at - timedelta(hours=720), at - timedelta(hours=1)
            tick = timedelta(microseconds=1)
            # A full report repairs all the older faults. The one newer
            # fault has only been partially repaired, even on the legacy DB.
            n = 512
            facts = {(start, at, at + i * tick, 'OUTAGE') for i in range(n)}
            facts.update([(start, at, at + n * tick, 'COMPLETE'),
                          (start, at, at + (n + 1) * tick, 'INVALID'),
                          (start, pivot, at + (n + 2) * tick, 'COMPLETE')])
            recent = [at + (n + 3 + i) * tick for i in range(32)]
            overflow = facts | {(start, at, done, 'DELAYED') for done in recent}
            expected = None
            for upgraded in (False, True):
                if upgraded:
                    local.install(config, local.MIGRATIONS[end:])
                for factory in (tuple_row, dict_row):
                    with self.subTest(upgraded=upgraded, factory=factory.__name__), connect(factory) as db:
                        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                        db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                        db.execute('SET LOCAL jit=off')
                        queries.clear()
                        result = observations._coverage(db, ['old'], faults=True, gaps=True, as_of=at,
                                                        proposal=('old', facts))
                        summary, _ = result
                        self.assertFalse(summary['faults_more'])
                        self.assertEqual([f['quality'] for f in summary['faults']], ['INVALID'])
                        self.assertEqual(summary['faults'][0]['gaps'], [
                            {'start_at': pivot.isoformat(), 'end_at': at.isoformat(),
                             'start_inclusive': False, 'end_inclusive': True}])
                        (query, params), = queries
                        capped, _ = observations._coverage(db, ['old'], faults=True, gaps=True, as_of=at,
                                                           proposal=('old', overflow))
                        self.assertTrue(capped['faults_more'])
                        self.assertEqual([f['completed_at'] for f in capped['faults']],
                                         [done.isoformat() for done in reversed(recent)])
                        if expected is None:
                            expected = result, capped
                        self.assertEqual((result, capped), expected)
                        with db.cursor(row_factory=tuple_row) as cur:
                            explain = sql.SQL('EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) ') + query
                            (doc,), = cur.execute(explain, params, prepare=False).fetchall()
                        self.assertLess(visits(doc[0]['Plan']), 30 * len(facts))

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
                seed(db, legacy_schema=True)
                db.execute('CREATE ROLE evidence_reader')
                db.execute('REVOKE EXECUTE ON FUNCTION ipam.evidence_at(bigint,timestamptz) FROM PUBLIC')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.evidence_at(bigint,timestamptz) TO evidence_reader')
                db.execute('CREATE ROLE bulk_writer')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.refresh_rollup_bulk(timestamptz) TO bulk_writer')
                db.execute('CREATE ROLE map_reader')
                db.execute('GRANT USAGE ON SCHEMA ipam TO map_reader')
                db.execute('GRANT SELECT ON ALL TABLES IN SCHEMA ipam TO map_reader')
                db.execute('GRANT map_reader TO evidence_reader')
                db.execute('REVOKE EXECUTE ON FUNCTION ipam.inventory_at(text,cidr,timestamptz) FROM PUBLIC')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.inventory_at(text,cidr,timestamptz) TO map_reader')
                (now,), = db.execute('SELECT transaction_timestamp()').fetchall()
                at = now - timedelta(hours=1)
                generation = refresh(db, at, bulk=True)
                (pending,), = db.execute("""INSERT INTO ipam.audit(address_id,version,actor,reason,before_data,after_data)
                    SELECT min(id),1,'test','pending','{}','{}' FROM ipam.address RETURNING id""").fetchall()
                db.execute('INSERT INTO ipam.outbox(audit_id) VALUES (%s)', (pending,))

            def snapshot(db):
                functions = db.execute('''SELECT oid,proowner,proacl,prosecdef,provolatile,proconfig
                    FROM pg_proc WHERE oid IN ('ipam.evidence_at(bigint,timestamptz)'::regprocedure,
                                              'ipam.refresh_rollup_bulk(timestamptz)'::regprocedure,
                                              'ipam.inventory_at(text,cidr,timestamptz)'::regprocedure)
                    ORDER BY oid''').fetchall()
                self.assertEqual(len(functions), 3)
                self.assertEqual(db.execute('SELECT * FROM ipam.rollup_head').fetchall(), [(generation, at)])
                outbox = db.execute('SELECT * FROM ipam.outbox ORDER BY audit_id').fetchall()
                self.assertIn((pending, None, None), outbox)
                regions = db.execute('SELECT * FROM ipam.rollup_region ORDER BY 1,2,3,4,5,6,7,8').fetchall()
                self.assertTrue(regions)
                return functions, outbox, regions, db.execute('SELECT * FROM ipam.rollup ORDER BY 1,2,3,4,5,6,7,8').fetchall()

            params = {**CORE, 'as_of': at.isoformat()}
            with psycopg.connect(autocommit=True) as db, serve() as self.url:
                original = snapshot(db)
                expected = self.call('addresses', params)
                self.assertEqual(len(expected['items']), 256)

                def check_access():
                    query = "SELECT ip,activity FROM ipam.inventory_at('core','10.10.10.0/24',%s) ORDER BY ip"
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                        db.execute('SET LOCAL ROLE map_reader')
                        db.execute(query, (at,))
                    with db.transaction():
                        db.execute('SET LOCAL ROLE evidence_reader')
                        rows = db.execute(query, (at,)).fetchall()
                        self.assertEqual([(str(ip), state) for ip, state in rows],
                                         [(r['ip'], r['activity']) for r in expected['items']])

                check_access()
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

                # Mixed cutoffs: an old COMPLETE and many faults followed by
                # two partial replays. Use the real map's DB deadline, not a
                # larger test-only timeout for 256 successive point checks.
                mixed = ('db/020_mixed_replay.sql', 'db/021_bulk_mixed_replay.sql', 'db/022_inventory_replay.sql')
                self.assertEqual(local.MIGRATIONS[end + len(upgrade):end + len(upgrade) + len(mixed)], mixed)
                local.install(config, mixed)
                self.assertEqual(snapshot(db), original)
                pivot = at - timedelta(hours=1)
                start = at - timedelta(hours=720)
                with db.transaction():
                    db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        VALUES ('partial','partial','core','10.10.10.0/24')""")
                    db.execute("""INSERT INTO ipam.coverage_interval
                            (scope_id,start_at,end_at,completed_at,quality,reason)
                        SELECT 'partial', %s::timestamptz - i * interval '1 microsecond',
                               CASE WHEN i >= 5000 THEN %s ELSE %s END,
                               %s::timestamptz + i * interval '1 microsecond',
                               CASE WHEN i BETWEEN 1 AND 4999 THEN 'OUTAGE' ELSE 'COMPLETE' END,
                               CASE WHEN i BETWEEN 1 AND 4999 THEN 'FAULT' ELSE 'OK' END
                        FROM generate_series(0,9998) i""", (start, pivot, at, at))
                affected = next(r['ip'] for r in expected['items'] if r['activity'] == 'QUIET')
                single = {**params, 'cidr': affected + '/32'}
                (blocked,) = self.call('addresses', single)['items']
                self.assertEqual((blocked['activity'], blocked['coverage_reason']), ('UNKNOWN', 'OUTAGE'))
                db.execute("""INSERT INTO ipam.coverage_interval
                        (scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES ('partial',%s,%s,%s,'COMPLETE','OK')""", (pivot, at, at + timedelta(seconds=1)))
                self.assertEqual(self.call('addresses', params), expected)
                check_access()
                self.assertEqual(snapshot(db), original)
