"""Run the publisher contract and differential fixtures on disposable PostgreSQL."""
import unittest
from datetime import timedelta

from tests import test_projections
from tests.test_accounts import DOCKER


def bulk(db, at):
    from projections.worker import refresh
    return refresh(db, at, bulk=True)


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class ReplacementProjectionTest(unittest.TestCase):
    def test_replacement_point_map_and_both_publishers_at_cut_and_expiry(self):
        from projections.worker import refresh
        from tests.test_observation_ops import historical_pair

        db, cut = historical_pair(self)
        tick = timedelta(microseconds=1)
        expiry = cut + timedelta(hours=720)
        # The old event is still evidence even while coverage is withheld.
        db.execute('''INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
            SELECT a.id,s.source,'last-old',%s,s.scope_id FROM ipam.address a JOIN ipam.observation_scope s USING(vrf)
            WHERE a.ip='10.10.32.4' AND s.scope_id='original' ''', (cut - tick,))
        for at in (cut - tick, cut, cut + tick, expiry - tick, expiry, expiry + tick):
            with self.subTest(at=at):
                covered = not (cut <= at < expiry)
                issue = None if covered else 'COVERAGE_GAP'
                quiet = 'QUIET' if covered else 'UNKNOWN'
                expected = [('10.10.32.4', covered, 'SEEN' if at < expiry else 'QUIET', issue),
                            ('10.10.32.5', covered, quiet, issue)]
                self.assertEqual(db.execute('''SELECT host(ip),covered,activity,coverage_reason FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) ORDER BY ip''', (at,)).fetchall(), expected)
                self.assertEqual(db.execute('''SELECT host(ip),covered,activity,coverage_reason
                    FROM ipam.inventory_at('west-hq','10.10.32.0/24',%s) ORDER BY ip''', (at,)).fetchall(), expected)
                masks = [('SEEN', 1, 1, 0), (quiet, 1, 0, 1)] if at < expiry else [('QUIET', 2, 1, 1)]
                for use_bulk in (False, True):
                    generation = refresh(db, at, bulk=use_bulk)
                    self.assertCountEqual(db.execute('''SELECT activity,count,get_bit(members,4),get_bit(members,5)
                        FROM ipam.rollup WHERE generation=%s AND vrf='west-hq' AND block='10.10.32.0/24' ''',
                                                     (generation,)).fetchall(), masks, f'bulk={use_bulk}')


class BulkProjectionTest(test_projections.ProjectionTest):
    # Reuse the disposable-DB gate, caller-owned transaction, fixtures and
    # publication tests (including write suppression and outbox overflow).
    def setUp(self):
        super().setUp()
        self.refresh = bulk

    def test_invalid_sql_time(self):
        # Naive datetime validation belongs to the Python worker. At the SQL
        # boundary the invalid instants are NULL and PostgreSQL infinities.
        import psycopg

        for invalid in (None, 'infinity', '-infinity'):
            with self.subTest(invalid=invalid), self.assertRaises(psycopg.errors.InvalidParameterValue), \
                    self.db.transaction():
                self.db.execute('SELECT ipam.refresh_rollup_bulk(%s)', (invalid,))

    def compare(self, at):
        # Compare the entire generation, not just the counts in our own VRF.
        query = """SELECT vrf,block::text,managing_department_code,using_department_code,
                          department_code,allocation,activity,count,members::text
                   FROM ipam.rollup ORDER BY 1,2,3,4,5,6,7"""
        previous = self.db.execute("SELECT ipam.refresh_rollup(%s)", (at,)).fetchone()[0]
        expected = self.db.execute(query).fetchall()
        self.assertEqual(bulk(self.db, at), previous + 1)
        self.assertEqual(self.db.execute(query).fetchall(), expected)
        self.assertEqual(self.db.execute('''
            WITH expected AS (
                SELECT generation,vrf,network(set_masklen(block::inet,16)),managing_department_code,
                       using_department_code,department_code,allocation,activity,sum(count)::bigint
                FROM ipam.rollup GROUP BY 1,2,3,4,5,6,7,8
            ) (TABLE expected EXCEPT ALL TABLE ipam.rollup_region)
            UNION ALL (TABLE ipam.rollup_region EXCEPT ALL TABLE expected)''').fetchall(), [])

    def test_region_suppression_cannot_publish_or_ack(self):
        import psycopg

        self.address('10.1.1.1')
        previous = bulk(self.db, self.at)
        self.db.execute('''CREATE FUNCTION pg_temp.drop_region() RETURNS trigger LANGUAGE plpgsql AS
                              $$ BEGIN RETURN NULL; END $$;
                           CREATE TRIGGER suppress BEFORE INSERT ON ipam.rollup_region
                           FOR EACH ROW EXECUTE FUNCTION pg_temp.drop_region()''')
        with self.assertRaises(psycopg.errors.CheckViolation), self.db.transaction():
            bulk(self.db, self.at)
        self.assertEqual(self.db.execute('SELECT generation FROM ipam.rollup_head').fetchall(), [(previous,)])

    def scope(self, suffix, net, *, mandatory=True, fresh=0):
        key = self.vrf + suffix
        self.db.execute("""INSERT INTO ipam.observation_scope
                (scope_id,source,vrf,network,mandatory,freshness_seconds)
            VALUES (%s,%s,%s,%s,%s,%s)""", (key, key, self.vrf, net, mandatory, fresh))
        return key

    def coverage(self, key, start, end, done, quality='COMPLETE'):
        self.db.execute("""INSERT INTO ipam.coverage_interval
                (scope_id,start_at,end_at,completed_at,quality,reason)
            VALUES (%s,%s,%s,%s,%s,%s)""",
                        (key, start, end, done, quality, 'OK' if quality == 'COMPLETE' else 'FAULT'))

    def test_empty_bootstrap_excludes_default_publisher(self):
        import psycopg

        self.db.execute('DELETE FROM ipam.rollup_head')
        at = self.db.execute("""SELECT min(valid_from) - interval '1 microsecond'
            FROM ipam.policy_history""").fetchone()[0]
        self.assertEqual(bulk(self.db, at), 1)
        self.assertEqual(self.db.execute('SELECT * FROM ipam.rollup_head').fetchall(), [(1, at)])
        self.assertIsNone(self.db.execute('SELECT FROM ipam.rollup LIMIT 1').fetchone())
        with psycopg.connect() as peer:
            peer.execute("SET statement_timeout = '3s'")
            with self.assertRaises(psycopg.errors.LockNotAvailable), peer.transaction():
                peer.execute('SELECT ipam.refresh_rollup(%s)', (self.at,))

    def test_mixed_prefixes_scopes_history_and_member_masks(self):
        # Keep all three instants in the past: the two SQL statements must
        # agree on whether trailing coverage is allowed, even for the +1s probe.
        self.db.execute('DELETE FROM ipam.rollup_head')  # Rolled back with this fixture.
        at = self.at - timedelta(days=1)
        self.db.execute("""WITH hosts AS (
                INSERT INTO ipam.address(vrf,ip)
                SELECT %s,inet '10.1.255.0' + n FROM generate_series(0,520) n RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,%s FROM hosts""",
                        (self.vrf, self.start))
        self.address('10.1.255.255', vrf=self.other)
        self.address('10.2.1.255', complete=False)
        self.address('255.255.255.255')
        for network, code in [('10.0.0.0/8', self.owner), ('10.2.0.0/16', self.user),
                              ('10.2.0.128/25', self.delegate), ('10.2.0.192/26', self.owner),
                              ('10.2.0.255/32', self.user), ('255.255.255.254/31', self.owner)]:
            self.db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                VALUES (%s,%s,%s,%s)""", (self.vrf, network, code, self.start))
        self.db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
            SELECT id,CASE WHEN n%%3=0 THEN 'RESERVED' ELSE 'ASSIGNED' END,
                   CASE n%%4 WHEN 1 THEN %s WHEN 2 THEN %s WHEN 3 THEN %s END,%s
            FROM ipam.address CROSS JOIN LATERAL (SELECT ip - inet '10.1.255.0' AS n) offsets
            WHERE vrf=%s AND n BETWEEN 0 AND 520 AND n%%5<>0""",
                        (self.owner, self.delegate, self.user, self.start, self.vrf))
        broad = self.scope('broad', '10.0.0.0/8', fresh=20)
        self.coverage(broad, self.start, at - timedelta(seconds=20), at)
        self.scope('optional', '10.0.0.0/8', mandatory=False)
        self.scope('gap', '10.2.0.96/27')
        self.scope('single', '10.2.0.255/32')
        branch = self.scope('branch', '10.2.0.0/16')
        self.coverage(branch, self.start, at, at)
        self.compare(at)
        self.compare(at + timedelta(microseconds=1))
        # Missing history on the most specific prefix must not fall through to
        # the parent, even on an assignment with its own valid override.
        self.db.execute("UPDATE ipam.department_history SET valid_to=%s WHERE code=%s",
                        (at, self.delegate))
        self.db.execute("UPDATE ipam.policy_history SET valid_to=%s WHERE vrf=%s", (at, self.other))
        self.compare(at + timedelta(seconds=1))

    def test_sub_block_only_coverage_and_interior_hole(self):
        for octet in (0, 1, 127, 128, 129, 130, 255):
            self.address(f'0.0.0.{octet}')
        self.db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
            VALUES (%s,'0.0.0.128/31',%s,%s)""", (self.vrf, self.owner, self.start))
        half = self.scope('half', '0.0.0.128/25', fresh=300)
        self.coverage(half, self.start, self.at, self.at)
        hole = self.scope('hole', '0.0.0.129/32', fresh=300)
        pivot = self.at - timedelta(days=1)
        self.coverage(hole, self.start, pivot, self.at)
        self.coverage(hole, pivot + timedelta(microseconds=1), self.at, self.at)
        self.compare(self.at)
        self.compare(self.at + timedelta(minutes=2))  # Future queries cannot use trailing tolerance.

    def test_dense_fault_replay_reads_the_scope_not_the_cross_product(self):
        self.db.execute("SET LOCAL statement_timeout = '30s'")
        self.db.execute("SET LOCAL jit = off")
        self.db.execute('DELETE FROM ipam.rollup_head')
        at = self.at - timedelta(days=1)
        self.address('10.1.2.3')
        scope = self.scope('dense', '10.1.2.0/24')
        # All completions are later, but no single one covers the window.
        pivot = at - timedelta(days=2)
        self.db.execute("""INSERT INTO ipam.coverage_interval
                (scope_id,start_at,end_at,completed_at,quality,reason)
            SELECT %s, CASE WHEN i = 9999 THEN %s ELSE %s::timestamptz - i * interval '1 microsecond' END,
                   CASE WHEN i BETWEEN 5000 AND 9998 THEN %s ELSE %s END,
                   %s::timestamptz + i * interval '1 microsecond',
                   CASE WHEN i < 5000 THEN 'OUTAGE' ELSE 'COMPLETE' END,
                   CASE WHEN i < 5000 THEN 'FAULT' ELSE 'OK' END
            FROM generate_series(0,9999) i""", (scope, pivot, self.start, pivot, at, at))

        def reads():
            # Fresh uncommitted rows require heap visibility checks. Measure the actual
            # publisher's nested query without counting reads by concurrent sessions.
            (count,), = self.db.execute("""SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables
                WHERE relid = 'ipam.coverage_interval'::regclass""").fetchall()
            return count

        before = reads()
        bulk(self.db, at)
        visits = reads() - before
        self.assertGreaterEqual(visits, 10000)
        self.assertLess(visits, 100000)
        self.assertEqual(self.groups(self.vrf), [('10.1.2.0/24', None, None, None, 'FREE', 'QUIET', 1)])
        self.compare(at)

    def test_interleaved_fragment_replay_bounds_point_and_publisher_reads(self):
        self.db.execute("SET LOCAL statement_timeout = '30s'")
        self.db.execute('SET LOCAL jit = off')
        self.db.execute('DELETE FROM ipam.rollup_head')
        at = self.at - timedelta(days=1)
        start = at - timedelta(hours=720)
        tick = timedelta(microseconds=1)
        address = self.address('10.1.2.3')
        scope = self.scope('fragments', '10.1.2.0/24')
        self.coverage(scope, start, at, at)
        # Each fault has a different cutoff. Later pairs of adjacent reports
        # repair it, but no one common set of late reports repairs all faults.
        n = 1024
        pivot = at - timedelta(hours=1)
        self.db.execute("""INSERT INTO ipam.coverage_interval
                (scope_id,start_at,end_at,completed_at,quality,reason)
            SELECT %s, CASE WHEN d = 2 THEN %s ELSE lo END, CASE WHEN d = 1 THEN %s ELSE %s END,
                   done + d * interval '1 microsecond', quality, reason
            FROM (SELECT %s::timestamptz + i * interval '1 second' AS lo,
                         %s::timestamptz + i * interval '3 microseconds' AS done
                  FROM generate_series(1,%s) i) facts
            CROSS JOIN (VALUES (0,'OUTAGE','FAULT'), (1,'COMPLETE','OK'),
                               (2,'COMPLETE','OK')) parts(d,quality,reason)""", (scope, pivot, pivot, at, start, at, n))
        self.db.execute('ANALYZE ipam.coverage_interval')

        def reads():
            (count,), = self.db.execute("""SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables
                WHERE relid = 'ipam.coverage_interval'::regclass""").fetchall()
            return count

        for publisher in (False, True):
            with self.subTest(publisher=publisher):
                before = reads()
                if publisher:
                    bulk(self.db, at)
                    self.assertEqual(self.groups(self.vrf), [('10.1.2.0/24', None, None, None, 'FREE', 'QUIET', 1)])
                else:
                    self.assertEqual(self.db.execute('SELECT * FROM ipam.evidence_at(%s,%s)',
                                                     (address, at)).fetchall(), [(None, None, True, 'QUIET', None)])
                visits = reads() - before
                self.assertGreaterEqual(visits, 3 * n)
                self.assertLess(visits, 30 * n)

        # Distinct host policies must not multiply the shared scope's work.
        for i in range(4, 36):
            self.address(f'10.1.2.{i}')
            host = self.scope(f'host-{i}', f'10.1.2.{i}/32')
            if i % 2:
                self.coverage(host, start, at, at)
        self.db.execute('ANALYZE ipam.coverage_interval')
        before = reads()
        rows = self.db.execute("""SELECT ip,activity,coverage_reason
            FROM ipam.inventory_at(%s,'10.1.2.0/24',%s) ORDER BY ip""", (self.vrf, at)).fetchall()
        self.assertEqual([(str(ip), state, reason) for ip, state, reason in rows], [
            (f'10.1.2.{i}', 'QUIET' if i % 2 else 'UNKNOWN', None if i % 2 else 'COVERAGE_GAP')
            for i in range(3, 36)])
        visits = reads() - before
        self.assertGreaterEqual(visits, 3 * n)
        self.assertLess(visits, 30 * n)

        # A tie at one endpoint reopens only that fault; an optional scope
        # cannot repair it. The fully covered ledger must still be withheld.
        lo = start + timedelta(seconds=1)
        self.coverage(scope, lo, lo, at + 4 * tick, 'INVALID')
        optional = self.scope('optional', '10.1.2.0/24', mandatory=False)
        self.coverage(optional, start, at, at + 5 * tick)
        self.assertEqual(self.db.execute('SELECT coverage_reason FROM ipam.evidence_at(%s,%s)',
                                         (address, at)).fetchall(), [('INVALID',)])
        self.compare(at)
        self.assertEqual(self.groups(self.vrf), [('10.1.2.0/24', None, None, None, 'FREE', 'UNKNOWN', 33)])

    def test_mixed_replay_cannot_use_an_older_full_window_to_fill_a_one_tick_hole(self):
        self.db.execute('DELETE FROM ipam.rollup_head')
        at = self.at - timedelta(days=1)
        tick = timedelta(microseconds=1)
        start = at - timedelta(hours=720)
        pivot = at - timedelta(hours=1)
        address = self.address('10.1.2.3')
        scope = self.scope('mixed', '10.1.2.0/24')
        self.coverage(scope, start, at, at)
        self.coverage(scope, self.start, at, at, 'OUTAGE')
        self.coverage(scope, start, pivot, at + tick)
        self.coverage(scope, pivot + tick, at, at + tick)

        def check(activity, issue):
            self.assertEqual(self.db.execute('SELECT covered,activity,coverage_reason FROM ipam.evidence_at(%s,%s)',
                                             (address, at)).fetchall(), [(issue is None, activity, issue)])
            self.compare(at)
            self.assertEqual(self.groups(self.vrf), [('10.1.2.0/24', None, None, None, 'FREE', activity, 1)])

        check('UNKNOWN', 'OUTAGE')
        self.coverage(scope, pivot, pivot + tick, at + 2 * tick)
        check('QUIET', None)  # The portion before the window needs no replay.
        self.coverage(scope, at, at, at + 2 * tick, 'DELAYED')
        check('UNKNOWN', 'DELAYED')
        self.coverage(scope, at, at, at + 3 * tick)
        check('QUIET', None)

    def test_as_of_events_legacy_and_fault_replay(self):
        # Discard only this transaction's copy of the head for a historical rebuild.
        self.db.execute('DELETE FROM ipam.rollup_head')
        at = self.at - timedelta(days=2)
        start = at - timedelta(hours=720)
        later = at + timedelta(days=1)
        scope = self.scope('events', '10.0.0.0/8')
        ids = [self.address(f'10.1.2.{octet}') for octet in range(6)]
        for index, observed in [(0, start), (1, start - timedelta(microseconds=1)), (2, at)]:
            self.db.execute("INSERT INTO ipam.last_observation VALUES (%s,%s,%s)",
                            (ids[index], scope, observed))
        for number, (index, observed) in enumerate([(3, start), (3, later), (4, later), (0, later), (1, later)]):
            self.db.execute("""INSERT INTO ipam.observation_event
                    (address_id,source,event_id,observed_at,scope_id)
                VALUES (%s,%s,%s,%s,%s)""", (ids[index], scope, str(number), observed, scope))
        self.db.execute("INSERT INTO ipam.last_observation VALUES (%s,'second',%s)", (ids[2], at))
        self.coverage(scope, start, at, at)
        self.coverage(scope, start, start + timedelta(hours=1), at, 'OUTAGE')
        self.compare(at)  # Equal completion time: fault wins.
        pivot = start + timedelta(minutes=30)
        self.coverage(scope, self.start, pivot, later)
        self.compare(at)  # Partial replay still leaves a fault.
        self.coverage(scope, pivot, start + timedelta(hours=1), later)
        self.compare(at)  # Adjacent replays together repair the affected interval.
        self.compare(at + timedelta(microseconds=1))
        self.compare(later)
