"""PostgreSQL integration tests; run after migrations 001 through 006."""
import os
import unittest
from datetime import UTC, timedelta
from uuid import uuid4

from tests.vrf_fixture import insert_vrf


@unittest.skipUnless(os.getenv("IPAM_DISPOSABLE") == "yes", "requires a migrated disposable database")
class ProjectionTest(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.db = psycopg.connect()
        self.addCleanup(self.db.close)  # Roll back fixtures, rollups and outbox acknowledgements.
        self.assertIsNotNone(self.db.execute("SELECT to_regclass('ipam.rollup_head')").fetchone()[0])
        from projections.worker import refresh

        self.refresh = refresh
        self.at = self.db.execute("""SELECT greatest(statement_timestamp(),
            (SELECT as_of FROM ipam.rollup_head))""").fetchone()[0].astimezone(UTC)
        self.start = self.at - timedelta(days=60)
        suffix = uuid4().hex[:12]
        self.vrf, self.other = "p" + suffix, "q" + suffix
        for vrf in (self.vrf, self.other):
            insert_vrf(self.db, vrf, '10.1.0.0/16')
            self.db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,1,%s)",
                            (vrf, self.start))
        self.owner, self.user, self.delegate = (letter + suffix.upper() for letter in "ABC")
        for code in (self.owner, self.user, self.delegate):
            self.db.execute("INSERT INTO ipam.department(code,name) VALUES (%s,%s)", (code, code))
            self.db.execute("""INSERT INTO ipam.department_history(code,name,valid_from)
                VALUES (%s,%s,%s)""", (code, code, self.start))

    def address(self, ip, *, vrf=None, complete=True):
        key = self.db.execute("INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s) RETURNING id",
                              (vrf or self.vrf, ip)).fetchone()[0]
        if complete:
            self.db.execute("INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,%s)",
                            (key, self.start))
        return key

    def groups(self, vrf):
        return self.db.execute("""SELECT block::text,managing_department_code,using_department_code,
                department_code,allocation,activity,count
            FROM ipam.rollup JOIN ipam.rollup_head USING (generation) WHERE vrf=%s""", (vrf,)).fetchall()

    def event(self, key, version, changed_at):
        return self.db.execute("""INSERT INTO ipam.audit
                (address_id,version,actor,reason,changed_at,before_data,after_data)
            VALUES (%s,%s,'test','replay',%s,'{}','{}') RETURNING id""",
                               (key, version, changed_at)).fetchone()[0]

    def published(self, event):
        return self.db.execute("SELECT published_at FROM ipam.outbox WHERE audit_id=%s",
                               (event,)).fetchone()[0]

    def test_late_lower_id_replay_and_not_yet_due(self):
        key = self.address("10.1.2.2")
        lower = self.event(key, 1, self.start)
        higher = self.event(key, 2, self.at)
        later = self.event(key, 3, self.at + timedelta(hours=1))
        self.db.execute("INSERT INTO ipam.outbox(audit_id) VALUES (%s),(%s)", (higher, later))
        first = self.refresh(self.db, self.at)
        self.assertIsNotNone(self.published(higher))
        self.assertIsNone(self.published(later))

        # The smaller ID only becomes visible in a later snapshot. Redeliver the larger one too.
        self.db.execute("INSERT INTO ipam.outbox(audit_id) VALUES (%s)", (lower,))
        self.db.execute("UPDATE ipam.outbox SET published_at=NULL WHERE audit_id=%s", (higher,))
        second = self.refresh(self.db, self.at)
        self.assertGreater(second, first)
        self.assertIsNotNone(self.published(lower))
        self.assertIsNotNone(self.published(higher))
        self.assertIsNone(self.published(later))
        self.assertEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", None, None, None, "FREE", "UNKNOWN", 1),
        ])
        self.assertEqual(self.db.execute("SELECT DISTINCT generation FROM ipam.rollup").fetchall(),
                         [(second,)])

    def test_outbox_limit_does_not_limit_ledger_reconciliation(self):
        key = self.address("10.1.2.2")
        self.db.execute("""WITH events AS (
                INSERT INTO ipam.audit(address_id,version,actor,reason,changed_at,before_data,after_data)
                SELECT %s,n,'test','backlog',%s,'{}','{}' FROM generate_series(1,1025) n RETURNING id)
            INSERT INTO ipam.outbox(audit_id) SELECT id FROM events""", (key, self.start))
        pending = "SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL"
        before = self.db.execute(pending).fetchone()[0]
        self.refresh(self.db, self.at)
        self.assertEqual(before - self.db.execute(pending).fetchone()[0], 1024)
        self.assertEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", None, None, None, "FREE", "UNKNOWN", 1),
        ])

    def test_publisher_excludes_peer_but_not_reader_until_caller_rollback(self):
        import psycopg

        query = """SELECT h.generation,h.as_of,coalesce(sum(r.count),0)
            FROM ipam.rollup_head h LEFT JOIN ipam.rollup r USING (generation)
            GROUP BY h.generation,h.as_of"""
        self.address("10.1.2.1")
        with psycopg.connect() as peer:
            peer.execute("SET statement_timeout = '3s'")
            before = peer.execute(query).fetchall()
            self.refresh(self.db, self.at)
            self.assertNotEqual(self.db.execute(query).fetchall(), before)
            self.assertEqual(peer.execute(query).fetchall(), before)
            with self.assertRaises(psycopg.errors.LockNotAvailable), peer.transaction():
                self.refresh(peer, self.at)
            self.db.rollback()
            self.assertEqual(peer.execute(query).fetchall(), before)

    def test_reject_naive_time(self):
        with self.assertRaises(ValueError):
            self.refresh(self.db, self.at.replace(tzinfo=None))

    def test_expiry_without_events_and_stale_retry(self):
        import psycopg

        key = self.address("10.1.2.3")
        expires = self.at + timedelta(microseconds=1)
        self.db.execute("""INSERT INTO ipam.allocation
                (address_id,state,department_code,valid_from,valid_to)
            VALUES (%s,'RESERVED',%s,%s,%s)""", (key, self.user, self.start, expires))
        self.db.execute("""INSERT INTO ipam.last_observation(address_id,source,seen_at)
            VALUES (%s,'test',%s)""", (key, self.at - timedelta(hours=720)))
        self.refresh(self.db, self.at)
        self.assertEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", None, None, self.user, "RESERVED", "SEEN", 1),
        ])
        current = self.refresh(self.db, expires)
        self.assertEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", None, None, None, "FREE", "UNKNOWN", 1),
        ])
        with self.assertRaises(psycopg.errors.InvalidParameterValue), self.db.transaction():
            self.refresh(self.db, self.at)
        self.assertEqual(self.db.execute("SELECT generation,as_of FROM ipam.rollup_head").fetchall(),
                         [(current, expires)])

    def test_failure_cannot_publish_partial_groups_or_acknowledgements(self):
        import psycopg

        key = self.address("10.1.2.3")
        first = self.refresh(self.db, self.at)
        before = self.groups(self.vrf)
        self.address("10.1.3.4")
        event = self.event(key, 1, self.at)
        self.db.execute("INSERT INTO ipam.outbox(audit_id) VALUES (%s)", (event,))
        self.db.execute("""CREATE FUNCTION pg_temp.suppress_write() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$""")
        for mutation in ("INSERT ON ipam.rollup_head", "INSERT ON ipam.rollup", "UPDATE ON ipam.outbox"):
            with self.subTest(mutation=mutation):
                # Abort the savepoint only, not the outer transaction holding the fixture.
                with self.assertRaises(psycopg.errors.CheckViolation), self.db.transaction(force_rollback=True):
                    self.db.execute(f"""CREATE TRIGGER suppress_write BEFORE {mutation}
                        FOR EACH ROW EXECUTE FUNCTION pg_temp.suppress_write()""")
                    self.refresh(self.db, self.at)
                self.assertEqual(self.db.execute("SELECT generation FROM ipam.rollup_head").fetchall(),
                                 [(first,)])
                self.assertEqual(self.groups(self.vrf), before)
                self.assertIsNone(self.published(event))

    def test_delegation_moves_126_without_an_outbox_event(self):
        self.db.execute("""WITH addresses AS (
                INSERT INTO ipam.address(vrf,ip)
                SELECT %s,inet '10.1.2.0' + n FROM generate_series(0,255) n RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,%s FROM addresses""",
                        (self.vrf, self.start))
        self.db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
            VALUES (%s,'10.1.2.0/24',%s,%s), (%s,'10.1.2.128/25',%s,%s)""",
                        (self.vrf, self.owner, self.start, self.vrf, self.user, self.start))
        self.db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
            SELECT id,'ASSIGNED',%s,%s FROM ipam.address
            WHERE vrf=%s AND ip IN ('10.1.2.2','10.1.2.3')""", (self.user, self.start, self.vrf))
        self.refresh(self.db, self.at)
        self.assertCountEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", self.owner, None, self.owner, "FREE", "UNKNOWN", 126),
            ("10.1.2.0/24", self.owner, self.user, self.user, "ASSIGNED", "UNKNOWN", 2),
            ("10.1.2.0/24", self.user, None, self.user, "FREE", "UNKNOWN", 128),
        ])
        self.db.execute("UPDATE ipam.prefix SET valid_to=%s WHERE vrf=%s AND network='10.1.2.0/24'",
                        (self.at, self.vrf))
        self.db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
            VALUES (%s,'10.1.2.0/24',%s,%s)""", (self.vrf, self.delegate, self.at))
        self.refresh(self.db, self.at)
        self.assertCountEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", self.delegate, None, self.delegate, "FREE", "UNKNOWN", 126),
            ("10.1.2.0/24", self.delegate, self.user, self.user, "ASSIGNED", "UNKNOWN", 2),
            ("10.1.2.0/24", self.user, None, self.user, "FREE", "UNKNOWN", 128),
        ])

    def test_sparse_blocks_departments_and_history_gaps(self):
        self.db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
            VALUES (%s,'10.1.2.0/24',%s,%s)""", (self.vrf, self.owner, self.start))
        self.address("10.1.2.0")
        self.address("10.1.2.255")
        self.address("10.1.2.1", complete=False)
        key = self.address("10.1.2.2")
        self.db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
            VALUES (%s,'ASSIGNED',%s,%s)""", (key, self.user, self.start))
        self.address("10.1.3.1")
        self.address("10.1.2.2", vrf=self.other)

        generation = self.refresh(self.db, self.at)
        self.assertEqual(self.db.execute("SELECT generation,as_of FROM ipam.rollup_head").fetchall(),
                         [(generation, self.at)])
        self.assertCountEqual(self.groups(self.vrf), [
            ("10.1.2.0/24", self.owner, None, self.owner, "FREE", "UNKNOWN", 2),
            ("10.1.2.0/24", self.owner, self.user, self.user, "ASSIGNED", "UNKNOWN", 1),
            ("10.1.3.0/24", None, None, None, "FREE", "UNKNOWN", 1),
        ])
        self.assertEqual(self.groups(self.other), [
            ("10.1.2.0/24", None, None, None, "FREE", "UNKNOWN", 1),
        ])
