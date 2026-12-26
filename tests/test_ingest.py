"""PostgreSQL tests; use a migrated disposable database only."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

HORIZON = timedelta(hours=720)
TICK = timedelta(microseconds=1)


class BatchTests(unittest.TestCase):
    def test_read_batch_refuses_a_link_even_when_its_target_is_an_ordinary_file(self):
        from connectors import ingest

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory, 'closed.jsonl')
            target.write_bytes(b'{}\r\n')
            link = target.with_suffix('.link')
            link.symlink_to(target)
            with self.assertRaises(OSError):
                ingest.read_batch(link)
            self.assertEqual(ingest.read_batch(target), b'{}\r\n')

    def test_read_batch_rechecks_the_opened_file_and_never_waits_for_a_fifo_writer(self):
        # Use an isolated interpreter for the audit hook and a watchdog for a blocking open.
        probe = '''
import os, sys
from connectors.ingest import read_batch
path, replacement = sys.argv[1:]
swapped = False
def on_open(event, args):
    global swapped
    if event == 'open' and args[0] == path and not swapped:
        os.replace(replacement, path)
        swapped = True
sys.addaudithook(on_open)
try:
    read_batch(path)
except OSError:
    sys.exit(0 if swapped else 3)
sys.exit(4)
'''
        with tempfile.TemporaryDirectory() as directory:
            for kind in ('file', 'fifo'):
                with self.subTest(kind=kind):
                    path = Path(directory, kind + '.jsonl')
                    path.write_bytes(b'old\n')
                    replacement = path.with_suffix('.next')
                    if kind == 'fifo':
                        os.mkfifo(replacement)
                    else:
                        replacement.write_bytes(b'new\n')
                    try:
                        result = subprocess.run([sys.executable, '-B', '-c', probe, path, replacement],
                                                check=False, timeout=5)
                    except subprocess.TimeoutExpired:
                        self.fail('file handoff blocked waiting for a writer')
                    self.assertEqual(result.returncode, 0, 'changed input must be refused')

    def test_read_batch_refuses_changes_and_short_reads_before_returning_bytes(self):
        from connectors import ingest

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'batch.jsonl')
            original = b'one\ntwo\n'
            for change in ('overwrite', 'append', 'replace', 'short'):
                with self.subTest(change=change):
                    path.write_bytes(original)
                    with path.open('rb', buffering=0) as stream:
                        read = stream.read

                        def during_read(limit, *, change=change, read=read):
                            data = read(limit)
                            if change == 'short':
                                return data[:-1]
                            if change == 'replace':
                                new = path.with_suffix('.new')
                                new.write_bytes(original)
                                new.replace(path)
                            elif change == 'append':
                                with path.open('ab') as writer:
                                    writer.write(b'three\n')
                            else:
                                path.write_bytes(b'two\none\n')
                                # Ensure a detectable timestamp change even on coarse filesystems.
                                os.utime(path, (1, 1))
                            return data

                        with (patch.object(stream, 'read', side_effect=during_read) as called,
                              patch.object(ingest, 'open', return_value=stream, create=True),
                              self.assertRaises(OSError)):
                            ingest.read_batch(path)
                        called.assert_called_once()
                        self.assertTrue(stream.closed)

    def test_read_batch_preserves_bytes_and_bounds_the_read(self):
        from connectors import ingest

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "data.jsonl")
            for data in (b"", b"\xff\r\n{}", b"x" * ingest.MAX_BYTES, b"\n" * ingest.MAX_LINES):
                path.write_bytes(data)
                self.assertEqual(ingest.read_batch(path), data)
            path.write_bytes(b"\n" * ingest.MAX_LINES + b"x")
            with self.assertRaisesRegex(ValueError, "FILE_TOO_LARGE"):
                ingest.read_batch(path)

            # A duplicated descriptor shares the offset, even after the reader closes its copy.
            path.write_bytes(b"x" * (ingest.MAX_BYTES + 2))
            with path.open('rb', buffering=0) as stream:
                with (patch.object(os, 'open', side_effect=lambda *_: os.dup(stream.fileno())),
                      self.assertRaisesRegex(ValueError, "FILE_TOO_LARGE")):
                    ingest.read_batch(path)
                self.assertEqual(stream.tell(), ingest.MAX_BYTES + 1)

    def test_ingest_batch_rechecks_input_before_opening_a_transaction(self):
        from connectors import ingest

        for data in (b"x" * (ingest.MAX_BYTES + 1), b"\n" * ingest.MAX_LINES + b"x"):
            with self.assertRaisesRegex(ValueError, "FILE_TOO_LARGE"):
                ingest.ingest_batch(None, data, scope_id="test")
        for invalid in ("{}", bytearray(b"{}"), memoryview(b"{}")):
            self.assertRaisesRegex(ValueError, "INVALID_BATCH", ingest.ingest_batch,
                                   None, invalid, scope_id="test")
        with self.assertRaisesRegex(ValueError, "INVALID_KIND"):
            ingest.ingest_batch(None, b"", scope_id="test", kind="unknown")


@unittest.skipUnless(os.getenv("IPAM_DISPOSABLE") == "yes", "needs disposable PostgreSQL")
class IngestTests(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.db = psycopg.connect()
        self.addCleanup(self.db.close)  # Roll back this case, including fixtures.
        self.db.execute("SET LOCAL TIME ZONE 'UTC'")
        self.now = self.one("SELECT clock_timestamp()") - timedelta(seconds=1)
        self.vrf = "test-" + uuid4().hex
        self.source = "flow-" + uuid4().hex
        self.scope = "test-scope-" + uuid4().hex
        self.ip = "192.0.2.5"
        self.db.execute("INSERT INTO ipam.vrf(vrf) VALUES (%s)", (self.vrf,))
        self.address = self.one(
            "INSERT INTO ipam.address(vrf, ip) VALUES (%s, %s) RETURNING id",
            self.vrf, self.ip,
        )

    def one(self, query, *params):
        return self.db.execute(query, params).fetchone()[0]

    def evidence(self, at, address=None):
        rows = self.db.execute(
            "SELECT * FROM ipam.evidence_at(%s, %s)", (address or self.address, at)
        ).fetchall()
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_legacy_fallback_uses_event_time_and_inclusive_utc_hours(self):
        self.assertIsNotNone(self.one(
            "SELECT to_regprocedure('ipam.evidence_at(bigint,timestamptz)')"
        ))
        self.db.execute("SET LOCAL TIME ZONE 'America/New_York'")
        at = datetime(2025, 3, 20, 12, tzinfo=UTC)
        seen = at - HORIZON
        self.db.execute(
            "INSERT INTO ipam.last_observation(address_id,source,seen_at) VALUES "
            "(%s,'flow',%s), (%s,'radius',%s), (%s,'newer',%s)",
            (self.address, seen, self.address, seen, self.address, at + 2*TICK),
        )
        self.assertEqual(self.evidence(seen - TICK), (None, None, False, "UNKNOWN", "NO_SCOPE"))
        self.assertEqual(self.evidence(at), (seen, "radius", False, "SEEN", "NO_SCOPE"))
        self.assertEqual(self.evidence(at + TICK), (seen, "radius", False, "UNKNOWN", "NO_SCOPE"))

    def register(self, *, source=None, scope=None, mandatory=True, freshness=0, network="192.0.2.0/24"):
        self.db.execute(
            """INSERT INTO ipam.observation_scope
               (scope_id,source,vrf,network,mandatory,freshness_seconds)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (scope or self.scope, source or self.source, self.vrf, network, mandatory, freshness),
        )

    def ingest(self, *rows, scope=None, kind="events"):
        from connectors.ingest import ingest_file

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "data.jsonl")
            path.write_bytes(b"".join(
                (row if isinstance(row, bytes) else json.dumps(row).encode()) + b"\n"
                for row in rows
            ))
            return ingest_file(self.db, path, scope_id=scope or self.scope, kind=kind)

    def event(self, key, at, **changes):
        return dict({"source": self.source, "event_id": key, "vrf": self.vrf,
                     "ip": self.ip, "observed_at": at.isoformat()}, **changes)

    def test_ingest_batch_leaves_events_and_quarantine_to_caller(self):
        from connectors import ingest

        self.register()
        newest = self.event("new", self.now)
        rows = [newest, self.event("old", self.now - HORIZON), newest,
                self.event("new", self.now - TICK)]
        data = b"\r\n".join(json.dumps(row).encode() for row in rows)
        with self.db.transaction(force_rollback=True):
            self.assertEqual(ingest.ingest_batch(self.db, data, scope_id=self.scope),
                             {"accepted": 2, "duplicate": 1, "quarantined": 1})
            self.assertEqual(self.evidence(self.now)[0], self.now)
            self.assertEqual(self.one("SELECT reason FROM ipam.observation_quarantine WHERE scope_id=%s",
                                      self.scope), "KEY_CONFLICT")
        self.assertIsNone(self.evidence(self.now)[0])
        self.assertEqual(self.one("SELECT count(*) FROM ipam.observation_quarantine WHERE scope_id=%s",
                                  self.scope), 0)

    def test_ingest_batch_failure_undoes_only_its_savepoint(self):
        from psycopg.errors import DivisionByZero

        from connectors import ingest

        self.register()
        data = json.dumps(self.event("first", self.now)).encode()

        def fail_quarantine(db, *args):
            self.assertEqual(self.evidence(self.now)[0], self.now)
            db.execute("SELECT 1 / 0")

        with patch.object(ingest, "_quarantine", fail_quarantine), self.assertRaises(DivisionByZero):
            ingest.ingest_batch(self.db, data + b"\n{", scope_id=self.scope)
        self.assertIsNone(self.evidence(self.now)[0])
        self.assertEqual(ingest.ingest_batch(self.db, data, scope_id=self.scope)["accepted"], 1)

    def test_real_file_replays_late_and_equal_instants_monotonically(self):
        self.assertIsNotNone(self.one("SELECT to_regclass('ipam.observation_scope')"))
        self.register()
        late = self.now - timedelta(days=2)
        newest = self.event("new", self.now)
        same = {**newest, "observed_at": self.now.isoformat().replace("+00:00", "Z")}
        result = self.ingest(newest, self.event("older", late), same)
        self.assertEqual(result, {"accepted": 2, "duplicate": 1, "quarantined": 0})
        self.assertEqual(self.ingest(newest)["duplicate"], 1)
        self.assertEqual(self.one(
            "SELECT seen_at FROM ipam.last_observation WHERE address_id=%s", self.address
        ), self.now)
        rows = self.db.execute(
            """SELECT event_id,observed_at,received_at >= observed_at,scope_id,evidence_type,schema_version
               FROM ipam.observation_event WHERE address_id=%s ORDER BY observed_at""", (self.address,)
        ).fetchall()
        self.assertEqual(rows, [("older", late, True, self.scope, "FLOW_SRC", 1),
                                ("new", self.now, True, self.scope, "FLOW_SRC", 1)])
        self.assertEqual(self.evidence(late)[:2], (late, self.source))
        self.assertEqual(self.evidence(self.now)[:2], (self.now, self.source))
        self.assertEqual(self.one("SELECT version FROM ipam.address WHERE id=%s", self.address), 0)

    def test_key_collision_is_quarantined_and_first_value_wins(self):
        self.register()
        other = self.one(
            "INSERT INTO ipam.address(vrf,ip) VALUES (%s,'192.0.2.6') RETURNING id", self.vrf
        )
        original = self.event("same", self.now - timedelta(days=2))
        conflict = self.event("same", self.now, ip="192.0.2.6")
        changed_time = self.event("same", self.now)
        self.assertEqual(self.ingest(original, conflict, changed_time, original),
                         {"accepted": 1, "duplicate": 1, "quarantined": 2})
        self.assertEqual(self.ingest(conflict)["quarantined"], 1)
        self.assertEqual(self.evidence(self.now)[0], self.now - timedelta(days=2))
        self.assertIsNone(self.evidence(self.now, other)[0])
        self.assertEqual(self.one(
            "SELECT count(*) FROM ipam.observation_quarantine "
            "WHERE scope_id=%s AND reason='KEY_CONFLICT'", self.scope
        ), 2)

    def test_bad_rows_are_isolated_no_auto_enrollment_or_clock_override(self):
        self.register(network="192.0.2.0/28")
        self.db.execute("INSERT INTO ipam.address(vrf,ip) VALUES (%s,'192.0.2.50')", (self.vrf,))
        valid = self.event("ok", self.now)
        bad = [
            self.event("future", self.now + timedelta(hours=1)),
            {**valid, "observed_at": "2025-01-01T00:00:00"},
            {**valid, "event_id": " padded"}, {**valid, "event_id": "x" * 257},
            {**valid, "event_id": "x\x00"}, {**valid, "vrf": "other"},
            {**valid, "ip": "192.0.2.50"}, {**valid, "ip": "192.0.2.7"},
            {**valid, "ip": 1}, {**valid, "source": "spoof"},
            {**valid, "received_at": self.now.isoformat()}, {**valid, "ip": "::1"},
            {**valid, "evidence_type": "FLOW_DST"}, {**valid, "schema_version": True},
            b'{"vrf":"v","vrf":"spoof"}', b'\xff', b'{', b'[]', b'', b'a'*8192,
        ]
        stats = self.ingest(*bad, valid)
        self.assertEqual(stats, {"accepted": 1, "duplicate": 0, "quarantined": len(bad)})
        self.assertEqual(self.one("SELECT count(*) FROM ipam.address WHERE vrf=%s", self.vrf), 2)
        self.assertEqual(self.one(
            "SELECT count(*) FROM ipam.observation_event WHERE scope_id=%s", self.scope
        ), 1)
        codes = dict(self.db.execute(
            "SELECT line_no,reason FROM ipam.observation_quarantine WHERE scope_id=%s", (self.scope,)
        ))
        self.assertEqual(len(codes), len(bad))
        self.assertEqual(codes[1], "FUTURE")
        self.assertEqual(codes[7], "OUT_OF_SCOPE")
        self.assertEqual(codes[8], "UNKNOWN_ADDRESS")
        self.assertEqual(codes[20], "LINE_TOO_LONG")
        with self.assertRaisesRegex(ValueError, "UNKNOWN_SCOPE"):
            self.ingest(valid, scope="unregistered-" + self.scope)
        with self.assertRaisesRegex(ValueError, "INVALID_KIND"):
            self.ingest(valid, kind="unknown")

    def test_first_v2_advance_does_not_erase_v1_history(self):
        self.register()
        old = self.now - timedelta(days=50)
        self.db.execute("INSERT INTO ipam.last_observation(address_id,source,seen_at) VALUES (%s,%s,%s)",
                        (self.address, self.source, old))
        self.ingest(self.event("advance", self.now), self.event("late", self.now - HORIZON))
        self.assertEqual(self.evidence(old)[:2], (old, self.source))
        self.assertEqual(self.evidence(self.now - HORIZON)[:2], (self.now - HORIZON, self.source))
        self.assertEqual(self.evidence(self.now)[:2], (self.now, self.source))

    def test_direct_sql_cannot_regress_last_seen_or_inject_outside_scope(self):
        from psycopg.errors import CheckViolation

        self.register(network="192.0.2.4/30")
        self.ingest(self.event("first", self.now))
        with self.assertRaises(CheckViolation), self.db.transaction():
            self.db.execute("UPDATE ipam.last_observation SET seen_at=%s WHERE address_id=%s",
                            (self.now - HORIZON, self.address))
        other = self.one(
            "INSERT INTO ipam.address(vrf,ip) VALUES (%s,'192.0.2.8') RETURNING id", self.vrf
        )
        with self.assertRaises(CheckViolation), self.db.transaction():
            self.db.execute(
                """INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                   VALUES (%s,%s,'direct',%s,%s)""", (other, self.source, self.now, self.scope)
            )
        self.assertIsNone(self.evidence(self.now, other)[0])

    def interval(self, start, end, quality="COMPLETE", *, completed=None, **changes):
        return dict({"start_at": start.isoformat(), "end_at": end.isoformat(),
                     "completed_at": (completed or end).isoformat(), "quality": quality,
                     "reason": "OK" if quality == "COMPLETE" else "COLLECTOR"}, **changes)

    def test_bound_coverage_requires_exact_scope_and_strips_only_that_field(self):
        from connectors.ingest import ingest_batch

        self.register()
        other = self.scope + "-other"
        self.register(scope=other, source=self.source + "-other")
        plain = self.interval(self.now - HORIZON, self.now)
        bound = {**plain, "scope_id": self.scope}
        rows = [plain, {**plain, "scope_id": other}, {**bound, "schema_version": 1}, bound, bound]
        data = b"\n".join(json.dumps(row).encode() for row in rows)
        self.assertEqual(ingest_batch(self.db, data, scope_id=self.scope, kind="coverage",
                                      bound_coverage=True),
                         {"accepted": 1, "duplicate": 1, "quarantined": 3})
        faults = self.db.execute(
            "SELECT line_no,reason FROM ipam.observation_quarantine WHERE scope_id=%s ORDER BY line_no",
            (self.scope,),
        ).fetchall()
        self.assertEqual(faults, [(1, "OUT_OF_SCOPE"), (2, "OUT_OF_SCOPE"), (3, "INVALID_ROW")])
        self.assertEqual(self.one("SELECT count(*) FROM ipam.coverage_interval WHERE scope_id=%s",
                                  other), 0)
        # The original five-field coverage format remains the default.
        legacy = json.dumps(plain).encode() + b"\n" + json.dumps(bound).encode()
        self.assertEqual(ingest_batch(self.db, legacy, scope_id=self.scope, kind="coverage"),
                         {"accepted": 0, "duplicate": 1, "quarantined": 1})
        event = json.dumps(self.event("unbound", self.now)).encode()
        self.assertEqual(ingest_batch(self.db, event, scope_id=self.scope, bound_coverage=True),
                         {"accepted": 1, "duplicate": 0, "quarantined": 0})

    def test_scope_cannot_lend_its_coverage_to_another_network(self):
        from psycopg.errors import CheckViolation

        self.register(network='192.0.2.5/32')
        self.ingest(self.interval(self.now - HORIZON, self.now), kind='coverage')
        other = self.one("INSERT INTO ipam.address(vrf,ip) VALUES (%s,'192.0.2.6') RETURNING id", self.vrf)
        self.assertEqual('QUIET', self.evidence(self.now)[3])
        self.assertEqual('UNKNOWN', self.evidence(self.now, other)[3])
        with self.assertRaises(CheckViolation), self.db.transaction():
            self.db.execute("UPDATE ipam.observation_scope SET network='192.0.2.0/24' WHERE scope_id=%s",
                            (self.scope,))
        self.assertEqual('UNKNOWN', self.evidence(self.now, other)[3])

    def test_diagnostic_limit_does_not_cap_intake_or_drop_the_last_requirement(self):
        full = self.interval(self.now - HORIZON, self.now)
        for n in range(32):
            scope = f"{self.scope}-{n}"
            self.register(scope=scope)
            self.assertEqual(self.ingest(full, scope=scope, kind="coverage")["accepted"], 1)
        self.assertEqual(self.evidence(self.now)[2:], (True, "QUIET", None))

        self.register(network=self.ip + "/32")
        self.assertEqual(self.evidence(self.now)[2:], (False, "UNKNOWN", "COVERAGE_GAP"))
        self.assertEqual(self.ingest(self.event("late-source", self.now))["accepted"], 1)
        self.assertEqual(self.evidence(self.now)[2:], (False, "SEEN", "COVERAGE_GAP"))
        self.assertEqual(self.ingest(full, kind="coverage")["accepted"], 1)
        self.assertEqual(self.evidence(self.now)[2:], (True, "SEEN", None))

    def test_coverage_needs_all_mandatory_sources_and_no_interior_gap(self):
        self.register(mandatory=False)
        start = self.now - HORIZON
        full = self.interval(start, self.now)
        self.assertEqual(self.evidence(self.now)[2:], (False, "UNKNOWN", "NO_SCOPE"))
        second = self.scope + "-arp"
        self.register(scope=second, source="arp" + self.source)
        self.assertEqual(self.evidence(self.now)[2:], (False, "UNKNOWN", "COVERAGE_GAP"))
        head = self.interval(start, self.now - timedelta(hours=2))
        tail = self.interval(self.now - timedelta(hours=1), self.now)
        self.assertEqual(self.ingest(tail, head, head, scope=second, kind="coverage"),
                         {"accepted": 2, "duplicate": 1, "quarantined": 0})
        self.assertFalse(self.evidence(self.now)[2])
        self.ingest(self.interval(self.now - timedelta(hours=2), self.now - timedelta(hours=1)),
                    scope=second, kind="coverage")
        self.assertEqual(self.evidence(self.now)[2:], (True, "QUIET", None))
        third = self.scope + "-radius"
        self.register(scope=third, source="radius" + self.source)
        self.assertFalse(self.evidence(self.now)[2])
        self.ingest(full, scope=third, kind="coverage")
        self.assertEqual(self.evidence(self.now)[2:], (True, "QUIET", None))
        self.assertFalse(self.evidence(self.now - TICK)[2])
        self.assertFalse(self.evidence(self.now + TICK)[2])
        self.ingest(self.event("activity", start))
        self.assertEqual(self.evidence(self.now)[2:], (True, "SEEN", None))
        self.assertEqual(self.evidence(self.now + TICK)[3], "UNKNOWN")

    def test_live_freshness_is_bounded_to_tail_and_never_covers_the_future(self):
        from psycopg.errors import CheckViolation

        with self.assertRaises(CheckViolation), self.db.transaction():
            self.register(freshness=301)
        self.register(freshness=120)
        end = self.now - timedelta(seconds=120)
        self.ingest(self.interval(self.now - HORIZON, end), kind="coverage")
        self.assertEqual(self.evidence(self.now)[2:], (True, "QUIET", None))
        self.assertEqual(self.evidence(self.now + TICK)[2:], (False, "UNKNOWN", "STALE"))
        # The later complete report must not silently bridge a short internal gap.
        self.ingest(self.interval(end + timedelta(seconds=10), self.now), kind="coverage")
        self.assertEqual(self.evidence(self.now)[2:], (False, "UNKNOWN", "COVERAGE_GAP"))
        self.ingest(self.interval(end, end + timedelta(seconds=10)), kind="coverage")
        # A stable read is bounded by the statement snapshot; approval binds its cutoff first.
        current = self.one("SELECT clock_timestamp()")
        self.assertEqual(self.evidence(current)[2:], (True, "QUIET", None))
        self.assertEqual(self.one("SELECT activity FROM ipam.evidence_at(%s, statement_timestamp())",
                                  self.address), "QUIET")
        self.assertFalse(self.one("SELECT covered FROM ipam.evidence_at(%s, statement_timestamp() + "
                                  "interval '1 microsecond')", self.address))
        self.assertEqual(self.one("SELECT max(end_at) FROM ipam.coverage_interval WHERE scope_id=%s",
                                  self.scope), self.now)
        with self.assertRaises(CheckViolation), self.db.transaction():
            self.db.execute(
                """INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                   VALUES (%s,now(),now()+interval '1 day',now()+interval '1 day','COMPLETE','OK')""",
                (self.scope,),
            )

    def test_dense_replay_avoids_rescanning_every_completion_per_fault(self):
        self.register()
        at = self.now - timedelta(days=1)
        start = at - HORIZON
        self.db.execute("SET LOCAL statement_timeout = '30s'")
        self.db.execute("SET LOCAL jit = off")
        self.db.execute("""INSERT INTO ipam.coverage_interval
                (scope_id,start_at,end_at,completed_at,quality,reason)
            SELECT %s, %s::timestamptz - i * interval '1 microsecond', %s,
                   %s::timestamptz + i * interval '1 microsecond',
                   CASE WHEN i < 5000 THEN 'OUTAGE' ELSE 'COMPLETE' END,
                   CASE WHEN i < 5000 THEN 'FAULT' ELSE 'OK' END
            FROM generate_series(0,9999) i""", (self.scope, start, at, at))

        def bounded():
            plan = self.one("""EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON)
                SELECT * FROM ipam.evidence_at(%s,%s)""", self.address, at)[0]['Plan']
            self.assertEqual(plan['Actual Rows'], 1)
            scans = []
            nodes = [plan]
            while nodes:
                node = nodes.pop()
                if node.get('Relation Name') == 'coverage_interval':
                    scans.append(node['Actual Loops'] * (node['Actual Rows'] + node.get('Rows Removed by Filter', 0)))
                nodes.extend(node.get('Plans', []))
            # Require visible table work, not an opaque Function Scan or a wall-clock target.
            self.assertGreaterEqual(sum(scans), 10000)
            self.assertLess(sum(scans), 100000, scans)
            self.assertEqual(self.evidence(at), (None, None, True, 'QUIET', None))

        bounded()
        # Even with mixed completion times, a later full-window report suffices.
        self.ingest(self.interval(start, at), kind='coverage')
        bounded()

    def test_recovery_requires_newer_full_replay_including_negative_quality(self):
        self.register(freshness=300)
        day = timedelta(days=1)
        at = self.now - day
        outage_start = at - 2*day
        outage_end = at - day
        baseline = self.interval(at - HORIZON - 5*day, at)
        self.ingest(baseline, kind="coverage")
        self.assertEqual(self.evidence(at)[3], "QUIET")
        for index, quality in enumerate(("OUTAGE", "SAMPLED", "DELAYED"), 1):
            with self.subTest(quality=quality):
                done = at + timedelta(hours=index)
                outage = self.interval(outage_start, outage_end, quality, completed=done)
                self.ingest(outage, kind="coverage")
                self.assertEqual(self.evidence(outage_start - TICK)[3], "QUIET")
                self.assertEqual(self.evidence(outage_start)[2:], (False, "UNKNOWN", quality))
                self.assertEqual(self.evidence(at)[2:], (False, "UNKNOWN", quality))
                # A tie or a stale re-send must not override a known quality failure.
                self.ingest(baseline, self.interval(outage_start, outage_end, completed=done),
                            kind="coverage")
                self.assertFalse(self.evidence(at)[2])
                middle = outage_start + timedelta(hours=12)
                self.ingest(self.interval(outage_start, middle, completed=done+TICK), kind="coverage")
                self.assertFalse(self.evidence(at)[2])
                self.ingest(self.interval(middle, outage_end, completed=done+TICK), kind="coverage")
                self.assertEqual(self.evidence(at)[2:], (True, "QUIET", None))
                self.ingest(outage, kind="coverage")
                self.assertTrue(self.evidence(at)[2])
        # Known outages outrank even a very short otherwise tolerated lag.
        self.ingest(self.interval(at, at + TICK, "OUTAGE", completed=self.now), kind="coverage")
        self.assertFalse(self.evidence(at + TICK)[2])
        self.ingest(self.event("late", outage_end))
        self.assertEqual(self.evidence(at)[2:], (False, "SEEN", "OUTAGE"))

    def test_file_limits_and_explicit_version_types(self):
        from connectors.ingest import MAX_BYTES, MAX_LINES

        self.register()
        valid = self.event("valid", self.now, schema_version=1, scope_id=self.scope,
                           evidence_type="FLOW_SRC")
        for row in (b"z" * MAX_BYTES, b"\n" * MAX_LINES):
            with self.assertRaisesRegex(ValueError, "FILE_TOO_LARGE"):
                self.ingest(valid, row)
        self.assertIsNone(self.evidence(self.now)[0])
        self.assertEqual(self.ingest({**valid, "schema_version": "1"}, valid),
                         {"accepted": 1, "duplicate": 0, "quarantined": 1})

    def test_row_failures_publish_idempotent_scope_quality_signals(self):
        self.register()
        original = self.event("key", self.now)
        self.ingest(original)
        collision = self.event("key", self.now - timedelta(days=5))
        self.ingest(collision, b"{", collision)
        self.ingest(collision, b"{")
        signals = self.db.execute(
            """SELECT reason, start_at, end_at, completed_at FROM ipam.coverage_interval
               WHERE scope_id=%s AND quality='INVALID' ORDER BY reason""", (self.scope,)
        ).fetchall()
        self.assertEqual([s[0] for s in signals], ["INVALID_ROW", "KEY_CONFLICT"])
        for _, start, end, done in signals:
            self.assertEqual(end, done)
            self.assertLessEqual(start, self.now - timedelta(days=5))
            self.assertGreaterEqual(end, self.now)
        self.assertEqual(self.evidence(self.now)[3], "SEEN")

    def test_cli_rejects_link_before_scope_lookup_without_leaking_the_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'closed.jsonl')
            path.write_text(json.dumps(self.event('private-input', self.now)), encoding='utf-8')
            link = path.with_suffix('.link')
            link.symlink_to(path)
            result = subprocess.run(
                [sys.executable, '-B', '-m', 'connectors.ingest', '--scope', self.scope, str(link)],
                check=False, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual((result.returncode, result.stdout, result.stderr.strip()), (1, '', 'IMPORT_FAILED'))

    def test_cli_reports_unknown_scope_without_leaking_payload_or_db_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "sample.jsonl")
            path.write_text(json.dumps(self.event("private-line", self.now)), encoding="utf-8")
            # This connection's uncommitted scope is invisible to a child.
            self.register()
            result = subprocess.run(
                [sys.executable, "-B", "-m", "connectors.ingest", "--scope", self.scope, str(path)],
                check=False, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr.strip(), "UNKNOWN_SCOPE")
            self.assertEqual(result.stdout, "")

    def test_expiry_recomputes_without_ingest_and_preserves_metadata(self):
        self.register()
        end = self.now - timedelta(hours=1)
        start = end - HORIZON
        self.ingest(self.interval(start, self.now), kind="coverage")
        self.ingest(self.event("expire", start))
        self.assertEqual(self.evidence(end), (start, self.source, True, "SEEN", None))
        self.assertEqual(self.evidence(end + TICK), (start, self.source, True, "QUIET", None))
        self.assertEqual(self.evidence(start - TICK)[:4], (None, None, False, "UNKNOWN"))

    def test_invalid_coverage_file_cannot_supply_positive_coverage(self):
        self.register()
        start = self.now - HORIZON
        bad = [
            self.interval(start, self.now + timedelta(days=1)),
            self.interval(self.now, start), self.interval(start, self.now, completed=start),
            self.interval(start, self.now, reason="OTHER"),
            self.interval(start, self.now, quality="NOT_COMPLETE"),
            self.interval(start, self.now, quality="SAMPLED", reason="OK"),
            self.interval(start, self.now, scope_id=self.scope + "-wrong"),
        ]
        self.assertEqual(self.ingest(*bad, kind="coverage"),
                         {"accepted": 0, "duplicate": 0, "quarantined": len(bad)})
        self.assertEqual(self.evidence(self.now)[2:4], (False, "UNKNOWN"))
        self.assertEqual(self.one("SELECT count(*) FROM ipam.coverage_interval "
                                  "WHERE scope_id=%s AND quality='COMPLETE'", self.scope), 0)

    def test_same_ip_other_vrf_isolated_and_same_source_collision_alerts_both(self):
        self.register()
        other_vrf = self.vrf + "-other"
        other_scope = self.scope + "-other"
        self.db.execute("INSERT INTO ipam.vrf(vrf) VALUES (%s)", (other_vrf,))
        other = self.one("INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s) RETURNING id",
                         other_vrf, self.ip)
        self.db.execute(
            """INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
               VALUES (%s,%s,%s,'192.0.2.0/24')""", (other_scope, self.source, other_vrf)
        )
        self.ingest(self.event("shared-key", self.now))
        self.assertIsNone(self.evidence(self.now, other)[0])
        collision = self.event("shared-key", self.now, vrf=other_vrf)
        self.assertEqual(self.ingest(collision, scope=other_scope)["quarantined"], 1)
        alerts = self.db.execute(
            """SELECT scope_id FROM ipam.coverage_interval
               WHERE scope_id IN (%s,%s) AND quality='INVALID' AND reason='KEY_CONFLICT'""",
            (self.scope, other_scope),
        ).fetchall()
        self.assertCountEqual(alerts, [(self.scope,), (other_scope,)])
        self.assertIsNone(self.evidence(self.now, other)[0])
