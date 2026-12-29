"""Bounded initial inventory import; no dependencies during test discovery."""

import io
import json
import os
import subprocess
import sys
import unittest
from datetime import UTC, datetime
from importlib.util import find_spec
from uuid import uuid4

from tests.vrf_fixture import insert_vrf


HEADER = b"vrf,ip,allocation,department_code\n"
WHEN = datetime(2024, 1, 1, tzinfo=UTC)


@unittest.skipUnless(os.getenv("IPAM_DISPOSABLE") == "yes", "requires disposable PostgreSQL")
class ImportTest(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.db = psycopg.connect("")
        self.addCleanup(self.db.close)
        self.a = "csv-" + uuid4().hex
        self.b = self.a + "-other"
        self.code = "ops-" + uuid4().hex
        for vrf in (self.a, self.b):
            insert_vrf(self.db, vrf, '10.3.0.0/16')
        self.db.execute("INSERT INTO ipam.policy_history(vrf, version, valid_from) "
                        "VALUES (%s, 3, %s), (%s, 4, %s)", (self.a, WHEN, self.b, WHEN))
        self.db.execute("INSERT INTO ipam.department VALUES (%s, 'ops')", (self.code,))
        self.db.execute("INSERT INTO ipam.department_history(code, name, valid_from) "
                        "VALUES (%s, 'ops', %s)", (self.code, WHEN))
        self.rows = (f"{self.a},10.3.4.5,ASSIGNED,{self.code}\n"
                     f"{self.b},10.3.4.5,FREE,\n"
                     f"{self.b},10.3.4.6,BLOCKED,\n"
                     f"{self.b},10.3.4.7,RESERVED,{self.code}\n")

    def load(self, rows, **kwargs):
        self.assertIsNotNone(find_spec("importers"), "missing CSV importer")
        from importers.ledger import import_csv

        return import_csv(self.db, io.BytesIO(HEADER + rows.encode()), as_of=WHEN, **kwargs)

    def test_dry_run_reconciles_source_keys_without_writing(self):
        report = self.load(self.rows)
        self.assertEqual(report["mode"], "dry-run")
        self.assertEqual(report["rows"], 4)
        self.assertEqual(report["would_insert"], 4)
        self.assertEqual(report["inserted"], 0)
        self.assertEqual(report["unchanged"], 0)
        self.assertEqual(report["quarantine"], [])
        self.assertEqual(report["differences"], 4)
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.address WHERE vrf IN (%s, %s)",
                                         (self.a, self.b)).fetchone(), (0,))

    def test_apply_reconciles_and_replay_is_a_noop(self):
        for attempt in range(2):
            report = self.load(self.rows, apply=True)
            self.assertEqual(report["mode"], "apply")
            self.assertEqual(report["rows"], 4)
            self.assertEqual(report["quarantine"], [])
            self.assertEqual(report["differences"], 0)
            self.assertEqual(report["inserted"], 0 if attempt else 4)
            self.assertEqual(report["unchanged"], 4 if attempt else 0)
            self.assertEqual(sum(group["ledger"] for group in report["reconciliation"]), 4)
            self.assertEqual(sum(group["source"] for group in report["reconciliation"]), 4)
            self.assertEqual(self.db.execute(
                "SELECT a.vrf, host(a.ip), a.version, u.after_data->>'allocation', "
                "u.after_data->>'policy_version', c.valid_from FROM ipam.address a "
                "JOIN ipam.address_lifecycle c ON c.address_id = a.id "
                "JOIN ipam.audit u ON (u.address_id, u.version) = (a.id, a.version) "
                "JOIN ipam.outbox o ON o.audit_id = u.id WHERE a.vrf IN (%s, %s) "
                "ORDER BY a.vrf, a.ip", (self.a, self.b)).fetchall(), [
                    (self.a, "10.3.4.5", 1, "ASSIGNED", "3", WHEN),
                    (self.b, "10.3.4.5", 1, "FREE", "4", WHEN),
                    (self.b, "10.3.4.6", 1, "BLOCKED", "4", WHEN),
                    (self.b, "10.3.4.7", 1, "RESERVED", "4", WHEN),
                ])
        preview = self.load(self.rows)
        self.assertEqual((preview["would_insert"], preview["differences"]), (0, 0))
        self.assertEqual(self.db.execute(
            "SELECT allocation, department_code, history_complete FROM ipam.ledger_at(%s, '10.3.4.5/32', %s)",
            (self.a, WHEN)).fetchall(), [("ASSIGNED", self.code, True)])
        self.assertEqual(self.load(f"{self.a},10.3.4.5,FREE,\n")["quarantine"],
                         [{"line": 2, "reason": "CONFLICT"}])

    def test_backdated_import_cannot_extend_a_retired_department(self):
        if not self.db.execute("SELECT to_jsonb(d) ? 'deleted_at' FROM ipam.department d WHERE code=%s",
                               (self.code,)).fetchone()[0]:
            self.skipTest("department retirement requires migration 029")
        from api.department_lifecycle import change

        existing = f"{self.a},10.3.4.8,ASSIGNED,{self.code}\n"
        self.load(existing, apply=True)
        self.db.execute("UPDATE ipam.allocation SET valid_to='2024-01-02Z' WHERE department_code=%s", (self.code,))
        self.db.execute("INSERT INTO ipam.prefix VALUES (%s,'10.3.4.5/32',%s,%s,'2024-01-02Z')",
                        (self.b, self.code, WHEN))
        change(self.db, {"op": "delete_department", "code": self.code}, {"code": self.code, "name": "ops"})
        rows = self.rows + existing
        preview = self.load(rows)
        applied = self.load(rows, apply=True)
        self.assertEqual(self.db.execute("""SELECT host(ip) FROM unnest(%s::text[]) v(vrf)
            CROSS JOIN LATERAL ipam.ledger_at(v.vrf, '10.3.4.0/24', statement_timestamp()) l
            WHERE NOT history_complete""", ([self.a, self.b],)).fetchall(), [])
        replay = self.load(rows, apply=True)
        for report in (preview, applied, replay):
            self.assertEqual(report["quarantine"], [{"line": 2, "reason": "UNKNOWN_DEPARTMENT"},
                                                    {"line": 5, "reason": "UNKNOWN_DEPARTMENT"},
                                                    {"line": 6, "reason": "CONFLICT"}])
        self.assertEqual((preview["would_insert"], applied["inserted"], replay["unchanged"]), (2, 2, 2))
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.import_quarantine WHERE source_sha256=%s",
                                         (applied["source_sha256"],)).fetchone(), (3,))
        self.assertEqual(self.db.execute("""SELECT department_code, history_complete
            FROM ipam.ledger_at(%s, '10.3.4.8/32', %s)""", (self.a, WHEN)).fetchone(), (self.code, True))

    def test_apply_fences_department_writers_until_caller_rollback(self):
        import psycopg

        self.load(self.rows, apply=True)
        with psycopg.connect() as other:
            lock = "LOCK TABLE ipam.department IN ROW EXCLUSIVE MODE NOWAIT"
            with self.assertRaises(psycopg.errors.LockNotAvailable), other.transaction():
                other.execute(lock)
            self.db.rollback()
            other.execute(lock)

    def test_pinned_snapshot_allows_preview_but_not_apply(self):
        self.db.rollback()
        self.db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        self.assertEqual(self.load(self.rows)["mode"], "dry-run")
        with self.assertRaisesRegex(RuntimeError, "READ_COMMITTED_REQUIRED"):
            self.load(self.rows, apply=True)

    def test_missing_duplicate_and_unknown_rows_are_quarantined_once(self):
        unversioned = self.b + "-gap"
        insert_vrf(self.db, unversioned, '10.3.0.0/16')
        self.db.execute("INSERT INTO ipam.department VALUES (%s, 'no history')", (unversioned,))
        self.db.execute("INSERT INTO ipam.prefix VALUES (%s, '10.3.5.1/32', %s, %s, NULL)",
                        (self.a, unversioned, WHEN))
        rows = (f",10.3.4.1,FREE,\n"
                f"{self.a},10.3.4.2,FREE,\n"
                f"{self.a},10.3.4.2,ASSIGNED,{self.code}\n"
                f"{self.a},10.3.4.3,RESERVED,{self.code}-no\n"
                f"{self.a}-absent,10.3.4.4,FREE,\n"
                f"{unversioned},10.3.4.4,FREE,\n"
                f"{self.b},10.3.4.3,ASSIGNED,{unversioned}\n"
                f"{self.a},10.3.5.1,ASSIGNED,{self.code}\n"
                f"{self.b},10.3.4.2,FREE,\n")
        reasons = ["MISSING_VRF", "DUPLICATE_KEY", "DUPLICATE_KEY", "UNKNOWN_DEPARTMENT",
                   "UNKNOWN_VRF", "MISSING_POLICY", "UNKNOWN_DEPARTMENT", "UNKNOWN_DEPARTMENT"]
        for apply in (False, True, True):
            report = self.load(rows, apply=apply)
            self.assertEqual(report["quarantine"], [{"line": i, "reason": reason}
                                                    for i, reason in enumerate(reasons, 2)])
            self.assertEqual(report["rows"], 9)
            self.assertEqual(report["accepted"] + report["quarantined"], 9)
            self.assertEqual(report["accepted"], 1)
            self.assertEqual(self.db.execute(
                "SELECT line_no, reason FROM ipam.import_quarantine WHERE source_sha256 = %s "
                "AND as_of = %s ORDER BY line_no", (report["source_sha256"], WHEN)).fetchall(),
                list(enumerate(reasons, 2)) if apply else [])
        self.assertEqual(self.db.execute("SELECT vrf, host(ip) FROM ipam.address WHERE vrf IN (%s, %s)",
                                         (self.a, self.b)).fetchall(), [(self.b, "10.3.4.2")])

    def test_invalid_fields_never_create_an_address_or_rescue_a_duplicate(self):
        rows = (f"{self.a},10.3.4.1,FREE,{self.code}\n"
                f"{self.a},10.3.4.2,ASSIGNED,\n"
                f"{self.a},10.3.4.3,RESERVED,\n"
                f"{self.a},10.3.4.4,BOGUS,\n"
                f"{self.a},10.3.4.5,FREE,\n"
                f"{self.a},10.3.4.5,invalid,\n"
                f"{self.a},10.3.4.6/32,FREE,\n"
                f"{self.a},::1,FREE,\n"
                f"{self.a},10.3.04.7,FREE,\n"
                f"{self.a},10.3.4.8,ASSIGNED,ops\x00\n"
                f" {self.a},10.3.4.9,FREE,\n")
        report = self.load(rows, apply=True)
        self.assertEqual([q["reason"] for q in report["quarantine"]], [
            "UNEXPECTED_DEPARTMENT", "MISSING_DEPARTMENT", "MISSING_DEPARTMENT", "INVALID_ALLOCATION",
            "DUPLICATE_KEY", "DUPLICATE_KEY", "INVALID_IP", "INVALID_IP", "INVALID_IP",
            "INVALID_DEPARTMENT", "INVALID_VRF",
        ])
        self.assertEqual(report["inserted"], 0)
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.address WHERE vrf = %s",
                                         (self.a,)).fetchone(), (0,))

    def test_readback_mismatch_rolls_back_quarantine_and_ledger_together(self):
        # Transaction-local fault: the state at WHEN still matches but the
        # lifecycle begins earlier than the source. Counts alone miss this.
        self.db.execute("""
            CREATE FUNCTION pg_temp.shift_start() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                NEW.valid_from := NEW.valid_from - interval '1 hour';
                RETURN NEW;
            END $$
        """)
        self.db.execute("CREATE TRIGGER shift_start BEFORE INSERT ON ipam.address_lifecycle "
                        "FOR EACH ROW EXECUTE FUNCTION pg_temp.shift_start()")
        rows = self.rows + ",10.3.4.0,FREE,\n"
        source = self.load(rows)["source_sha256"]
        with self.assertRaisesRegex(RuntimeError, "LEDGER_MISMATCH"):
            self.load(rows, apply=True)
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.address WHERE vrf IN (%s, %s)",
                                         (self.a, self.b)).fetchone(), (0,))
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.import_quarantine "
                                         "WHERE source_sha256 = %s", (source,)).fetchone(), (0,))

    def test_cli_defaults_to_dry_run_and_never_prints_rejected_records(self):
        args = [sys.executable, "-m", "importers.ledger", "--as-of", "2024-01-01T00:00:00Z"]
        data = HEADER + f"{self.a}-unknown,10.9.8.7,FREE,\n".encode()
        result = subprocess.run(args, input=data, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["mode"], "dry-run")
        self.assertEqual(output["quarantine"], [{"line": 2, "reason": "UNKNOWN_VRF"}])
        self.assertNotIn(self.a.encode(), result.stdout + result.stderr)
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.import_quarantine "
                                         "WHERE source_sha256 = %s", (output["source_sha256"],)).fetchone(), (0,))


class AdmissionTest(unittest.TestCase):
    def test_cli_requires_explicit_apply_opt_in_and_utc_time(self):
        for flags, reason in [(["--as-of", "2024-01-01T00:00:00Z", "--apply"], b"IPAM_DISPOSABLE"),
                              (["--as-of", "2024-01-01"], b"INVALID_AS_OF")]:
            result = subprocess.run([sys.executable, "-m", "importers.ledger", *flags], input=HEADER,
                                    env=dict(os.environ, IPAM_DISPOSABLE="no"), capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertIn(reason, result.stderr)

    def test_raw_limits_and_structure_precede_db_access(self):
        from importers.ledger import import_csv

        row = b"vrf,10.1.2.3,FREE,\n"
        for data, reason in [
            (b"", "INVALID_HEADER"), (HEADER, "EMPTY_INPUT"),
            (HEADER.replace(b"ip,", b"vrf,"), "INVALID_HEADER"),
            (HEADER + row + b"one,two\n", "INVALID_CSV"),
            (HEADER + row + b'"unclosed\n' + row, "INVALID_CSV"),
            (HEADER + row + b"\xff\n", "INVALID_ENCODING"),
            (HEADER + row + b"x" * 513, "LINE_LIMIT"),
            (HEADER + row * 10_001, "ROW_LIMIT"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                import_csv(None, io.BytesIO(data), as_of=WHEN, apply=True)
        with self.assertRaisesRegex(ValueError, "INVALID_AS_OF"):
            import_csv(None, io.BytesIO(HEADER + row), as_of=WHEN.replace(tzinfo=None))
        with self.assertRaisesRegex(ValueError, "INVALID_MODE"):
            import_csv(None, io.BytesIO(HEADER + row), as_of=WHEN, apply="false")

    def test_maximum_inclusive_and_no_unbounded_read(self):
        from importers.ledger import _read

        class Bounded(io.BytesIO):
            def __iter__(self):
                raise AssertionError("iteration permits an unbounded line")

            def read(self, size=-1):
                raise AssertionError("requires bounded readline")

            def readline(self, size=-1):
                if not 0 < size <= 513:
                    raise AssertionError("unbounded read")
                return super().readline(size)

        row = b"vrf,10.1.2.3,FREE,\n"
        last = row[:-1].ljust(511, b"x") + b"\n"
        _, count, candidates, issues = _read(Bounded(HEADER + row * 9_999 + last))
        self.assertEqual((count, len(candidates), len(issues)), (10_000, 0, 10_000))
