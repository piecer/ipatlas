"""PostgreSQL acceptance tests on a migrated, disposable database."""

import os
import unittest
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from tests.vrf_fixture import insert_vrf


START = datetime(2020, 1, 1, tzinfo=UTC)
CHANGE = datetime(2021, 1, 1, tzinfo=UTC)
END = datetime(2022, 1, 1, tzinfo=UTC)
TICK = timedelta(microseconds=1)


@unittest.skipUnless(os.getenv("IPAM_DISPOSABLE") == "yes", "requires disposable PostgreSQL")
class LedgerTest(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.db = psycopg.connect("")
        self.addCleanup(self.db.close)  # Roll back test fixtures, even on assertion failure.
        self.vrf = "ledger-" + uuid4().hex
        insert_vrf(self.db, self.vrf, '10.2.0.0/16')
        self.addr = self.db.execute(
            "INSERT INTO ipam.address(vrf, ip, version) VALUES (%s, '10.2.3.4', 7) RETURNING id",
            (self.vrf,),
        ).fetchone()[0]

    def at(self, instant, net="10.2.3.4/32"):
        cur = self.db.execute("SELECT * FROM ipam.ledger_at(%s, %s, %s)", (self.vrf, net, instant))
        rows = cur.fetchall()
        self.assertEqual(len(rows), 1)
        return dict(zip([column.name for column in cur.description], rows[0], strict=True))

    def test_lifecycle_and_policy_gaps_are_not_managed_free(self):
        self.assertIsNotNone(self.db.execute(
            "SELECT to_regprocedure('ipam.ledger_at(text,cidr,timestamptz)')"
        ).fetchone()[0], "missing versioned ledger")
        self.assertFalse(self.at(START)["history_complete"])
        self.db.execute("INSERT INTO ipam.address_lifecycle(address_id, valid_from, valid_to) "
                        "VALUES (%s, %s, %s)", (self.addr, START, END))
        self.assertFalse(self.at(START)["history_complete"])
        self.db.execute("INSERT INTO ipam.policy_history(vrf, version, valid_from, valid_to) "
                        "VALUES (%s, 1, %s, %s), (%s, 2, %s, NULL)",
                        (self.vrf, START - TICK, CHANGE, self.vrf, CHANGE + TICK))
        self.assertFalse(self.at(START - TICK)["history_complete"])
        self.assertFalse(self.at(CHANGE)["history_complete"])
        self.assertFalse(self.at(END)["history_complete"])
        self.assertIsNone(self.at(END)["allocation"], "retired is not FREE")
        for instant, version in ((START, 1), (CHANGE - TICK, 1), (CHANGE + TICK, 2), (END - TICK, 2)):
            row = self.at(instant)
            self.assertTrue(row["history_complete"])
            self.assertEqual((row["policy_version"], row["address_version"]), (version, 7))
            self.assertEqual(row["allocation"], "FREE")
            for key in ("department_code", "department", "origin", "matched_prefix", "purpose",
                        "valid_from", "valid_to", "managing_department_code", "using_department_code"):
                self.assertIsNone(row[key])

    def test_as_of_ownership_and_names_do_not_fall_back_across_gaps(self):
        m, o = self.vrf + "-m", self.vrf + "-o"
        self.db.execute("INSERT INTO ipam.department VALUES (%s, 'today'), (%s, 'other')", (m, o))
        self.db.execute("INSERT INTO ipam.address_lifecycle(address_id, valid_from) VALUES (%s, %s)",
                        (self.addr, START))
        self.db.execute("INSERT INTO ipam.policy_history(vrf, version, valid_from) VALUES (%s, 0, %s)",
                        (self.vrf, START))
        self.db.execute("INSERT INTO ipam.prefix VALUES (%s, '10.0.0.0/8', %s, %s, NULL), "
                        "(%s, '10.2.3.0/25', %s, %s, %s)",
                        (self.vrf, o, START, self.vrf, m, START, END))
        self.db.execute("INSERT INTO ipam.allocation VALUES "
                        "(%s, 'ASSIGNED', NULL, 'inherit', %s, %s), "
                        "(%s, 'ASSIGNED', %s, 'override', %s, %s), "
                        "(%s, 'RESERVED', %s, 'hold', %s, NULL)",
                        (self.addr, START, CHANGE, self.addr, o, CHANGE, END, self.addr, m, END))
        self.assertFalse(self.at(CHANGE)["history_complete"], "v1 names give no historical evidence")
        self.db.execute("INSERT INTO ipam.department_history(code, name, parent_code, valid_from, valid_to) "
                        "VALUES (%s, 'old', NULL, %s, %s), (%s, 'new', %s, %s, NULL)",
                        (m, START, CHANGE, m, o, CHANGE))
        before = self.at(CHANGE - TICK, "10.2.3.0/25")
        self.assertTrue(before["history_complete"])
        self.assertEqual((before["using_department_code"], before["using_department_name"],
                          before["department"], before["origin"]), (m, "old", "old", "prefix"))
        gap = self.at(CHANGE)
        self.assertFalse(gap["history_complete"])
        self.assertIsNone(gap["department"])
        self.assertIsNone(gap["using_department_name"])
        self.db.execute("INSERT INTO ipam.department_history(code, name, valid_from) "
                        "VALUES (%s, 'ops', %s)", (o, START))
        now = self.at(CHANGE)
        self.assertTrue(now["history_complete"])
        self.assertEqual((now["managing_department_code"], now["managing_department_name"],
                          str(now["matched_prefix"])), (m, "new", "10.2.3.0/25"))
        self.assertEqual((now["using_department_code"], now["using_department_name"], now["origin"],
                          now["department_code"], now["department"]), (o, "ops", "override", o, "ops"))
        self.assertEqual((now["allocation"], now["purpose"], now["valid_from"], now["valid_to"]),
                         ("ASSIGNED", "override", CHANGE, END))
        hold = self.at(END)
        self.assertTrue(hold["history_complete"])
        self.assertEqual((hold["managing_department_code"], hold["using_department_code"],
                          hold["using_department_name"], hold["department_code"]), (o, None, None, m))
        self.db.execute("UPDATE ipam.department_history SET valid_to = %s WHERE code = %s", (END, o))
        self.assertFalse(self.at(END)["history_complete"], "missing manager even with override")

    def test_no_overlapping_history_and_adjacent_intervals_allowed(self):
        from psycopg.errors import CheckViolation, ExclusionViolation

        self.db.execute("INSERT INTO ipam.department VALUES (%s, 'manager')", (self.vrf,))
        for statement, key in [
            ("INSERT INTO ipam.address_lifecycle(address_id, valid_from, valid_to) "
             "VALUES (%s, %s, %s)", self.addr),
            ("INSERT INTO ipam.department_history(code, name, valid_from, valid_to) "
             "VALUES (%s, 'manager', %s, %s)", self.vrf),
            ("INSERT INTO ipam.policy_history(vrf, version, valid_from, valid_to) "
             "VALUES (%s, 1, %s, %s)", self.vrf),
        ]:
            with self.subTest(statement=statement):
                self.db.execute(statement, (key, START, CHANGE))
                second = statement.replace(", 1,", ", 2,")
                with self.assertRaises(CheckViolation), self.db.transaction():
                    self.db.execute(second, (key, CHANGE, CHANGE))
                with self.assertRaises(ExclusionViolation), self.db.transaction():
                    self.db.execute(second, (key, CHANGE - TICK, END))
                self.db.execute(second, (key, CHANGE, None))
                with self.assertRaises(ExclusionViolation), self.db.transaction():
                    self.db.execute(second.replace(", 2,", ", 3,"), (key, END, None))
