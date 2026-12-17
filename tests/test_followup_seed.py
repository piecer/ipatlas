"""Check the synthetic follow-up fixture on the existing mixed test database."""
import os
import unittest
from datetime import UTC, timedelta


@unittest.skipUnless(os.getenv('IPATLAS_MIXED_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes',
                     'needs isolated integrated demo')
class FollowupSeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.db = psycopg.connect()
        cls.addClassCleanup(cls.db.close)
        cls.seeded_at, = cls.db.execute('SELECT seeded_at FROM ipam_demo.mixed').fetchone()
        cls.cutover = cls.seeded_at.astimezone(UTC) - timedelta(hours=168)

    def at(self, hour):
        return self.cutover + timedelta(hours=hour)

    def test_refuse_an_unrelated_seed_before_creating_any_fixture(self):
        from ops.followup_seed import install

        with self.assertRaisesRegex(RuntimeError, 'synthetic mixed DB required'):
            install(self.db, self.cutover)

    def test_case_history_and_feed_cutoff(self):
        for table in ('ipam_demo.followup_case', 'ipam_demo.followup_feed'):
            self.assertIsNotNone(self.db.execute('SELECT to_regclass(%s)', (table,)).fetchone()[0], table)
        feed = self.db.execute('SELECT singleton, through_at FROM ipam_demo.followup_feed').fetchall()
        self.assertEqual(feed, [(True, self.seeded_at)])
        cases = self.db.execute('''SELECT id, kind, opened_at, closed_at
                                   FROM ipam_demo.followup_case ORDER BY id''').fetchall()
        self.assertEqual(cases, [(1, 'INQUIRY', self.at(1), self.at(24)),
                                 (2, 'MISJUDGMENT', self.at(24), None),
                                 (3, 'INQUIRY', self.at(48), self.at(72))])

    def test_lab_assignment_is_historical_and_end_exclusive(self):
        free = ('FREE', None, 0, None, None)
        assigned = ('ASSIGNED', 'DEV', 0, self.at(12), self.at(96))
        for hour, expected in ((0, free), (12, assigned), (24, assigned), (96, free), (168, free)):
            with self.subTest(hour=hour):
                rows = self.db.execute("""
                    SELECT allocation, using_department_code, address_version, valid_from, valid_to
                    FROM ipam.inventory_at('lab', '10.10.10.128/28', %s)
                    WHERE ip = '10.10.10.131'
                """, (self.at(hour),)).fetchall()
                self.assertEqual(rows, [expected])

    def test_feedback_constraints(self):
        from psycopg.errors import CheckViolation

        for statement in (
            'UPDATE ipam_demo.followup_case SET id = 0 WHERE id = 1',
            'UPDATE ipam_demo.followup_case SET id = 65 WHERE id = 1',
            "UPDATE ipam_demo.followup_case SET kind = 'OTHER' WHERE id = 1",
            "UPDATE ipam_demo.followup_case SET closed_at = opened_at - interval '1 second' WHERE id = 1",
            "UPDATE ipam_demo.followup_case SET opened_at = '-infinity' WHERE id = 1",
            "UPDATE ipam_demo.followup_case SET opened_at = '10000-01-01Z' WHERE id = 2",
            "UPDATE ipam_demo.followup_case SET closed_at = 'infinity' WHERE id = 2",
            'UPDATE ipam_demo.followup_feed SET singleton = false',
            "UPDATE ipam_demo.followup_feed SET through_at = '-infinity'",
            "UPDATE ipam_demo.followup_feed SET through_at = '10000-01-01Z'",
        ):
            with self.subTest(statement=statement), self.assertRaises(CheckViolation), self.db.transaction(force_rollback=True):
                self.db.execute(statement)
        with self.db.transaction(force_rollback=True):
            self.db.execute("INSERT INTO ipam_demo.followup_case VALUES (64, 'INQUIRY', %s, %s)",
                            (self.at(24), self.at(24)))
