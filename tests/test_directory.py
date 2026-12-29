"""Organization snapshot tests against the rollback-only ops.seed demo."""
import io
import os
import unittest
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from importers.directory import sync_directory


PILOT = Path(__file__).resolve().parents[1] / 'importers' / 'pilot-org.csv'
AT = datetime(2024, 1, 1, tzinfo=UTC)
TICK = timedelta(microseconds=1)


@unittest.skipUnless(os.getenv('IPAM_DISPOSABLE') == 'yes', 'requires disposable PostgreSQL')
class DirectoryTest(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.db = psycopg.connect()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)
        self.assertEqual(self.db.execute('SELECT synthetic FROM ipam_demo.v2_marker').fetchone(), (True,))
        self.pilot = PILOT.read_bytes()

    def sync(self, data, at=AT):
        return sync_directory(self.db, io.BytesIO(data), at)

    def state(self):
        return (self.db.execute('SELECT * FROM ipam.department ORDER BY code').fetchall(),
                self.db.execute('SELECT * FROM ipam.department_history ORDER BY code, valid_from').fetchall())

    def protected(self):
        return [self.db.execute(f'SELECT * FROM ipam.{table} ORDER BY 1, 2').fetchall()
                for table in ('access_group', 'access_grant', 'address', 'allocation', 'prefix')]

    def test_retired_codes_are_not_required_or_recycled_by_a_snapshot(self):
        self.sync(self.pilot, AT - 2 * TICK)
        self.db.execute("INSERT INTO ipam.department(code,name,deleted_at) VALUES ('OLD','과거',%s)", (AT,))
        self.db.execute("""INSERT INTO ipam.department_history(code,name,valid_from,valid_to)
                           VALUES ('OLD','과거',%s,%s)""", (AT - TICK, AT))
        before = self.state()
        rename = self.pilot.replace('망운영팀'.encode(), b'Network')
        for data, at in ((rename, AT - TICK), (self.pilot, AT - TICK), (rename, AT),
                         (self.pilot + b'NEW,New team,\n', AT)):
            with self.assertRaisesRegex(ValueError, 'STALE_DIRECTORY'):
                self.sync(data, at)
        self.assertEqual(self.sync(self.pilot, AT)['unchanged'], 7)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.sync(rename, AT + TICK)['changed'], 1)
        before = self.state()
        with self.assertRaisesRegex(ValueError, 'RETIRED_DEPARTMENT'):
            self.sync(self.pilot.rstrip() + b'\nOLD,reused,\n', AT + 2 * TICK)
        self.assertEqual(before, self.state())

    def test_pilot_as_of_and_replay(self):
        from ops.seed import CODES

        before = self.state()
        protected = self.protected()
        report = self.sync(self.pilot)
        self.assertEqual(report, dict(inserted=0, changed=5, unchanged=2, rows=7))
        self.assertTrue(all(type(n) is int for n in report.values()))
        current = self.state()
        self.assertCountEqual(current[0], [(code, '정보보안팀' if code == 'SEC' else name, None)
                                           for name, code in CODES.items()])
        self.assertEqual(len(current[1]), len(before[1]) + 5)
        parents = {'NET': None, 'DEV': None, 'IDC': 'NET', 'SEC': 'NET', 'BIZ': 'NET',
                   'LAB': 'DEV', 'QA': 'DEV'}
        for at, expected_name, hierarchy in [(AT - TICK, '보안팀', dict.fromkeys(parents)),
                                              (AT, '정보보안팀', parents)]:
            self.assertEqual(self.db.execute("""SELECT department_code, department, history_complete
                FROM ipam.ledger_at('core', '10.10.10.2/32', %s)""", (at,)).fetchall(),
                             [('SEC', expected_name, True)])
            self.assertCountEqual(self.db.execute("""SELECT code, parent_code FROM ipam.department_history
                WHERE tstzrange(valid_from, valid_to, '[)') @> %s""", (at,)).fetchall(), hierarchy.items())
        for at in (AT.astimezone(timezone(timedelta(hours=9))), AT + TICK):
            self.assertEqual(self.sync(self.pilot, at), dict(inserted=0, changed=0, unchanged=7, rows=7))
            self.assertEqual(self.state(), current)
        self.assertEqual(self.protected(), protected)
        self.db.rollback()
        self.assertEqual(self.state(), before)

    def test_forward_references_at_capacity_and_parent_move(self):
        extra = ''.join(f'D{i},"Team, {i}",D{i+1}\n' for i in range(248)) + 'D248,Root,\n'
        data = self.pilot + extra.encode()
        with self.assertRaises(ValueError):
            self.sync(data + b'EXTRA,Overflow,\n')
        self.assertEqual(self.sync(data), dict(inserted=249, changed=5, unchanged=2, rows=256))
        self.assertEqual(self.sync(data)['unchanged'], 256)
        moved = data.replace(b',D1\n', b',DEV\n')
        self.assertEqual(self.sync(moved, AT + TICK), dict(inserted=0, changed=1, unchanged=255, rows=256))
        self.assertEqual(self.db.execute("""SELECT name, parent_code, valid_from, valid_to
            FROM ipam.department_history WHERE code='D0' ORDER BY valid_from""").fetchall(),
                         [('Team, 0', 'D1', AT, AT + TICK), ('Team, 0', 'DEV', AT + TICK, None)])

    def test_reject_invalid_input_before_database_access(self):
        header = b'code,name,parent_code\n'
        invalid = [b'', header, b'name,code,parent_code\nA,B,\n', header + b'\n',
                   header + b'A,a\n', header + b'A,a,,\n', header + b'A,\xff,\n',
                   header + b'A,"wrong,\n', header + b'A,"line\nbreak",\n',
                   header + b',a,\n', header + b'A a,a,\n', header + b'A,name,?\n',
                   header + b'A' * 65 + b',a,\n', header + b'A,a,\nA,b,\n',
                   header + b'A,a,A\n', header + b'A,a,B\n', header + b'A,a,B\nB,b,C\nC,c,A\n',
                   header + b''.join(f'D{i},a,\n'.encode() for i in range(257))]
        for name in ('', ' ', ' bad', 'bad ', 'a\x00b', 'a\tb', 'a\x7fb', 'a\u202eb', 'a\u200bb',
                     '=1', '+1', '-1', '@x', '＝1', '<script>', 'a"b', 'a' * 129, 'a' * 513):
            invalid.append(header + f'A,{name},\n'.encode())
        for i, data in enumerate(invalid):
            with self.subTest(case=i), self.assertRaises(ValueError):
                sync_directory(None, io.BytesIO(data), AT)
        for when in (None, AT.replace(tzinfo=None)):
            with self.assertRaises(ValueError):
                sync_directory(None, io.BytesIO(self.pilot), when)
        with patch.dict(os.environ, IPAM_DISPOSABLE='no'), self.assertRaises(ValueError):
            self.sync(self.pilot)

    def test_conflicting_replays_omissions_and_future_are_atomic(self):
        self.sync(self.pilot)
        before = self.state()
        rename = self.pilot.replace('망운영팀'.encode(), b'Network')
        omit = self.pilot.replace('QA,인프라검증팀,DEV\n'.encode(), b'')
        future, = self.db.execute("SELECT clock_timestamp() + interval '1 day'").fetchone()
        for data, at in ((omit, AT + TICK), (rename, AT), (rename, AT - TICK),
                         (self.pilot, AT - TICK), (self.pilot, future),
                         (self.pilot + b'NEW,New team,\n', AT)):
            with self.subTest(at=at), self.assertRaises(ValueError):
                self.sync(data, at)
            self.assertEqual(self.state(), before)
        self.assertEqual(self.sync(rename, AT + TICK)['changed'], 1)
        with self.assertRaises(ValueError):
            self.sync(self.pilot, AT)
        self.assertEqual(self.sync(rename, AT + TICK)['unchanged'], 7)

    def test_does_not_overwrite_scheduled_or_missing_history(self):
        self.db.execute("UPDATE ipam.department_history SET valid_to=%s WHERE code='QA'", (AT + TICK,))
        for scheduled in (False, True):
            if scheduled:
                self.db.execute("""INSERT INTO ipam.department_history(code, name, valid_from)
                    SELECT code, name, %s FROM ipam.department WHERE code='QA'""", (AT + TICK,))
            before = self.state()
            with self.assertRaises(ValueError):
                self.sync(self.pilot)
            self.assertEqual(self.state(), before)

    def test_late_database_failure_rolls_back_only_the_import(self):
        import psycopg

        before = self.state()
        self.db.execute("""CREATE FUNCTION pg_temp.fail_directory() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'history write failed'; END $$""")
        self.db.execute("""CREATE TRIGGER fail_directory BEFORE INSERT ON ipam.department_history
            FOR EACH ROW WHEN (NEW.code='SEC') EXECUTE FUNCTION pg_temp.fail_directory()""")
        with self.assertRaisesRegex(psycopg.errors.RaiseException, 'history write failed'):
            self.sync(self.pilot)
        self.assertEqual(self.state(), before)
        self.db.execute('DROP TRIGGER fail_directory ON ipam.department_history')
        self.assertEqual(self.sync(self.pilot)['changed'], 5)

    def test_first_call_does_not_commit_and_holds_writer_locks(self):
        import psycopg

        before = self.state()
        self.db.rollback()
        self.sync(self.pilot)
        with psycopg.connect() as observer:
            self.assertEqual(observer.execute('SELECT * FROM ipam.department ORDER BY code').fetchall(), before[0])
            for table in ('department', 'department_history'):
                with self.assertRaises(psycopg.errors.LockNotAvailable), observer.transaction():
                    observer.execute(f'LOCK TABLE ipam.{table} IN ROW EXCLUSIVE MODE NOWAIT')
        self.db.rollback()
        self.assertEqual(self.state(), before)
        self.db.rollback()
        self.db.autocommit = True
        with self.assertRaises(ValueError):
            self.sync(self.pilot)
