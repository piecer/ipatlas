"""Synthetic, read-only comparison of a bounded multi-file initial inventory."""
import io
import json
import os
import subprocess
import sys
import unittest
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_accounts import DOCKER, private_db

HEADER = b'vrf,ip,allocation,department_code\n'
AT = datetime(2024, 1, 1, tzinfo=UTC)
TARGETS = ['core=10.10.10.0/29', 'lab=10.10.10.2/32']
CLI = [sys.executable, '-B', '-m', 'importers.reconcile', '--as-of', '2024-01-01T00:00:00Z',
       '--scope', 'core=10.10.10.2/32', '--scope', 'lab=10.10.10.2/32']


def parts():
    return [io.BytesIO(HEADER + b'core,10.10.10.2,ASSIGNED,SEC\n'
                       b'lab,10.10.10.2,FREE,\ncore,10.10.10.3,ASSIGNED,DEV\n'
                       b'core,10.10.10.4,FREE,\n'),
            io.BytesIO(HEADER + b'core,10.10.10.3,invalid,\n'
                       b'core,10.10.10.5,RESERVED,IDC\ncore,10.10.10.6,FREE,\n'
                       b'core,10.11.10.1,FREE,\ncore,10.10.10.9,FREE,\n')]


class Admission(unittest.TestCase):
    def test_pin_before_start_and_refuse_partial_or_reordered_resume(self):
        from importers.reconcile import main

        with TemporaryDirectory() as directory, patch('ops.local.private_engine') as engine:
            paths = []
            for i, part in enumerate(parts()):
                path = Path(directory, str(i) + '.csv')
                path.write_bytes(part.getvalue())
                paths.append(str(path))
            with patch('sys.stdout', new_callable=io.StringIO) as out:
                self.assertEqual(main([*CLI[4:], '--manifest-only', *paths]), 0)
            report = json.loads(out.getvalue())
            self.assertEqual(set(report), {'mode', 'as_of', 'files', 'scopes', 'batch_sha256'})
            self.assertEqual(report['mode'], 'manifest')
            self.assertEqual([f['rows'] for f in report['files']], [4, 5])
            digest = report['batch_sha256']
            for changed in (paths[:1], paths[::-1], ['--scope', 'core=10.10.88.0/24', *paths]):
                with patch('sys.stderr', new_callable=io.StringIO) as err:
                    self.assertEqual(main([*CLI[4:], '--expect-batch', digest, *changed]), 2)
                    self.assertEqual(err.getvalue(), 'BATCH_MISMATCH\n')
            Path(paths[0]).write_bytes(parts()[0].getvalue().replace(b'\n', b'\r\n'))
            with patch('sys.stderr', new_callable=io.StringIO) as err:
                self.assertEqual(main([*CLI[4:], '--expect-batch', digest, *paths]), 2)
                self.assertEqual(err.getvalue(), 'BATCH_MISMATCH\n')
            engine.assert_not_called()

    def test_invalid_cli_batch_cannot_start_a_database_or_echo_records(self):
        from importers.reconcile import main

        with TemporaryDirectory() as directory, patch('ops.local.private_engine') as engine:
            good = Path(directory, 'source.csv')
            good.write_bytes(HEADER + b'core,10.10.10.2,ASSIGNED,SEC\n')
            bad = Path(directory, 'private-name.csv')
            bad.write_bytes(HEADER + b'private-value\n')
            link = good.with_suffix('.link')
            link.symlink_to(good)
            fifo = good.with_suffix('.fifo')
            os.mkfifo(fifo)
            for extra in [[good, bad], [link], [fifo], [directory], ['--apply', good],
                          ['--scope', 'core=10.10.10.0/24', good], ['--expect-batch', '0' * 64, good],
                          ['--as-of', '2024-01-01T00:00:00Z', good], ['--expect-batch', 'zz', good],
                          [good] * 17]:
                with self.subTest(case=str(extra)[:50]), patch('sys.stdout', new_callable=io.StringIO) as out, \
                        patch('sys.stderr', new_callable=io.StringIO) as err:
                    self.assertEqual(main([*CLI[4:], *map(str, extra)]), 2)
                    self.assertEqual(out.getvalue(), '')
                    self.assertNotIn('private', err.getvalue())
                    self.assertNotIn(directory, err.getvalue())
            engine.assert_not_called()

    def test_bad_scope_or_broken_file_stops_before_database_access(self):
        from importers.reconcile import compare

        for targets in [[], ['core=10.10.10.1/24'], ['core=10.10.0.0/15'], ['core=::/16'],
                        ['core=10.10.10.0/024'], ['core=10.10.0.0/16', *TARGETS], TARGETS * 2,
                        ['core=10.10.0.0/16', 'lab=10.10.0.0/16'], ['bad name=10.10.10.0/24']]:
            with self.subTest(targets=targets), self.assertRaisesRegex(ValueError, 'INVALID_SCOPE'):
                compare(None, parts(), scopes=targets, as_of=AT)
        for bad in (HEADER, b'wrong\n', HEADER + b'wrong,columns\n', HEADER + b'"open\n',
                    HEADER + b'\xff\n', HEADER + b'x' * 513):
            with self.subTest(bad=bad[:8]), self.assertRaises(ValueError):
                compare(None, [*parts(), io.BytesIO(bad)], scopes=TARGETS, as_of=AT)
        with self.assertRaisesRegex(ValueError, 'ROW_LIMIT'):
            compare(None, [*parts(), io.BytesIO(HEADER + b'core,10.10.10.2,FREE,\n' * 9992)],
                    scopes=TARGETS, as_of=AT)
        for n in (0, 17):
            with self.assertRaisesRegex(ValueError, 'FILE_LIMIT'):
                compare(None, [parts()[0] for _ in range(n)], scopes=TARGETS, as_of=AT)
        with self.assertRaisesRegex(ValueError, 'INVALID_AS_OF'):
            compare(None, parts(), scopes=TARGETS, as_of=AT.replace(tzinfo=None))


@unittest.skipUnless(DOCKER, 'requires a private PostgreSQL')
class Compare(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(private_db(synthetic=True))

    def setUp(self):
        import psycopg

        self.db = psycopg.connect(autocommit=True)
        self.addCleanup(self.db.close)

    def test_split_files_agree_on_accounting_and_never_write(self):
        from importers.reconcile import compare

        def counts():
            return self.db.execute('''SELECT (SELECT count(*) FROM ipam.address),
                    (SELECT count(*) FROM ipam.allocation), (SELECT count(*) FROM ipam.audit),
                    (SELECT count(*) FROM ipam.outbox), (SELECT count(*) FROM ipam.import_quarantine)''').fetchone()

        initial = counts()
        targets = [*TARGETS, 'core=10.10.12.0/24']
        inputs = [*parts(), io.BytesIO(HEADER + b'core,10.10.12.1,ASSIGNED,DEV\n')]
        result = compare(self.db, inputs, scopes=targets, as_of=AT)
        for stream in inputs:
            stream.seek(0)
        self.assertEqual(compare(self.db, inputs, scopes=targets, as_of=AT), result)
        self.assertEqual(initial, counts())
        self.assertEqual(result['rows'], 10)
        self.assertEqual(result['quarantine'], {'DUPLICATE_KEY': 2, 'OUTSIDE_MANAGEMENT': 1, 'OUT_OF_SCOPE': 1})
        self.assertEqual((result['accepted'], result['quarantined']), (6, 4))
        self.assertEqual((result['new'], result['unchanged'], result['changed']), (1, 3, 2))
        self.assertEqual(result['change_reasons'], {'ALLOCATION': 1, 'DEPARTMENT': 1})
        self.assertEqual((result['ledger_only'], result['ledger_quarantined']), (3, 1))
        self.assertEqual(result['ledger_rows'], 9)
        self.assertEqual(result['inserted'], 0)
        self.assertEqual(result['mode'], 'compare')
        self.assertNotIn('10.11.10.1', str(result))
        self.assertNotIn('invalid', str(result))
        self.assertEqual([(r['file'], r['line']) for r in result['issues'] if r['reason'] == 'DUPLICATE_KEY'],
                         [(1, 4), (2, 2)])
        self.assertEqual(len(result['files']), 3)
        flipped = compare(self.db, [io.BytesIO(p.getvalue()) for p in reversed(inputs)], scopes=targets, as_of=AT)
        self.assertNotEqual(result['batch_sha256'], flipped['batch_sha256'])
        for key in ('accepted', 'quarantine', 'changed', 'new', 'unchanged', 'ledger_only', 'ledger_quarantined'):
            self.assertEqual(result[key], flipped[key])
        self.assertEqual(result['status'], 'REVIEW')
        self.assertEqual(result['files'][0]['sha256'], sha256(inputs[0].getvalue()).hexdigest())
        with self.assertRaisesRegex(ValueError, 'BATCH_MISMATCH'):
            compare(None, parts(), scopes=targets, as_of=AT, expect_batch=result['batch_sha256'])

    def test_batch_identity_uses_the_selected_scopes_before_reading_inputs(self):
        from importers.reconcile import compare

        scopes = TARGETS.copy()

        def streams():
            scopes.clear()
            yield from parts()

        reference = compare(self.db, parts(), scopes=TARGETS, as_of=AT)
        actual = compare(self.db, streams(), scopes=scopes, as_of=AT, expect_batch=reference['batch_sha256'])
        self.assertEqual(actual, reference)

    def test_lifecycle_time_boundaries_and_missing_history_are_not_free(self):
        from importers.reconcile import compare

        db = self.db
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('branch','172.20.0.0/16')")
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('branch',1,'2020-01-01Z')")
        ids = dict(db.execute("INSERT INTO ipam.address(vrf,ip) SELECT 'branch', "
                              "'172.20.0.0'::inet+i FROM generate_series(0,3) i RETURNING ip-'172.20.0.0'::inet,id"))
        db.execute("INSERT INTO ipam.address_lifecycle(address_id,valid_from,valid_to) VALUES "
                   "(%s,'2020-01-01Z',NULL),(%s,'2020-01-01Z',%s)", (ids[0], ids[1], AT))
        db.execute("INSERT INTO ipam.allocation(address_id,state,department_code,valid_from,valid_to) VALUES "
                   "(%s,'ASSIGNED','DEV','2021-01-01Z',%s),(%s,'RESERVED','SEC',%s,NULL)",
                   (ids[0], AT, ids[0], AT))
        source = HEADER + (b'branch,172.20.0.0,RESERVED,SEC\nbranch,172.20.0.1,FREE,\n'
                           b'branch,172.20.0.2,FREE,\nbranch,172.20.0.4,ASSIGNED,UNKNOWN\n'
                           b'branch,172.20.0.5,DELETE,\nbranch,172.20.0.6,FREE,\n')

        def check(at):
            return compare(db, [io.BytesIO(source)], scopes=['branch=172.20.0.0/29'], as_of=at)

        now = check(AT)
        self.assertEqual(now['quarantine'], {'INCOMPLETE_HISTORY': 2, 'UNKNOWN_DEPARTMENT': 1, 'DELETE_REVIEW': 1})
        self.assertEqual((now['unchanged'], now['new'], now['changed']), (1, 1, 0))
        self.assertEqual((now['ledger_only'], now['ledger_incomplete'], now['ledger_quarantined']), (0, 1, 2))
        before = check(datetime(2023, 12, 31, 23, 59, 59, 999999, tzinfo=UTC))
        self.assertEqual(before['change_reasons'], {'ALLOCATION_AND_DEPARTMENT': 1})
        self.assertEqual(before['unchanged'], 1)
        db.execute("UPDATE ipam.allocation SET department_code='DEV' WHERE address_id=%s AND valid_from=%s",
                   (ids[0], AT))
        corrected = check(AT)
        self.assertEqual(now['batch_sha256'], corrected['batch_sha256'])
        self.assertEqual(corrected['change_reasons'], {'DEPARTMENT': 1})
        self.assertEqual(before, check(datetime(2023, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)))

    def test_refuse_partial_profile_and_leave_caller_transaction_intact(self):
        import psycopg

        from importers.reconcile import compare

        for target in ['core=10.11.0.0/16', 'absent=10.10.0.0/16']:
            with self.assertRaisesRegex(ValueError, 'INVALID_SCOPE'):
                compare(self.db, parts(), scopes=[target], as_of=AT)
        with self.db.transaction(force_rollback=True):
            with self.assertRaisesRegex(RuntimeError, 'IDLE_REQUIRED'):
                compare(self.db, parts(), scopes=TARGETS, as_of=AT)
            self.assertEqual(self.db.execute('SELECT 42').fetchone(), (42,))
        self.db.execute('CREATE ROLE snapshot_reader')
        self.db.execute('GRANT USAGE ON SCHEMA ipam, ipam_demo TO snapshot_reader')
        self.db.execute('GRANT SELECT ON ALL TABLES IN SCHEMA ipam, ipam_demo TO snapshot_reader')
        self.db.execute('ALTER TABLE ipam.address ENABLE ROW LEVEL SECURITY')
        try:
            self.db.execute('SET ROLE snapshot_reader')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                compare(self.db, parts(), scopes=TARGETS, as_of=AT)
        finally:
            self.db.execute('RESET ROLE')
            self.db.execute('ALTER TABLE ipam.address DISABLE ROW LEVEL SECURITY')
        self.db.execute('DELETE FROM ipam_demo.v2_marker')
        try:
            with self.assertRaisesRegex(RuntimeError, 'SYNTHETIC_REQUIRED'):
                compare(self.db, parts(), scopes=TARGETS, as_of=AT)
        finally:
            self.db.execute('INSERT INTO ipam_demo.v2_marker VALUES (true)')

    def test_readonly_snapshot_sees_a_late_correction_only_on_next_run(self):
        import psycopg
        from psycopg.rows import DictRow, dict_row

        from importers.reconcile import compare

        owner = self.db
        seen = []

        class Correction(psycopg.Cursor[DictRow]):
            def execute(self, query, *args, **kwargs):
                result = super().execute(query, *args, **kwargs)
                if 'FROM ipam.vrf v' in str(query):
                    seen.append(self.connection.execute('''SELECT current_setting('transaction_read_only') ro,
                        current_setting('transaction_isolation') isolation''').fetchone())
                    owner.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('lab','10.10.90.7')")
                return result

        def run(reader, digest=None):
            return compare(reader, [io.BytesIO(HEADER + b'lab,10.10.90.7,FREE,\n')],
                           scopes=['lab=10.10.90.7/32'], as_of=AT, expect_batch=digest)

        with psycopg.Connection[DictRow].connect(row_factory=dict_row) as reader:
            reader.cursor_factory = Correction
            first = run(reader)
            self.assertEqual(seen, [{'ro': 'on', 'isolation': 'repeatable read'}])
            self.assertEqual(first['new'], 1)
            self.assertEqual(reader.info.transaction_status, psycopg.pq.TransactionStatus.IDLE)
        self.assertEqual(run(owner, first['batch_sha256'])['quarantine'], {'INCOMPLETE_HISTORY': 1})

    def test_maximum_batch_and_bounded_evidence(self):
        from importers.reconcile import compare

        lines = [f'core,10.10.{32 + n // 256}.{n % 256},FREE,\n' for n in range(10000)]
        source = io.BytesIO(HEADER + ''.join(lines).encode())
        result = compare(self.db, [source], scopes=['core=10.10.0.0/16'], as_of=AT)
        self.assertEqual((result['rows'], result['accepted'], result['new']), (10000, 10000, 10000))
        self.assertEqual((len(result['issues']), result['issues_more']), (32, 9968))
        self.assertEqual((len(result['ledger_examples']), result['ledger_more']), (32, 224))
        self.assertLess(len(json.dumps(result)), 16384)

    def test_new_address_requires_history_for_the_most_specific_parent(self):
        from importers.reconcile import compare

        self.db.execute("INSERT INTO ipam.department VALUES ('NO-HISTORY', 'Test')")
        self.db.execute("INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) "
                        "VALUES ('core','10.10.77.5/32','NO-HISTORY','2021-01-01Z')")
        table = HEADER + (b'core,10.10.77.5,ASSIGNED,SEC\ncore,10.10.77.6,FREE,\n'
                          b'core,10.10.77.7,FREE,\ncore,10.10.77.7,ASSIGNED,WRONG\n')
        report = compare(self.db, [io.BytesIO(table)], scopes=['core=10.10.77.0/24'], as_of=AT)
        self.assertEqual(report['quarantine'], {'DUPLICATE_KEY': 2, 'INCOMPLETE_HISTORY': 1})
        self.assertEqual(report['new'], 1)
        self.assertEqual([r['line'] for r in report['issues']], [2, 3, 4, 5])

    def test_interrupted_read_restarts_at_the_same_input_without_a_checkpoint_write(self):
        import psycopg

        from importers.reconcile import compare

        class Interrupted(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                result = super().execute(query, *args, **kwargs)
                if 'ipam.ledger_at(' in str(query):
                    raise InterruptedError('stopped after ledger query')
                return result

        report = compare(self.db, parts(), scopes=TARGETS, as_of=AT)
        with psycopg.connect(cursor_factory=Interrupted) as db:
            with self.assertRaises(InterruptedError):
                compare(db, parts(), scopes=TARGETS, as_of=AT, expect_batch=report['batch_sha256'])
            self.assertEqual(db.info.transaction_status, psycopg.pq.TransactionStatus.IDLE)
            db.cursor_factory = psycopg.Cursor
            self.assertEqual(compare(db, parts(), scopes=TARGETS, as_of=AT,
                                     expect_batch=report['batch_sha256']), report)

    def test_cli_replay_without_ambient_database_or_apply(self):
        def invoke(*args, expected=0):
            result = subprocess.run([*CLI, *args], capture_output=True, timeout=90, check=False,
                                    env=dict(os.environ, PGHOSTADDR='invalid', PGSERVICE='invalid'))
            self.assertEqual(result.returncode, expected, result.stderr[:200])
            self.assertEqual(result.stderr, b'')
            return json.loads(result.stdout)

        with TemporaryDirectory() as directory:
            first, second = [Path(directory, name) for name in ('one.csv', 'two.csv')]
            first.write_bytes(HEADER + b'core,10.10.10.2,ASSIGNED,SEC\r\n')
            second.write_bytes(HEADER + b'lab,10.10.10.2,FREE,')
            manifest = invoke('--manifest-only', first, second)
            report = invoke('--expect-batch', manifest['batch_sha256'], first, second)
            self.assertEqual(report['batch_sha256'], manifest['batch_sha256'])
            self.assertEqual((report['status'], report['unchanged'], report['ledger_rows']), ('MATCH', 2, 2))
            self.assertEqual(report, invoke('--expect-batch', report['batch_sha256'], first, second))
            second.write_bytes(HEADER + b'lab,10.10.10.2,DELETE,\n')
            review = invoke(first, second, expected=1)
            self.assertEqual((review['ledger_only'], review['ledger_quarantined']), (0, 1))
            self.assertEqual(review['quarantine'], {'DELETE_REVIEW': 1})
            self.assertNotIn(directory, str(review))
