"""R1: check a bounded pseudonymous CSV batch offline, not ledger truth."""
import json
import subprocess
import sys
import unittest
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PLAN = {**json.loads((ROOT / 'docs/R1-Scope-Example.json').read_bytes()), 'expected_keys': 2}
AT = '2024-01-01T00:00:00Z'
ARGS = ('--vrf', 'east', '--as-of', AT)
HEADER = b'vrf,ip,allocation,department_code\n'


def cli(*args, plan=PLAN, module='ops.pilot_ledger'):
    return subprocess.run([sys.executable, '-BS', '-m', module, *args], cwd=ROOT,
                          input=plan if isinstance(plan, bytes) else json.dumps(plan).encode(),
                          capture_output=True, timeout=10, check=False)


class PilotLedger(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.first = self.folder / 'first.csv'
        self.second = self.folder / 'second.csv'
        self.first.write_bytes(HEADER + b'east,192.0.2.7,ASSIGNED,PRIVATE\r\n')
        self.second.write_bytes(HEADER + b'east,192.0.2.8,FREE,\n')

    def test_same_batch_as_m2_without_identifiers_or_a_database(self):
        files = [self.first, self.second]
        manifest = cli('--manifest-only', '--scope', 'east=192.0.2.0/24', '--as-of', AT,
                       *files, module='importers.reconcile')
        self.assertEqual(manifest.returncode, 0, manifest.stderr)
        digest = json.loads(manifest.stdout)['batch_sha256']
        self.assertNotIn('quarantine', json.loads(manifest.stdout))
        checked = cli(*ARGS, *files)
        self.assertEqual((checked.returncode, checked.stderr), (0, b''))
        self.assertEqual(json.loads(checked.stdout), {
            'mode': 'offline', 'status': 'INPUT_OK', 'issues': [], 'field_acceptance': 'NOT_CHECKED',
            'ledger_comparison': 'NOT_CHECKED', 'expected_keys': 2,
            'sample': {'files': 2, 'batch_sha256': digest, 'rows': 2, 'in_scope_keys': 2,
                       'candidates': 2, 'verify_keys': 1, 'quarantined': 0, 'quarantine': {}},
        })
        again = cli(*ARGS, '--expect-batch', digest, *files)
        self.assertEqual((again.returncode, again.stdout, again.stderr), (0, checked.stdout, b''))

    def test_reference_distinguishes_key_swap_and_department_at_equal_row_counts(self):
        ref = self.folder / 'reference.csv'
        ref.write_bytes(HEADER + b'east,192.0.2.8,FREE,\neast,192.0.2.7,ASSIGNED,PRIVATE\n')
        args = (*ARGS, '--reference', ref, self.first, self.second)
        same = cli(*args)
        self.assertEqual((same.returncode, same.stderr), (0, b''))
        report = json.loads(same.stdout)
        self.assertEqual((report['status'], report['field_acceptance'], report['ledger_comparison']),
                         ('SNAPSHOTS_MATCH', 'NOT_CHECKED', 'NOT_CHECKED'))
        self.assertEqual(report['comparison']['unchanged'], 2)
        self.second.write_bytes(HEADER + b'east,192.0.2.9,FREE,\n')
        self.first.write_bytes(HEADER + b'east,192.0.2.7,ASSIGNED,OTHER\n')
        diff = self.review('--reference', ref, self.first, self.second)
        self.assertEqual(diff['issues'], ['SNAPSHOT_DIFFERENCE'])
        self.assertEqual(diff['comparison'], {
            'accepted': 2, 'new': 1, 'unchanged': 0, 'changed': 1, 'change_reasons': {'DEPARTMENT': 1},
            'reference_rows': 2, 'reference_only': 1, 'reference_quarantined': 0,
            'reference_batch_sha256': report['comparison']['reference_batch_sha256'],
        })

    def test_second_pass_pins_both_sides_and_rejects_a_retroactive_correction(self):
        ref = self.folder / 'reference.csv'
        ref.write_bytes(HEADER + b'east,192.0.2.7,ASSIGNED,PRIVATE\neast,192.0.2.8,FREE,\n')
        args = (*ARGS, '--reference', ref, self.first, self.second)
        first = cli(*args)
        report = json.loads(first.stdout)
        left = ('--expect-batch', report['sample']['batch_sha256'])
        right = ('--expect-reference', report['comparison']['reference_batch_sha256'])
        for bad in ((*left, *args), (*right, *args), (*right, *right, *left, *args),
                    (*right, *ARGS, self.first), (*right, *left, *ARGS, self.first)):
            result = cli(*bad)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))
        again = cli(*left, *right, *args)
        self.assertEqual((again.returncode, again.stdout, again.stderr), (0, first.stdout, b''))
        ref.write_bytes(HEADER + b'east,192.0.2.7,RESERVED,PRIVATE\neast,192.0.2.8,ASSIGNED,OPS\n')
        result = cli(*left, *right, *args)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'BATCH_MISMATCH\n'))
        correction = self.review('--reference', ref, self.first, self.second)
        self.assertEqual(correction['comparison']['change_reasons'],
                         {'ALLOCATION': 1, 'ALLOCATION_AND_DEPARTMENT': 1})

    def test_no_self_comparison_or_partial_reference(self):
        ref = self.folder / 'reference.csv'
        alias = self.folder / 'same.csv'
        alias.hardlink_to(self.first)
        ref.write_bytes(self.second.read_bytes())
        for path in (self.first, alias):
            result = cli(*ARGS, '--reference', path, '--reference', ref, self.first, self.second)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))
        for bad in (b'east,192.0.2.7,FREE,\n' * 2, b'west,192.0.2.7,FREE,\n',
                    b'east,192.0.2.7,DELETE,\n', b'east,192.0.3.1,FREE,\n'):
            ref.write_bytes(HEADER + bad)
            result = cli(*ARGS, '--reference', ref, self.first, self.second)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))
        result = cli(*ARGS, '--reference', self.folder / 'missing', self.first, plan=PLAN | {'grants': 129})
        self.assertEqual(result.returncode, 2)
        self.assertNotIn('comparison', json.loads(result.stdout))

    def test_quarantined_keys_are_not_reference_only_or_deletions(self):
        ref = self.folder / 'reference.csv'
        ref.write_bytes(HEADER + b'east,192.0.2.7,FREE,\neast,192.0.2.8,FREE,\neast,192.0.2.9,FREE,\n')
        self.second.write_bytes(HEADER + b'east,192.0.2.7,FREE,\neast,192.0.2.8,DELETE,\n')
        result = self.review('--reference', ref, self.first, self.second)
        self.assertEqual(result['sample']['quarantine'], {'DUPLICATE_KEY': 2, 'DELETE_REVIEW': 1})
        delta = result['comparison']
        self.assertEqual((delta['reference_only'], delta['reference_quarantined'], delta['accepted']), (1, 2, 0))

    def review(self, *files, plan=PLAN):
        result = cli(*ARGS, *files, plan=plan)
        self.assertEqual((result.returncode, result.stderr), (2, b''))
        for private in (b'east', b'PRIVATE', b'192.0.', b'.csv', str(self.folder).encode()):
            self.assertNotIn(private, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual((report['status'], report['field_acceptance'], report['ledger_comparison']),
                         ('REVIEW', 'NOT_CHECKED', 'NOT_CHECKED'))
        return report

    def test_substitution_with_unchanged_row_count_is_not_a_match(self):
        self.second.write_bytes(HEADER + b'east,192.0.2.7,DELETE,\n')
        report = self.review(self.first, self.second)
        self.assertEqual(report['issues'], ['KEY_COUNT_MISMATCH', 'QUARANTINE', 'NO_VERIFY_KEY'])
        sample = report['sample']
        self.assertEqual((sample['rows'], sample['in_scope_keys'], sample['candidates'], sample['quarantined']),
                         (2, 1, 0, 2))
        self.assertEqual(sample['quarantine'], {'DUPLICATE_KEY': 2})

    def test_nonempty_sample_can_miss_the_actual_verification_slice(self):
        self.first.write_bytes(HEADER + b'east,192.0.2.9,BLOCKED,\n')
        report = self.review(self.first, self.second)
        self.assertEqual(report['issues'], ['NO_VERIFY_KEY'])
        self.assertEqual(report['sample']['candidates'], 2)
        self.first.write_bytes(HEADER + b'east,192.0.2.7,DELETE,\n')
        self.assertEqual(self.review(self.first, self.second)['issues'], ['QUARANTINE', 'NO_VERIFY_KEY'])

    def test_reasons_do_not_turn_bad_rows_into_candidates_or_cross_vrf_duplicates(self):
        self.second.write_bytes(HEADER + b'east,192.0.2.8,FREE,PRIVATE\n'
                                b'east,192.0.2.9,RESERVED,\neast,192.0.2.10,DELETE,\n'
                                b'east,192.0.2.11,FREE,\neast,192.0.2.11,broken,\n'
                                b'other,192.0.2.7,FREE,\neast,192.0.3.1,FREE,\n'
                                b'east,198.51.100.1,FREE,\neast,PRIVATE,FREE,\n')
        plan = {**PLAN, 'management_cidr': '192.0.0.0/16', 'expected_keys': 5}
        report = self.review(self.first, self.second, plan=plan)
        self.assertEqual(report['issues'], ['QUARANTINE'])
        sample = report['sample']
        self.assertEqual((sample['in_scope_keys'], sample['verify_keys'], sample['candidates']), (5, 1, 1))
        self.assertEqual(sample['quarantine'], {'UNEXPECTED_DEPARTMENT': 1, 'MISSING_DEPARTMENT': 1,
                                                'DELETE_REVIEW': 1, 'DUPLICATE_KEY': 2, 'OUT_OF_SCOPE': 2,
                                                'OUTSIDE_MANAGEMENT': 1, 'INVALID_IP': 1})
        self.assertEqual(sample['rows'], sample['candidates'] + sample['quarantined'])
        self.assertEqual(sample['quarantined'], sum(sample['quarantine'].values()))

    def test_plan_and_m2_capacity_are_checked_before_opening_files(self):
        for changes, reason in [({'grants': 129}, 'GRANTS_LIMIT'),
                                ({'read_cidr': '192.0.2.7/32', 'expected_keys': 1}, 'D1_WINDOW_OUTSIDE_READ'),
                                ({'management_cidr': '192.0.0.0/15', 'read_cidr': '192.0.0.0/15'}, 'M2_SCOPE_LIMIT'),
                                ({'management_cidr': '192.0.0.0/16', 'read_cidr': '192.0.0.0/16',
                                  'expected_keys': 10001}, 'M2_ROW_LIMIT')]:
            with self.subTest(reason=reason):
                report = self.review(self.folder / 'missing.csv', plan=PLAN | changes)
                self.assertEqual(report['issues'], [reason])
                self.assertIsNone(report['sample'])

    def test_batch_pins_order_bytes_vrf_read_scope_and_instant(self):
        files = [self.first, self.second]
        digest = json.loads(cli(*ARGS, *files).stdout)['sample']['batch_sha256']
        pin = ('--expect-batch', digest)
        wide = {**PLAN, 'management_cidr': '192.0.0.0/16', 'read_cidr': '192.0.0.0/16'}
        for args, plan in [(ARGS + tuple(reversed(files)), PLAN), (ARGS + (self.first,), PLAN),
                           (('--vrf', 'other', '--as-of', AT, *files), PLAN), (ARGS + tuple(files), wide),
                           ((*ARGS[:-1], '2024-01-01T00:00:01Z', *files), PLAN)]:
            result = cli(*pin, *args, plan=plan)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'BATCH_MISMATCH\n'))
        self.first.write_bytes(self.first.read_bytes().replace(b'\r\n', b'\n'))
        result = cli(*ARGS, *pin, *files)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'BATCH_MISMATCH\n'))

    def test_invalid_plan_arguments_and_files_fail_without_partial_report(self):
        link = self.folder / 'PRIVATE-link'
        link.symlink_to(self.first)
        self.second.write_bytes(HEADER + b'PRIVATE\n')
        raw = json.dumps(PLAN).encode()
        for plan in (raw.ljust(4097), b'{"users":10,' + raw[1:], b'[]', b'\xff', b'{'):
            result = cli(*ARGS, self.first, plan=plan)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))
        for args in [('--apply', self.first), ('--dsn', 'PRIVATE', self.first), ('--vrf', 'east', self.first),
                     ('--as-of', AT, self.first), ('--expect-batch', 'PRIVATE', self.first),
                     ('--expect-batch', 'a' * 64, '--expect-batch', 'b' * 64, self.first),
                     (self.first, self.second), (link,), (self.folder,), (self.first,) * 17, ()]:
            with self.subTest(args=args):
                result = cli(*ARGS, *args)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))

    def test_help_is_not_a_successful_check_when_mixed_with_data(self):
        self.assertIn(b'stdin', cli('--help').stdout)
        for args in [(*ARGS, '--help', self.first), ('--vrf', 'Invalid', '--as-of', AT, self.first),
                     ('--vrf', 'east', '--as-of', '2024-01-01', self.first)]:
            result = cli(*args)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))

    def test_local_files_only_without_database_driver_or_child_process(self):
        # Guard the real module in a fresh interpreter, not just an individual helper.
        probe = '''
import os, runpy, sys
def guard(event, args):
    if event.startswith(('socket.', 'subprocess.')) or event in ('os.system', 'os.posix_spawn'):
        raise AssertionError(event)
    if event == 'import' and args[0] in ('psycopg', 'ops.local'):
        raise AssertionError(event)
    if event == 'open' and args[2] & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC):
        raise AssertionError(event)
sys.addaudithook(guard)
runpy.run_module('ops.pilot_ledger', run_name='__main__')
'''
        result = subprocess.run([sys.executable, '-BS', '-c', probe, *ARGS, self.first, self.second],
                                cwd=ROOT, input=json.dumps(PLAN).encode(), capture_output=True, timeout=10, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout)['status'], 'INPUT_OK')
        ref = self.folder / 'reference.csv'
        ref.write_bytes(self.first.read_bytes() + b'east,192.0.2.8,FREE,\n')
        result = subprocess.run([sys.executable, '-BS', '-c', probe, *ARGS, '--reference', ref, self.first, self.second],
                                cwd=ROOT, input=json.dumps(PLAN).encode(), capture_output=True, timeout=10, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout)['status'], 'SNAPSHOTS_MATCH')

    def test_all_sixteen_files_share_one_row_budget(self):
        plan = {**PLAN, 'read_cidr': '192.0.0.0/16', 'management_cidr': '192.0.0.0/16', 'expected_keys': 10000}
        start = IPv4Address('192.0.0.0')
        files = []
        for n in range(16):
            path = self.folder / f'part{n}.csv'
            path.write_bytes(HEADER + b''.join(f'east,{start + i},FREE,\n'.encode()
                                               for i in range(n * 625, (n + 1) * 625)))
            files.append(path)
        result = cli(*ARGS, *files, plan=plan)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout)['sample']['candidates'], 10000)
        files[-1].write_bytes(files[-1].read_bytes() + b'east,192.0.254.1,FREE,\n')
        result = cli(*ARGS, *files, plan=plan)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))
