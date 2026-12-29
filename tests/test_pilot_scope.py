"""Offline R1 planning: no actual permissions, samples or DB connection."""
import json
import subprocess
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAN = {
    'management_cidr': '192.0.0.0/16', 'read_cidr': '192.0.2.0/24', 'expected_keys': 256,
    'delegation_cidr': '192.0.2.0/24', 'source_cidr': '192.0.2.7/32', 'verify_cidr': '192.0.2.7/32',
    'vrfs': 128, 'groups': 64, 'users': 128, 'departments': 256, 'grants': 128,
    'management_networks': 1, 'roots': 256, 'leaves': 512,
}


def run_cli(data, *args):
    # The operator does not need site packages, a configured server or a file argument.
    return subprocess.run([sys.executable, '-BS', '-m', 'ops.pilot_scope', *args], cwd=ROOT,
                          input=data, capture_output=True, timeout=10, check=False)


class PilotScope(unittest.TestCase):
    def test_documented_example_is_reproducible_and_does_not_authorize_field_use(self):
        example = ROOT / 'docs/R1-Scope-Example.json'
        self.assertTrue(example.is_file())
        result = run_cli(example.read_bytes())
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout), {
            'mode': 'offline', 'field_acceptance': 'NOT_CHECKED', 'status': 'WITHIN_LIMITS', 'issues': [],
            'd1_blocks': 1, 'remaining': {'vrfs': 127, 'groups': 62, 'users': 126, 'departments': 255,
                                          'grants': 127, 'management_networks': 0, 'roots': 255, 'leaves': 511},
        })

    def test_one_ip_source_requires_whole_diagnostic_block_not_one_ip_permission(self):
        narrow = PLAN | {'read_cidr': '192.0.2.7/32', 'expected_keys': 1}
        for plan, code, issues in [(narrow, 2, ['D1_WINDOW_OUTSIDE_READ']), (PLAN, 0, [])]:
            with self.subTest(read=plan['read_cidr']):
                result = run_cli(json.dumps(plan).encode())
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stderr, b'')
                self.assertNotIn(b'192.0.', result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report['mode'], 'offline')
                self.assertEqual(report['field_acceptance'], 'NOT_CHECKED')
                self.assertEqual(report['status'], 'REVIEW' if issues else 'WITHIN_LIMITS')
                self.assertEqual(report['issues'], issues)
                self.assertEqual(report['d1_blocks'], 1)

    def test_limits_are_inclusive_and_do_not_pool_capacity_between_categories(self):
        from ops.pilot_scope import assess

        fields = ('vrfs', 'groups', 'users', 'departments', 'grants', 'management_networks', 'roots', 'leaves')
        self.assertEqual(assess(PLAN).get('remaining'), dict.fromkeys(fields, 0))
        over = assess(PLAN | {k: int(PLAN[k]) + 1 for k in fields})
        self.assertEqual(over['remaining'], dict.fromkeys(fields, -1))
        self.assertCountEqual(over['issues'], [k.upper() + '_LIMIT' for k in fields])
        # 65 VRFs, one request and one approval rule each; plenty of VRF slots left.
        split = assess(PLAN | {'vrfs': 65, 'grants': 130})
        self.assertEqual(split['status'], 'REVIEW')
        self.assertEqual(split['issues'], ['GRANTS_LIMIT'])
        self.assertEqual(split['remaining']['vrfs'], 63)
        self.assertEqual(split['remaining']['grants'], -2)

    @unittest.skipUnless(find_spec('yaml'), 'requires contract dependencies')
    def test_catalog_limits_follow_the_access_response_contract(self):
        import yaml

        from ops.pilot_scope import assess

        schemas = yaml.safe_load((ROOT / 'contracts/openapi-v2.yaml').read_bytes())['components']['schemas']
        limits = schemas['AccessState']['properties']
        remaining = assess(PLAN)['remaining']
        for field in ('vrfs', 'groups', 'users', 'departments', 'grants'):
            self.assertEqual(remaining[field] + PLAN[field], limits[field]['maxItems'])

    def test_expected_ledger_population_and_pool_partition_must_be_possible(self):
        from ops.pilot_scope import assess

        for values, issue in [({'expected_keys': 257}, 'KEYS_EXCEED_READ'),
                              ({'expected_keys': 0}, 'EMPTY_SAMPLE'),
                              ({'leaves': 255}, 'FEWER_LEAVES_THAN_ROOTS'),
                              ({'roots': 0}, 'NO_ROOT'),
                              ({'management_cidr': PLAN['delegation_cidr']}, 'LEAVES_EXCEED_SPACE'),
                              ({'departments': 0}, 'NO_DEPARTMENT'),
                              ({'groups': 1}, 'NO_DATA_GROUP'), ({'users': 1}, 'NO_DATA_USER'),
                              ({'grants': 0}, 'NO_GRANT'), ({'vrfs': 0}, 'NO_VRF'),
                              ({'management_networks': 0}, 'NO_MANAGEMENT_NETWORK')]:
            with self.subTest(values=values):
                self.assertIn(issue, assess(PLAN | values)['issues'])

    def test_delegation_occupies_one_whole_leaf(self):
        from ops.pilot_scope import assess

        plan = PLAN | {'management_cidr': '192.0.2.0/24', 'roots': 1, 'leaves': 1}
        self.assertEqual(assess(plan)['issues'], [])
        self.assertEqual(assess(plan | {'leaves': 2})['issues'], ['LEAVES_EXCEED_SPACE'])

    def test_one_scope_compares_the_same_slice_without_widening_it(self):
        from ops.pilot_scope import assess

        for values, issue in [({'management_cidr': '198.51.0.0/16'}, 'READ_OUTSIDE_MANAGEMENT'),
                              ({'delegation_cidr': '198.51.100.0/24'}, 'DELEGATION_OUTSIDE_MANAGEMENT'),
                              ({'delegation_cidr': '192.0.2.128/25'}, 'SOURCE_OUTSIDE_DELEGATION'),
                              ({'verify_cidr': '192.0.2.6/32'}, 'O1_OUTSIDE_SOURCE'),
                              ({'verify_cidr': '192.0.3.7/32'}, 'O1_OUTSIDE_READ'),
                              ({'verify_cidr': '192.0.2.0/23'}, 'O1_BLOCK_TOO_WIDE')]:
            with self.subTest(values=values):
                report = assess(PLAN | values)
                self.assertEqual(report['status'], 'REVIEW')
                self.assertIn(issue, report['issues'])

    def test_d1_uses_all_intersecting_blocks_but_o1_uses_one_slice(self):
        from ops.pilot_scope import assess

        plan = PLAN | {'management_cidr': '0.0.0.0/0', 'read_cidr': '192.0.0.0/16',
                       'delegation_cidr': '192.0.0.0/16', 'source_cidr': '192.0.0.0/16',
                       'verify_cidr': '192.0.2.0/24'}
        self.assertEqual(assess(plan)['issues'], [])
        self.assertEqual(assess(plan)['d1_blocks'], 256)
        self.assertEqual(assess(plan | {'read_cidr': '192.0.2.0/24'})['issues'], ['D1_WINDOW_OUTSIDE_READ'])
        self.assertIn('DELEGATION_TOO_WIDE', assess(plan | {'delegation_cidr': '192.0.0.0/15'})['issues'])
        wide = plan | dict.fromkeys(('read_cidr', 'delegation_cidr', 'source_cidr'), '0.0.0.0/0')
        self.assertEqual(assess(wide)['d1_blocks'], 2**24)
        self.assertEqual(assess(wide)['status'], 'REVIEW')

    def test_all_counts_and_cidrs_are_required_no_coercion_or_defaults(self):
        from ops.pilot_scope import assess

        for key in PLAN:
            missing = PLAN.copy()
            del missing[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                assess(missing)
            invalid = ([7, None, '192.0.2.7', '192.0.2.7/24', '192.0.2.7/032', '::/0', '192.0.2.0/255.255.255.0']
                       if key.endswith('_cidr') else [True, 1.0, -1, 2**32 + 1, '1', None])
            for value in invalid:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    assess(PLAN | {key: value})

    def test_bad_input_is_bounded_and_never_echoed_or_partially_reported(self):
        raw = json.dumps(PLAN).encode()
        self.assertEqual(run_cli(raw.ljust(4096)).returncode, 0)
        for bad in [raw.ljust(4097), b'', b'[]', b'null', b'\xff', b'[' * 1500 + b']' * 1500,
                    raw + b'{}', b'{"gr\\u0061nts":0,' + raw[1:], b'{"owner":"PRIVATE",' + raw[1:],
                    raw.replace(b'192.0.2.7/32', b'PRIVATE'), raw.replace(b'128', b'1e3')]:
            with self.subTest(prefix=bad[:20]):
                result = run_cli(bad)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))

    def test_cli_only_accepts_stdin_and_explicit_help(self):
        raw = json.dumps(PLAN).encode()
        for option in ('--dsn', '--input', '--help'):
            with self.subTest(option=option):
                result = run_cli(raw, option, 'PRIVATE')
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'INVALID_INPUT\n'))
        help_text = run_cli(b'', '--help')
        self.assertEqual(help_text.returncode, 0)
        self.assertIn(b'stdin', help_text.stdout)
