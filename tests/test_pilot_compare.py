from io import BytesIO
from ipaddress import IPv4Network
import unittest

HEADER = b'vrf,ip,allocation,department_code\n'


class PilotComparison(unittest.TestCase):
    def test_complete_snapshot_compares_both_sides_without_writes(self):
        from importers.compare import compare
        source = BytesIO(HEADER + b'core,10.10.10.1,ASSIGNED,IDC\ncore,10.10.10.2,FREE,IDC\n'
                         b'core,10.10.10.3,RESERVED,SEC\ncore,10.10.10.4,FREE,\n')
        rows = [dict(ip=f'10.10.10.{i}', vrf='core', allocation='ASSIGNED', department_code='IDC')
                for i in (1, 2, 3, 5)]
        report = compare(source, rows, {'IDC', 'SEC'})
        self.assertEqual((4, 4, 1), (report['source_rows'], report['ledger_rows'], report['matched']))
        self.assertEqual({'ALLOCATION': 1, 'ALLOCATION_AND_DEPARTMENT': 1, 'ONLY_SOURCE': 1, 'ONLY_LEDGER': 1},
                         report['differences'])
        self.assertEqual([2, 3, 4, 5], [int(r['ip'].split('.')[-1]) for r in report['issues']])
        self.assertTrue(all(r['department_code'] == 'IDC' for r in rows))

    def test_bad_rows_are_not_compared_or_used_as_a_grant(self):
        from importers.compare import compare
        file = BytesIO(HEADER + b'core,10.10.10.2,ASSIGNED,SEC\ncore,10.10.10.2,FREE,IDC\n'
                       b'lab,10.10.10.3,FREE,DEV\ncore,10.10.10.4,FREE,UNTRUSTED\n'
                       b'core,10.10.10.5,NONE,\ncore,10.10.10.6,ASSIGNED,\ncore,10.10.10.9/32,FREE,\n')
        report = compare(file, [dict(ip='10.10.10.2', vrf='core', allocation='ASSIGNED', department_code='SEC')],
                         {'SEC', 'IDC', 'DEV'})
        self.assertEqual(7, report['rejected'])
        self.assertEqual(0, report['matched'])
        self.assertEqual({'DUPLICATE_KEY': 2, 'OUT_OF_SCOPE': 1, 'UNKNOWN_DEPARTMENT': 1,
                          'INVALID_ALLOCATION': 1, 'MISSING_DEPARTMENT': 1, 'INVALID_IP': 1}, report['quarantine'])
        self.assertEqual({'ONLY_LEDGER': 1}, report['differences'])
        self.assertNotIn('UNTRUSTED', str(report))
        self.assertNotIn('10.10.10.3', str(report))

    def test_structural_errors_abort_instead_of_marking_everything_missing(self):
        from importers.compare import compare
        for data in (b'', HEADER, HEADER + b'no,fields\n', HEADER + b'x' * 513,
                     HEADER + b'core,10.10.10.1,FREE,\xff\n', HEADER + b'core,10.10.10.1,FREE,\n' * 513):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                compare(BytesIO(data), [], set())
        row = dict(vrf='core', ip='10.10.10.2', allocation='ASSIGNED', department_code='SEC')
        for rows in ([row, row], [dict(row, vrf='lab')], [dict(row, ip='10.10.11.2')]):
            with self.assertRaises(ValueError):
                compare(BytesIO(HEADER + b'core,10.10.10.2,ASSIGNED,SEC\n'), rows, {'SEC'})

    def test_independent_source_has_the_declared_range_and_explicit_drift(self):
        try:
            from ops.seed import CODES
        except ModuleNotFoundError as exc:
            if exc.name != 'psycopg':
                raise
            self.skipTest('requires PostgreSQL seed dependencies')
        from importers.compare import compare, legacy_snapshot
        from api.sample import snapshot
        rows = [dict(vrf='core', ip=ip, allocation=row['allocation'], department_code=CODES.get(row['department']))
                for ip, row in snapshot()['core'].items()]
        report = compare(legacy_snapshot(), rows, set(CODES.values()))
        self.assertEqual(IPv4Network('10.10.10.0/24').num_addresses, report['ledger_rows'])
        self.assertEqual({'ALLOCATION': 1, 'DEPARTMENT': 1, 'ONLY_LEDGER': 1}, report['differences'])
        self.assertEqual({'DUPLICATE_KEY': 2, 'OUT_OF_SCOPE': 1}, report['quarantine'])
        self.assertEqual(253, report['matched'])
