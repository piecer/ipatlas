import json
import subprocess
import sys
import unittest
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network

from benchmark.oracle import fixture


class OracleTest(unittest.TestCase):
    def test_cli_repeats_full_and_sparse_census_per_vrf(self):
        def run():
            result = subprocess.run([sys.executable, '-m', 'benchmark.oracle'],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            return [json.loads(line) for line in result.stdout.splitlines()]

        rows = run()
        self.assertEqual(rows, run())
        self.assertEqual({r['seed'] for r in rows}, {20261216})
        self.assertEqual(len({r['at'] for r in rows}), 8)
        initial = {(r['vrf'], r['cidr']): r['counts'] for r in rows
                   if r['at'] == '2024-01-01T00:00:00+00:00'}
        for n, assigned in enumerate((180, 128, 64, 220)):
            vrf = f'oracle{n}'
            self.assertEqual(initial[vrf, '10.84.0.0/24'], {
                'ASSIGNED': assigned, 'RESERVED': 12, 'BLOCKED': 2, 'FREE': 242 - assigned,
            })
            sparse = initial[vrf, '10.84.1.0/24']
            self.assertEqual(sum(sparse.values()), 31 + n * 4)
            self.assertEqual(sparse['HISTORY_INCOMPLETE'], 2)

    def test_half_open_allocation_delegation_and_names(self):
        data = fixture()
        start = datetime(2024, 1, 1, tzinfo=UTC)
        move, rename, expire = (start + timedelta(days=d) for d in (30, 60, 90))

        def row(host, at, vrf='oracle0'):
            result, = data.ledger(vrf, IPv4Network(f'10.84.0.{host}/32'), at)
            return result

        old = row(2, move - timedelta(microseconds=1))
        self.assertEqual(old['allocation'], 'ASSIGNED')
        self.assertEqual(old.get('managing_department_code'), 'oracleNET0')
        self.assertEqual(old['using_department_code'], 'oracleUSE0')
        self.assertEqual(old['valid_to'], move)
        new = row(2, move)
        self.assertEqual(new['valid_from'], move)
        self.assertEqual(new['managing_department_code'], 'oracleNET1')
        self.assertEqual(new['department_code'], 'oracleNEXT0')
        self.assertEqual(new['using_department_name'], 'NEXT0:old')
        self.assertEqual(new['origin'], 'override')
        self.assertEqual(new['policy_version'], 2)
        self.assertEqual(row(2, move, 'oracle1')['department_code'], 'oracleNEXT1')
        reservation = row(2, rename)
        self.assertEqual(reservation['allocation'], 'RESERVED')
        self.assertIsNone(reservation['using_department_code'])
        self.assertEqual(reservation['department'], 'USE0:new')
        free = row(2, expire)
        self.assertEqual(free['allocation'], 'FREE')
        self.assertIsNone(free['purpose'])
        self.assertEqual(free['origin'], 'prefix')
        self.assertEqual(free['department'], 'NET1:new')
        child = row(128, move)
        self.assertEqual(child['matched_prefix'], IPv4Network('10.84.0.128/25'))
        self.assertEqual(child['using_department_code'], 'oracleSUB0')
        self.assertEqual(row(5, start)['matched_prefix'], IPv4Network('10.84.0.5/32'))

    def test_gaps_are_not_free_or_missing_addresses(self):
        data = fixture()
        self.assertEqual(data, fixture())
        self.assertEqual(len({(h.vrf, h.ip) for h in data.hosts}), len(data.hosts))
        start = datetime(2024, 1, 1, tzinfo=UTC)
        move, rename, expire = (start + timedelta(days=d) for d in (30, 60, 90))

        def gaps(at, vrf='oracle0'):
            return {str(r['ip']) for r in data.ledger(vrf, IPv4Network('10.84.0.0/23'), at)
                    if not r['history_complete']}

        self.assertEqual(gaps(move - timedelta(microseconds=1)), {'10.84.1.0', '10.84.1.2'})
        self.assertEqual(gaps(move), {'10.84.0.4', '10.84.0.5', '10.84.1.0', '10.84.1.1'})
        self.assertEqual(gaps(rename), {'10.84.1.0', '10.84.1.3'})
        self.assertEqual(len(gaps(rename, 'oracle3')), 299)
        self.assertEqual(gaps(expire, 'oracle3'), gaps(rename))
        self.assertFalse(list(data.ledger('oracle0', IPv4Network('10.84.1.5/32'), move)))
        upper = list(data.ledger('oracle0', IPv4Network('10.84.1.128/25'), move))
        self.assertEqual([str(r['ip']) for r in upper], ['10.84.1.128', '10.84.1.130'])
        row, override = upper
        self.assertTrue(row['history_complete'])
        self.assertIsNone(row['department_code'])
        self.assertEqual(row['allocation'], 'FREE')
        self.assertIsNone(override['managing_department_code'])
        self.assertEqual(override['using_department_code'], 'oracleUSE0')
        self.assertTrue(override['history_complete'])

    def test_partial_block_keeps_history_on_both_sides_of_a_gap(self):
        data = fixture()
        lower = IPv4Network('10.84.1.0/25')
        start = datetime(2024, 1, 1, tzinfo=UTC)

        def first(day):
            rows = data.ledger('oracle0', lower, start + timedelta(days=day))
            return [r['allocation'] if r['history_complete'] else None for r in rows][:4]

        self.assertEqual(first(0), [None, 'ASSIGNED', None, 'BLOCKED'])
        self.assertEqual(first(30), [None, None, 'RESERVED', 'BLOCKED'])
        self.assertEqual(first(60), [None, 'ASSIGNED', 'FREE', None])
