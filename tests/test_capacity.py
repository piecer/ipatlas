"""Actual constrained PostgreSQL fixture, cross-checked against the existing CSV generator."""
import csv
import io
import os
import unittest
from collections import Counter
from contextlib import redirect_stderr
from ipaddress import IPv4Address
from unittest.mock import Mock, patch

from benchmark.generate import chunks


class Capacity(unittest.TestCase):
    def test_slow_rebuilds_do_not_hide_stale_coverage(self):
        from ops import s4
        def simulate(seconds):
            clock = [seconds]
            starts = []

            def rebuild(config):
                starts.append(clock[0])
                clock[0] += seconds
                return {'seconds': seconds}

            def wait(delay):
                clock[0] += delay
                return len(starts) == 2

            with patch.object(s4, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(s4, 'publish', side_effect=rebuild):
                s4.periodic({}, [], Mock(wait=wait), 0)
            return starts

        self.assertEqual([120, 240], simulate(100))
        with self.assertRaisesRegex(RuntimeError, 'coverage expired'):
            simulate(170)

    def test_bounds(self):
        from ops import capacity
        for rows in [0, 1, True, 16383, 1.0, 20000001, '20000000']:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                capacity.validate(rows)
        self.assertEqual(5000000, capacity.validate(20000000))

    def test_dose_and_release_boundaries(self):
        from ops.s4 import options
        for args in (['--rows', '100001'], ['--workers', '0'], ['--peak', '101'], ['--release'],
                     ['--release', '--rows', '20000000'], ['--peak', '0']):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                options(args)
        self.assertEqual(100000, options([]).rows)
        self.assertTrue(options(['--release', '--rows', '20000000', '--peak', '100']).release)

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'needs private Docker')
    def test_constrained_ledger_is_the_csv_distribution_with_real_history(self):
        from api.inventory import addresses
        from auth.policy import resolve
        from ops import capacity, local
        rows = 16640
        expected = {}
        vrfs = ('core', 'lab', 'edge', 'dr')
        for record in csv.DictReader(io.StringIO(b''.join(chunks(rows, 4)).decode())):
            vrf = vrfs[int(record['vrf'][1:])]
            ip = IPv4Address(record['ip']) + (10 << 16)
            expected[vrf, str(ip)] = record['allocation'], record['department_code'] or None
        with local.private_postgres() as config:
            local.install(config)
            report = capacity.populate(config, rows)
            self.assertEqual(rows, report['addresses'])
            self.assertGreater(report['wal_bytes'], 0)
            self.assertGreater(report['history'], 0)
            self.assertGreater(report['observations'], 0)
            self.assertEqual(dict(Counter(v[0] for v in expected.values())), report['states'])
            with capacity.connect(config) as db:
                actual = db.execute('''SELECT vrf,host(ip),coalesce(l.state,'FREE'),l.department_code
                    FROM ipam.address a LEFT JOIN ipam.allocation l ON a.id=l.address_id AND l.valid_to IS NULL''')
                self.assertEqual(expected, {(v, ip): (s, code) for v, ip, s, code in actual})
                actor = resolve(db, 'manager')
                for vrf in vrfs:
                    page = addresses(db, actor, {'vrf': vrf, 'cidr': '10.10.16.0/24'}, None)
                    self.assertEqual(64, len(page['items']))
                    self.assertEqual('SEEN', page['items'][2]['activity'])
                    self.assertEqual('QUIET', page['items'][3]['activity'])
                self.assertEqual((rows + 1,), db.execute("SELECT nextval(pg_get_serial_sequence('ipam.address','id'))").fetchone())
            from ops.s4 import publish, reconcile, write_batch
            before = publish(config)
            self.assertEqual(rows, reconcile(config, rows, before['generation'], 0)['addresses'])
            self.assertEqual(32, write_batch(config, 0, 32))
            with self.assertRaises(RuntimeError):
                reconcile(config, rows, before['generation'], 32)
            after = publish(config)
            self.assertEqual(rows, reconcile(config, rows, after['generation'], 32)['addresses'])
            with capacity.connect(config) as db:
                db.execute("UPDATE ipam.rollup SET department_code='NET' WHERE vrf='core' AND allocation='FREE'")
            with self.assertRaises(RuntimeError):
                reconcile(config, rows, after['generation'], 32)
            with self.assertRaises(RuntimeError):
                capacity.populate(config, rows)
