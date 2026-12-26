"""Differential test against the migrated, disposable PostgreSQL ledger."""

import os
import unittest
from ipaddress import IPv4Network
from uuid import uuid4

from benchmark.oracle import FULL, INSTANTS, SPARSE, fixture
from tests.vrf_fixture import insert_vrf


def seed(cur, data):
    for vrf in data.vrfs:
        insert_vrf(cur, vrf, '10.84.0.0/16')
    cur.executemany('INSERT INTO ipam.department (code, name) VALUES (%s, %s)',
                    [(code, periods[-1].value) for code, periods in data.names.items()])
    cur.executemany('''INSERT INTO ipam.department_history
                       (code, name, parent_code, valid_from, valid_to) VALUES (%s,%s,NULL,%s,%s)''',
                    [(code, p.value, p.start, p.end) for code, periods in data.names.items()
                     for p in periods])
    cur.executemany('''INSERT INTO ipam.policy_history (vrf, version, valid_from, valid_to)
                       VALUES (%s,%s,%s,%s)''',
                    [(v, p.value, p.start, p.end) for v in data.vrfs for p in data.policies[v]])
    cur.executemany('''INSERT INTO ipam.prefix
                       (vrf, network, department_code, valid_from, valid_to) VALUES (%s,%s,%s,%s,%s)''',
                    [(v, *p.value, p.start, p.end) for v in data.vrfs for p in data.prefixes[v]])
    cur.executemany('INSERT INTO ipam.address (vrf, ip, version) VALUES (%s,%s,%s)',
                    [(h.vrf, h.ip, h.version) for h in data.hosts])
    cur.execute('SELECT id, vrf, ip FROM ipam.address WHERE vrf = ANY(%s)', (list(data.vrfs),))
    ids = {(r['vrf'], r['ip']): r['id'] for r in cur}
    cur.executemany('''INSERT INTO ipam.address_lifecycle (address_id, valid_from, valid_to)
                       VALUES (%s,%s,%s)''',
                    [(ids[h.vrf, h.ip], p.start, p.end) for h in data.hosts for p in h.lifecycle])
    cur.executemany('''INSERT INTO ipam.allocation
                       (address_id, state, department_code, purpose, valid_from, valid_to)
                       VALUES (%s,%s,%s,%s,%s,%s)''',
                    [(ids[h.vrf, h.ip], *p.value, p.start, p.end) for h in data.hosts
                     for p in h.allocations])
    return ids


@unittest.skipUnless(os.getenv('IPAM_DISPOSABLE') == 'yes', 'requires a disposable migrated DB')
class LedgerOracleTest(unittest.TestCase):
    def test_ledger_at_matches_independent_intervals(self):
        import psycopg
        from psycopg.rows import dict_row

        self.assertTrue(os.getenv('PGDATABASE'), 'set PGDATABASE explicitly')
        data = fixture('g' + uuid4().hex)
        scopes = (FULL, SPARSE, IPv4Network('10.84.0.128/25'), IPv4Network('10.84.0.2/32'),
                  IPv4Network('10.84.1.5/32'))
        with psycopg.connect(row_factory=dict_row) as db, db.transaction(force_rollback=True):
            db.execute("SET LOCAL statement_timeout = '10s'")
            with db.cursor() as cur:
                ids = seed(cur, data)
            self.assertEqual(len(ids), len(data.hosts))
            for vrf in data.vrfs:
                for at in INSTANTS:
                    for cidr in scopes:
                        with self.subTest(vrf=vrf, at=at, cidr=cidr):
                            expected = list(data.ledger(vrf, cidr, at))
                            rows = db.execute('SELECT * FROM ipam.ledger_at(%s,%s,%s) ORDER BY ip',
                                              (vrf, cidr, at)).fetchall()
                            self.assertEqual(len(rows), len(expected))
                            for row, want in zip(rows, expected, strict=True):
                                want['id'] = ids[vrf, want['ip']]
                                if not want['history_complete']:
                                    # No contract for ownership/allocation in history gaps.
                                    keys = ('id', 'vrf', 'ip', 'history_complete')
                                    self.assertEqual([row[k] for k in keys], [want[k] for k in keys])
                                else:
                                    self.assertEqual(row, want)
