"""Contiguous runs from a transaction-local rollup generation."""
import unittest
from ipaddress import IPv4Network

from tests.test_live_read import LIVE


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class Spacing(unittest.TestCase):
    def setUp(self):
        import psycopg

        db = self.db = self.enterContext(psycopg.connect())
        self.enterContext(db.transaction(force_rollback=True))
        (self.previous,), = db.execute('DELETE FROM ipam.rollup_head RETURNING generation').fetchall()
        self.generation = self.previous + 1
        db.execute('INSERT INTO ipam.rollup_head VALUES (%s, now())', (self.generation,))
        # Publish in one statement, as required by the regional projection trigger.
        db.execute("""INSERT INTO ipam.rollup
            (generation, vrf, block, department_code, allocation, activity, count, members)
            SELECT %s, vrf, block::cidr, code, allocation, activity, bit_count(bits::varbit), bits::bit(256)
            FROM (VALUES
                ('core', '10.10.2.0/24',  'IDC', 'FREE', 'QUIET', repeat('0', 252) || '1111'),
                ('core', '10.10.3.0/24',  NULL,  'FREE', 'QUIET', repeat('1', 256)),
                ('core', '10.10.10.0/24', 'IDC', 'FREE', 'QUIET', repeat('1100', 4) || '0001111'),
                ('core', '10.10.10.0/24', 'BIZ', 'FREE', 'QUIET', repeat('0011', 4)),
                ('core', '10.10.26.0/24', 'IDC', 'FREE', 'QUIET', '1100111'),
                ('core', '10.10.27.0/24', 'IDC', 'FREE', 'SEEN', '1'),
                ('core', '10.10.27.0/24', 'IDC', 'FREE', 'UNKNOWN', '01'),
                ('core', '10.10.27.0/24', 'IDC', 'ASSIGNED', 'QUIET', '001'),
                ('lab',  '10.10.28.0/24', 'IDC', 'FREE', 'QUIET', '1'),
                ('core', '10.11.1.0/24',  'IDC', 'FREE', 'QUIET', '1')
            ) AS r(vrf, block, code, allocation, activity, bits)""", (self.generation,))

    def test_runs_stop_at_holes_and_block_edges_in_numeric_order(self):
        from api.inventory import scope
        from api.spacing import spans
        from auth.policy import resolve

        parts = scope(resolve(self.db, 'manager'), 'core', IPv4Network('10.10.0.0/16'))
        self.assertEqual(spans(self.db, 'core', parts, self.generation), [
            {'block': '10.10.2.0/24', 'longest': 4},
            {'block': '10.10.3.0/24', 'longest': 256},
            {'block': '10.10.10.0/24', 'longest': 16},
            {'block': '10.10.26.0/24', 'longest': 3},
        ])
        self.assertEqual(spans(self.db, 'core', parts, self.previous), [])

    def test_partial_grants_keep_their_own_department_and_bit_positions(self):
        from dataclasses import replace

        from api.inventory import scope
        from api.spacing import spans
        from auth.policy import resolve

        actor = resolve(self.db, 'security')
        rules = [('10.10.2.255/32', 'IDC'), ('10.10.3.0/25', 'IDC'),
                 ('10.10.3.0/30', None), ('10.10.3.8/29', None),
                 ('10.10.10.0/29', 'IDC'), ('10.10.10.4/31', 'IDC'),
                 ('10.10.10.2/31', 'BIZ'), ('10.10.10.8/29', 'BIZ'),
                 ('10.10.26.128/25', None)]
        grants = tuple(replace(actor.grants[0], cidr=net, department_code=code) for net, code in rules)
        parts = scope(replace(actor, grants=grants), 'core', IPv4Network('10.10.0.0/16'))
        # The BIZ grant fills .2-.3 but not .6-.7; IDC cannot expose unassigned bits.
        self.assertEqual(spans(self.db, 'core', parts, self.generation), [
            {'block': '10.10.2.0/24', 'longest': 1},
            {'block': '10.10.3.0/24', 'longest': 8},
            {'block': '10.10.10.0/24', 'longest': 6},
        ])