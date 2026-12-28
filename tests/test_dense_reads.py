"""Keep parameterized reads bounded after the server switches to a generic plan."""
import os
import unittest
from ipaddress import IPv4Network
from unittest.mock import patch

from tests.test_live_read import CORE, LIVE, Client


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class DenseReads(Client):
    def test_cursor_ignores_session_rendering_but_rechecks_the_entire_result(self):
        import psycopg

        from api.inputs import Cursors, Problem
        from api.inventory import addresses
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            db.execute("SET LOCAL timezone='UTC'")
            owner = resolve(db, 'manager')
            cursors = Cursors()
            first = addresses(db, owner, {**CORE, 'limit': '8'}, cursors)
            query = {**CORE, 'limit': '8', 'cursor': first['next_cursor']}
            page = addresses(db, owner, query, cursors)
            db.execute("SET LOCAL timezone='Asia/Seoul'")
            same = addresses(db, owner, query, cursors)
            self.assertEqual((page['as_of'], page['items']), (same['as_of'], same['items']))
            self.assertEqual([f'10.10.10.{i}' for i in range(8, 16)], [r['ip'] for r in same['items']])
            # The changed assignment is on the already delivered page, not in the next eight rows.
            changed = db.execute('''UPDATE ipam.allocation SET purpose=%s WHERE address_id=(
                SELECT id FROM ipam.address WHERE vrf='core' AND ip='10.10.10.2') AND valid_to IS NULL''',
                                 ('소급 정정 | , " · 새 용도',))
            self.assertEqual(1, changed.rowcount)
            with self.assertRaises(Problem) as caught:
                addresses(db, owner, query, cursors)
            self.assertEqual((409, 'CURSOR_STALE'), (caught.exception.status, caught.exception.code))

    def test_wide_query_bounds_the_snapshot_after_authorization_before_paging(self):
        import psycopg

        from api import inventory
        from api.inputs import Cursors, Problem
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            query = {'vrf': 'core', 'cidr': '0.0.0.0/0', 'limit': '1'}
            cursors = Cursors()
            with patch.object(inventory, 'MAX_SNAPSHOT_ROWS', 1):
                one = inventory.addresses(db, resolve(db, 'security'), query, cursors)
                self.assertEqual([r['ip'] for r in one['items']], ['10.10.10.2'])
                self.assertIsNone(one['next_cursor'])
                with self.assertRaises(Problem) as refused:
                    inventory.addresses(db, resolve(db, 'manager'), query, cursors)
                self.assertEqual((429, 'RANGE_TOO_DENSE'), (refused.exception.status, refused.exception.code))

    def test_wide_page_limits_each_evidence_batch_even_for_an_empty_filter(self):
        import psycopg

        from api import inventory
        from api.inputs import Cursors, Problem
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            db.execute('SET LOCAL jit=off')
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('span','0.0.0.0/0')")
            db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('span',1,'2020-01-01Z')")
            db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                          VALUES ('managers','span','0.0.0.0/0','{read}')""")
            db.execute("""WITH added AS (INSERT INTO ipam.address(vrf,ip)
                          SELECT 'span','10.10.0.0'::inet+i FROM generate_series(0,65537) i RETURNING id)
                          INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2020-01-01Z' FROM added""")
            actor = resolve(db, 'manager')
            query = {'vrf': 'span', 'cidr': '0.0.0.0/0', 'limit': '1'}
            (instant,), = db.execute('SELECT transaction_timestamp()').fetchall()
            for code, expected in [(None, 65537), ('DEV', 0)]:
                with self.subTest(code=code):
                    args = {'vrf': 'span', 'instant': instant, 'nets': [IPv4Network(query['cidr'])], 'departments': [None],
                            'include_gap': False, 'after': None, 'code': code, 'allocation': None, 'activity': None, 'limit': 2}
                    (plan,), = db.execute('EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) ' + inventory.PAGE_SQL, args).fetchall()
                    nodes = [plan[0]['Plan']]
                    stats = {}
                    while nodes:
                        node = nodes.pop()
                        nodes.extend(node.get('Plans', ()))
                        if node.get('Subplan Name') in ('CTE hosts', 'CTE hits'):
                            stats[node['Subplan Name']] = (node['Actual Rows'], node['Actual Loops'])
                    self.assertEqual((expected, 1), stats['CTE hits'])
                    # PostgreSQL reports the mean rows per execution for the two populated /16s.
                    self.assertEqual((32769, 2), stats['CTE hosts'])
            with self.assertRaisesRegex(Problem, 'RANGE_TOO_DENSE'):
                inventory.addresses(db, actor, query, Cursors())
            empty = inventory.addresses(db, actor, dict(query, department_code='DEV'), Cursors())
            self.assertEqual(([], None), (empty['items'], empty['next_cursor']))

    def test_dead_cursor_owner_invalidates_an_otherwise_healthy_read_pool(self):
        from api import readers
        original = readers._Owner.__enter__
        managers = []

        def capture(owner):
            managers.append(original(owner))
            return managers[-1]

        with (patch.object(readers._Owner, '__enter__', capture),
              self.assertRaisesRegex(RuntimeError, 'cursor owner unavailable'),
              readers.serving(0, 1) as self.url):
            first = self.call('addresses', {**CORE, 'limit': '64'})
            self.assertTrue(first['next_cursor'])
            managers[0].shutdown()
            self.assertEqual(len(self.call('addresses', CORE)['items']), 256)
            self.call('addresses', {**CORE, 'limit': '64', 'cursor': first['next_cursor']}, status=503)

    def test_shared_workers_keep_cursors_and_policy(self):
        from api.readers import serving
        with serving(0, 2) as self.url:
            first = self.call('addresses', {**CORE, 'limit': '64'})
            token = first['next_cursor']
            for _ in range(3):
                page = self.call('addresses', {**CORE, 'limit': '64', 'cursor': token})
                self.assertEqual(first['as_of'], page['as_of'])
                self.assertEqual('10.10.10.64', page['items'][0]['ip'])
            bad = self.call('addresses', {**CORE, 'limit': '64', 'cursor': token}, role='security', status=409)
            self.assertEqual('CURSOR_STALE', bad['code'])
            self.assertEqual(1, len(self.call('addresses', CORE, role='security')['items']))
            self.assertFalse(self.call('session')['write_enabled'])

    def test_full_and_partial_ranges_are_disjoint(self):
        import psycopg

        from api.inventory import rollups
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("DELETE FROM ipam.access_grant WHERE group_id = 'observers'")
            for cidr in ['10.10.10.0/26', '10.10.10.64/27', '10.10.10.128/25', '10.10.11.0/24']:
                db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                            VALUES ('observers','core',%s,ARRAY['read'])""", (cidr,))
            actor = resolve(db, 'viewer')
            result = rollups(db, actor, {'vrf': 'core', 'group_by': 'block'})
            self.assertEqual(224, result['total'])
            self.assertEqual({'10.10.10.0/24'}, {g['key'] for g in result['groups']})


def assert_bounded(db):
    """Run the actual prepared statement, not an unprepared EXPLAIN with constants."""
    from psycopg import sql

    from api.inventory import ADDRESS_SQL

    with db.transaction(force_rollback=True):
        db.execute('SET LOCAL plan_cache_mode=force_generic_plan')
        db.execute('SET LOCAL jit=off')
        query = ADDRESS_SQL + ' ORDER BY r.ip LIMIT %(limit)s /* bounded inventory probe */'
        stamp, = db.execute('SELECT transaction_timestamp()').fetchone()
        actual = {}
        for cidr in ('10.10.10.2/32', '10.10.10.0/24'):
            net = IPv4Network(cidr)
            params = {'vrf': 'core', 'instant': stamp, 'nets': [net], 'departments': [None],
                      'include_gap': False, 'code': None, 'allocation': None, 'activity': None, 'limit': 501}
            db.execute(query, params, prepare=True)
            name, = db.execute("""SELECT name FROM pg_prepared_statements
                                  WHERE statement LIKE '%%bounded inventory probe */'""").fetchone()
            plan = db.execute(sql.SQL('''EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) EXECUTE {}(
                ARRAY[{}]::cidr[],ARRAY[NULL]::jsonb[],'core',now(),false,NULL,NULL,NULL,501)''').format(
                sql.Identifier(name), sql.Literal(cidr))).fetchone()[0][0]['Plan']
            nodes = [plan]
            scans = {}
            while nodes:
                node = nodes.pop()
                # PostgreSQL can rename the inlined address scan (a, a_1, ...).
                # Count all host and lifecycle reads, but not separate previous
                # assignment and future reservation probes on allocation.
                relation = node.get('Relation Name')
                if relation in ('address', 'address_lifecycle') or (
                        relation == 'allocation' and node.get('Alias') in ('a', 'l', 'c', 'allocation', 'address_lifecycle')):
                    size = node['Actual Loops'] * (node['Actual Rows'] + node.get('Rows Removed by Filter', 0))
                    scans[relation] = scans.get(relation, 0) + size
                nodes.extend(node.get('Plans', ()))
            if (plan['Actual Rows'] != net.num_addresses or len(scans) != 3
                    or any(n > net.num_addresses * 2 for n in scans.values())):
                raise AssertionError(f'unbounded {cidr}: {scans}')
            actual[cidr] = scans
        return actual


@unittest.skipUnless(os.environ.get('IPATLAS_MIXED_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes',
                     'requires isolated mixed ledger')
class ReadPlan(unittest.TestCase):
    def test_parameterized_ledger(self):
        import psycopg
        with psycopg.connect() as db:
            assert_bounded(db)
