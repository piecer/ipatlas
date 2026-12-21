"""The extended profile is opt-in; legacy assertions still use the small demo."""
import csv
import os
import unittest
from collections import Counter
from datetime import timedelta
from io import StringIO


class SyntheticProfile(unittest.TestCase):
    def test_cross_vrf_mix_and_partial_blocks(self):
        from ops.mixed import inventory_csv
        data = inventory_csv()
        self.assertEqual(data, inventory_csv())
        records = list(csv.DictReader(StringIO(data.decode('utf-8'))))
        self.assertEqual(8856, len(records))
        actual = records[:-4]
        self.assertEqual(8852, len({(r['vrf'], r['ip']) for r in actual}))
        for vrf in ['core', 'lab', 'edge', 'dr']:
            rows = [r for r in actual if r['vrf'] == vrf]
            self.assertEqual(37, sum(r['ip'].startswith('10.10.19.') for r in rows))
            self.assertEqual(Counter(ASSIGNED=180, RESERVED=12, FREE=62, BLOCKED=2),
                             Counter(r['allocation'] for r in rows if r['ip'].startswith('10.10.14.')))

    def test_expanded_grants_do_not_replace_standard_roles(self):
        from auth import authenticate
        for role in ['manager', 'approver', 'soc', 'viewer', 'security']:
            token = 'Bearer demo-' + role
            demo = authenticate(token)
            actor = authenticate(token, integrated=True)
            self.assertNotIn('edge', demo.vrfs)
            self.assertEqual(role in ('manager', 'approver'), actor.allows('read', 'edge', '10.10.19.3', 'DEV'))
            self.assertEqual(demo.actions, actor.actions)
            self.assertEqual(demo, authenticate(token))


@unittest.skipUnless(os.getenv('IPATLAS_MIXED_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes',
                     'needs isolated integrated demo')
class MixedDatabase(unittest.TestCase):
    def test_later_pages_hash_the_authorized_inventory_only_once(self):
        import psycopg

        from ops.http_test import serve
        from tests.test_live_read import Client

        with serve() as base, psycopg.connect() as db:
            client = Client()
            client.url = base
            at, = db.execute('SELECT as_of FROM ipam.rollup_head').fetchone()
            args = {'vrf': 'core', 'cidr': '10.10.0.0/16', 'as_of': at.isoformat(), 'limit': 500}
            first = client.call('addresses', args)
            previous = first
            for step in range(1, 5):
                with self.subTest(page=step + 1):
                    offset, host = divmod(step * 500, 256)
                    current = client.call('addresses', {**args, 'cursor': previous['next_cursor']})
                    self.assertEqual(f'10.10.{10 + offset}.{host}', current['items'][0]['ip'])
                    self.assertEqual(first['as_of'], current['as_of'])
                    previous = current
            self.assertIsNone(previous['next_cursor'])

    def test_query_plan_restricts_hosts_before_observation_checks(self):
        from ipaddress import IPv4Network

        import psycopg

        from api.inventory import ADDRESS_SQL

        def scans(node):
            # Count every address scan; inlining can rename the ledger alias.
            if node.get('Relation Name') == 'address':
                yield node['Actual Rows'] * node['Actual Loops']
            for child in node.get('Plans', []):
                yield from scans(child)

        with psycopg.connect() as db:
            at, = db.execute('SELECT now()').fetchone()
            for cidr in ('10.10.10.2/32', '10.10.10.0/24'):
                with self.subTest(cidr=cidr):
                    net = IPv4Network(cidr)
                    sql = 'EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) ' + ADDRESS_SQL + ' ORDER BY r.ip LIMIT 501'
                    params = {'vrf': 'core', 'instant': at, 'nets': [net], 'departments': None,
                              'include_gap': net.prefixlen == 32, 'code': None, 'allocation': None, 'activity': None}
                    plan = db.execute(sql, params, prepare=False).fetchone()[0][0]['Plan']
                    self.assertEqual(net.num_addresses, plan['Actual Rows'])
                    self.assertEqual(net.num_addresses, sum(scans(plan)))

    def test_profile_visible_only_for_granted_sessions(self):
        from ops.http_test import serve
        from tests.test_live_read import Client

        with serve() as base:
            client = Client()
            client.url = base
            for role in ('manager', 'approver'):
                info = client.call('session', role=role)
                self.assertIs(True, info['integrated'])
                self.assertEqual(['core', 'dr', 'edge', 'lab'], info['vrfs'])
                rows = client.call('addresses', {'vrf': 'dr', 'cidr': '10.10.19.0/24'}, role=role)
                self.assertEqual([f'10.10.19.{n}' for n in range(37)], [r['ip'] for r in rows['items']])
            for role in ('soc', 'security', 'viewer'):
                info = client.call('session', role=role, headers={'X-Integrated': 'true'})
                self.assertNotIn('integrated', info)
                client.call('rollups', {'vrf': 'edge'}, role=role, status=404)
                client.call('addresses', {'vrf': 'dr', 'ip': '10.10.11.8'}, role=role, status=404)

    def test_live_tick_persists_new_observation_and_publishes(self):
        import psycopg

        from ops.simulation import tick

        with psycopg.connect() as db:
            started, = db.execute('SELECT clock_timestamp()').fetchone()
            generation = tick()
            self.assertEqual((generation,), db.execute('SELECT generation FROM ipam.rollup_head').fetchone())
            self.assertEqual((4,), db.execute("""SELECT count(DISTINCT scope_id) FROM ipam.coverage_interval
                    WHERE scope_id LIKE 'mixed:%%' AND end_at >= %s""", (started,)).fetchone())
            self.assertEqual((1,), db.execute("""SELECT count(*) FROM ipam.observation_event
                    WHERE scope_id='mixed:core' AND observed_at >= %s""", (started,)).fetchone())

    def test_seeded_sources_and_history(self):
        import psycopg
        with psycopg.connect() as db:
            self.assertEqual([(name, 2341) for name in ('core', 'dr', 'edge', 'lab')],
                             db.execute('SELECT vrf,count(*) FROM ipam.address GROUP BY vrf ORDER BY vrf').fetchall())
            self.assertEqual((4,), db.execute('SELECT count(*) FROM ipam.import_quarantine').fetchone())
            self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL').fetchone())
            self.assertEqual((9364,), db.execute('SELECT sum(count) FROM ipam.rollup').fetchone())
            at, = db.execute('SELECT now()').fetchone()
            result = db.execute("""SELECT host(ip), reason, future_reserved, activity
                                   FROM ipam.inventory_at('edge','10.10.11.0/24',%s)
                                   WHERE history_complete ORDER BY ip""", (at,)).fetchall()
            self.assertEqual('PREVIOUS_ALLOCATION', result[3][1])
            self.assertEqual('POLICY_SEEN', result[4][1])
            self.assertEqual('UNALLOCATED_SEEN', result[5][1])
            self.assertEqual((False, 'QUIET'), result[8][2:])
            self.assertTrue(result[9][2])
            self.assertEqual('UNKNOWN', result[112][3])
            owners = [db.execute("SELECT managing_department_code FROM ipam.ledger_at('edge','10.10.11.8/32',%s)",
                                 (t,)).fetchone()[0] for t in [at - timedelta(days=20), at]]
            self.assertEqual(['IDC', 'BIZ'], owners)


@unittest.skipUnless(os.getenv('IPATLAS_MIXED_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes',
                     'needs isolated integrated demo')
class ScenarioTests(unittest.TestCase):
    def test_incident_during_pending_change_and_replay(self):
        import psycopg

        from ops.exercise import approval_journey
        from ops.http_test import serve

        with serve(writes=True) as base:
            result = approval_journey(base)
        self.assertEqual('COVERAGE_GAP', result['blocked'])
        self.assertEqual(1, result['audits'])
        with psycopg.connect() as db:
            self.assertEqual([('ASSIGNED', 'DEV', 2)], db.execute("""SELECT allocation, department_code,
                address_version FROM ipam.inventory_at('edge','10.10.11.8/32',now())""").fetchall())
            self.assertEqual([(True, 'edge')], db.execute("""SELECT published_at IS NOT NULL, event->>'vrf'
                FROM ipam.outbox WHERE audit_id=%s""", (result['audit_id'],)).fetchall())
            self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL').fetchone())

    def test_extension_must_not_erase_an_outage(self):
        import psycopg

        from ops.mixed import coverage
        from ops.simulation import tick

        def get_status():
            with psycopg.connect() as db:
                return db.execute("SELECT activity,coverage_reason FROM ipam.inventory_at('dr','10.10.11.0/32',now())").fetchone()

        self.assertEqual(('QUIET', None), get_status())
        with psycopg.connect() as db:
            last, = db.execute("SELECT max(end_at) FROM ipam.coverage_interval WHERE scope_id='mixed:dr'").fetchone()
            until, = db.execute('SELECT clock_timestamp()').fetchone()
            coverage(db, 'dr', last, until, quality='OUTAGE')
        try:
            tick()
            self.assertEqual(('UNKNOWN', 'OUTAGE'), get_status())
        finally:
            with psycopg.connect() as db:
                recovered, = db.execute('SELECT clock_timestamp()').fetchone()
                coverage(db, 'dr', last, recovered)
            tick()
        self.assertEqual(('QUIET', None), get_status())
