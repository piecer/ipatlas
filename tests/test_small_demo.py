"""A disposable small office must not borrow any installed account database."""
import io
import json
import os
import subprocess
import sys
import unittest
from collections import Counter
from datetime import datetime
from ipaddress import IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ops import local, recovery


class SmallDemoCLI(unittest.TestCase):
    def test_dedicated_local_command(self):
        run = subprocess.run([sys.executable, '-B', '-m', 'ops.local', 'small-site', '--help'],
                             capture_output=True, timeout=10, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b'--no-monitoring', run.stdout)
        for extra in ('--accounts', '--single-operator', '--quick-apply', '--integrated', '--bind', '--port=0'):
            with self.subTest(extra=extra):
                run = subprocess.run([sys.executable, '-B', '-m', 'ops.local', 'small-site', extra],
                                     capture_output=True, timeout=10, check=False)
                self.assertEqual(run.returncode, 2)


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class SmallDemo(unittest.TestCase):
    def create(self, *, monitoring=True):
        import psycopg

        from ops import small_demo

        self.enterContext(local.private_engine())
        config = self.enterContext(local.private_postgres())
        self.enterContext(patch.dict(os.environ, config))
        local.install(config)
        small_demo.seed(config, monitoring=monitoring)
        self.config = config
        return self.enterContext(psycopg.connect(autocommit=True))

    def test_inventory_activity_scope_and_restore(self):
        from ops.simulation import tick

        db = self.create()
        from ops import small_demo

        plan = json.loads((Path(local.ROOT) / 'docs/Small-Site-Example.json').read_bytes())
        self.assertEqual(db.execute('SELECT vrf,management_cidr::text FROM ipam.vrf').fetchall(),
                         [('branch', plan['management_cidr'])])
        self.assertEqual(dict(db.execute('SELECT cidr::text,department_code FROM ipam.pool_leaf')), plan['blocks'])
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.address').fetchone(), (2560,))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.allocation WHERE pool_boundary').fetchone(), (20,))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.access_user WHERE enabled').fetchone(), (10,))
        self.assertEqual(db.execute("""SELECT count(*) FROM ipam.change_request WHERE requester='maker'
                                    AND approver='checker' AND audit_id IS NOT NULL""").fetchone(), (20,))
        self.assertEqual(db.execute("SELECT to_regclass('ipam.login_profile')").fetchone(), (None,))
        self.assertEqual(db.execute('SELECT generation FROM ipam.rollup_head').fetchone(), (1,))
        self.assertEqual(tick(), 2)
        self.assertEqual(db.execute("SELECT sum(count) FROM ipam.rollup WHERE activity='UNKNOWN'").fetchone(), (256,))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.coverage_interval').fetchone(), (18,))
        self.assertEqual(db.execute("""SELECT host(ip),allocation,activity FROM ipam.inventory_at(
            'branch','10.34.32.0/24',statement_timestamp()) WHERE ip IN ('10.34.32.1','10.34.32.50') ORDER BY ip""").fetchall(),
                         [('10.34.32.1', 'ASSIGNED', 'SEEN'), ('10.34.32.50', 'FREE', 'QUIET')])
        with self.assertRaises(RuntimeError):
            small_demo.seed(self.config)
        with self.assertRaises(RuntimeError):
            small_demo.seed({**self.config, 'PGHOST': 'not-local'})
        restored = recovery.verify_restore(self.config)
        self.assertTrue(restored['verified'])
        self.assertEqual((restored['linked_audits'], restored['pending_outbox']), (20, 0))

    def test_split_snapshot_at_published_instant(self):
        from ops.http_test import serve
        from ops.simulation import tick
        from tests.test_live_read import Client

        db = self.create()
        site = json.loads((Path(local.ROOT) / 'docs/Small-Site-Example.json').read_bytes())
        vrf, scope = site['vrf'], site['management_cidr']
        generation = tick()
        client = Client()
        with serve() as client.url:
            def inventory(role, **params):
                query = {'vrf': vrf, 'cidr': scope, **params}
                rows = []
                at = params.get('as_of')
                for _ in range(6):  # At most six pages of 500 for this site.
                    page = client.call('addresses', query, role=role)
                    at = at or page['as_of']
                    self.assertEqual(page['as_of'], at)
                    rows.extend(page['items'])
                    if page['next_cursor'] is None:
                        return rows
                    query['cursor'] = page['next_cursor']
                self.fail('unexpected continuation')

            for role, blocks in site['readers'].items():
                expected = [str(ip) for block in sorted(map(IPv4Network, blocks)) for ip in block]
                self.assertEqual([row['ip'] for row in inventory(role)], expected, role)

            maker = site['requester']
            head = client.call('rollups', {'vrf': vrf, 'group_by': 'total'}, role=maker)
            self.assertEqual((head['generation'], head['total']), (generation, 2560))
            at = head['as_of']
            rows = inventory(maker, as_of=at)
            matched = []
            for block in sorted(map(IPv4Network, site['blocks'])):
                query = {'vrf': vrf, 'cidr': str(block), 'generation': generation, 'include_matches': 'true'}
                result = client.call('dashboard/verification', query, role=maker)
                self.assertEqual((result['generation'], result['as_of']), (generation, at))
                self.assertEqual((result['difference_count'], result['history_incomplete_count']), (0, 0))
                self.assertEqual(result['matched_ips'], list(map(str, block)))
                matched.extend(result['matched_ips'])
            self.assertEqual([row['ip'] for row in rows], matched)
            self.assertEqual(Counter(row['allocation'] for row in rows),
                             {'FREE': 1409, 'ASSIGNED': 1081, 'RESERVED': 50, 'BLOCKED': 20})
            self.assertEqual(Counter(row['activity'] for row in rows), {'SEEN': 180, 'QUIET': 2124, 'UNKNOWN': 256})
            gap = list(map(str, IPv4Network('10.34.47.0/24')))
            self.assertEqual([row['ip'] for row in rows if row['activity'] == 'UNKNOWN'], gap)
            self.assertEqual([row['ip'] for row in rows if not row['covered']], gap)

        self.check_split_batch(db, site, rows, at)

    def snapshot_files(self, site, rows):
        from tests.test_pilot_ledger import HEADER

        # Independent office fixture, not a second export of the API or SQL rows.
        last_host = {32: 120, 33: 130, 34: 140, 35: 150, 36: 40, 39: 70, 40: 80, 41: 90, 44: 120, 47: 150}
        vrf = site['vrf']
        folder = Path(self.enterContext(TemporaryDirectory()))
        files = []
        for n, last in last_host.items():
            code = site['blocks'][f'10.34.{n}.0/24']
            lines = [HEADER]
            for host in range(256):
                value = 'FREE,'
                if host in (0, 255):
                    value = 'BLOCKED,'
                elif 200 <= host <= 204:
                    value = 'RESERVED,' + code
                elif host <= last and host != 50:
                    value = 'ASSIGNED,' + code
                lines.append(f'{vrf},10.34.{n}.{host},{value}\n'.encode())
            path = folder / f'{n}.csv'
            path.write_bytes(b''.join(lines))
            files.append(path)
        reference = folder / 'api.csv'
        with reference.open('wb') as output:
            output.write(HEADER)
            for row in rows:
                code = row['department_code'] if row['origin'] == 'override' else ''
                output.write(f"{row['vrf']},{row['ip']},{row['allocation']},{code}\n".encode())

        return files, reference

    def check_split_batch(self, db, site, rows, at):
        from importers.reconcile import compare
        from tests.test_pilot_ledger import cli

        files, reference = self.snapshot_files(site, rows)
        vrf, scope = site['vrf'], site['management_cidr']
        first = '10.34.32.0/24'
        plan = {'management_cidr': scope, 'read_cidr': scope, 'delegation_cidr': first, 'source_cidr': first,
                'verify_cidr': first, 'expected_keys': 2560, 'vrfs': 1, 'groups': 10, 'users': 10, 'departments': 2,
                'grants': 12, 'management_networks': 1, 'roots': 10, 'leaves': 10}
        installed = db.execute('''SELECT (SELECT count(*) FROM ipam.vrf), (SELECT count(*) FROM ipam.access_group),
            (SELECT count(*) FROM ipam.access_user), (SELECT count(*) FROM ipam.department),
            (SELECT count(*) FROM ipam.access_grant), (SELECT count(*) FROM ipam.pool),
            (SELECT count(*) FROM ipam.pool_leaf)''').fetchone()
        fields = ('vrfs', 'groups', 'users', 'departments', 'grants', 'roots', 'leaves')
        self.assertEqual(installed, tuple(plan[k] for k in fields))
        args = ('--vrf', vrf, '--as-of', at, '--reference', reference)
        original = cli(*args, *files, plan=plan)
        self.assertEqual((original.returncode, original.stderr), (0, b''))
        report = json.loads(original.stdout)
        sample, summary = report['sample'], report['comparison']
        self.assertEqual((report['status'], report['field_acceptance'], report['ledger_comparison']),
                         ('SNAPSHOTS_MATCH', 'NOT_CHECKED', 'NOT_CHECKED'))
        self.assertEqual((sample['files'], sample['verify_keys'], summary['unchanged']), (10, 256, 2560))
        pins = ('--expect-batch', sample['batch_sha256'], '--expect-reference', summary['reference_batch_sha256'])
        db.execute('CREATE ROLE snapshot_reader')
        db.execute('GRANT USAGE ON SCHEMA ipam, ipam_demo TO snapshot_reader')
        db.execute('GRANT SELECT ON ALL TABLES IN SCHEMA ipam, ipam_demo TO snapshot_reader')
        db.execute('SET ROLE snapshot_reader')

        def ledger(digest):
            return compare(db, [io.BytesIO(f.read_bytes()) for f in files], scopes=[f'{vrf}={scope}'],
                           as_of=datetime.fromisoformat(at), expect_batch=digest)

        clean = ledger(sample['batch_sha256'])
        self.assertEqual((clean['status'], clean['ledger_rows'], clean['unchanged'], clean['inserted']),
                         ('MATCH', 2560, 2560, 0))
        # Same row and unique-key counts, but move one key into an unregistered
        # gap inside the /20 and assign another to the wrong existing department.
        saved = files[0].read_bytes()
        files[0].write_bytes(saved.replace(b'10.34.32.50,', b'10.34.37.50,').replace(
            b'10.34.32.1,ASSIGNED,NET', b'10.34.32.1,ASSIGNED,OPS'))
        rejected = cli(*args, *pins, *files, plan=plan)
        self.assertEqual((rejected.returncode, rejected.stdout, rejected.stderr), (1, b'', b'BATCH_MISMATCH\n'))
        changed = cli(*args, *files, plan=plan)
        self.assertEqual((changed.returncode, changed.stderr), (2, b''))
        review = json.loads(changed.stdout)
        self.assertEqual((review['status'], review['issues']), ('REVIEW', ['SNAPSHOT_DIFFERENCE']))
        self.assertEqual((review['sample']['rows'], review['sample']['in_scope_keys']), (2560, 2560))
        diff = ledger(review['sample']['batch_sha256'])
        self.assertEqual((diff['status'], diff['ledger_only'], diff['inserted']), ('REVIEW', 1, 0))
        self.assertEqual(review['comparison']['reference_only'], 1)
        for result in (diff, review['comparison']):
            self.assertEqual((result['accepted'], result['new'], result['unchanged'], result['change_reasons']),
                             (2560, 1, 2558, {'DEPARTMENT': 1}))
        files[0].write_bytes(saved)
        again = cli(*args, *pins, *files, plan=plan)
        self.assertEqual((again.returncode, again.stdout, again.stderr), (0, original.stdout, b''))
        self.assertEqual(ledger(sample['batch_sha256']), clean)

    def test_no_monitoring_does_not_synthesize_coverage(self):
        from ops.http_test import serve
        from ops.simulation import tick
        from tests.test_live_read import Client

        db = self.create(monitoring=False)
        self.assertEqual(tick(), 2)
        for query in ('SELECT count(*) FROM ipam.observation_event', 'SELECT count(*) FROM ipam.observation_scope',
                      'SELECT count(*) FROM ipam.coverage_interval'):
            self.assertEqual(db.execute(query).fetchone(), (0,))
        self.assertEqual(db.execute("SELECT sum(count) FROM ipam.rollup WHERE activity='UNKNOWN'").fetchone(), (2560,))
        client = Client()
        with serve(writes=True) as client.url:
            row = client.call('addresses', {'vrf': 'branch', 'ip': '10.34.32.50'}, role='maker')['items'][0]
            self.assertEqual(row['allocation'], 'FREE')
            client.call('addresses', {'vrf': 'branch', 'ip': '10.34.47.1'}, role='reader1', status=404)
            data = {'vrf': 'branch', 'ip': row['ip'], 'action': 'ASSIGN', 'address_version': row['address_version'],
                    'policy_version': row['policy_version'], 'ticket': 'SM-1', 'reason': '확인',
                    'department_code': 'NET', 'purpose': '연습'}
            self.assertEqual(client.call('changes/preview', role='maker', body=data, status=409)['code'], 'COVERAGE_GAP')
            client.call('changes/preview', role='reader1', body=data, status=403)
