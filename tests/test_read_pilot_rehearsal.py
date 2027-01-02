"""R1 dry run: one synthetic key set across two intentionally separate profiles."""
import io
import json
import ssl
import unittest
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from ipaddress import IPv4Network
from pathlib import Path
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server
from tests.test_observation_ops import event, interval, invoke, scope_options
from tests.test_pilot_scope import run_cli

EXAMPLE = Path(__file__).resolve().parents[1] / 'docs/R1-Scope-Example.json'
BLOCK = '192.0.2.0/24'
IP = '192.0.2.7'
HEADER = b'vrf,ip,allocation,department_code\n'


def seed(db):
    # Both installations use the same effective dates, NOT the same database.
    db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('east','192.0.2.0/24');
        INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('east',1,'2024-01-01Z');
        INSERT INTO ipam.department(code,name) VALUES ('OPS','운영');
        INSERT INTO ipam.department_history(code,name,valid_from) VALUES ('OPS','운영','2024-01-01Z');
        INSERT INTO ipam.pool VALUES ('east','192.0.2.0/24','시험망');
        INSERT INTO ipam.pool_leaf VALUES ('east','192.0.2.0/24','192.0.2.0/24','DELEGATED','OPS');
        INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
            VALUES ('east','192.0.2.0/24','OPS','2024-01-01Z');
        WITH hosts AS (INSERT INTO ipam.address(vrf,ip,pool_root)
            SELECT 'east','192.0.2.0'::inet+n,'192.0.2.0/24' FROM generate_series(0,255) n RETURNING id)
        INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2024-01-01Z' FROM hosts;
        INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
            SELECT id,'ASSIGNED','OPS','2024-01-01Z' FROM ipam.address WHERE vrf='east' AND ip='192.0.2.7';
        INSERT INTO ipam.allocation(address_id,state,pool_boundary,valid_from)
            SELECT id,'BLOCKED',true,'2024-01-01Z' FROM ipam.address
            WHERE vrf='east' AND ip IN ('192.0.2.0','192.0.2.255')""")


@unittest.skipUnless(DOCKER, 'requires two private PostgreSQL profiles')
class ReadPilotRehearsal(unittest.TestCase):
    def test_example_across_profiles(self):
        import psycopg

        from ops import accounts

        raw = EXAMPLE.read_bytes()
        result = run_cli(raw)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        report, plan = json.loads(result.stdout), json.loads(raw)
        self.assertEqual((report['status'], report['field_acceptance']), ('WITHIN_LIMITS', 'NOT_CHECKED'))
        self.assertEqual([plan[k] for k in ('management_cidr', 'read_cidr', 'delegation_cidr')], [BLOCK] * 3)
        self.assertEqual((plan['source_cidr'], plan['verify_cidr']), (IP + '/32', IP + '/32'))
        with private_db(), tls_material() as tls:
            temporary, password = token_urlsafe(24), token_urlsafe(24)
            with psycopg.connect() as db:
                accounts.install(db)
                accounts.bootstrap(db, token_urlsafe(24))
                seed(db)
                db.execute("""INSERT INTO ipam.access_group VALUES ('desk','조회',NULL);
                    INSERT INTO ipam.access_user(subject,name,enabled) VALUES ('reader','담당자',true);
                    INSERT INTO ipam.access_member VALUES ('reader','desk');
                    INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                        VALUES ('desk','east','192.0.2.0/24','{history,read}')""")
                accounts.reset(db, 'reader', temporary)
                installed = db.execute('''SELECT (SELECT count(*) FROM ipam.vrf),
                    (SELECT count(*) FROM ipam.access_group), (SELECT count(*) FROM ipam.access_user),
                    (SELECT count(*) FROM ipam.department), (SELECT count(*) FROM ipam.access_grant),
                    (SELECT count(*) FROM ipam.pool), (SELECT count(*) FROM ipam.pool_leaf)''').fetchone()
                fields = ('vrfs', 'groups', 'users', 'departments', 'grants', 'roots', 'leaves')
                self.assertEqual(installed, tuple(plan[k] for k in fields))
            context = ssl.create_default_context(cafile=str(tls[0]))
            with server(writes=False, tls=tls) as url, closing(Browser(url, verify=context)) as user:
                user.login('reader', temporary)
                user.api('auth/password', {'current_password': temporary, 'new_password': password})
                user.login('reader', password)
                session = user.api('session')
                self.assertFalse(session['write_enabled'])
                self.assertEqual(session['vrf_scopes'], {'east': BLOCK})
                user.api('addresses?vrf=east&ip=192.0.3.0', status=404)
                at = self.check_publication(user, plan, report['d1_blocks'])
                query = urlencode({'vrf': 'east', 'cidr': plan['read_cidr'], 'as_of': at})
                page = user.api('addresses?' + query)
                self.assertEqual(page['as_of'], at)
                self.assertIsNone(page['next_cursor'])
                items = page['items']
                self.assertEqual(len(items), plan['expected_keys'])
                self.assertEqual([(row['vrf'], row['ip']) for row in items],
                                 [('east', str(ip)) for ip in IPv4Network(BLOCK)])
                occupied = {r['ip']: r['allocation'] for r in items if r['allocation'] != 'FREE'}
                self.assertEqual(occupied, {'192.0.2.0': 'BLOCKED', IP: 'ASSIGNED', '192.0.2.255': 'BLOCKED'})
                self.assertEqual([r['ip'] for r in items if r['origin'] == 'override'], [IP])
                self.assertEqual({r['department_code'] for r in items}, {'OPS'})
                self.assertEqual([r['ip'] for r in items if r['activity'] == 'SEEN'], [IP])
                self.assertEqual([r['ip'] for r in items if r['coverage_reason'] == 'OUTAGE'], [IP])
                self.assertFalse(any(r['covered'] for r in items))
        self.check_batch(items, datetime.fromisoformat(page['as_of']))

    def check_publication(self, user, plan, blocks):
        # Only the test operator prepares and publishes this disposable ledger.
        invoke('install')
        self.assertEqual(invoke('status', '--diagnose')['publication'], 'UNPUBLISHED')
        pin = ('verify-rollup', '--vrf', 'east', '--cidr', plan['verify_cidr'], '--expect-generation')
        before = invoke('publish', '--ticket', 'R1-before')
        old = str(before['generation'])
        self.assertEqual(invoke(*pin, old)['status'], 'MATCH')
        instant = datetime.fromisoformat(before['as_of'])
        with TemporaryDirectory() as folder:
            self.check_source(plan, instant, blocks, folder)
        status = invoke('status', '--diagnose', '--after-generation', old)
        self.assertEqual((status['progress'], status['backlog'], status['collection']),
                         ('UNCHANGED', 'EMPTY', 'NOT_CHECKED'))
        # The outbox is empty but the late event changes that publication's truth.
        url = f"dashboard/verification?vrf=east&cidr={plan['verify_cidr']}&include_matches=true&generation="
        stale = invoke(*pin, old, '--details', status=2)
        web = user.api(url + old)
        self.assertEqual((stale['status'], stale['comparison']['difference_count']), ('DIFFERENT', 1))
        self.assertEqual((web['generation'], datetime.fromisoformat(web['as_of'])), (before['generation'], instant))
        self.assertEqual(web['details'], stale['comparison']['details'])
        difference, = web['details']
        self.assertEqual((difference['ip'], difference['changed_fields']), (IP, ['activity']))

        after = invoke('publish', '--ticket', 'R1-after')
        current = invoke('status', '--diagnose', '--after-generation', old)
        self.assertEqual((current['generation'], current['progress']), (after['generation'], 'ADVANCED'))
        self.assertEqual(invoke(*pin, old, status=1), 'GENERATION_MISMATCH')
        self.assertEqual(user.api(url + old, status=409)['code'], 'GENERATION_MISMATCH')
        new = str(after['generation'])
        fresh = invoke(*pin, new)
        web = user.api(url + new)
        self.assertEqual((fresh['status'], fresh['comparison']['matched_count']), ('MATCH', 1))
        self.assertEqual((web['generation'], web['matched_ips'], web['difference_count'], web['history_incomplete_count']),
                         (after['generation'], [IP], 0, 0))
        for receipt in (current, fresh, web):
            self.assertEqual((receipt['generation'], datetime.fromisoformat(receipt['as_of'])),
                             (after['generation'], datetime.fromisoformat(after['as_of'])))
        return web['as_of']

    def check_source(self, plan, instant, blocks, folder):
        options = scope_options('r1', vrf='east', cidr=plan['source_cidr'])
        files = []
        for kind, row in [('coverage', interval(instant, 'r1', 'OUTAGE')),
                          ('events', {**event(instant, 'late', IP), 'vrf': 'east'})]:
            path = Path(folder, kind + '.jsonl')
            raw = json.dumps(row).encode() + b'\n'
            path.write_bytes(raw)
            check = invoke('inspect-source', *options, '--kind', kind, str(path))
            self.assertEqual(check['sha256'], sha256(raw).hexdigest())
            self.assertFalse(check['overlaps_mandatory'])
            self.assertEqual((check['vrf'], check['cidr'], check['scope_id']), ('east', plan['source_cidr'], 'r1'))
            self.assertEqual((check['would_accept'], check['would_duplicate'], check['would_quarantine']), (1, 0, 0))
            limits = check['diagnostic_limits']
            self.assertEqual((limits['status'], limits['address_count'], len(limits['blocks'])),
                             ('WITHIN_LIMIT', 1, blocks))
            block, = limits['blocks']
            self.assertEqual((block['cidr'], block['address_count'], block['scope_count'], block['max_scopes_per_ip']),
                             (plan['read_cidr'], plan['expected_keys'], 1, 1))
            if kind == 'coverage':
                self.assertEqual(check['quality_counts'], {'OUTAGE': 1})
            files.append((kind, str(path), check['sha256']))
        invoke('register', *options, '--ticket', 'R1-scope')
        for kind, path, digest in files:
            command = (kind, '--scope', 'r1', '--ticket', 'R1-sample', '--expect-sha256', digest, path)
            for accepted, duplicate in ((1, 0), (0, 1)):
                receipt = invoke(*command)
                self.assertEqual((receipt['sha256'], receipt['accepted'], receipt['duplicate'], receipt['quarantined']),
                                 (digest, accepted, duplicate, 0))

    def check_batch(self, items, at):
        import psycopg

        from importers.reconcile import compare

        def source(explicit_only):
            rows = []
            for item in items:
                code = item['department_code'] if not explicit_only or item['origin'] == 'override' else ''
                rows.append(f"{item['vrf']},{item['ip']},{item['allocation']},{code}\n".encode())
            return rows

        with private_db(synthetic=True), psycopg.connect(autocommit=True) as db:
            seed(db)

            def batch(lines, expected=None):
                files = [io.BytesIO(HEADER + b''.join(chunk)) for chunk in (lines[:128], lines[128:])]
                return compare(db, files, scopes=['east=' + BLOCK], as_of=at, expect_batch=expected)

            # Effective owners in the UI are not explicit overrides in an M2 file.
            wrong = batch(source(explicit_only=False))
            self.assertEqual((wrong['status'], wrong['unchanged'], wrong['quarantine']),
                             ('REVIEW', 1, {'UNEXPECTED_DEPARTMENT': 255}))
            rows = source(explicit_only=True)
            first = batch(rows)
            self.assertEqual((first['scopes'], datetime.fromisoformat(first['as_of'])), (['east=' + BLOCK], at))
            self.assertEqual((first['status'], first['unchanged'], first['inserted']), ('MATCH', len(items), 0))
            self.assertEqual((first['rows'], first['accepted'], first['ledger_rows']), (256, 256, 256))
            # Keep the row count fixed, but replace one IP with a conflicting
            # deletion of a key from the other file. No record may be deleted.
            shifted = [*rows[:-1], f'east,{IP},DELETE,\n'.encode()]
            with self.assertRaisesRegex(ValueError, 'BATCH_MISMATCH'):
                batch(shifted, first['batch_sha256'])
            changed = batch(shifted)
            self.assertEqual((changed['status'], changed['quarantine'], changed['unchanged'], changed['inserted']),
                             ('REVIEW', {'DUPLICATE_KEY': 2}, 254, 0))
            self.assertEqual((changed['ledger_quarantined'], changed['ledger_only'], changed['ledger_incomplete']),
                             (1, 1, 0))
            self.assertEqual(batch(rows, first['batch_sha256']), first)
            self.check_snapshots(db, at, ((rows, first), (shifted, changed)))

    def check_snapshots(self, db, at, cases):
        from tests.test_pilot_ledger import cli

        # Independently read the other profile, not a second copy of the portal input.
        ledger = db.execute('''SELECT host(ip), allocation, CASE WHEN origin='override' THEN department_code END
            FROM ipam.ledger_at('east', %s, %s) WHERE history_complete ORDER BY ip''', (BLOCK, at)).fetchall()
        with TemporaryDirectory() as folder:
            ref = Path(folder, 'ledger.csv')
            ref.write_bytes(HEADER + b''.join(f"east,{ip},{state},{code or ''}\n".encode()
                                              for ip, state, code in ledger))
            parts = [Path(folder, name) for name in ('first.csv', 'second.csv')]
            for lines, expected in cases:
                for path, chunk in zip(parts, (lines[:128], lines[128:]), strict=True):
                    path.write_bytes(HEADER + b''.join(chunk))
                result = cli('--vrf', 'east', '--as-of', expected['as_of'], '--reference', ref,
                             *parts, plan=EXAMPLE.read_bytes())
                self.assertEqual(result.returncode, 0 if expected['status'] == 'MATCH' else 2, result.stderr)
                report = json.loads(result.stdout)
                for key in ('batch_sha256', 'rows', 'quarantined', 'quarantine'):
                    self.assertEqual(report['sample'][key], expected[key])
                for key in ('accepted', 'new', 'unchanged', 'changed', 'change_reasons',
                            'ledger_rows', 'ledger_only', 'ledger_quarantined'):
                    self.assertEqual(report['comparison'][key.replace('ledger_', 'reference_')], expected[key])
