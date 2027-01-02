"""Small-site preflight and a clean account deployment, without the demo seed."""
import json
import os
import ssl
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from configparser import ConfigParser
from contextlib import ExitStack, closing
from ipaddress import IPv4Network
from pathlib import Path
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from threading import Barrier
from typing import LiteralString
from unittest.mock import patch
from uuid import uuid4

from tests.test_account_tls import tls_material
from tests.test_accounts import Browser, private_db, server
from tests.test_observation_ops import event, intake, interval, invoke, registration

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / 'docs/Small-Site-Example.json'
ROLES = ROOT / 'docs/Small-Site-Roles.sql'
PLAN = {'vrf': 'branch', 'management_cidr': '192.0.2.0/24', 'blocks': {'192.0.2.0/24': 'NET'},
        'requester': 'maker', 'approver': 'checker', 'readers': {'staff': ['192.0.2.0/24']}}


def run_plan(data, *flags, env=None):
    return subprocess.run([sys.executable, '-B' if env is not None else '-BS', '-m', 'ops.small_site', *flags],
                          cwd=ROOT, env=env, input=data if isinstance(data, bytes) else json.dumps(data).encode(),
                          capture_output=True, timeout=60, check=False)


class SmallPlan(unittest.TestCase):
    def test_daemon_templates_separate_read_only_web_from_audited_publication(self):
        for service, role, command in (
            ('accounts', 'ipatlas', ('ops.accounts serve --bind 127.0.0.1 --origin ${ATLAS_ORIGIN} '
                                     '--cert ${ATLAS_CERT} --key ${ATLAS_KEY}')),
            ('publish', 'ipatlas-publish', ('ops.observations schedule --ticket ${ATLAS_TICKET} '
                                           '--interval-seconds 60 --diagnose')),
        ):
            unit = ConfigParser(interpolation=None)
            self.assertTrue(unit.read(ROOT / 'ops/systemd' / f'ipatlas-{service}.service'))
            settings = unit['Service']
            self.assertEqual(settings['User'], role)
            self.assertEqual(settings['EnvironmentFile'], f'/etc/ipatlas/{service}.env')
            self.assertEqual(settings['WorkingDirectory'], '/opt/ipatlas')
            self.assertEqual(settings['ExecStart'], '/usr/bin/env /opt/ipatlas/.venv/bin/python -B -E -s -m ' + command)
            self.assertEqual(settings['ProtectSystem'], 'strict')
            self.assertEqual(settings['NoNewPrivileges'], 'yes')
            self.assertEqual(settings.get('Restart', 'no'), 'no')

    def test_ten_disjoint_blocks_do_not_authorize_the_parent(self):
        plan = json.loads(EXAMPLE.read_bytes())
        result = run_plan(plan)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual((report['accounts'], report['blocks'], report['addresses'],
                          report['pool_boundaries'], report['unlisted_in_management']), (10, 10, 2560, 20, 1536))
        self.invalid(plan | {'blocks': plan['blocks'] | {'10.34.37.0/24': 'NET'}})
        self.invalid(plan | {'readers': plan['readers'] | {'extra': ['10.34.39.0/24']}})

    def test_first_block_offline_is_not_field_approval(self):
        result = run_plan(PLAN)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(json.loads(result.stdout), {
            'status': 'PLAN_OK', 'mode': 'offline', 'blocks': 1, 'addresses': 256, 'pool_boundaries': 2,
            'accounts': 4, 'unlisted_in_management': 0, 'field_acceptance': 'NOT_CHECKED',
        })

    def test_reject_bad_scopes_roles_or_extra_input_without_echo(self):
        for change in ({'vrf': 'Bad'}, {'blocks': {}}, {'blocks': {'192.0.3.0/24': 'NET'}},
                       {'blocks': {'192.0.2.0/25': 'NET'}}, {'blocks': {'192.0.2.1/24': 'NET'}},
                       {'blocks': {'192.0.2.0/24': 'a.b'}}, {'management_cidr': '0.0.0.0/0'},
                       {'requester': 'checker'}, {'approver': 'access'}, {'approver': 'staff'},
                       {'readers': {'staff': []}}, {'readers': {'staff': ['192.0.2.0/24'] * 2}},
                       {'readers': {'staff': ['192.0.3.0/24']}}, {'readers': {'staff': [{}]}},
                       {'readers': {'staff': '192.0.2.0/24'}}, {'readers': {'access': ['192.0.2.0/24']}},
                       {'apply': True}, {'requester': None}):
            with self.subTest(change=change):
                self.invalid(PLAN | change)
        self.invalid(json.dumps(PLAN).replace('"NET"', '"NET", "192.0.2.0/24": "NET"').encode())
        self.invalid(b' ' * 8193)
        self.invalid(PLAN, '--apply', 'sensitive')
        self.invalid(PLAN, '--help', '--check-db')

    def invalid(self, data, *flags):
        bad = run_plan(data, *flags)
        self.assertEqual((bad.returncode, bad.stdout, bad.stderr), (1, b'', b'INVALID_INPUT\n'))


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class SmallSite(unittest.TestCase):
    def inspect(self, plan, status=2, *, limited=False):
        from tests.test_observation_ops import operator_env

        env = operator_env()
        if limited:
            env['PGUSER'] = 'site_check'
        result = run_plan(plan, '--check-db', env=env)
        self.assertEqual((result.returncode, result.stderr), (status, b''))
        for field in ('branch', 'checker', 'staff', '192.0.', '10.34.', 'NET', 'reader1'):
            self.assertNotIn(field.encode(), result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'REVIEW' if status else 'SNAPSHOT_MATCH')
        self.assertEqual(report['field_acceptance'], 'NOT_CHECKED')
        return report

    def test_only_explicit_read_only_on_a_dedicated_ledger(self):
        import psycopg

        from tests.test_observation_ops import operator_env

        with private_db():
            initial = self.inspect(PLAN)
            self.assertEqual(initial['issues'], ['SETUP_REQUIRED'])
            self.assertEqual(initial['next_step'], 'ops.accounts install')
            with psycopg.connect() as db:
                self.assertEqual(db.execute("SELECT to_regclass('ipam.login_profile')").fetchone(), (None,))
            bad = run_plan(PLAN, '--check-db', env=operator_env() | {'IPAM_DISPOSABLE': 'yes'})
            self.assertEqual((bad.returncode, bad.stdout, bad.stderr), (1, b'', b'PROFILE_REQUIRED\n'))
        with private_db(synthetic=True):
            os.environ.pop('IPAM_DISPOSABLE')
            self.assertEqual(self.inspect(PLAN)['issues'], ['PROFILE_MISMATCH'])

    def provision(self, plan, clients, passwords):
        admin = clients['access']
        state = admin.api('access')

        def edit(op, **fields):
            nonlocal state
            state = admin.api('access', {'op': op, 'revision': state['revision'], 'reason': '소규모 설치', **fields})

        vrf = plan['vrf']
        edit('create_vrf', vrf=vrf, scope=plan['management_cidr'])
        for code in sorted(set(plan['blocks'].values())):
            edit('create_department', code=code, name=code)
        for i, cidr in enumerate(plan['blocks']):
            edit('create_pool', vrf=vrf, cidr=cidr, name=f'대역 {i}', ticket='SM-1',
                 policy_version=state['pool_versions'][vrf])
        for name, user in clients.items():
            if name == 'access':
                continue
            edit('create_group', id=name, name=name, parent_id=None)
            actions = ['read']
            if name in (plan['requester'], plan['approver']):
                actions.append('request' if name == plan['requester'] else 'approve')
            for cidr in plan['readers'].get(name, [plan['management_cidr']]):
                edit('add_grant', group_id=name, actions=actions, vrf=vrf, cidr=cidr, department_code=None)
            edit('create_user', subject=name, name=name, groups=[name], enabled=True)
            temporary = token_urlsafe(24)
            admin.api('auth/admin/reset', {'subject': name, 'password': temporary})
            user.login(name, temporary)
            user.api('auth/password', {'current_password': temporary, 'new_password': passwords[name]})
            user.login(name, passwords[name])

    def apply(self, maker, checker, body):
        preview = maker.api('changes/preview', body)
        maker.headers['Idempotency-Key'] = str(uuid4())
        request = maker.api('changes', body, 202)
        del maker.headers['Idempotency-Key']
        path = 'changes/' + request['change_id']
        self.assertEqual(checker.api(path), request)
        decision = {'diff_hash': preview['diff_hash']}
        maker.api(path + '/approve', decision, 403)
        applied = checker.api(path + '/approve', decision)
        self.assertEqual(applied['status'], 'APPLIED')
        self.assertEqual(maker.api(path), applied)

    def setup_site(self, plan):
        import psycopg

        from ops import accounts

        config = self.enterContext(private_db())
        tls = self.enterContext(tls_material())
        verify = ssl.create_default_context(cafile=str(tls[0]))
        names = ('access', plan['requester'], plan['approver'], *plan['readers'])
        passwords = {name: token_urlsafe(24) for name in names}
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, passwords['access'])
        invoke('install')
        return config, tls, verify, passwords

    def test_service_roles_require_policy_lock_and_audited_publish_permissions(self):
        import psycopg

        from ops import accounts, observations

        config, _, _, _ = self.setup_site(PLAN)
        with psycopg.connect(autocommit=True) as db:
            db.execute('CREATE ROLE portal_test LOGIN; CREATE ROLE publish_test LOGIN')
            db.execute('GRANT USAGE ON SCHEMA ipam TO portal_test, publish_test')
            db.execute('GRANT SELECT ON ipam.login_profile,ipam.access_state TO portal_test')
            db.execute('GRANT SELECT,INSERT,DELETE ON ipam.rollup_head TO publish_test')
            with psycopg.connect(user='portal_test') as web, self.assertRaisesRegex(
                    psycopg.errors.InsufficientPrivilege, 'access_state'):
                accounts.ready(web)
            with psycopg.connect(user='publish_test') as worker, self.assertRaisesRegex(
                    psycopg.errors.InsufficientPrivilege, 'refresh_rollup'):
                observations._publish(worker, False)
        self.install_roles(config)
        with psycopg.connect(user='site_web') as web:
            accounts.ready(web)
        with psycopg.connect(user='site_publish') as worker:
            self.assertEqual(observations._publish(worker, False)['generation'], 1)
            worker.rollback()

    def install_roles(self, config):
        import psycopg

        from ops import local

        local.install(config, (str(ROLES),))
        with psycopg.connect() as db:
            db.execute('CREATE ROLE site_web LOGIN IN ROLE ipatlas_web_read')
            db.execute('CREATE ROLE site_publish LOGIN IN ROLE ipatlas_publish')
            db.execute('CREATE ROLE site_check LOGIN IN ROLE ipatlas_inspect')
            for role in ('site_web', 'site_publish', 'site_check'):
                rights = db.execute("""SELECT has_table_privilege(%s,'ipam.allocation','INSERT'),
                    has_table_privilege(%s,'ipam.access_grant','INSERT'),
                    has_column_privilege(%s,'ipam.login_user','verifier','SELECT'),
                    has_function_privilege(%s,'ipam.refresh_rollup(timestamptz)','EXECUTE')""",
                                    (role,) * 4).fetchone()
                self.assertEqual(rights, (False, False, role == 'site_web', role == 'site_publish'))

    def publish(self, ticket):
        from tests.test_observation_ops import operator_env

        result = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', 'publish', '--ticket', ticket],
                                env=operator_env() | {'PGUSER': 'site_publish'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_first_block_without_monitoring_can_be_read_but_not_assigned(self):
        config, tls, verify, passwords = self.setup_site(PLAN)
        with server(tls=tls) as url, ExitStack() as stack:
            clients = {n: stack.enter_context(closing(Browser(url, verify=verify))) for n in passwords}
            clients['access'].login('access', passwords['access'])
            self.provision(PLAN, clients, passwords)
            maker = clients['maker']
            version = maker.api('pools?vrf=branch')['policy_version']
            self.apply(maker, clients['checker'], {'vrf': 'branch', 'action': 'POOL_ALLOCATE', 'policy_version': version,
                       'department_code': 'NET', 'cidr': '192.0.2.0/24', 'ticket': 'SM-1', 'reason': '첫 대역'})
            base = {'vrf': 'branch', 'ip': '192.0.2.7', 'purpose': '검토', 'ticket': 'SM-2', 'department_code': 'NET',
                    'policy_version': version + 1, 'address_version': 0, 'reason': '확인'}
            result = maker.api('changes/preview', base | {'action': 'ASSIGN'}, 409)
            self.assertEqual(result['code'], 'COVERAGE_GAP')
        self.install_roles(config)
        self.publish('SM-3')
        report = self.inspect(PLAN, limited=True)
        self.assertEqual(report['issues'], ['COVERAGE_GAP'])
        self.assertEqual((report['matched_blocks'], report['coverage_gaps'], report['matched_accounts']), (1, 256, 4))
        with (patch.dict(os.environ, PGUSER='site_web'), server(writes=False, tls=tls) as url,
              closing(Browser(url, verify=verify)) as staff):
            staff.login('staff', passwords['staff'])
            page = staff.api('addresses?vrf=branch&cidr=192.0.2.0/24')
            self.assertEqual(len(page['items']), 256)
            self.assertEqual({item['activity'] for item in page['items']}, {'UNKNOWN'})
        # A live host in a pre-existing network isn't a new allocation. Even
        # complete coverage and a matching publication must not clear review.
        self.add_coverage(PLAN, observed=base['ip'])
        self.publish('SM-4')
        with server(tls=tls) as url, closing(Browser(url, verify=verify)) as maker:
            maker.login('maker', passwords['maker'])
            result = maker.api('changes/preview', base | {'action': 'ASSIGN'}, 409)
            self.assertEqual(result['code'], 'RECENT_EVIDENCE')
        report = self.inspect(PLAN, limited=True)
        self.assertEqual(report['issues'], ['UNALLOCATED_SEEN'])
        self.assertEqual((report['coverage_gaps'], report['unallocated_seen'], report['matched_blocks']), (0, 1, 1))

    def test_ten_accounts_and_ten_blocks_from_empty_to_read_only_restart(self):
        import psycopg

        plan = json.loads(EXAMPLE.read_bytes())
        vrf = plan['vrf']
        config, tls, verify, passwords = self.setup_site(plan)
        with server(tls=tls) as url, ExitStack() as stack:
            clients = {n: stack.enter_context(closing(Browser(url, verify=verify))) for n in passwords}
            maker, checker = clients[plan['requester']], clients[plan['approver']]
            clients['access'].login('access', passwords['access'])
            self.provision(plan, clients, passwords)
            for cidr, code in plan['blocks'].items():
                version = maker.api(f'pools?vrf={vrf}')['policy_version']
                self.apply(maker, checker, {'vrf': vrf, 'action': 'POOL_ALLOCATE', 'policy_version': version,
                                            'department_code': code, 'cidr': cidr, 'ticket': 'SM-2', 'reason': '배정'})
            assignment = {'vrf': vrf, 'ip': '10.34.32.7', 'action': 'ASSIGN', 'purpose': '테스트', 'ticket': 'SM-3',
                          'department_code': 'NET', 'policy_version': version + 1, 'address_version': 0, 'reason': '등록'}
            self.assertEqual(maker.api('changes/preview', assignment, 409)['code'], 'COVERAGE_GAP')
            clients['reader1'].api('changes/preview', assignment, 403)
            before = self.inspect(plan)
            self.assertCountEqual(before['issues'], ['UNPUBLISHED', 'PENDING', 'COVERAGE_GAP'])
            self.assertEqual((before['matched_addresses'], before['coverage_gaps']), (2560, 2560))
            self.assertEqual(before['boundary_count'], 20)
            self.add_coverage(plan)
            self.apply(maker, checker, assignment)
            self.install_roles(config)
            head = self.publish('SM-4')
            result = self.inspect(plan, 0, limited=True)
            self.assertEqual((result['matched_accounts'], result['coverage_gaps'], result['matched_blocks']), (10, 0, 10))
            self.assertEqual((result['issues'], result['generation']), ([], head['generation']))
            # Same head and number of accounts, wrong individuals or scope.
            swapped = plan | {'requester': plan['approver'], 'approver': plan['requester']}
            self.assertIn('ACCOUNT_MISMATCH', self.inspect(swapped)['issues'])
            wrong = plan | {'blocks': plan['blocks'] | {'10.34.32.0/24': 'OPS'}}
            self.assertIn('DELEGATION_MISMATCH', self.inspect(wrong)['issues'])
            self.check_drift(plan)

        with patch.dict(os.environ, PGUSER='site_web'), server(writes=False, tls=tls) as url, ExitStack() as stack:
            clients = {n: stack.enter_context(closing(Browser(url, verify=verify))) for n in passwords}
            for name, user in clients.items():
                user.login(name, passwords[name])
                self.assertFalse(user.api('session')['write_enabled'])
            self.concurrent_reads(plan, clients)
            maker = clients[plan['requester']]
            maker.api('changes', assignment, 403)
            self.assertEqual(maker.api(f'rollups?vrf={vrf}&group_by=total')['total'], 2560)
            self.assertEqual(clients['reader1'].api(f'addresses?vrf={vrf}&ip=10.34.32.7')['items'][0]['allocation'],
                             'ASSIGNED')
            clients['reader1'].api(f'addresses?vrf={vrf}&ip=10.34.47.7', status=404)
            clients['access'].api(f'addresses?vrf={vrf}&ip=10.34.32.7', status=403)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT count(*) FROM ipam.change_request c
                JOIN ipam.audit a ON c.audit_id=a.id JOIN ipam.outbox o ON o.audit_id=a.id
                WHERE c.requester=%s AND c.approver=%s AND o.published_at IS NOT NULL''',
                                        (plan['requester'], plan['approver'])).fetchone(), (11,))
        self.restore_copy(config, plan, tls, passwords, verify)
        print('PASS small site: 10 accounts, 10 /24s, 2560 addresses, HTTPS restart, scoped reads, 11 approvals and restore')

    def check_drift(self, plan):
        import psycopg

        from ops import small_site

        with psycopg.connect(autocommit=True) as db:
            # DB-side faults only in this disposable cluster. Restore the exact state for the next check.
            db.execute('CREATE TEMP TABLE saved_policy AS TABLE ipam.access_state')
            db.execute('CREATE TEMP TABLE saved_audit AS TABLE ipam.observation_audit')
            faults: list[tuple[LiteralString, LiteralString, str]] = [
                ('DELETE FROM ipam.access_state', 'INSERT INTO ipam.access_state TABLE saved_policy', 'ACCOUNT_MISMATCH'),
                ("DELETE FROM ipam.observation_audit WHERE operation='register' AND scope_id='small-0'",
                 """INSERT INTO ipam.observation_audit OVERRIDING SYSTEM VALUE SELECT * FROM saved_audit
                    WHERE operation='register' AND scope_id='small-0'""", 'OBSERVATION_AUDIT_MISMATCH'),
                ("DELETE FROM ipam.observation_audit WHERE operation='publish'",
                 """INSERT INTO ipam.observation_audit OVERRIDING SYSTEM VALUE SELECT * FROM saved_audit
                    WHERE operation='publish'""", 'OBSERVATION_AUDIT_MISMATCH'),
                ("""INSERT INTO ipam.rollup_region SELECT generation,'other',region,managing_department_code,
                    using_department_code,department_code,allocation,activity,count FROM ipam.rollup_region LIMIT 1""",
                 "DELETE FROM ipam.rollup_region WHERE vrf='other'", 'PUBLICATION_MISMATCH'),
                ("UPDATE ipam.access_group SET parent_id='maker' WHERE id='reader1'",
                 "UPDATE ipam.access_group SET parent_id=NULL WHERE id='reader1'", 'ACCOUNT_MISMATCH'),
                ("UPDATE ipam.login_user SET must_change=true WHERE subject='reader2'",
                 "UPDATE ipam.login_user SET must_change=false WHERE subject='reader2'", 'ACCOUNT_MISMATCH'),
                ("UPDATE ipam.rollup SET activity='SEEN' WHERE allocation='FREE'",
                 "UPDATE ipam.rollup SET activity='QUIET' WHERE allocation='FREE'", 'PUBLICATION_MISMATCH'),
                ("UPDATE ipam.rollup_region SET count=count+1 WHERE allocation='FREE'",
                 "UPDATE ipam.rollup_region SET count=count-1 WHERE allocation='FREE'", 'PUBLICATION_MISMATCH'),
                # The statement-level trigger rebuilds the entire /16 table on insert.
                ("""DELETE FROM ipam.rollup_region;
                    INSERT INTO ipam.rollup SELECT generation,vrf,'10.34.37.0/24',managing_department_code,
                    using_department_code,department_code,allocation,activity,count,members FROM ipam.rollup
                    WHERE block='10.34.32.0/24'""",
                 """DELETE FROM ipam.rollup WHERE block='10.34.37.0/24'; DELETE FROM ipam.rollup_region;
                    INSERT INTO ipam.rollup_region SELECT * FROM ipam.region_counts""", 'PUBLICATION_MISMATCH'),
                ("UPDATE ipam.allocation SET pool_boundary=false WHERE pool_boundary",
                 "UPDATE ipam.allocation SET pool_boundary=true WHERE state='BLOCKED'", 'BOUNDARY_MISMATCH'),
            ]
            for index, (mutate, undo, issue) in enumerate(faults):
                with self.subTest(fault=issue, index=index):
                    self.assertGreater(db.execute(mutate).rowcount, 0)
                    try:
                        self.assertIn(issue, self.inspect(plan)['issues'])
                    finally:
                        db.execute(undo)
            with self.subTest(fault='extra internal boundary after publication'):
                inserted = db.execute("""INSERT INTO ipam.allocation(address_id,state,purpose,valid_from,pool_boundary)
                    SELECT id,'BLOCKED','추가 경계',clock_timestamp(),true FROM ipam.address WHERE ip='10.34.32.9'""")
                self.assertEqual(inserted.rowcount, 1)
                try:
                    self.publish('SM-5')
                    self.assertIn('BOUNDARY_MISMATCH', self.inspect(plan)['issues'])
                finally:
                    db.execute("DELETE FROM ipam.allocation WHERE purpose='추가 경계'")
                    self.publish('SM-6')
            # A concurrent directory commit must be seen wholly on the next inspection, never half way.
            original = small_site._accounts

            def during(check, spec):
                self.assertEqual(check.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(check.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                db.execute("UPDATE ipam.access_user SET enabled=false WHERE subject='reader3'")
                return original(check, spec)

            with psycopg.connect(autocommit=True) as check, patch.object(small_site, '_accounts', during):
                self.assertEqual(small_site.inspect(check, plan)['status'], 'SNAPSHOT_MATCH')
            self.assertIn('ACCOUNT_MISMATCH', self.inspect(plan)['issues'])
            db.execute("UPDATE ipam.access_user SET enabled=true WHERE subject='reader3'")

    def restore_copy(self, config, plan, tls, passwords, verify):
        import psycopg

        from auth.accounts import revoke_all
        from ops import recovery, small_site

        cid = recovery._private_container(config)
        target = 'small_restore_' + uuid4().hex
        # Only transfer the test archive between the isolated cluster's own PG17 tools.
        archive = recovery._pg(cid, 'pg_dump', '--format=custom', '-d', 'ipatlas')
        if not archive.startswith(b'PGDMP'):
            self.fail('invalid backup')
        recovery._pg(cid, 'createdb', '--maintenance-db=ipatlas', '--template=template0', target)
        recovery._pg(cid, 'pg_restore', '--exit-on-error', '--single-transaction', '-d', target, data=archive)
        with psycopg.connect() as source, psycopg.connect(dbname=target) as restored:
            self.assertEqual(source.execute(recovery._FINGERPRINT).fetchall(),
                             restored.execute(recovery._FINGERPRINT).fetchall())
            # The common demo fingerprint excludes optional 016/017 receipts.
            for query in ('SELECT * FROM ipam.login_audit ORDER BY id',
                          'SELECT * FROM ipam.observation_audit ORDER BY id'):
                records = source.execute(query).fetchall()
                self.assertTrue(records)
                self.assertEqual(records, restored.execute(query).fetchall())
            self.assertEqual(restored.execute('SELECT count(DISTINCT subject) FROM ipam.login_session').fetchone(), (10,))
            revoke_all(restored, list(passwords))
        with patch.dict(os.environ, PGDATABASE=target):
            with psycopg.connect(autocommit=True) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM ipam.login_session').fetchone(), (0,))
            with psycopg.connect(user='site_check', autocommit=True) as db:
                report = small_site.inspect(db, plan)
                self.assertEqual(report['status'], 'SNAPSHOT_MATCH', report)
            with (patch.dict(os.environ, PGUSER='site_web'), server(writes=False, tls=tls) as url,
                  closing(Browser(url, verify=verify)) as user):
                user.login('reader1', passwords['reader1'])
                self.assertEqual(user.api('addresses?vrf=branch&ip=10.34.32.7')['items'][0]['allocation'], 'ASSIGNED')

    def add_coverage(self, plan, *, observed=None):
        import psycopg

        with TemporaryDirectory() as folder, psycopg.connect(autocommit=True) as db:
            for i, cidr in enumerate(plan['blocks']):
                scope = f'small-{i}'
                invoke(*registration(scope, vrf=plan['vrf'], cidr=cidr))
                (now,), = db.execute('SELECT clock_timestamp()').fetchall()
                path = Path(folder, scope + '.jsonl')
                if observed is not None:
                    sample = event(now, 'used', ip=observed) | {'vrf': plan['vrf']}
                    path.write_text(json.dumps(sample) + '\n', encoding='utf-8')
                    self.assertEqual(intake('events', scope, path)['accepted'], 1)
                path.write_text(json.dumps(interval(now, scope)) + '\n', encoding='utf-8')
                self.assertEqual(intake('coverage', scope, path)['accepted'], 1)

    def concurrent_reads(self, plan, clients):
        gate = Barrier(10, timeout=15)

        def read(name):
            user = clients[name]
            gate.wait()
            if name == 'access':
                self.assertEqual(len(user.api('access')['users']), 10)
            else:
                blocks = plan['readers'].get(name, list(plan['blocks']))
                for cidr in blocks:
                    page = user.api(f"addresses?vrf={plan['vrf']}&cidr={cidr}")
                    self.assertEqual([r['ip'] for r in page['items']], [str(ip) for ip in IPv4Network(cidr)])
                    self.assertEqual([r['ip'] for r in page['items'] if r['allocation'] == 'BLOCKED'],
                                     [str(IPv4Network(cidr)[i]) for i in (0, -1)])

        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(read, clients))
