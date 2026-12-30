"""A real account can run the ledger alone without editing stored group rights."""
import os
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr
from io import StringIO
from secrets import token_urlsafe
from time import monotonic, sleep
from unittest.mock import Mock, patch
from uuid import uuid4

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server


def cover(db):
    db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                  VALUES ('hq-source','IPFIX','hq','192.0.2.0/24',300)''')
    db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                  VALUES ('hq-source',now()-interval '120 days',now(),now(),'COMPLETE','OK')''')


class Profile(unittest.TestCase):
    def test_single_operator_requires_an_explicit_writable_account_profile(self):
        from api.live import create_app
        from api.signin import Origin

        origin = Origin('https://portal.example')
        with patch.dict(os.environ, IPAM_DISPOSABLE='yes'):
            for settings in ({'writes': True}, {'accounts': origin}, {'writes': True, 'practice': True},
                             {'writes': True, 'accounts': origin, 'quick_apply': True}, {'pilot': 'soc'},
                             {'writes': True, 'accounts': origin, 'shared_cursors': object()}):
                with self.subTest(settings=settings), self.assertRaises(ValueError):
                    create_app(single_operator=True, **settings)
            with self.assertRaises(ValueError):
                create_app(writes=True, accounts=origin, single_operator=1)

    def test_launchers_reject_incompatible_flags_before_starting(self):
        from api import live
        from ops import accounts, local

        for module, args in [(local, ['demo', '--practice']), (local, ['demo', '--read-workers', '2']),
                             (live, ['--enable-writes']), (live, ['--local-accounts']),
                             (accounts, ['serve', '--origin', 'https://localhost', '--cert', 'cert', '--key', 'key'])]:
            with (self.subTest(args=args), patch('sys.argv', ['test', *args, '--single-operator']),
                  patch.object(local, 'private_postgres') as pg, patch('uvicorn.run') as run,
                  redirect_stderr(StringIO()) as error, self.assertRaises(SystemExit)):
                module.main()
            pg.assert_not_called()
            run.assert_not_called()
            self.assertIn('--single-operator requires', error.getvalue())


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class SingleOperator(unittest.TestCase):
    def setUp(self):
        import psycopg

        from ops import accounts

        self.enterContext(private_db())
        self.tls = self.enterContext(tls_material())
        self.secret = token_urlsafe(32)
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, self.secret)
        self.url = self.enterContext(server(tls=self.tls, single_operator=True))
        self.admin = self.login(self.url)

    def login(self, url, name='access', secret=None):
        client = Browser(url, verify=ssl.create_default_context(cafile=str(self.tls[0])))
        self.addCleanup(client.close)
        client.login(name, secret or self.secret)
        return client

    def edit(self, op, **fields):
        return self.admin.api('access', {'op': op, 'revision': self.admin.api('access')['revision'],
                                         'reason': '초기 설정', **fields})

    def root(self):
        self.edit('create_vrf', vrf='hq', scope='192.0.2.0/24')
        return {'vrf': 'hq', 'cidr': '192.0.2.0/28', 'policy_version': 1, 'action': 'POOL_REGISTER',
                'name': '서버망', 'ticket': 'OPS-1', 'reason': '1인 운영'}

    def prepare(self, payload):
        draft = self.admin.api('changes/preview', payload)
        self.admin.headers.update({'Idempotency-Key': str(uuid4()), 'X-Preview-Hash': draft['diff_hash'],
                                   'X-Access-Revision': str(self.admin.api('session')['revision'])})

    def apply(self, payload):
        from contracts.check_v2 import validate, validate_request

        self.prepare(payload)
        validate_request('/api/v2/operator/apply', payload)
        result = self.admin.api('operator/apply', payload)
        validate('/api/v2/operator/apply', 'post', 200, result)
        self.assertEqual(('APPLIED', 'access', payload), (result['status'], result['requester'], result['payload']))
        self.assertEqual(self.admin.api('operator/apply', payload), result)
        self.assertEqual(self.admin.api('operator/receipt'), result)
        self.assertEqual(self.admin.api('changes/' + result['change_id']), result)
        return result

    def test_direct_change_is_bound_to_its_preview_and_not_a_manual_approval(self):
        import psycopg
        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        root = self.root()
        self.prepare(root)
        headers = self.admin.headers
        self.admin.api('changes', root, 403)
        for key in ('Idempotency-Key', 'X-Access-Revision', 'X-Preview-Hash', 'X-CSRF-Token'):
            value = headers.pop(key)
            self.admin.api('operator/apply', root, 403 if key == 'X-CSRF-Token' else 422)
            headers[key] = value
        headers['X-Access-Revision'] = '1'
        self.assertEqual('POLICY_STALE', self.admin.api('operator/apply', root, 409)['code'])
        headers['X-Access-Revision'] = str(self.admin.api('session')['revision'])
        self.assertEqual('DIFF_MISMATCH', self.admin.api('operator/apply', root | {'name': '변경'}, 409)['code'])
        self.admin.api('operator/receipt', status=404)
        with psycopg.connect(autocommit=True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.change_request').fetchone(), (0,))
            db.execute('''CREATE FUNCTION ipam.skip_operator_event() RETURNS trigger LANGUAGE plpgsql AS $$
                          BEGIN RETURN NULL; END $$;
                          CREATE TRIGGER skip_event BEFORE INSERT ON ipam.outbox
                          FOR EACH ROW EXECUTE FUNCTION ipam.skip_operator_event()''')
            try:
                self.admin.api('operator/apply', root, 503)
                self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.change_request),
                    (SELECT count(*) FROM ipam.pool),(SELECT count(*) FROM ipam.audit)''').fetchone(), (0, 0, 0))
            finally:
                db.execute('DROP TRIGGER skip_event ON ipam.outbox; DROP FUNCTION ipam.skip_operator_event()')
            result = self.apply(root)
            for wrong in ({'status': 'PENDING'}, {'requester': 'manager'}, {'audit_id': None}):
                with self.assertRaises(ValidationError):
                    validate('/api/v2/operator/apply', 'post', 200, result | wrong)
            self.assertEqual(db.execute('''SELECT c.requester,c.approver,a.actor,a.after_data->>'approver',o.audit_id
                FROM ipam.change_request c JOIN ipam.audit a ON a.id=c.audit_id
                JOIN ipam.outbox o ON o.audit_id=a.id''').fetchall(),
                [('access', 'single:direct', 'access', 'single:direct', result['audit_id'])])
            self.admin.api('operator/apply', root | {'ticket': 'OPS-2'}, 409)
            headers['X-Preview-Hash'] = '0' * 64
            self.admin.api('operator/apply', root, 409)
            with server(tls=self.tls) as normal, closing(self.login(normal)) as owner:
                owner.api('operator/apply', root, 404)
                owner.api('operator/receipt', status=404)
                owner.api('changes/preview', root, 403)
            db.execute('UPDATE ipam.login_profile SET local_only=true')
            self.admin.api('session', status=503)
            self.admin.api('operator/apply', root, 503)

    def test_no_other_login_or_existing_request_can_use_direct_application(self):
        root = self.root()
        self.edit('create_group', id='desk', name='담당', parent_id=None)
        self.edit('add_grant', group_id='desk', vrf='hq', cidr='192.0.2.0/24', department_code=None,
                  actions=['read', 'request', 'approve'])
        self.edit('create_user', subject='writer', name='작성자', groups=['desk'], enabled=True)
        temp, password = token_urlsafe(24), token_urlsafe(24)
        self.admin.api('auth/admin/reset', {'subject': 'writer', 'password': temp})
        writer = self.login(self.url, 'writer', temp)
        writer.api('auth/password', {'current_password': temp, 'new_password': password})
        writer.login('writer', password)
        self.assertNotIn('single_operator', writer.api('session'))
        writer.headers['Idempotency-Key'] = str(uuid4())
        pending = writer.api('changes', root, 202)
        writer.headers['X-Preview-Hash'] = pending['diff_hash']
        writer.headers['X-Access-Revision'] = str(writer.api('session')['revision'])
        writer.api('operator/apply', root, 403)
        writer.api('operator/receipt', status=403)
        path = 'changes/' + pending['change_id']
        self.assertEqual('SELF_APPROVAL', writer.api(path + '/approve', {'diff_hash': pending['diff_hash']}, 403)['code'])
        self.admin.api(path + '/approve', {'diff_hash': pending['diff_hash']}, 403)
        self.assertEqual(writer.api(path)['status'], 'PENDING')
        with server(tls=self.tls, single_operator=True) as restarted, closing(self.admin):
            self.admin.client.base_url = restarted
            self.admin.headers['Origin'] = restarted
            self.assertNotIn('single_operator', self.admin.api('session'))
            self.admin.api('operator/apply', root, 403)
            with closing(self.login(restarted)) as fresh:
                self.assertIs(fresh.api('session')['single_operator'], True)

    def test_one_login_assign_export_and_release_with_ledger_checks(self):
        import psycopg

        root = self.root()
        self.edit('create_department', code='OPS', name='운영')
        self.apply(root)
        allocation = root | {'action': 'POOL_ALLOCATE', 'policy_version': 2, 'department_code': 'OPS'}
        del allocation['name']
        self.apply(allocation)
        query = 'vrf=hq&cidr=192.0.2.4/32'

        def current():
            return self.admin.api('addresses?' + query)['items'][0]

        ip = {'action': 'ASSIGN', 'ip': '192.0.2.4', 'vrf': 'hq', 'department_code': 'OPS', 'purpose': '서버',
              'reason': '운영', 'ticket': 'OPS-2', 'policy_version': 3, 'address_version': current()['address_version']}
        self.assertEqual('COVERAGE_GAP', self.admin.api('changes/preview', ip, 409)['code'])
        with psycopg.connect() as db:
            cover(db)
        self.prepare(ip)
        with psycopg.connect() as db:
            db.execute("INSERT INTO ipam.release_blocker SELECT id,'VIP' FROM ipam.address WHERE ip='192.0.2.4'")
        self.assertEqual('DEPENDENCY_BLOCKED', self.admin.api('operator/apply', ip, 409)['code'])
        with psycopg.connect() as db:
            db.execute("DELETE FROM ipam.release_blocker WHERE address_id=(SELECT id FROM ipam.address WHERE ip='192.0.2.4')")
        applied = self.apply(ip)
        assignment_key = self.admin.headers['Idempotency-Key']
        self.assertEqual(current()['allocation'], 'ASSIGNED')
        self.admin.api('changes/preview', ip | {'address_version': current()['address_version']}, 409)
        self.assertEqual(self.admin.api('audit?vrf=hq&ip=192.0.2.4')['items'][0]['audit_id'], applied['audit_id'])
        self.admin.headers['Idempotency-Key'] = str(uuid4())
        job = self.admin.api('exports', {'vrf': 'hq', 'cidr': '192.0.2.4/32', 'reason': '실사용 확인'}, 202)
        path = 'exports/' + job['job_id']
        deadline = monotonic() + 10
        while (status := self.admin.api(path)['status']) == 'QUEUED':
            self.assertLess(monotonic(), deadline)
            sleep(.05)
        self.assertEqual(status, 'READY')
        reply = self.admin.client.post('/api/v2/' + path + '/download', headers=self.admin.headers, json={})
        self.assertEqual(reply.status_code, 200)
        self.assertIn(b'hq,192.0.2.4,ASSIGNED,OPS,QUIET', reply.content)
        release = ip | {'action': 'RELEASE', 'checks': 'ASSET_DNS_SECURITY', 'address_version': current()['address_version']}
        del release['purpose'], release['department_code']
        self.apply(release)
        self.assertEqual(current()['allocation'], 'BLOCKED')
        self.admin.headers['Idempotency-Key'] = assignment_key
        self.assertEqual(self.admin.api('operator/receipt'), applied)
        self.assertEqual(current()['allocation'], 'BLOCKED')
        with server(tls=self.tls) as standard, closing(self.login(standard)) as owner:
            self.assertEqual('FORBIDDEN', owner.api(path + '/download', {}, 403)['code'])

    def test_simultaneous_retries_apply_once(self):
        import psycopg

        payload = self.root()
        self.prepare(payload)
        second = self.login(self.url)
        for key in ('X-Access-Revision', 'X-Preview-Hash', 'Idempotency-Key'):
            second.headers[key] = self.admin.headers[key]
        with ThreadPoolExecutor(2) as executor:
            receipts = list(executor.map(lambda c: c.api('operator/apply', payload), (self.admin, second)))
        self.assertEqual(receipts, [self.admin.api('operator/receipt')] * 2)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.change_request),
                (SELECT count(*) FROM ipam.pool),(SELECT count(*) FROM ipam.audit),
                (SELECT count(*) FROM ipam.outbox)''').fetchone(), (1, 1, 1, 1))

    def test_inventory_requires_a_protected_owner_and_bounded_readable_profile(self):
        import psycopg

        from auth.policy import resolve
        from auth.single_operator import inventory_actor

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            admin = resolve(db, 'access')
            with self.assertRaisesRegex(RuntimeError, 'missing single operator'):
                inventory_actor(db, None, local=False)
            db.execute('''INSERT INTO ipam.vrf(vrf,management_cidr)
                SELECT 'v'||i, '192.0.2.0/24'::cidr FROM generate_series(1,129) i''')
            with self.assertRaisesRegex(RuntimeError, 'invalid operator scope'):
                inventory_actor(db, admin, local=False)
            db.execute('''UPDATE ipam.vrf SET deleted_at=clock_timestamp() WHERE vrf='v129';
                          CREATE ROLE inventory_reader NOLOGIN;
                          GRANT USAGE ON SCHEMA ipam TO inventory_reader;
                          GRANT SELECT ON ipam.login_profile,ipam.vrf TO inventory_reader;
                          SET LOCAL ROLE inventory_reader''')
            actor = inventory_actor(db, admin, local=False)
            self.assertEqual(len(actor.vrfs), 128)
            self.assertEqual(tuple(g.vrf for g in actor.grants), actor.vrfs)

    def test_session_rule_order_does_not_depend_on_database_collation(self):
        import psycopg

        from auth.policy import resolve
        from auth.single_operator import inventory_actor

        self.edit('create_vrf', vrf='aa', scope='192.0.2.0/24')
        self.edit('create_vrf', vrf='a-b', scope='198.51.100.0/24')
        with psycopg.connect() as db:
            admin = resolve(db, 'access')
            # Keep the real rows, but present them in a different collation order.
            def fetch(query):
                result = db.execute(query)
                if 'FROM ipam.vrf' in query:
                    rows = Mock()
                    rows.fetchall.return_value = sorted(result.fetchall(), reverse=True)
                    return rows
                return result

            actor = inventory_actor(Mock(execute=fetch), admin, local=False)
            self.assertEqual(tuple(g.vrf for g in actor.grants), actor.vrfs)

    def test_temporary_rights_follow_live_scopes_not_memberships(self):
        from contracts.check_v2 import validate

        initial = self.admin.api('access')
        empty = self.admin.api('session')
        self.assertIs(empty['single_operator'], True)
        self.assertEqual(empty['vrfs'], [])
        self.assertEqual(empty['actions'], ['manage_access'])
        self.edit('create_vrf', vrf='hq', scope='192.0.2.0/25')
        state = self.admin.api('session')
        validate('/api/v2/session', 'get', 200, state)
        self.assertEqual(state['vrf_scopes'], {'hq': '192.0.2.0/25'})
        self.assertEqual(state['pool_vrfs'], ['hq'])
        self.assertEqual(state['actions'], ['audit', 'export', 'history', 'manage_access', 'read', 'request'])
        self.assertEqual([g['id'] for g in state['groups']], ['access-admin'])
        self.assertEqual([g['group_id'] for g in state['grants']], ['single:operator'])
        self.assertEqual('192.0.2.0/25', self.admin.api('pools?vrf=hq')['scope'])
        self.admin.api('addresses?vrf=hq&cidr=192.0.2.130/32', status=404)
        self.edit('expand_vrf', vrf='hq', scope='192.0.2.0/24', policy_version=1)
        self.assertEqual(self.admin.api('session')['vrf_scopes'], {'hq': '192.0.2.0/24'})
        with server(tls=self.tls) as standard, closing(self.login(standard)) as other:
            self.assertNotIn('single_operator', other.api('session'))
            self.assertEqual(other.api('session')['actions'], ['manage_access'])
            other.api('pools?vrf=hq', status=403)
        self.edit('delete_vrf', vrf='hq', scope='192.0.2.0/24', policy_version=2)
        self.assertEqual([], self.admin.api('session')['vrfs'])
        for key in ('groups', 'users', 'grants'):
            self.assertEqual(initial[key], self.admin.api('access')[key])
