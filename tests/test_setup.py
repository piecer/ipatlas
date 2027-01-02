"""Start from a freshly bootstrapped account database, not a directory fixture."""
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from secrets import token_urlsafe
from threading import Barrier
from uuid import uuid4

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Setup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops import accounts
        cls.enterClassContext(private_db())
        cls.tls = cls.enterClassContext(tls_material())
        cls.context = ssl.create_default_context(cafile=str(cls.tls[0]))
        cls.secret = token_urlsafe(24)
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, cls.secret)
        cls.base = cls.enterClassContext(server(tls=cls.tls))

    def admin(self):
        user = self.enterContext(closing(Browser(self.base, verify=self.context)))
        user.login('access', self.secret)
        return user

    def pool_draft(self, admin, vrf):
        state = admin.api('access', {'op': 'create_vrf', 'vrf': vrf, 'scope': '172.20.0.0/16',
                                     'reason': '구축', 'revision': admin.api('access')['revision']})
        self.assertEqual(1, state.get('pool_versions', {}).get(vrf))
        return {'op': 'create_pool', 'revision': state['revision'], 'vrf': vrf,
                'policy_version': state['pool_versions'][vrf], 'cidr': '172.20.32.0/20',
                'name': '본사 개발망', 'ticket': 'HQ-201', 'reason': '최초 구축'}

    def test_direct_pool_is_audited_without_approval_or_address_rights(self):
        import psycopg

        from contracts.check_v2 import validate, validate_request

        admin = self.admin()
        vrf = 'direct'
        body = self.pool_draft(admin, vrf)
        result = admin.api('access', body)
        validate_request('/api/v2/access', body)
        validate('/api/v2/access', 'post', 200, result)
        expected = {k: body[k] for k in ('vrf', 'cidr', 'name', 'ticket')} | {'policy_version': 2}
        self.assertEqual(result['registered_pool'], expected)
        self.assertEqual(result['revision'], body['revision'] + 1)
        state = admin.api('access')
        self.assertEqual(state['pool_versions'][vrf], 2)
        self.assertNotIn('registered_pool', state)
        self.assertEqual(state['grants'], result['grants'])
        self.assertEqual(admin.api('session')['actions'], ['manage_access'])
        admin.api('pools?vrf=direct', status=403)
        history = admin.api('access/history?op=create_pool&target=direct')
        validate('/api/v2/access/history', 'get', 200, history)
        event, = history['items']
        self.assertEqual((event['before'], event['after'], event['actor'], event['reason']),
                         (None, expected, 'access', body['reason']))
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT p.cidr::text,p.name,l.cidr::text,l.state,l.department_code
                FROM ipam.pool p JOIN ipam.pool_leaf l ON l.vrf=p.vrf AND l.root=p.cidr
                WHERE p.vrf=%s''', (vrf,)).fetchall(), [(body['cidr'], body['name'], body['cidr'], 'FREE', None)])
            self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.address WHERE vrf=%(v)s),
                (SELECT count(*) FROM ipam.prefix WHERE vrf=%(v)s),
                (SELECT count(*) FROM ipam.change_request WHERE payload->>'vrf'=%(v)s)''', {'v': vrf}).fetchone(),
                             (0, 0, 0))
            row, = db.execute('''SELECT a.actor,a.version,a.after_data,o.event,l.action FROM ipam.audit a
                JOIN ipam.outbox o ON o.audit_id=a.id JOIN ipam.login_audit l ON l.request_id::text=o.event->>'trace_id'
                JOIN ipam.policy_history p ON p.vrf=a.policy_vrf AND p.version=a.version AND p.valid_from=a.changed_at
                WHERE a.policy_vrf=%s''', (vrf,)).fetchall()
            actor, version, after, envelope, action = row
            self.assertEqual((actor, version, action), ('access', 2, 'access'))
            self.assertEqual((after['action'], after['ticket'], after['request_id']),
                             ('POOL_REGISTER', body['ticket'], event['request_id']))
            self.assertEqual(after['mode'], 'ADMIN_DIRECT')
            self.assertEqual(envelope['trace_id'], event['request_id'])
            self.assertNotIn('approver', after)
            self.assertNotIn('requester', after)
            self.assertEqual((envelope['subject_type'], envelope['subject_id'], envelope['affected_cidr']),
                             ('policy', vrf, body['cidr']))

    def pending_pool_approval(self, admin, vrf):
        draft = self.pool_draft(admin, vrf)

        def operator(action):
            subject = vrf + '-' + action
            for edit in ({'op': 'create_group', 'id': subject, 'name': subject, 'parent_id': None},
                         {'op': 'add_grant', 'group_id': subject, 'actions': ['read', action], 'vrf': vrf,
                          'cidr': '172.20.0.0/16', 'department_code': None},
                         {'op': 'create_user', 'subject': subject, 'name': subject, 'enabled': True, 'groups': [subject]}):
                admin.api('access', dict(edit, revision=admin.api('access')['revision'], reason='승인 시험'))
            user = self.enterContext(closing(Browser(self.base, verify=self.context)))
            temp, password = token_urlsafe(24), token_urlsafe(24)
            admin.api('auth/admin/reset', {'subject': subject, 'password': temp})
            user.login(subject, temp)
            user.api('auth/password', {'current_password': temp, 'new_password': password})
            user.login(subject, password)
            return user

        requester, approver = operator('request'), operator('approve')
        requester.headers['Idempotency-Key'] = str(uuid4())
        body = {k: v for k, v in draft.items() if k not in ('op', 'revision')}
        pending = requester.api('changes', dict(body, action='POOL_REGISTER'), 202)

        def approve():
            return approver.api('changes/' + pending['change_id'] + '/approve', {'diff_hash': pending['diff_hash']})

        return approve

    def test_directory_as_of_tracks_first_snapshot_query(self):
        from datetime import datetime
        from unittest.mock import patch

        import psycopg

        from api import access

        admin = self.admin()
        early = self.pending_pool_approval(admin, 'early')
        late = self.pending_pool_approval(admin, 'late')
        execute, catalog = psycopg.Connection.execute, access.catalog
        receipts = []

        # Complete real HTTPS approvals on other connections on either side
        # of the snapshot. Neither the database clock nor the reads are stubbed.
        def after_begin(db, query, *args, **kwargs):
            result = execute(db, query, *args, **kwargs)
            if query == 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ':
                receipts.append(early())
            return result

        def before_catalog(*args, **kwargs):
            receipts.append(late())
            return catalog(*args, **kwargs)

        with patch.object(psycopg.Connection, 'execute', after_begin), patch.object(access, 'catalog', before_catalog):
            snapshot = admin.api('access')
        self.assertEqual([r['status'] for r in receipts], ['APPLIED', 'APPLIED'])
        self.assertEqual(snapshot['pool_versions'].get('early'), 2)
        self.assertEqual(snapshot['pool_versions'].get('late'), 1)
        fresh = admin.api('access')
        self.assertEqual(fresh['pool_versions']['late'], 2)
        at = datetime.fromisoformat(snapshot['as_of'])
        self.assertLess(datetime.fromisoformat(receipts[0]['as_of']), at)
        self.assertLess(at, datetime.fromisoformat(receipts[1]['as_of']))

    def test_directory_snapshot_during_pool_approval(self):
        from datetime import datetime
        from time import monotonic, sleep

        import psycopg

        admin = self.admin()
        vrf = 'snapshot'
        approve = self.pending_pool_approval(admin, vrf)
        # Block the catalog after its clock read, before it fetches pool versions.
        with ThreadPoolExecutor(1) as worker, psycopg.connect() as db:
            db.execute('LOCK TABLE ipam.access_audit IN ACCESS EXCLUSIVE MODE')
            reading = worker.submit(admin.api, 'access')
            deadline = monotonic() + 2
            while not db.execute('''SELECT 1 FROM pg_locks WHERE relation='ipam.access_audit'::regclass
                                    AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                self.assertLess(monotonic(), deadline, 'catalog did not reach audit read')
                sleep(.01)
            applied = approve()
            db.commit()
            snapshot = reading.result(timeout=5)
        self.assertEqual(applied['status'], 'APPLIED')
        self.assertLess(datetime.fromisoformat(snapshot['as_of']), datetime.fromisoformat(applied['as_of']))
        self.assertEqual(snapshot['pool_versions'].get(vrf), 1)
        self.assertEqual(admin.api('access')['pool_versions'][vrf], 2)

    def test_directory_retry_refreshes_authorization_and_clock(self):
        from datetime import datetime
        from time import monotonic, sleep

        import psycopg

        from api.access import update
        from auth.policy import resolve

        admin = self.admin()
        with ThreadPoolExecutor(1) as worker, psycopg.connect() as db:
            actor = resolve(db, 'access', edit=True)
            reading = worker.submit(admin.client.get, '/api/v2/access', headers=admin.headers)
            deadline = monotonic() + 2
            while not db.execute('''SELECT 1 FROM pg_locks WHERE NOT granted
                                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                self.assertLess(monotonic(), deadline, 'directory did not reach policy lock')
                sleep(.01)
            # Force a serialization failure. A reused first-attempt clock would
            # hide this new version even if the retry saw the new directory.
            saved = update(db, actor, {'op': 'create_vrf', 'vrf': 'retry', 'scope': '172.20.0.0/16',
                                       'reason': '재조회', 'revision': actor.revision}, uuid4(), setup=True)
            db.commit()
            reply = reading.result(timeout=5)
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(reply.headers['X-Access-Revision'], str(saved['revision']))
        snapshot = reply.json()
        self.assertEqual(snapshot['pool_versions'].get('retry'), 1)
        self.assertGreaterEqual(datetime.fromisoformat(snapshot['as_of']), datetime.fromisoformat(saved['as_of']))

    def test_directory_excludes_closed_and_future_versions(self):
        import psycopg

        admin = self.admin()
        self.pool_draft(admin, 'scheduled')
        with psycopg.connect() as db:
            inserted = db.execute('''WITH ending AS (
                UPDATE ipam.policy_history SET valid_to=clock_timestamp()+interval '1 day'
                WHERE vrf='scheduled' RETURNING vrf,valid_to)
                INSERT INTO ipam.policy_history(vrf,version,valid_from) SELECT vrf,2,valid_to FROM ending''')
            self.assertEqual(inserted.rowcount, 1)
        snapshot = admin.api('access')
        self.assertIn('scheduled', snapshot['vrfs'])
        self.assertNotIn('scheduled', snapshot['pool_versions'])

    def test_pool_registration_requires_current_versions_and_canonical_scope(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate_request

        admin = self.admin()
        body = self.pool_draft(admin, 'bounds')
        for change in ({'action': 'POOL_ALLOCATE'}, {'department_code': 'QA'}, {'scope': '172.21.0.0/16'},
                       {'cidr': '172.20.1.0/20'}, {'cidr': '172.20.0.1/25'}, {'cidr': '172.21.0.0/15'},
                       {'cidr': '172.20.00.0/16'}, {'cidr': '::/16'}, {'cidr': None}, {'name': '가' * 61},
                       {'ticket': ''}, {'ticket': 'a' * 101}, {'policy_version': True}, {'policy_version': 2**53 - 1}):
            with self.subTest(change=change):
                with self.assertRaises(ValidationError):
                    validate_request('/api/v2/access', body | change)
                admin.api('access', body | change, 422)
        for change in ({'vrf': 'absent'}, {'cidr': '172.21.0.0/16'}, {'cidr': '172.20.0.0/15'},
                       {'name': ' 팀'}, {'ticket': 'a\nb'}):
            admin.api('access', body | change, 422)
        with server(writes=False, tls=self.tls) as url, closing(Browser(url, verify=self.context)) as reader:
            reader.login('access', self.secret)
            reader.api('access', body, 403)
        self.assertEqual(403, admin.client.post('/api/v2/access', json=body, headers={'Origin': self.base}).status_code)
        saved = admin.api('access', body)
        self.assertEqual('POLICY_STALE', admin.api('access', body, 409)['code'])
        body['revision'] = saved['revision']
        self.assertEqual('VERSION_CONFLICT', admin.api('access', body, 409)['code'])
        body['policy_version'] = 2
        for cidr in (body['cidr'], '172.20.0.0/16', '172.20.47.0/24'):
            self.assertEqual('POOL_OVERLAP', admin.api('access', body | {'cidr': cidr}, 409)['code'])
        self.assertEqual(saved['revision'], admin.api('access')['revision'])
        self.assertEqual(3, admin.api('access', body | {'cidr': '172.20.48.0/24'})['pool_versions']['bounds'])

    def test_direct_registration_protects_legacy_and_serializes_edits(self):
        import psycopg

        first, second = self.admin(), self.admin()
        body = self.pool_draft(first, 'legacy')
        with psycopg.connect() as db:
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('legacy','172.20.32.36')")
        gate = Barrier(2)

        def save(client):
            gate.wait(timeout=5)
            return client.client.post('/api/v2/access', headers=client.headers, json=body)

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(save, [first, second]))
        self.assertEqual([200, 409], sorted(r.status_code for r in replies))
        with psycopg.connect() as db:
            self.assertEqual(db.execute("""SELECT cidr::text FROM ipam.pool_leaf WHERE vrf='legacy'
                              AND state='LEGACY'""").fetchall(), [('172.20.32.0/24',)])
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.audit WHERE policy_vrf='legacy'").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT pool_root FROM ipam.address WHERE vrf='legacy'").fetchall(), [(None,)])

    def test_setup_rejects_an_event_recorded_before_its_change(self):
        from unittest.mock import patch

        import psycopg

        from workflow import _apply

        admin = self.admin()
        pool = self.pool_draft(admin, 'skew')
        expand = dict(op='expand_vrf', vrf='skew', revision=pool['revision'], policy_version=1,
                      scope='0.0.0.0/0', reason='주소 공간 확장')
        record = _apply._record_event

        def step(db, *args):
            db.execute('''CREATE SCHEMA test_event;
                CREATE FUNCTION test_event.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$
                    SELECT pg_catalog.clock_timestamp() - interval '1 day' $$;
                SET LOCAL search_path=test_event,pg_catalog,public''')
            return record(db, *args)

        with patch.object(_apply, '_record_event', step):
            for body in (pool, expand):
                self.assertEqual(admin.api('access', body, 503)['code'], 'CLOCK_SKEW')
        state = admin.api('access')
        self.assertEqual((state['revision'], state['pool_versions']['skew'], state['vrf_scopes']['skew']),
                         (pool['revision'], 1, '172.20.0.0/16'))
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.pool WHERE vrf='skew'),
                (SELECT count(*) FROM ipam.audit WHERE policy_vrf='skew'),
                (SELECT count(*) FROM ipam.outbox WHERE event->>'vrf'='skew')''').fetchone(), (0, 0, 0))

    def test_direct_pool_write_failures_roll_back_both_policies(self):
        import psycopg
        from psycopg import sql

        admin = self.admin()
        body = self.pool_draft(admin, 'atomic')
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_direct() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$''')
            try:
                for table, code in [('policy_history', 'WRITE_FAILED'), ('pool_leaf', 'WRITE_FAILED'),
                                    ('audit', 'WRITE_FAILED'), ('outbox', 'WRITE_FAILED'),
                                    ('access_audit', 'AUDIT_UNAVAILABLE'), ('login_audit', 'UNAVAILABLE')]:
                    with self.subTest(table=table):
                        target = sql.Identifier('ipam', table)
                        db.execute(sql.SQL('CREATE TRIGGER blocked BEFORE INSERT ON {} FOR EACH ROW '
                                           'EXECUTE FUNCTION ipam.skip_direct()').format(target))
                        try:
                            self.assertEqual(code, admin.api('access', body, 503)['code'])
                            if table != 'pool_leaf':
                                change = {'op': 'expand_vrf', 'vrf': 'atomic', 'revision': body['revision'],
                                          'policy_version': 1, 'scope': '0.0.0.0/0', 'reason': '주소 공간 확장'}
                                self.assertEqual(code, admin.api('access', change, 503)['code'])
                        finally:
                            db.execute(sql.SQL('DROP TRIGGER blocked ON {}').format(target))
                        state = admin.api('access')
                        self.assertEqual((body['revision'], 1), (state['revision'], state['pool_versions']['atomic']))
                        self.assertEqual(state['vrf_scopes']['atomic'], '172.20.0.0/16')
                        self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.pool WHERE vrf='atomic'),
                            (SELECT count(*) FROM ipam.audit WHERE policy_vrf='atomic'),
                            (SELECT count(*) FROM ipam.access_audit WHERE target='atomic' AND op='create_pool')
                            ''').fetchone(), (0, 0, 0))
            finally:
                db.execute('DROP FUNCTION ipam.skip_direct()')

    def test_department_history_and_duplicate_guard(self):
        import psycopg

        from contracts.check_v2 import validate
        admin = self.admin()
        snapshot = admin.api('access')
        body = {'op': 'create_department', 'code': 'QA-7', 'name': '본사 검증팀',
                'revision': snapshot['revision'], 'reason': '신규 조직'}
        result = admin.api('access', body)
        validate('/api/v2/access', 'post', 200, result)
        self.assertIn({'code': body['code'], 'name': body['name']}, result['departments'])
        self.assertEqual(result['grants'], snapshot['grants'])
        self.assertEqual(result['audit'][0]['target'], 'QA-7')
        duplicate = {**body, 'revision': result['revision'], 'name': '다른 팀'}
        self.assertEqual('ALREADY_EXISTS', admin.api('access', duplicate, 409)['code'])
        history = admin.api('access/history?target=QA-7')
        validate('/api/v2/access/history', 'get', 200, history)
        self.assertEqual([{'code': 'QA-7', 'name': '본사 검증팀'}], [r['after'] for r in history['items']])
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT name,valid_to FROM ipam.department_history
                WHERE code='QA-7' AND valid_from <= clock_timestamp()''').fetchall(), [(body['name'], None)])

    def test_closed_inputs_and_readonly_boundary(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate_request
        admin = self.admin()
        revision = admin.api('access')['revision']
        common = {'revision': revision, 'reason': '등록 시험'}
        vrf = {**common, 'op': 'create_vrf', 'vrf': 'north-1', 'scope': '172.20.0.0/16'}
        dept = {**common, 'op': 'create_department', 'code': 'D_01', 'name': '개발팀'}
        for valid in (vrf, dept):
            validate_request('/api/v2/access', valid)
        for bad in ({k: v for k, v in vrf.items() if k != 'scope'}, {**vrf, 'scope': '172.21.0.0/15'},
                    {**vrf, 'scope': None}, {**vrf, 'scope': '172.20.1.0/17'},
                    {**vrf, 'vrf': 'UPPER'}, {**vrf, 'vrf': 'new\n'}, {**vrf, 'vrf': 'x' * 33},
                    {**vrf, 'policy_version': 0}, {**dept, 'name': ''}, {**dept, 'code': '-'},
                    {**dept, 'code': 'a/b'}, {**dept, 'code': '0'}, {**dept, 'code': None},
                    {**dept, 'parent_code': 'OPS'}, {**dept, 'revision': True}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_request('/api/v2/access', bad)
                admin.api('access', bad, 422)
        for bad in ({**vrf, 'reason': '  '}, {**dept, 'name': ' QA '}, {**dept, 'name': '팀\t이름'},
                    *({**vrf, 'scope': s} for s in ('172.20.1.0/16', '172.20.0.0/016', '::/16', '172.20.0.0/16 ', 16))):
            self.assertEqual(admin.api('access', bad, 422)['code'], 'INVALID_INPUT')
        with server(writes=False, tls=self.tls) as url, closing(Browser(url, verify=self.context)) as reader:
            reader.login('access', self.secret)
            for valid in (vrf, dept):
                reader.api('access', valid, 403)
        self.assertEqual(admin.api('access')['revision'], revision)

    def test_new_networks_bound_grants_and_leave_the_directory_admin_unprivileged(self):
        from contracts.check_v2 import validate

        admin = self.admin()
        state = admin.api('access')

        def save(op, status=200, **fields):
            nonlocal state
            reply = admin.api('access', dict(op=op, revision=state['revision'], reason='범위 확인', **fields), status)
            if status == 200:
                validate('/api/v2/access', 'post', 200, reply)
                state = reply
            else:
                self.assertEqual(state['revision'], admin.api('access')['revision'])

        save('create_group', id='net-readers', name='대역 조회', parent_id=None)
        save('create_vrf', vrf='delta', scope='172.20.0.0/16')
        save('create_vrf', vrf='omega', scope='10.10.0.0/16')
        grant = {'group_id': 'net-readers', 'actions': ['read', 'history'], 'department_code': None}
        for vrf, cidr in [('delta', '10.10.0.0/16'), ('omega', '172.20.0.0/16'),
                          ('delta', '172.19.255.255/32'), ('delta', '172.21.0.0/32')]:
            save('add_grant', 422, vrf=vrf, cidr=cidr, **grant)
        save('add_grant', vrf='delta', cidr='172.20.255.255/32', **grant)
        self.assertEqual(admin.api('session')['vrf_scopes'], {})
        saved = admin.api('access/history?op=add_grant')['items'][0]['after']
        self.assertEqual((saved['vrf'], saved['cidr']), ('delta', '172.20.255.255/32'))

    def test_ipv4_extremes_register_without_materializing_hosts(self):
        import psycopg

        from contracts.check_v2 import validate
        admin = self.admin()
        for vrf, net in [('all-v4', '0.0.0.0/0'), ('last-ip', '255.255.255.255/32'), ('branch', '192.0.2.128/25')]:
            with self.subTest(vrf=vrf):
                state = admin.api('access', {'op': 'create_vrf', 'vrf': vrf, 'scope': net, 'reason': '신규',
                                             'revision': admin.api('access')['revision']})
                saved = admin.api('access', {'op': 'create_pool', 'vrf': vrf, 'cidr': net, 'name': '대역', 'ticket': 'NEW',
                                             'reason': '구축', 'revision': state['revision'], 'policy_version': 1})
                validate('/api/v2/access', 'post', 200, saved)
                self.assertEqual(saved['registered_pool']['cidr'], net)
                history = admin.api('access/history?target=' + vrf)
                validate('/api/v2/access/history', 'get', 200, history)
                self.assertEqual(history['items'][0]['after'], saved['registered_pool'])
                with psycopg.connect() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM ipam.address WHERE vrf=%s', (vrf,)).fetchone(), (0,))
                    self.assertEqual(db.execute('SELECT cidr::text FROM ipam.pool_leaf WHERE vrf=%s', (vrf,)).fetchall(), [(net,)])

    def test_expansion_preserves_grants_and_existing_pools_and_requires_both_versions(self):
        import psycopg

        from contracts.check_v2 import validate
        admin = self.admin()
        pool = self.pool_draft(admin, 'grow')
        state = admin.api('access', pool)
        state = admin.api('access', {'op': 'create_group', 'id': 'old-net', 'name': '기존망', 'parent_id': None,
                                     'reason': '구축', 'revision': state['revision']})
        state = admin.api('access', {'op': 'add_grant', 'group_id': 'old-net', 'vrf': 'grow', 'cidr': '172.20.0.0/16',
                                     'actions': ['read'], 'department_code': None, 'reason': '조회', 'revision': state['revision']})
        expand = {'op': 'expand_vrf', 'vrf': 'grow', 'scope': '0.0.0.0/0', 'policy_version': 2,
                  'reason': '신규 지점 추가', 'revision': state['revision']}
        for invalid in ('172.20.0.0/16', '172.20.0.0/17', '192.168.0.0/16', '172.20.0.0/12', '::/0'):
            admin.api('access', dict(expand, scope=invalid), 422)
        for key, code in [('revision', 'POLICY_STALE'), ('policy_version', 'VERSION_CONFLICT')]:
            self.assertEqual(code, admin.api('access', expand | {key: 1}, 409)['code'])
        saved = admin.api('access', expand)
        validate('/api/v2/access', 'post', 200, saved)
        self.assertEqual(saved['grants'], state['grants'])
        self.assertEqual((saved['vrf_scopes']['grow'], saved['pool_versions']['grow']), (expand['scope'], 3))
        history = admin.api('access/history?op=expand_vrf&target=grow')
        validate('/api/v2/access/history', 'get', 200, history)
        event, = history['items']
        self.assertEqual(event['before'], {'vrf': 'grow', 'scope': '172.20.0.0/16', 'policy_version': 2})
        self.assertEqual(event['after'], {'vrf': 'grow', 'scope': expand['scope'], 'policy_version': 3})
        admin.api('access', dict(pool, revision=saved['revision'], policy_version=3, cidr='192.0.2.0/31'))
        with psycopg.connect() as db:
            self.assertEqual(db.execute("SELECT cidr::text FROM ipam.pool WHERE vrf='grow' ORDER BY cidr").fetchall(),
                             [(pool['cidr'],), ('192.0.2.0/31',)])

    def test_expansion_cannot_invalidate_an_existing_protected_partition(self):
        import psycopg

        admin = self.admin()
        vrf, scope = 'historical', '192.0.2.128/25'
        state = admin.api('access', {'op': 'create_vrf', 'vrf': vrf, 'scope': scope, 'reason': '기존 지점',
                                     'revision': admin.api('access')['revision']})
        with psycopg.connect() as db:
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES (%s,'192.0.2.140')", (vrf,))
        state = admin.api('access', {'op': 'create_pool', 'vrf': vrf, 'cidr': scope, 'policy_version': 1,
                                     'revision': state['revision'], 'ticket': 'T', 'name': '지점', 'reason': '보호'})
        change = {'op': 'expand_vrf', 'vrf': vrf, 'scope': '0.0.0.0/0', 'reason': '확장',
                  'revision': state['revision'], 'policy_version': 2}
        self.assertEqual('POOL_CONFLICT', admin.api('access', change, 409)['code'])
        current = admin.api('access')
        self.assertEqual((current['vrf_scopes'][vrf], current['revision'], current['pool_versions'][vrf]),
                         (scope, state['revision'], 2))

    def test_policy_writer_serializes_competing_registrations(self):
        first, second = self.admin(), self.admin()
        revision = first.api('access')['revision']
        gate = Barrier(2)

        def register(client, name):
            gate.wait(timeout=5)
            return client.client.post('/api/v2/access', headers=client.headers,
                                      json={'revision': revision, 'reason': '공동 작업', 'op': 'create_vrf',
                                            'vrf': name, 'scope': '10.10.0.0/16'})

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(register, [first, second], ['zone-a', 'zone-b']))
        self.assertEqual(sorted(reply.status_code for reply in replies), [200, 409])
        self.assertEqual(next(r for r in replies if r.status_code == 409).json()['code'], 'POLICY_STALE')
        snapshot = first.api('access')
        self.assertEqual(snapshot['revision'], revision + 1)
        self.assertEqual(len({'zone-a', 'zone-b'} & set(snapshot['vrfs'])), 1)

    def test_registration_at_catalog_limits(self):
        import psycopg

        from api.access import update
        from api.inputs import Problem
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            actor = resolve(db, 'access', edit=True)
            db.execute('''INSERT INTO ipam.vrf(vrf,management_cidr) SELECT 'fill-'||i,'10.10.0.0/16' FROM
                          generate_series(1, 127 - (SELECT count(*) FROM ipam.vrf)) AS i''')
            db.execute('''INSERT INTO ipam.department(code,name) SELECT 'FILL-'||i, '테스트' FROM
                          generate_series(1, 255 - (SELECT count(*) FROM ipam.department)) AS i''')
            for body, field, key, cap in [({'op': 'create_vrf', 'vrf': 'v' * 32, 'scope': '10.10.0.0/16'}, 'vrf', 'vrfs', 128),
                                          ({'op': 'create_department', 'code': 'D' * 32, 'name': '가' * 60},
                                           'code', 'departments', 256)]:
                body.update(reason='등록 한도', revision=actor.revision)
                result = update(db, actor, body, str(uuid4()), setup=True)
                self.assertEqual(len(result[key]), cap)
                actor = resolve(db, 'access', edit=True)
                with self.assertRaises(Problem) as problem:
                    update(db, actor, {**body, field: 'overflow', 'revision': actor.revision}, str(uuid4()), setup=True)
                self.assertEqual(problem.exception.code, 'POLICY_LIMIT')
                self.assertEqual(resolve(db, 'access').revision, actor.revision)

    def test_history_failure_rolls_back_registration(self):
        import psycopg

        admin = self.admin()
        revision = admin.api('access')['revision']
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_history() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$''')
            try:
                db.execute('''CREATE TRIGGER skip_vrf BEFORE INSERT ON ipam.policy_history
                              FOR EACH ROW EXECUTE FUNCTION ipam.skip_history()''')
                db.execute('''CREATE TRIGGER skip_dept BEFORE INSERT ON ipam.department_history
                              FOR EACH ROW EXECUTE FUNCTION ipam.skip_history()''')
                for body in ({'op': 'create_vrf', 'vrf': 'no-history', 'scope': '172.20.0.0/16'},
                             {'op': 'create_department', 'code': 'NOHISTORY', 'name': '미저장'}):
                    failure = admin.api('access', {**body, 'revision': revision, 'reason': '이력 오류'}, 503)
                    self.assertEqual(failure['code'], 'WRITE_FAILED')
                self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.vrf WHERE vrf='no-history'),
                        (SELECT count(*) FROM ipam.department WHERE code='NOHISTORY')''').fetchone(), (0, 0))
                self.assertEqual(admin.api('access')['revision'], revision)
            finally:
                db.execute('DROP TRIGGER IF EXISTS skip_vrf ON ipam.policy_history')
                db.execute('DROP TRIGGER IF EXISTS skip_dept ON ipam.department_history')
                db.execute('DROP FUNCTION ipam.skip_history()')

    def test_audit_failure_rolls_back_catalog_and_history(self):
        import psycopg
        from psycopg import sql

        admin = self.admin()
        revision = admin.api('access')['revision']
        with psycopg.connect(autocommit=True) as db:
            db.execute('''CREATE FUNCTION ipam.skip_setup() RETURNS trigger LANGUAGE plpgsql AS
                          $$ BEGIN RETURN NULL; END $$''')
            try:
                for table, code in [('access_audit', 'AUDIT_UNAVAILABLE'), ('login_audit', 'UNAVAILABLE')]:
                    with self.subTest(table=table):
                        target = sql.Identifier('ipam', table)
                        db.execute(sql.SQL('''CREATE TRIGGER skip_setup BEFORE INSERT ON {}
                            FOR EACH ROW EXECUTE FUNCTION ipam.skip_setup()''').format(target))
                        try:
                            for body in ({'op': 'create_vrf', 'vrf': 'not-saved', 'scope': '172.20.0.0/16'},
                                         {'op': 'create_department', 'code': 'NOSAVE', 'name': '미저장'}):
                                failure = admin.api('access', {**body, 'revision': revision, 'reason': '감사 오류'}, 503)
                                self.assertEqual(failure['code'], code)
                        finally:
                            db.execute(sql.SQL('DROP TRIGGER skip_setup ON {}').format(target))
                        self.assertEqual(db.execute('''SELECT
                            (SELECT count(*) FROM ipam.vrf WHERE vrf='not-saved'),
                            (SELECT count(*) FROM ipam.policy_history WHERE vrf='not-saved'),
                            (SELECT count(*) FROM ipam.department WHERE code='NOSAVE'),
                            (SELECT count(*) FROM ipam.department_history WHERE code='NOSAVE'),
                            (SELECT count(*) FROM ipam.access_audit WHERE target IN ('not-saved','NOSAVE'))
                            ''').fetchone(), (0, 0, 0, 0, 0))
                        self.assertEqual(admin.api('access')['revision'], revision)
            finally:
                db.execute('DROP FUNCTION ipam.skip_setup()')

    def test_vrf_initializes_policy_without_granting_inventory_access(self):
        import psycopg

        from contracts.check_v2 import validate
        admin = self.admin()
        initial = admin.api('access')
        payload = {'op': 'create_vrf', 'vrf': 'west-hq', 'scope': '172.20.0.0/16',
                   'reason': '본사 신규 망', 'revision': initial['revision']}
        result = admin.api('access', payload)
        self.assertEqual(result['vrf_scopes'], {**initial['vrf_scopes'], 'west-hq': payload['scope']})
        validate('/api/v2/access', 'post', 200, result)
        self.assertIn('west-hq', result['vrfs'])
        history = admin.api('access/history?target=west-hq')
        validate('/api/v2/access/history', 'get', 200, history)
        self.assertEqual({'vrf': 'west-hq', 'policy_version': 1, 'scope': payload['scope']}, history['items'][0]['after'])
        self.assertEqual(result['revision'], initial['revision'] + 1)
        self.assertEqual(result['grants'], initial['grants'])
        self.assertEqual(admin.api('session')['vrfs'], [])
        self.assertEqual(admin.api('session')['vrf_scopes'], {})
        admin.api('pools?vrf=west-hq', status=403)
        self.assertEqual(admin.api('access', payload, 409)['code'], 'POLICY_STALE')
        self.assertEqual(admin.api('access', {**payload, 'revision': result['revision']}, 409)['code'], 'ALREADY_EXISTS')
        self.assertEqual(result['revision'], admin.api('access')['revision'])
        with psycopg.connect() as db:
            self.assertEqual(db.execute("SELECT management_cidr::text FROM ipam.vrf WHERE vrf='west-hq'").fetchone(),
                             ('172.20.0.0/16',))
            self.assertEqual(db.execute("SELECT version,valid_to FROM ipam.policy_history WHERE vrf='west-hq'").fetchall(),
                             [(1, None)])
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.address WHERE vrf='west-hq'").fetchone(), (0,))
            self.assertEqual(db.execute('''SELECT a.target,a.actor,a.reason,l.action FROM ipam.access_audit a
                JOIN ipam.login_audit l USING(request_id) WHERE a.target='west-hq' ''').fetchall(),
                             [('west-hq', 'access', payload['reason'], 'access')])
