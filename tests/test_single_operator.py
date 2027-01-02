"""A real account can run the ledger alone without editing stored group rights."""
import os
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, redirect_stderr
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


@contextmanager
def before_department_start():
    """Step only the disposable writer's clock back after the real source locks."""
    import workflow

    lock = workflow.lock_sources

    def step(db, payload):
        lock(db, payload)
        assert payload['action'] == 'POOL_ALLOCATE'
        db.execute('''CREATE SCHEMA test_operator_clock;
            CREATE FUNCTION test_operator_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$
                SELECT valid_from - interval '1 microsecond' FROM ipam.department_history WHERE code='OPS'
            $$; SET LOCAL search_path=test_operator_clock,pg_catalog,public''')

    with patch.object(workflow, 'lock_sources', step):
        yield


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
        writer.api(path + '/approve', {'diff_hash': pending['diff_hash'], 'force': None}, 422)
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

    def free_pool(self):
        root = self.root()
        self.edit('create_department', code='OPS', name='운영')
        self.apply(root)
        owner = dict(root, action='POOL_ALLOCATE', policy_version=2, department_code='OPS')
        del owner['name']
        return owner

    def test_clock_reversal_after_submission_is_not_a_missing_department(self):
        import psycopg

        from contracts.check_v2 import validate

        owner = self.free_pool()
        self.prepare(owner)
        for wrong in (dict(owner, department_code='missing'), dict(owner, cidr='192.0.3.0/28')):
            self.assertEqual(self.admin.api('operator/apply', wrong, 404)['code'], 'NOT_FOUND')
        with before_department_start():
            error = self.admin.api('operator/apply', owner, 503)
        validate('/api/v2/operator/apply', 'post', 503, error)
        self.assertEqual(error['code'], 'CLOCK_SKEW')
        self.admin.api('operator/receipt', status=404)
        sql = '''SELECT state,department_code,(SELECT count(*) FROM ipam.change_request),
            (SELECT count(*) FROM ipam.audit),(SELECT count(*) FROM ipam.outbox),
            (SELECT version FROM ipam.policy_history WHERE valid_to IS NULL) FROM ipam.pool_leaf'''
        with psycopg.connect(autocommit=True) as db:
            self.assertEqual(db.execute(sql).fetchall(), [('FREE', None, 1, 1, 1, 2)])
            result = self.admin.api('operator/apply', owner)
            self.assertEqual(result['status'], 'APPLIED')
            self.assertEqual(self.admin.api('operator/apply', owner), result)
            self.assertEqual(self.admin.api('operator/receipt'), result)
            self.assertEqual(db.execute(sql).fetchall(), [('DELEGATED', 'OPS', 2, 2, 2, 3)])
            self.assertEqual(db.execute('''SELECT c.change_id::text,a.id,a.after_data->>'action',
                    o.event->>'trace_id',o.published_at FROM ipam.change_request c
                JOIN ipam.audit a ON a.id=c.audit_id JOIN ipam.outbox o ON o.audit_id=a.id
                WHERE c.request_key=%s''', (self.admin.headers['Idempotency-Key'],)).fetchall(),
                             [(result['change_id'], result['audit_id'], 'POOL_ALLOCATE', result['change_id'], None)])

    def unmonitored(self):
        import psycopg

        self.apply(self.free_pool())
        # A real existing allocation on a ledger with no observation source.
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
                SELECT id,'ASSIGNED','OPS','서버',now() FROM ipam.address WHERE vrf='hq' AND ip='192.0.2.4'""")
        row = self.admin.api('addresses?vrf=hq&ip=192.0.2.4')['items'][0]
        self.assertEqual((row['activity'], row['coverage_reason']), ('UNKNOWN', 'NO_SCOPE'))
        return dict(action='RELEASE', vrf='hq', ip=row['ip'], checks='ASSET_DNS_SECURITY',
                    policy_version=row['policy_version'], address_version=row['address_version'],
                    ticket='OPS-31', reason='장비 폐기 및 담당자 미사용 확인')

    def test_force_release_without_a_monitor_is_explicit_and_keeps_grace(self):
        import psycopg

        release = self.unmonitored()
        self.assertEqual('COVERAGE_GAP', self.admin.api('changes/preview', release, 409)['code'])
        forced = dict(release, force='MANUAL_UNUSED', confirm_target='hq/192.0.2.4')
        self.prepare(forced)
        for patch in ({'force': True}, {'force': 'true'}, {'confirm_target': 'hq/192.0.2.5'},
                      {'confirm_target': 'lab/192.0.2.4'}, {'checks': 'NO'}, {'reason': ' '}, {'reason': 'x' * 501}):
            self.admin.api('changes/preview', forced | patch, 422)
        for field in ('force', 'checks', 'reason', 'confirm_target'):
            self.admin.api('changes/preview', {k: v for k, v in forced.items() if k != field}, 422)
        self.admin.api('changes/preview', dict(forced, action='ASSIGN', purpose='서버', department_code='OPS'), 422)
        self.assertEqual('DIFF_MISMATCH', self.admin.api('operator/apply', forced | {'reason': '다른 사유'}, 409)['code'])
        applied = self.apply(forced)
        row = self.admin.api('addresses?vrf=hq&ip=192.0.2.4')['items'][0]
        self.assertEqual((row['allocation'], row['activity'], row['release_hold']['release_id']),
                         ('BLOCKED', 'UNKNOWN', applied['change_id']))
        finish = dict(forced, action='FINALIZE', address_version=row['address_version'], release_id=applied['change_id'])
        self.assertEqual('RELEASE_GRACE', self.admin.api('changes/preview', finish, 409)['code'])
        reclaim = dict(action='POOL_RECLAIM', vrf='hq', cidr='192.0.2.0/28', from_department='OPS',
                       policy_version=3, ticket='OPS-32', reason='유예 확인', checks='ASSET_DNS_SECURITY',
                       force='MANUAL_UNUSED', confirm_target='hq/192.0.2.0/28')
        self.assertEqual('POOL_IN_USE', self.admin.api('changes/preview', reclaim, 409)['code'])
        audit = self.admin.api('audit?vrf=hq&ip=192.0.2.4')['items']
        self.assertEqual([(r['force'], r['reason'], r['approver']) for r in audit],
                         [('MANUAL_UNUSED', forced['reason'], 'single:direct')])
        with psycopg.connect() as db:
            self.assertEqual(db.execute("""SELECT a.actor,a.after_data->>'force',a.after_data->>'coverage_reason'
                FROM ipam.audit a JOIN ipam.outbox o ON o.audit_id=a.id WHERE a.id=%s""",
                                        (applied['audit_id'],)).fetchall(), [('access', 'MANUAL_UNUSED', 'NO_SCOPE')])
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_scope').fetchone(), (0,))

    def test_force_keeps_positive_evidence_protection_and_schedules(self):
        import psycopg

        forced = dict(self.unmonitored(), force='MANUAL_UNUSED', confirm_target='hq/192.0.2.4')
        self.prepare(forced)
        with psycopg.connect(autocommit=True) as db:
            (aid,), = db.execute("SELECT id FROM ipam.address WHERE ip='192.0.2.4'").fetchall()
            db.execute("INSERT INTO ipam.release_blocker VALUES (%s,'DNS')", (aid,))
            self.assertEqual('DEPENDENCY_BLOCKED', self.admin.api('operator/apply', forced, 409)['code'])
            db.execute('DELETE FROM ipam.release_blocker WHERE address_id=%s', (aid,))
            db.execute("UPDATE ipam.allocation SET valid_to=now()+interval '1 day' WHERE address_id=%s", (aid,))
            db.execute("""INSERT INTO ipam.allocation(address_id,state,valid_from)
                          VALUES (%s,'RESERVED',now()+interval '2 days')""", (aid,))
            self.assertEqual('NOT_RELEASABLE', self.admin.api('operator/apply', forced, 409)['code'])
            db.execute("DELETE FROM ipam.allocation WHERE state='RESERVED' AND address_id=%s", (aid,))
            db.execute("INSERT INTO ipam.last_observation(address_id,source,seen_at) VALUES (%s,'TEST',now())", (aid,))
            self.assertEqual('RECENT_EVIDENCE', self.admin.api('operator/apply', forced, 409)['code'])
            db.execute('DELETE FROM ipam.last_observation WHERE address_id=%s', (aid,))
            cover(db)
            self.assertEqual('FORCE_NOT_NEEDED', self.admin.api('changes/preview', forced, 409)['code'])
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.change_request WHERE payload ? 'force'").fetchone(), (0,))

    def test_force_cannot_ignore_invalid_data_masked_by_another_scope_gap(self):
        import psycopg

        forced = dict(self.unmonitored(), force='MANUAL_UNUSED', confirm_target='hq/192.0.2.4')
        reclaim = dict(action='POOL_RECLAIM', vrf='hq', cidr='192.0.2.0/28', from_department='OPS',
                       policy_version=3, ticket='OPS-33', reason='수집 품질 확인', checks='ASSET_DNS_SECURITY',
                       force='MANUAL_UNUSED', confirm_target='hq/192.0.2.0/28')
        with psycopg.connect(autocommit=True) as db:
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                          VALUES ('missing','FLOW','hq','192.0.2.0/24'), ('invalid','ARP','hq','192.0.2.4/32');
                          INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('invalid',now()-interval '1 day',now(),now(),'INVALID','BAD')""")
            # The map summarizes overlapping issues; an exception must check each source.
            self.assertEqual(self.admin.api('addresses?vrf=hq&ip=192.0.2.4')['items'][0]['coverage_reason'], 'COVERAGE_GAP')
            with self.subTest(target='ip'):
                self.assertEqual('COVERAGE_GAP', self.admin.api('changes/preview', forced, 409)['code'])
            db.execute("UPDATE ipam.allocation SET valid_to=now() WHERE state='ASSIGNED'")
            with self.subTest(target='pool'):
                self.assertEqual('COVERAGE_GAP', self.admin.api('changes/preview', reclaim, 409)['code'])

    def test_force_waits_for_repair_even_when_a_newer_outage_hides_invalid_data(self):
        import psycopg

        forced = dict(self.unmonitored(), force='MANUAL_UNUSED', confirm_target='hq/192.0.2.4')
        with psycopg.connect(autocommit=True) as db:
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                          VALUES ('site','ARP','hq','192.0.2.0/24');
                          INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('site',now()-interval '3 days',now()-interval '2 days',now()-interval '2 days','INVALID','BAD'),
                                 ('site',now()-interval '1 day',now(),now(),'OUTAGE','OFFLINE')""")
            self.assertEqual(self.admin.api('addresses?vrf=hq&ip=192.0.2.4')['items'][0]['coverage_reason'], 'OUTAGE')
            self.assertEqual('COVERAGE_GAP', self.admin.api('changes/preview', forced, 409)['code'])
            # A partial repair is insufficient; the full union of later repairs is enough.
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          SELECT scope_id,start_at,start_at+interval '12 hours',now(),'COMPLETE','OK'
                          FROM ipam.coverage_interval WHERE quality='INVALID'""")
            self.admin.api('changes/preview', forced, 409)
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          SELECT scope_id,start_at+interval '12 hours',end_at,now(),'COMPLETE','OK'
                          FROM ipam.coverage_interval WHERE quality='INVALID'""")
            self.apply(forced)

    def test_force_reclaim_only_an_empty_previously_used_block(self):
        import psycopg

        self.unmonitored()
        reclaim = dict(action='POOL_RECLAIM', cidr='192.0.2.0/28', vrf='hq', from_department='OPS',
                       policy_version=3, reason='대역 내 모든 서버 퇴역 확인', ticket='NET-30')
        forced = dict(reclaim, force='MANUAL_UNUSED', confirm_target='hq/192.0.2.0/28', checks='ASSET_DNS_SECURITY')
        self.assertEqual('POOL_IN_USE', self.admin.api('changes/preview', forced, 409)['code'])
        with psycopg.connect(autocommit=True) as db:
            db.execute("UPDATE ipam.allocation SET valid_to=now() WHERE state='ASSIGNED'")
            self.assertEqual('POOL_IN_USE', self.admin.api('changes/preview', reclaim, 409)['code'])
            self.prepare(forced)
            db.execute("INSERT INTO ipam.release_blocker SELECT id,'VIP' FROM ipam.address WHERE ip='192.0.2.8'")
            self.assertEqual('POOL_IN_USE', self.admin.api('operator/apply', forced, 409)['code'])
            db.execute("DELETE FROM ipam.release_blocker WHERE kind='VIP'")
            db.execute("""INSERT INTO ipam.last_observation(address_id,source,seen_at)
                          SELECT id,'TEST',now() FROM ipam.address WHERE ip='192.0.2.9'""")
            self.assertEqual('POOL_IN_USE', self.admin.api('operator/apply', forced, 409)['code'])
            db.execute("DELETE FROM ipam.last_observation WHERE source='TEST'")
            # Another previously used host now needs attestation. Review the new set first.
            db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from,valid_to)
                          SELECT id,'ASSIGNED','OPS','서버',now()-interval '2 hours',now()-interval '1 hour'
                          FROM ipam.address WHERE ip='192.0.2.8'""")
            self.assertEqual('DIFF_MISMATCH', self.admin.api('operator/apply', forced, 409)['code'])
            self.admin.api('changes/preview', forced | {'confirm_target': 'hq/192.0.2.0/29'}, 422)
            self.admin.api('changes/preview', forced | {'action': 'POOL_TRANSFER', 'department_code': 'DEV'}, 422)
            applied = self.apply(forced)
            self.assertEqual(self.admin.api('pools?vrf=hq')['history'][0]['payload'], forced)
            self.assertEqual(db.execute('SELECT state,department_code FROM ipam.pool_leaf').fetchall(), [('FREE', None)])
            self.assertEqual(db.execute('SELECT count(*),count(valid_to) FROM ipam.address_lifecycle').fetchone(), (16, 16))
            self.assertEqual(db.execute("SELECT after_data->>'force' FROM ipam.audit WHERE id=%s",
                                        (applied['audit_id'],)).fetchone(), ('MANUAL_UNUSED',))

    def test_force_needs_two_whole_scope_accounts_and_explicit_review(self):
        import psycopg

        forced = dict(self.unmonitored(), force='MANUAL_UNUSED', confirm_target='hq/192.0.2.4')

        def account(name, cidr, department=None):
            self.edit('create_group', id=name, name=name, parent_id=None)
            self.edit('add_grant', group_id=name, vrf='hq', cidr=cidr, department_code=department,
                      actions=['read', 'request', 'approve'])
            self.edit('create_user', subject=name, name=name, groups=[name], enabled=True)
            temporary, password = token_urlsafe(24), token_urlsafe(24)
            self.admin.api('auth/admin/reset', {'subject': name, 'password': temporary})
            client = self.login(self.url, name, temporary)
            client.api('auth/password', {'current_password': temporary, 'new_password': password})
            client.login(name, password)
            client.headers['Idempotency-Key'] = str(uuid4())
            return client

        maker = account('maker', '192.0.2.0/24')
        reviewer = account('checker', '192.0.2.0/24')
        restricted = [account('partial', '192.0.2.0/28'), account('team', '192.0.2.0/24', 'OPS')]
        for client in restricted:
            client.api('changes/preview', forced, 404)
        preview = maker.api('changes/preview', forced)
        maker.api('changes', forced, 422)
        maker.headers.update({'X-Preview-Hash': preview['diff_hash'],
                              'X-Access-Revision': str(maker.api('session')['revision'])})
        self.assertEqual('DIFF_MISMATCH', maker.api('changes', forced | {'reason': '재확인'}, 409)['code'])
        pending = maker.api('changes', forced, 202)
        path = 'changes/' + pending['change_id']
        for client in restricted:
            self.assertEqual([], client.api('changes?vrf=hq&box=review')['items'])
            client.api(path, status=404)
        self.assertEqual(reviewer.api('changes?vrf=hq&box=review')['items'][0]['force'], 'MANUAL_UNUSED')
        self.assertEqual(reviewer.api(path)['payload'], forced)
        decision = {'diff_hash': pending['diff_hash']}
        reviewer.api(path + '/approve', decision, 422)
        decision['force'] = 'MANUAL_UNUSED'
        maker.api(path + '/approve', decision, 403)
        with psycopg.connect(autocommit=True) as db:
            db.execute("INSERT INTO ipam.last_observation SELECT id,'TEST',now() FROM ipam.address WHERE ip='192.0.2.4'")
            result = reviewer.api(path + '/approve', decision, 409)
            self.assertEqual(result['code'], 'RECENT_EVIDENCE')
            db.execute("DELETE FROM ipam.last_observation WHERE source='TEST'")
            self.assertEqual(reviewer.api(path + '/approve', decision)['status'], 'APPLIED')
            self.assertEqual(db.execute("SELECT requester,approver FROM ipam.change_request WHERE payload ? 'force'").fetchall(),
                             [('maker', 'checker')])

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
