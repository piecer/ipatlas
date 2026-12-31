"""S3 approval, audit and export checks on local HTTP with the real DB and worker."""
import csv
import hashlib
import io
import unittest
from http.client import HTTPConnection
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import uuid4

from .test_accounts import DOCKER
from .test_live_read import CORE, LIVE, SeededHTTP


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class WorkerRecovery(unittest.TestCase):
    def test_two_workers_retry_audit_outage_once_per_job_and_stop(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        from psycopg_pool import ConnectionPool

        from api import live
        from tests.test_exports import queue_exports
        from tests.test_observation_ops import invoke
        from tests.test_rollup_schedule import DIAGNOSE, setup_database

        db = setup_database(self)
        invoke('install')
        jobs = queue_exports(2)
        stop, wake = Event(), Event()

        def until(predicate):
            deadline = monotonic() + 12
            while not predicate():
                self.assertLess(monotonic(), deadline)
                sleep(.02)

        options = {'options': '-c lock_timeout=1500 -c statement_timeout=5000'}
        with ConnectionPool(min_size=2, max_size=2, kwargs=options, open=False) as pool, ThreadPoolExecutor(2) as threads:
            pool.wait(timeout=10)
            try:
                with self.assertLogs(live.LOG, level='WARNING') as log, db.transaction():
                    # Readers still see the committed queue; both claims must roll back on audit failure.
                    db.execute('LOCK TABLE ipam.export_audit IN SHARE MODE')
                    workers = [threads.submit(live.export_worker, pool, stop, wake) for _ in range(2)]
                    until(lambda: db.execute('''SELECT count(*) FROM pg_locks
                        WHERE relation='ipam.export_audit'::regclass AND mode='RowExclusiveLock'
                        AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone() == (2,))
                    until(lambda: len(log.records) >= 2)
                    queued = invoke(*DIAGNOSE, '--exports')['exports']
                    self.assertEqual((queued['queued'], queued['last_ready_at'], queued['last_failed_at']), (2, None, None))
                self.assertTrue(all(r.getMessage() == 'export worker retry: LockNotAvailable' for r in log.records))
                until(lambda: db.execute("SELECT count(*) FROM ipam.export_job WHERE status='READY'").fetchone() == (2,))
                final = invoke(*DIAGNOSE, '--exports')['exports']
                self.assertEqual((final['queued'], final['oldest_wait_seconds'], final['last_failed_at']), (0, None, None))
                self.assertIsNotNone(final['last_ready_at'])
            finally:
                stop.set()
                wake.set()
            for worker in workers:
                self.assertIsNone(worker.result(timeout=5))
        for job in jobs:
            self.assertEqual(db.execute('SELECT action FROM ipam.export_audit WHERE job_id=%s ORDER BY id',
                                        (job,)).fetchall(), [('REQUESTED',), ('READY',)])


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class S3HTTP(SeededHTTP):
    def start(self, writes=True):
        from ops.http_test import serve
        self.url = self.enterContext(serve(writes=writes))

    def test_hold_compensate_and_audit(self):
        self.start()
        point = dict(vrf='core', ip='10.10.10.14')
        self.call('audit', point, status=403)
        self.call('audit', dict(point, extra='x'), role='auditor', status=422)
        self.call('export-audit', {'vrf': 'core'}, status=403)
        release = dict(point, action='RELEASE', checks='ASSET_DNS_SECURITY', address_version=0,
                       policy_version=1, ticket='S3-HTTP', reason='반납 시험')
        forced = dict(release, force='MANUAL_UNUSED', confirm_target='core/10.10.10.14')
        self.call('changes/preview', body=forced, status=403)
        self.call('changes', body=forced, headers={'Idempotency-Key': str(uuid4())}, status=403)
        blocked = self.call('changes/preview', body=dict(release, ip='10.10.10.7'), status=409)
        self.assertEqual('DEPENDENCY_BLOCKED', blocked['code'])

        def apply(payload):
            preview = self.call('changes/preview', body=payload)
            pending = self.call('changes', body=payload, headers={'Idempotency-Key': str(uuid4())}, status=202)
            self.assertEqual(preview['diff_hash'], pending['diff_hash'])
            return self.call('changes/' + pending['change_id'] + '/approve', role='approver',
                             route='changes/{id}/approve', body={'diff_hash': pending['diff_hash']})

        receipt = apply(release)
        held = self.call('addresses', point)['items'][0]
        self.assertEqual('BLOCKED', held['allocation'])
        self.assertEqual(receipt['change_id'], held['release_hold']['release_id'])
        follow = dict(release, action='FINALIZE', address_version=1, release_id=receipt['change_id'])
        self.assertEqual('RELEASE_GRACE', self.call('changes/preview', body=follow, status=409)['code'])
        del follow['checks']
        restored = apply(dict(follow, action='COMPENSATE'))
        item = self.call('addresses', point)['items'][0]
        self.assertEqual(('ASSIGNED', 2), (item['allocation'], item['address_version']))
        self.assertNotIn('release_hold', item)
        records = self.call('audit', point, role='auditor')['items']
        self.assertEqual([restored['audit_id'], receipt['audit_id']], [x['audit_id'] for x in records[:2]])
        self.assertEqual(['COMPENSATE', 'RELEASE'], [x['action'] for x in records[:2]])

    def test_read_only_cannot_create_or_download(self):
        self.start(writes=False)
        self.call('exports', body=dict(CORE, reason='불가'), headers={'Idempotency-Key': str(uuid4())}, status=403)
        self.call('exports/' + str(uuid4()) + '/download', body={}, route='exports/{id}/download', status=403)

    def test_my_exports_recover_original_filters_and_recheck_status(self):
        self.start()
        query = {'vrf': 'core'}
        for params in ({}, {'vrf': 'bad vrf'}, {**query, 'limit': 1}, {**query, 'owner': 'manager'},
                       {**query, 'cursor': ''}, [('vrf', 'core'), ('vrf', 'core')]):
            self.call('exports', params, status=422)
        self.call('exports', query, role=None, status=401)
        self.call('exports', query, role='auditor', status=403)
        self.call('exports', {'vrf': 'missing'}, status=404)
        self.assertEqual('CURSOR_STALE', self.call('exports', {**query, 'cursor': 'x' * 43}, status=409)['code'])
        keys = []
        for activity in ('QUIET', 'SEEN'):
            job = self.call('exports', body={**CORE, 'activity': activity, 'reason': '내보내기 복구'},
                            headers={'Idempotency-Key': str(uuid4())}, status=202)
            keys.append(job['job_id'])
            self.ready('exports/' + job['job_id'])
        rows = self.call('exports', query)['items']
        self.assertEqual([(keys[1], 'SEEN'), (keys[0], 'QUIET')], [(r['job_id'], r['activity']) for r in rows[:2]])
        self.assertFalse(set(keys) & {r['job_id'] for r in self.call('exports', {'vrf': 'lab'})['items']})
        for row in rows[:2]:
            detail = self.call('exports/' + row['job_id'], route='exports/{id}')
            self.assertEqual(('READY', row['expires_at']), (detail['status'], detail['expires_at']))

    def ready(self, path, role='manager'):
        deadline = monotonic() + 8
        while True:
            job = self.call(path, role=role, route='exports/{id}')
            if job['status'] == 'READY':
                return job
            self.assertEqual('QUEUED', job['status'])
            self.assertLess(monotonic(), deadline, job)
            sleep(0.05)

    def test_inherited_grant_and_revocation_do_not_mix_with_wider_read(self):
        self.start()
        parent = 'export-' + uuid4().hex[:8]
        desk, user = parent + '-desk', parent + '-user'

        def edit(op, **fields):
            revision = self.call('access', role='access')['revision']
            return self.call('access', role='access', body=dict(op=op, revision=revision, reason='범위 검증', **fields))

        edit('create_group', id=parent, name=parent, parent_id=None)
        edit('create_group', id=desk, name=desk, parent_id=parent)
        edit('create_user', subject=user, name=user, groups=[desk, 'analysts'], enabled=True)
        policy = edit('add_grant', group_id=parent, vrf='core', cidr='10.10.10.0/25',
                      department_code='SEC', actions=['read', 'audit', 'export'])
        grant, = [g for g in policy['grants'] if g['group_id'] == parent]
        self.assertEqual(256, len(self.call('addresses', CORE, role=user)['items']))
        self.call('audit', {'vrf': 'core', 'ip': '10.10.10.2'}, role=user, status=404)  # IDC manager outside grant
        self.assertEqual([], self.call('export-audit', {'vrf': 'core'}, role=user)['items'])
        headers = {'Idempotency-Key': str(uuid4())}
        payload = dict(CORE, reason='최소 반출')
        job = self.call('exports', body=payload, headers=headers, role=user, status=202)
        path = 'exports/' + job['job_id']
        self.assertEqual(1, self.ready(path, user)['row_count'])
        self.assertEqual([job['job_id']], [r['job_id'] for r in self.call('exports', {'vrf': 'core'}, role=user)['items']])
        self.assertNotIn(job['job_id'], [r['job_id'] for r in self.call('exports', {'vrf': 'core'})['items']])
        self.call(path, route='exports/{id}', status=404)
        edit('revoke_grant', id=grant['id'])
        self.call('exports', {'vrf': 'core'}, role=user, status=403)
        self.call(path + '/download', route='exports/{id}/download', role=user, status=403, body={})
        self.call('exports', body=payload, headers=headers, role=user, status=403)
        self.assertEqual(256, len(self.call('addresses', CORE, role=user)['items']))

    def test_export_budget_on_delayed_replay_and_expiry(self):
        import httpx
        import psycopg

        self.start()
        header = 'X-Export-Remaining-Ms'
        headers = {'Authorization': 'Bearer demo-manager'}
        client = self.enterContext(httpx.Client(base_url=self.url + '/api/v2/', headers=headers, trust_env=False))
        key = {'Idempotency-Key': str(uuid4())}

        def submit():
            response = client.post('exports', headers=key, json={**CORE, 'reason': '재시도 기한'})
            self.assertEqual(response.status_code, 202)
            return response

        first = submit()
        self.assertTrue(0 < int(first.headers.get(header, '-1')) <= 900000)
        job = first.json()['job_id']
        path = 'exports/' + job
        self.ready(path)
        with psycopg.connect(autocommit=True) as db:
            db.execute('''UPDATE ipam.export_job SET requested_at=now()-interval '14 minutes',
                        generated_at=now()-interval '838 seconds', expires_at=now()+interval '1 minute'
                        WHERE job_id=%s''', (job,))
            replay = submit()
            checked = client.get(path)
            self.assertEqual(replay.json(), checked.json())
            self.assertEqual(checked.json()['status'], 'READY')
            self.assertTrue(0 < int(checked.headers[header]) <= int(replay.headers[header]) <= 60000)
            db.execute('UPDATE ipam.export_job SET expires_at=now() WHERE job_id=%s', (job,))
            for response in (client.get(path), submit()):
                self.assertEqual(response.headers[header], '0')
                self.assertEqual(response.json()['status'], 'EXPIRED')
            denied = client.post(path + '/download', json={})
            self.assertEqual(denied.json()['code'], 'EXPORT_EXPIRED')
            self.assertNotIn(header, denied.headers)
            self.assertEqual(db.execute('''SELECT action FROM ipam.export_audit WHERE job_id=%s
                                         AND action IN ('REQUESTED','DOWNLOADED')''', (job,)).fetchall(), [('REQUESTED',)])

    def test_export_and_download_audit(self):
        self.start()
        headers = {'Idempotency-Key': str(uuid4())}
        data = dict(CORE, reason='월말 점검', activity='QUIET')
        self.call('exports', body=data, status=422)
        self.call('exports', body=data, headers=headers, role='auditor', status=403)
        self.call('exports', body=data, headers={**headers, 'X-Access-Revision': '0'}, status=409)
        self.call('exports', body=dict(data, cidr='10.10.0.0/15'), headers=headers, status=422)
        accepted = self.call('exports', body=data, headers=headers, status=202)
        job_id = accepted['job_id']
        self.assertEqual(job_id, self.call('exports', body=data, headers=headers, status=202)['job_id'])
        self.call('exports', body=dict(data, reason='별건'), headers=headers, status=409)
        path = 'exports/' + job_id
        self.call(path, route='exports/{id}', role='soc', status=403)
        self.call(path, {'vrf': 'core'}, route='exports/{id}', status=422)
        result = self.ready(path)
        self.call(path + '/download', body={'bypass': 1}, route='exports/{id}/download', status=422)
        self.call(path + '/download', body={}, role='approver', route='exports/{id}/download', status=403)
        conn = HTTPConnection(urlsplit(self.url).netloc, timeout=6)
        self.addCleanup(conn.close)
        conn.request('POST', '/api/v2/' + path + '/download', b'{}',
                     {'Authorization': 'Bearer demo-manager', 'Content-Type': 'application/json'})
        with conn.getresponse() as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers.get_content_type(), 'text/csv')
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertEqual(response.headers['Content-Disposition'], f'attachment; filename="ipatlas-{job_id}.csv"')
            raw = response.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), result['sha256'])
        rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))))
        self.assertEqual(len(rows), result['row_count'])
        expected = self.call('addresses', dict(CORE, activity='QUIET'))['items']
        self.assertEqual([r['ip'] for r in expected], [r['ip'] for r in rows])
        events = self.call('export-audit', {'vrf': 'core'}, role='auditor')['items']
        self.assertEqual(['DOWNLOADED', 'READY', 'REQUESTED'], [e['action'] for e in events if e['job_id'] == job_id])

    def test_startup_resumes_persisted_jobs_only_in_write_mode(self):
        import psycopg
        from api import exports
        from auth.policy import resolve
        from ops.http_test import serve

        with psycopg.connect() as worker:
            worker.execute('SELECT revision FROM ipam.access_state FOR SHARE')
            with psycopg.connect() as db:
                job = exports.submit(db, resolve(db, 'manager'), dict(CORE, reason='재기동 시험'),
                                     str(uuid4()), str(uuid4()))
            # This worker transaction predates a job committed by another session.
            self.assertTrue(exports.run_one(worker))
            with self.subTest('capture after claim'):
                self.assertEqual((True,), worker.execute('''SELECT generated_at>=requested_at FROM ipam.export_job
                    WHERE job_id=%s AND status='READY' ''', (job['job_id'],)).fetchone())
            worker.rollback()  # Simulate a crash before committing the artifact.
        path = 'exports/' + job['job_id']
        with serve(writes=False) as self.url:
            self.assertEqual('QUEUED', self.call(path, route='exports/{id}')['status'])
        with serve(writes=True) as self.url:
            self.assertEqual(256, self.ready(path)['row_count'])
        with serve(writes=True) as self.url:
            self.assertEqual('READY', self.call(path, route='exports/{id}')['status'])
            events = self.call('export-audit', {'vrf': 'core'}, role='auditor')['items']
            self.assertEqual(['READY', 'REQUESTED'], [r['action'] for r in events if r['job_id'] == job['job_id']])
