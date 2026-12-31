"""Transactional export checks on the disposable, synthetic inventory only."""
import csv
import hashlib
import io
import os
import unittest
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from tests.test_live_read import CORE, LIVE


def uid():
    return str(uuid4())


def queue_exports(count):
    """Create a dedicated account fixture with real submissions, not a demo profile."""
    import psycopg

    from api import exports
    from auth.policy import resolve

    with psycopg.connect() as db:
        db.execute("INSERT INTO ipam.access_group(id,name) VALUES ('team','export')")
        db.execute("INSERT INTO ipam.access_user VALUES ('requester','one',true)")
        db.execute("INSERT INTO ipam.access_member VALUES ('requester','team')")
        db.execute('''INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
            VALUES ('team','west-hq','10.10.32.0/24',ARRAY['read','export'])''')
        actor = resolve(db, 'requester')
        payload = {'vrf': 'west-hq', 'cidr': '10.10.32.0/24', 'reason': 'private reason'}
        return [exports.submit(db, actor, payload, uid(), uid())['job_id'] for _ in range(count)]


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class ExportDiagnostics(unittest.TestCase):
    def test_clock_skew_and_commits_between_status_queries(self):
        from unittest.mock import patch

        import psycopg

        from api import exports
        from ops import observations
        from tests.test_observation_ops import invoke
        from tests.test_rollup_schedule import DIAGNOSE, setup_database

        db = setup_database(self)
        invoke('install')
        queue_exports(1)
        db.execute("UPDATE ipam.export_job SET requested_at=now()+interval '5 minutes', expires_at=now()+interval '10 minutes'")
        future = invoke(*DIAGNOSE, '--exports')['exports']
        self.assertEqual((future['queued'], future['clock_skew'], future['oldest_wait_seconds']), (1, True, None))
        db.execute('UPDATE ipam.export_job SET requested_at=now()')
        read_exports = observations._export_status

        def concurrent(reader, checked):
            self.assertEqual(reader.execute('SHOW transaction_read_only').fetchone(), ('on',))
            self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
            with psycopg.connect() as other:
                self.assertTrue(exports.run_one(other))
            return read_exports(reader, checked)

        with db.transaction(), patch.object(observations, '_export_status', concurrent):
            observations._begin(db, 'status')
            before = observations._status(db, diagnose=True, exports=True)['exports']
            self.assertEqual((before['queued'], before['last_ready_at']), (1, None))
        after = invoke(*DIAGNOSE, '--exports')['exports']
        self.assertEqual((after['queued'], after['clock_skew']), (0, False))
        self.assertIsNotNone(after['last_ready_at'])

    def test_aggregate_only_queue_and_outcomes_with_column_grants(self):
        import psycopg

        from api import exports
        from tests.test_observation_ops import invoke
        from tests.test_rollup_schedule import (
            DIAGNOSE,
            RECHECK,
            reporter,
            setup_database,
        )

        db = setup_database(self)
        invoke('install')
        report = reporter(db)
        db.execute("ALTER ROLE reporter SET timezone TO 'America/New_York'")
        self.assertEqual(invoke('status', '--exports', status=1), 'INVALID_INPUT')
        self.assertNotIn('exports', report())
        report('--exports', status=1)
        db.execute('GRANT SELECT(status,requested_at,expires_at) ON ipam.export_job TO reporter')
        report('--exports', status=1)
        db.execute('GRANT SELECT(action,at) ON ipam.export_audit TO reporter')
        empty = {'queued': 0, 'oldest_wait_seconds': None, 'expired_queued': 0,
                 'last_ready_at': None, 'last_failed_at': None, 'clock_skew': False}
        self.assertEqual(report('--exports')['exports'], empty)
        first, second, third = queue_exports(3)
        oldest, = db.execute('''UPDATE ipam.export_job SET requested_at=now()-interval '16 minutes',
            expires_at=now()-interval '1 minute' WHERE job_id=%s RETURNING requested_at''', (first,)).fetchone()
        queued = report('--exports')
        wait = (datetime.fromisoformat(queued['checked_at']) - oldest) // timedelta(seconds=1)
        self.assertEqual(queued['exports'], {**empty, 'queued': 3, 'expired_queued': 1, 'oldest_wait_seconds': wait})
        self.assertEqual(queued['next_command'], [*RECHECK, '--exports'])
        with psycopg.connect() as worker:
            self.assertTrue(exports.run_one(worker))  # Expire, not FAILED.
            self.assertTrue(exports.run_one(worker))
            self.assertEqual(report('--exports')['exports']['queued'], 3)  # Still uncommitted.
        self.assertEqual(db.execute('SELECT status FROM ipam.export_job WHERE job_id=%s', (second,)).fetchone(), ('READY',))
        db.execute("UPDATE ipam.access_user SET enabled=false WHERE subject='requester'")
        with psycopg.connect() as worker:
            self.assertTrue(exports.run_one(worker))
        self.assertEqual(db.execute('SELECT status FROM ipam.export_job WHERE job_id=%s', (third,)).fetchone(), ('FAILED',))
        stamps = dict(db.execute("SELECT action,at FROM ipam.export_audit WHERE action IN ('READY','FAILED')"))
        db.execute("UPDATE ipam.export_job SET expires_at=now() WHERE job_id=%s", (second,))
        with psycopg.connect() as worker:
            self.assertTrue(exports.run_one(worker))  # Retire the CSV without losing its success time.
        invoke('publish', '--ticket', 'NOC-38')
        final = report('--exports')
        self.assertEqual(final['exports'], {**empty, 'last_ready_at': stamps['READY'].astimezone(UTC).isoformat(),
                                            'last_failed_at': stamps['FAILED'].astimezone(UTC).isoformat()})
        self.assertEqual(final['next_command'], [*RECHECK, '--after-generation', '1', '--exports'])
        self.assertEqual(set(final), set(invoke(*DIAGNOSE)) | {'exports'})
        for table in ('ipam.export_job', 'ipam.export_audit'):
            with self.subTest(table=table):
                db.execute('ALTER TABLE ' + table + ' ENABLE ROW LEVEL SECURITY')
                report('--exports', status=1)
                db.execute('ALTER TABLE ' + table + ' DISABLE ROW LEVEL SECURITY')


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class ExportUpgrade(unittest.TestCase):
    def test_owner_index_preserves_jobs_and_audit(self):
        import psycopg

        from api import exports
        from auth.policy import resolve
        from ops import local, recovery
        from ops.seed import seed

        end = local.MIGRATIONS.index('db/023_change_inbox.sql') + 1
        self.assertEqual(('db/024_export_jobs.sql',), local.MIGRATIONS[end:end + 1])
        with local.private_engine(), local.private_postgres() as config:
            recovery._private_container(config)
            local.install(config, local.MIGRATIONS[:end])
            os.environ.update(config)
            with psycopg.connect() as db:
                seed(db, legacy_schema=True)
                actor = resolve(db, 'manager')
                data = {**CORE, 'reason': '갱신 전 신청'}
                key = uid()
                first = exports.submit(db, actor, data, key, uid())['job_id']
                self.assertTrue(exports.run_one(db))
                exports.submit(db, actor, data, uid(), uid())
                jobs = db.execute('SELECT * FROM ipam.export_job ORDER BY job_id').fetchall()
                audit = db.execute('SELECT * FROM ipam.export_audit ORDER BY id').fetchall()
            local.install(config, local.MIGRATIONS[end:end + 1])
            with psycopg.connect() as db:
                self.assertEqual((True,), db.execute("SELECT to_regclass('ipam.export_jobs_by_owner') IS NOT NULL").fetchone())
                actor = resolve(db, 'manager')
                self.assertEqual(first, exports.submit(db, actor, data, key, uid())['job_id'])
                self.assertEqual(jobs, db.execute('SELECT * FROM ipam.export_job ORDER BY job_id').fetchall())
                self.assertEqual(audit, db.execute('SELECT * FROM ipam.export_audit ORDER BY id').fetchall())
                from api.inputs import Problem
                with self.assertRaisesRegex(Problem, 'EXPORT_UPGRADE_REQUIRED'):
                    exports.submit(db, actor, dict(data, cidr='10.10.0.0/16'), uid(), uid())
                self.assertEqual(jobs, db.execute('SELECT * FROM ipam.export_job ORDER BY job_id').fetchall())
                before = db.execute('SELECT * FROM ipam.access_grant ORDER BY id').fetchall()
                db.execute("""INSERT INTO ipam.access_audit(revision,request_id,actor,op,target,reason,after_data)
                              VALUES (1,gen_random_uuid(),'access','create_vrf','lab','기존 등록',
                                      '{"vrf":"lab","policy_version":1}')""")
            local.install(config, ('db/026_vrf_networks.sql',))
            with psycopg.connect() as db:
                from api.access import history
                self.assertEqual(resolve(db, 'manager').vrf_scopes, (('core', '10.10.0.0/16'), ('lab', '10.10.0.0/16')))
                self.assertEqual(before, db.execute('SELECT * FROM ipam.access_grant ORDER BY id').fetchall())
                self.assertEqual(jobs, db.execute('SELECT * FROM ipam.export_job ORDER BY job_id').fetchall())
                self.assertEqual(audit, db.execute('SELECT * FROM ipam.export_audit ORDER BY id').fetchall())
                item, = history(db, resolve(db, 'access'), {})['items']
                self.assertEqual(item['after'], {'vrf': 'lab', 'policy_version': 1})
                with self.assertRaises(psycopg.errors.NotNullViolation), db.transaction():
                    db.execute("INSERT INTO ipam.vrf(vrf) VALUES ('missing')")
                with self.assertRaises(psycopg.errors.CheckViolation), db.transaction():
                    db.execute("UPDATE ipam.vrf SET management_cidr='172.20.0.0/16' WHERE vrf='lab'")
                for invalid in ('172.20.0.0/17', '::/16'):
                    with self.assertRaises(psycopg.errors.CheckViolation), db.transaction():
                        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('outside',%s)", (invalid,))


@unittest.skipUnless(LIVE, 'requires isolated seeded PostgreSQL')
class Exports(unittest.TestCase):
    def setUp(self):
        import psycopg
        from auth.policy import resolve

        db = self.db = psycopg.connect()
        self.addCleanup(db.close)
        self.addCleanup(db.rollback)
        self.assertEqual((True,), db.execute('SELECT synthetic FROM ipam_demo.v2_marker').fetchone())
        db.execute("INSERT INTO ipam.access_group(id,name) VALUES ('ex-scope','export'), ('ex-read','read')")
        db.execute("""INSERT INTO ipam.access_user VALUES ('ex-one','one',true), ('ex-two','two',true),
                       ('ex-reader','reader',true)""")
        db.execute("""INSERT INTO ipam.access_member VALUES ('ex-one','ex-scope'), ('ex-one','ex-read'),
                       ('ex-two','ex-scope'), ('ex-reader','ex-read')""")
        actions = ['read', 'export']
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions) VALUES
                       ('ex-read','core','10.10.0.0/16',NULL,ARRAY['read']),
                       ('ex-read','lab','10.10.0.0/16',NULL,ARRAY['read']),
                       ('ex-scope','core','10.10.10.0/25','SEC',%s)""", (actions,))
        self.actor = resolve(db, 'ex-one')
        self.payload = dict(CORE, reason='합성망 검토')
        from api import exports
        self.api = exports

    def submit(self, **overrides):
        return self.api.submit(self.db, self.actor, dict(self.payload, **overrides), uid(), uid())['job_id']

    def denied(self, code, fn, *args):
        from api.inputs import Problem
        with self.assertRaises(Problem) as raised:
            fn(self.db, *args)
        self.assertEqual(code, raised.exception.code)

    def events(self, job):
        return [r[0] for r in self.db.execute('SELECT action FROM ipam.export_audit WHERE job_id=%s ORDER BY id',
                                              (job,))]

    def test_custom_network_history_and_csv_keep_host_and_department_together(self):
        from api import inventory
        from api.inputs import Cursors
        from auth.policy import resolve

        db = self.db
        db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES
                      ('east','172.16.0.0/12'),('twin','172.16.0.0/12')""")
        db.execute("""INSERT INTO ipam.policy_history(vrf,version,valid_from)
                      VALUES ('east',1,'2024-01-01Z'), ('twin',1,'2024-01-01Z')""")
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) VALUES
                      ('east','172.20.8.0/24','SEC','2024-01-01Z'),
                      ('east','172.20.8.2/32','DEV','2024-01-01Z'),
                      ('twin','172.20.8.0/24','DEV','2024-01-01Z')""")
        db.execute("""WITH added AS (INSERT INTO ipam.address(vrf,ip) VALUES
                      ('east','172.20.8.1'),('east','172.20.8.2'),('east','172.20.8.3'),
                      ('twin','172.20.8.1') RETURNING id)
                      INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2024-01-01Z' FROM added""")
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions) VALUES
                      ('ex-scope','east','172.20.8.1/32','SEC','{read,history,export}'),
                      ('ex-scope','east','172.20.8.2/32','SEC','{read,history,export}'),
                      ('ex-scope','east','172.20.8.3/32','DEV','{read,history,export}'),
                      ('ex-read','twin','172.20.8.1/32','DEV','{read}')""")
        actor = self.actor = resolve(db, 'ex-one')
        self.assertEqual(str(actor.management_scope('east')), '172.16.0.0/12')
        self.assertEqual(str(actor.management_scope('core')), '10.10.0.0/16')
        target = {'vrf': 'east', 'cidr': '172.20.8.0/24'}
        visible, = inventory.addresses(db, actor, target, Cursors())['items']
        self.assertEqual((visible['ip'], visible['department_code']), ('172.20.8.1', 'SEC'))
        other, = inventory.addresses(db, actor, dict(target, vrf='twin'), Cursors())['items']
        self.assertEqual((other['ip'], other['department_code']), ('172.20.8.1', 'DEV'))
        params = {'vrf': 'east', 'ip': visible['ip'], 'from': '2024-04-01T00:00:00Z', 'to': '2024-04-02T00:00:00Z'}
        item, = inventory.history(db, actor, params)['items']
        self.assertEqual(item['item']['department_code'], 'SEC')
        for denied in [dict(params, vrf='twin'), dict(params, ip='172.20.8.2'), dict(params, ip='172.20.8.3')]:
            self.denied('NOT_FOUND', inventory.history, actor, denied)
        for forbidden in [dict(target, vrf='twin'), dict(target, cidr=CORE['cidr'])]:
            self.denied('NOT_FOUND', self.api.submit, actor, dict(forbidden, reason='거절'), uid(), uid())
        job = self.submit(**target)
        self.assertTrue(self.api.run_one(db))
        row, = csv.DictReader(io.StringIO(self.api.download(db, actor, job, uid()).decode()))
        self.assertEqual(row, {k: visible[k] for k in ('vrf', 'ip', 'allocation', 'department_code', 'activity')})
        self.assertEqual(self.events(job), ['REQUESTED', 'READY', 'DOWNLOADED'])

    def test_my_exports_are_scoped_before_paging_and_never_replayed(self):
        from api.inputs import Cursors
        from auth.policy import resolve

        db, actor, cursors = self.db, self.actor, Cursors()
        query = {'vrf': 'core'}
        jobs = []
        for _ in range(11):
            jobs.append(self.submit(department_code='SEC', allocation='ASSIGNED', activity='SEEN'))
            self.assertTrue(self.api.run_one(db))
        db.execute("UPDATE ipam.export_job SET requested_at=now(),expires_at=now()+interval '15 minutes' WHERE owner='ex-one'")
        jobs.sort(reverse=True)
        # The newer requests are either for another owner or outside the same
        # export grant. Neither a wider read grant nor a neighboring CIDR helps.
        db.execute('''INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                      VALUES ('ex-scope','core','10.10.10.128/25','DEV',ARRAY['read','export'])''')
        actor = self.actor = resolve(db, actor.subject)
        for _ in range(11):
            self.submit(cidr='10.10.10.2/32', department_code='DEV')
            self.assertTrue(self.api.run_one(db))
        self.submit(department_code='-')
        other = resolve(db, 'ex-two')
        self.api.submit(db, other, self.payload, uid(), uid())
        newest = self.submit()
        first = self.api.page(db, actor, query, cursors)
        self.assertEqual({'vrf', 'as_of', 'items', 'next_cursor'}, first.keys())
        self.assertEqual([newest, *jobs[:9]], [row['job_id'] for row in first['items']])
        self.assertEqual('QUEUED', first['items'][0]['status'])
        row = first['items'][1]
        self.assertEqual({'job_id', 'requested_at', 'expires_at', 'status', 'cidr', 'department_code',
                          'allocation', 'activity'}, row.keys())
        self.assertEqual(('READY', CORE['cidr'], 'SEC', 'ASSIGNED', 'SEEN'),
                         tuple(row[k] for k in ('status', 'cidr', 'department_code', 'allocation', 'activity')))
        token = first['next_cursor']
        self.assertRegex(token, r'^[A-Za-z0-9_-]{43}$')
        more = {**query, 'cursor': token}
        self.submit()
        db.execute('UPDATE ipam.export_job SET expires_at=clock_timestamp() WHERE job_id=%s', (jobs[-1],))
        last = self.api.page(db, actor, more, cursors)
        self.assertIsNone(last['next_cursor'])
        self.assertEqual([(jobs[-2], 'READY'), (jobs[-1], 'EXPIRED')],
                         [(r['job_id'], r['status']) for r in last['items']])
        self.assertEqual(['REQUESTED', 'READY'], self.events(jobs[-1]))
        self.assertEqual(['REQUESTED'], self.events(newest))
        self.denied('CURSOR_STALE', self.api.page, other, more, cursors)
        self.denied('CURSOR_STALE', self.api.page, actor, {**more, 'vrf': 'lab'}, cursors)
        self.denied('NOT_FOUND', self.api.page, actor, {'vrf': 'lab'}, cursors)
        self.denied('FORBIDDEN', self.api.page, resolve(db, 'ex-reader'), query, cursors)
        db.execute('UPDATE ipam.access_state SET revision=revision+1')
        current = resolve(db, actor.subject)
        self.denied('CURSOR_STALE', self.api.page, current, more, cursors)
        self.assertEqual([], self.api.page(db, current, query, cursors)['items'])

    def test_export_page_unrestricted_department_and_invalid_stored_filter(self):
        from api.inputs import Cursors
        from auth.policy import resolve

        db, cursors = self.db, Cursors()
        db.execute("UPDATE ipam.access_grant SET department_code=NULL WHERE group_id='ex-scope'")
        self.actor = resolve(db, 'ex-one')
        job = self.submit(cidr='10.10.10.2/32', department_code='-')
        query = {'vrf': 'core'}
        db.execute("UPDATE ipam.export_job SET status='FAILED' WHERE job_id=%s", (job,))
        page = self.api.page(db, self.actor, query, cursors)
        self.assertIsNone(page['next_cursor'])
        row, = page['items']
        self.assertEqual((job, '-', 'FAILED'), (row['job_id'], row['department_code'], row['status']))
        # The SQL length constraint alone is weaker than the public grammar.
        db.execute('UPDATE ipam.export_job SET department_code=%s WHERE job_id=%s', ('SEC\n', job))
        self.denied('UNAVAILABLE', self.api.page, self.actor, query, cursors)

    def test_wide_export_keeps_network_and_department_together(self):
        from api.inputs import Cursors
        from auth.policy import resolve

        db = self.db
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                      VALUES ('ex-scope','core','10.10.11.0/24','DEV','{read,export}')""")
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) VALUES
                      ('core','10.10.11.0/24','DEV','2024-01-01Z'),
                      ('core','10.10.11.1/32','SEC','2024-01-01Z')""")
        db.execute("""WITH added AS (INSERT INTO ipam.address(vrf,ip) VALUES
                      ('core','10.10.11.1'),('core','10.10.11.2') RETURNING id)
                      INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2024-01-01Z' FROM added""")
        self.actor = resolve(db, 'ex-one')
        for cidr, filters, expected in [
            ('10.10.10.0/23', {}, ['10.10.10.2', '10.10.11.2']),
            ('10.10.0.0/16', {'department_code': 'DEV', 'allocation': 'FREE'}, ['10.10.11.2']),
            ('10.10.0.0/16', {'department_code': 'SEC'}, ['10.10.10.2']),
        ]:
            with self.subTest(cidr=cidr, filters=filters):
                job = self.submit(cidr=cidr, **filters)
                self.assertTrue(self.api.run_one(db))
                listing = self.api.page(db, self.actor, {'vrf': 'core'}, Cursors())
                self.assertEqual((job, cidr), (listing['items'][0]['job_id'], listing['items'][0]['cidr']))
                raw = self.api.download(db, self.actor, job, uid())
                self.assertEqual(expected, [row['ip'] for row in csv.DictReader(io.StringIO(raw.decode()))])
                self.assertEqual(self.events(job), ['REQUESTED', 'READY', 'DOWNLOADED'])

    def test_canceled_capture_does_not_block_later_jobs(self):
        from unittest.mock import patch

        def slow(db, query, parts):
            db.execute('SET LOCAL statement_timeout=20')
            db.execute('SELECT pg_sleep(1)')

        first = self.submit(cidr='10.10.0.0/16')
        second = self.submit()
        with patch.object(self.api, '_capture', slow):
            self.assertTrue(self.api.run_one(self.db))
        self.assertEqual(self.events(first), ['REQUESTED', 'FAILED'])
        self.assertTrue(self.api.run_one(self.db))
        self.assertEqual(self.events(second), ['REQUESTED', 'READY'])

    def test_full_16_is_not_truncated_at_256_or_64_kib(self):
        from auth.policy import resolve

        db = self.db
        db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('full','172.17.0.0/16')""")
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('full',1,'2024-01-01Z')")
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                      VALUES ('ex-scope','full','172.17.0.0/16','{read,export}')""")
        db.execute("""WITH added AS (INSERT INTO ipam.address(vrf,ip)
                      SELECT 'full','172.17.0.0'::inet+i FROM generate_series(0,65535) i RETURNING id)
                      INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2024-01-01Z' FROM added""")
        self.actor = resolve(db, 'ex-one')
        job = self.submit(vrf='full', cidr='172.17.0.0/16')
        self.assertTrue(self.api.run_one(db))
        self.assertEqual(self.api.status(db, self.actor, job)['row_count'], 65_536)
        raw = self.api.download(db, self.actor, job, uid())
        self.assertGreater(len(raw), 65_536)
        self.assertLessEqual(len(raw), 16 * 1024 * 1024)
        rows = csv.DictReader(io.StringIO(raw.decode()))
        self.assertEqual([row['ip'] for row in rows], [f'172.17.{n // 256}.{n % 256}' for n in range(65_536)])
        db.execute("""UPDATE ipam.address_lifecycle SET valid_from=now()+interval '1 hour'
                      WHERE address_id=(SELECT id FROM ipam.address WHERE vrf='full' AND ip='172.17.255.255')""")
        self.denied('EXPORT_STALE', self.api.download, self.actor, job, uid())
        self.assertEqual(self.events(job), ['REQUESTED', 'READY', 'DOWNLOADED'])

    def test_closed_payload_and_identifiers(self):
        for change in ({'as_of': '2020-01-01T00:00:00Z'}, {'limit': '2'}, {'cursor': 'x'},
                       {'ip': '10.10.10.2'}, {'purpose': 'x'}, {'cidr': '10.10.0.0/15'},
                       {'cidr': '10.10.10.1/24'}, {'cidr': '::1/128'}, {'cidr': '10.10.10.2'},
                       {'reason': ''}, {'reason': ' '}, {'reason': 'x\ny'}, {'reason': 'x' * 201},
                       {'vrf': '=1+1'}, {'allocation': []}, {'activity': 'INVALID'}, {'department_code': None}):
            with self.subTest(change=change):
                self.denied('INVALID_INPUT', self.api.submit, self.actor, {**self.payload, **change}, uid(), uid())
        for body in (None, {}, [], CORE):
            self.denied('INVALID_INPUT', self.api.submit, self.actor, body, uid(), uid())
        self.denied('INVALID_INPUT', self.api.submit, self.actor, self.payload, 'bad', uid())
        self.denied('INVALID_INPUT', self.api.submit, self.actor, self.payload, uid(), 'bad')
        self.denied('INVALID_INPUT', self.api.status, self.actor, uid().replace('-', ''))
        self.assertFalse(self.api.run_one(self.db))

    def test_owner_scope_and_user_key(self):
        from auth.policy import resolve
        db, actor, api, key = self.db, self.actor, self.api, uid()
        other = resolve(db, 'ex-two')
        self.denied('FORBIDDEN', api.submit, resolve(db, 'ex-reader'), self.payload, key, uid())
        self.denied('NOT_FOUND', api.submit, actor, dict(self.payload, vrf='lab'), key, uid())
        self.denied('NOT_FOUND', api.submit, actor, dict(self.payload, cidr='10.10.10.128/25'), key, uid())
        first = api.submit(db, actor, self.payload, key, uid())
        job = first['job_id']
        self.assertEqual(first, api.submit(db, actor, self.payload, key.upper(), uid()))
        self.assertEqual(['REQUESTED'], self.events(job))
        self.denied('IDEMPOTENCY_CONFLICT', api.submit, actor, dict(self.payload, reason='changed'), key, uid())
        self.denied('NOT_FOUND', api.status, other, job)
        self.denied('EXPORT_NOT_READY', api.download, actor, job, uid())
        self.assertTrue(api.run_one(db))
        self.denied('NOT_FOUND', api.download, other, job, uid())
        self.assertEqual('READY', api.submit(db, actor, self.payload, key, uid())['status'])
        self.assertNotEqual(job, api.submit(db, other, self.payload, key, uid())['job_id'])
        self.assertEqual(['REQUESTED', 'READY'], self.events(job))

    def test_queue_admission_is_bounded_without_breaking_retries(self):
        key = uid()
        first = self.api.submit(self.db, self.actor, self.payload, key, uid())
        for _ in range(7):
            self.submit()
        self.denied('EXPORT_BUSY', self.api.submit, self.actor, self.payload, uid(), uid())
        self.assertEqual(first, self.api.submit(self.db, self.actor, self.payload, key, uid()))
        self.assertEqual(['REQUESTED'], self.events(first['job_id']))
        self.assertTrue(self.api.run_one(self.db))
        self.assertNotEqual(first['job_id'], self.submit())

    def test_ready_audit_failure_rolls_back_even_when_caller_handles_the_error(self):
        job = self.submit()
        self.db.execute('''CREATE FUNCTION pg_temp.suppress_ready() RETURNS trigger LANGUAGE plpgsql AS
                           $$ BEGIN RETURN NULL; END; $$;
                           CREATE TRIGGER suppress_ready BEFORE INSERT ON ipam.export_audit FOR EACH ROW
                           WHEN (NEW.action='READY') EXECUTE FUNCTION pg_temp.suppress_ready()''')
        self.denied('AUDIT_UNAVAILABLE', self.api.run_one)
        self.assertEqual('QUEUED', self.api.status(self.db, self.actor, job)['status'])
        self.assertEqual(['REQUESTED'], self.events(job))
        self.db.execute('DROP TRIGGER suppress_ready ON ipam.export_audit')
        self.assertTrue(self.api.run_one(self.db))
        self.assertEqual(['REQUESTED', 'READY'], self.events(job))

    def test_filters_full_range_and_csv_allowlist(self):
        from auth.policy import resolve
        db, api = self.db, self.api
        db.execute("UPDATE ipam.access_grant SET department_code=NULL,cidr='10.10.10.0/24' WHERE group_id='ex-scope'")
        db.execute("UPDATE ipam.allocation SET purpose='=1+1' WHERE department_code='SEC'")
        self.actor = resolve(db, 'ex-one')
        for filters, count in [({}, 256), ({'cidr': '10.10.10.4/32', 'activity': 'SEEN', 'allocation': 'FREE',
                                            'department_code': 'IDC'}, 1), ({'department_code': 'LAB'}, 0)]:
            job = self.submit(reason='@' * 200, **filters)
            self.assertTrue(api.run_one(db))
            data = api.download(db, self.actor, job, uid())
            self.assertEqual(count, api.status(db, self.actor, job)['row_count'])
            self.assertEqual(count, len(list(csv.DictReader(io.StringIO(data.decode())))))
            self.assertNotIn(b'=1+1', data)
            self.assertNotIn(b'@', data)
            self.assertLessEqual(len(data), 65536)
        db.execute("INSERT INTO ipam.department(code,name) VALUES ('=1+1','formula')")
        db.execute("INSERT INTO ipam.department_history(code,name,valid_from) VALUES ('=1+1','formula','2020-01-01Z')")
        db.execute("UPDATE ipam.allocation SET department_code='=1+1' WHERE department_code='SEC'")
        job = self.submit()
        self.assertTrue(api.run_one(db))
        self.assertEqual(['REQUESTED', 'FAILED'], self.events(job))

    def test_authority_rechecked_before_generation(self):
        for sql in ("UPDATE ipam.access_user SET enabled=false WHERE subject='ex-one'",
                    "DELETE FROM ipam.access_member WHERE subject='ex-one' AND group_id='ex-scope'",
                    'UPDATE ipam.access_state SET revision=revision+1'):
            with self.subTest(sql=sql), self.db.transaction(force_rollback=True):
                job = self.submit()
                self.db.execute(sql)
                self.assertTrue(self.api.run_one(self.db))
                self.assertFalse(self.api.run_one(self.db))
                self.assertEqual(['REQUESTED', 'FAILED'], self.events(job))
                self.assertEqual(('FAILED', None, None), self.db.execute('''SELECT status,content,sha256
                                    FROM ipam.export_job WHERE job_id=%s''', (job,)).fetchone())

    def test_department_transfer_and_revision_invalidate_download(self):
        from auth.policy import resolve
        job = self.submit()
        self.assertTrue(self.api.run_one(self.db))
        with self.db.transaction(force_rollback=True):
            self.db.execute("UPDATE ipam.allocation SET department_code='DEV' WHERE department_code='SEC'")
            self.denied('EXPORT_STALE', self.api.download, self.actor, job, uid())
        # A transfer effective after the start of this transaction must not
        # leave a download authorized by inventory's earlier request instant.
        with self.db.transaction(force_rollback=True):
            self.db.execute("UPDATE ipam.allocation SET valid_to=clock_timestamp() WHERE department_code='SEC'")
            self.denied('EXPORT_STALE', self.api.download, self.actor, job, uid())
        self.db.execute('UPDATE ipam.access_state SET revision=revision+1')
        current = resolve(self.db, 'ex-one')
        self.denied('POLICY_STALE', self.api.download, current, job, uid())
        self.denied('POLICY_STALE', self.api.status, current, job)
        self.assertEqual(['REQUESTED', 'READY'], self.events(job))

    def test_expiry_before_and_after_generation(self):
        for generated in (False, True):
            with self.subTest(generated=generated), self.db.transaction(force_rollback=True):
                job = self.submit()
                if generated:
                    self.assertTrue(self.api.run_one(self.db))
                self.db.execute('UPDATE ipam.export_job SET expires_at=clock_timestamp() WHERE job_id=%s', (job,))
                expired = self.api.status(self.db, self.actor, job)
                self.assertEqual(('EXPIRED', None, None), (expired['status'], expired['sha256'], expired['row_count']))
                self.denied('EXPORT_EXPIRED', self.api.download, self.actor, job, uid())
                self.api.run_one(self.db)
                self.assertFalse(self.api.run_one(self.db))
                self.assertEqual(('EXPIRED', None), self.db.execute('''SELECT status,content FROM ipam.export_job
                                      WHERE job_id=%s''', (job,)).fetchone())
                self.assertEqual(['REQUESTED', 'READY'] if generated else ['REQUESTED'], self.events(job))

    def test_skip_locked_and_no_implicit_commit(self):
        import psycopg
        # A committed synthetic queue row is needed for a different connection
        # to hold its lock. No policy changes or content are committed.
        with psycopg.connect(autocommit=True) as other:
            locked, = other.execute('''INSERT INTO ipam.export_job
                (owner,request_key,request_id,policy_revision,vrf,cidr,reason)
                VALUES ('viewer',%s,%s,1,'core','10.10.10.0/24','lock test') RETURNING job_id''',
                                    (uid(), uid())).fetchone()
            try:
                with other.transaction(), self.db.transaction(force_rollback=True):
                    other.execute('SELECT job_id FROM ipam.export_job WHERE job_id=%s FOR UPDATE', (locked,))
                    self.db.execute("SET LOCAL lock_timeout='1s'")
                    job = self.submit()
                    self.assertTrue(self.api.run_one(self.db))
                    self.assertEqual('READY', self.api.status(self.db, self.actor, job)['status'])
                    self.assertFalse(self.api.run_one(self.db))
                    self.assertIsNone(other.execute('SELECT 1 FROM ipam.export_job WHERE job_id=%s', (job,)).fetchone())
            finally:
                other.execute('DELETE FROM ipam.export_job WHERE job_id=%s', (locked,))

    def test_reject_autocommit(self):
        import psycopg
        from api.inputs import Problem
        with psycopg.connect(autocommit=True) as other:
            with self.assertRaisesRegex(Problem, 'UNSAFE_TRANSACTION'):
                self.api.run_one(other)
            with self.assertRaisesRegex(Problem, 'UNSAFE_TRANSACTION'):
                self.api.submit(other, self.actor, self.payload, uid(), uid())
            with self.assertRaisesRegex(Problem, 'UNSAFE_TRANSACTION'):
                self.api.download(other, self.actor, uid(), uid())

    def test_stale_snapshots_are_unsafe_for_queue_admission_and_revalidation(self):
        import psycopg
        from api.inputs import Problem
        from auth.policy import resolve
        with psycopg.connect() as other:
            other.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            actor = resolve(other, 'manager')
            with self.subTest('worker'), self.assertRaisesRegex(Problem, 'UNSAFE_TRANSACTION'):
                self.api.run_one(other)
            with self.subTest('submit'), self.assertRaisesRegex(Problem, 'UNSAFE_TRANSACTION'):
                self.api.submit(other, actor, self.payload, uid(), uid())
            with self.subTest('download'), self.assertRaisesRegex(Problem, 'UNSAFE_TRANSACTION'):
                self.api.download(other, actor, uid(), uid())
            other.rollback()

    def test_total_capacity_is_shared_across_owners(self):
        self.db.execute('''INSERT INTO ipam.export_job(owner,request_key,request_id,policy_revision,vrf,cidr,reason)
            SELECT 'ex-two',gen_random_uuid(),gen_random_uuid(),1,'core','10.10.10.0/25','대기'
            FROM generate_series(1,64)''')
        self.denied('EXPORT_BUSY', self.api.submit, self.actor, self.payload, uid(), uid())

    def test_rollback_and_suppressed_audit(self):
        db, api = self.db, self.api
        with db.transaction(force_rollback=True):
            job = self.submit()
            self.assertTrue(api.run_one(db))
            api.download(db, self.actor, job, uid())
        self.assertEqual([], self.events(job))
        self.denied('NOT_FOUND', api.status, self.actor, job)
        job = self.submit()
        self.assertTrue(api.run_one(db))
        db.execute('''CREATE FUNCTION pg_temp.reject_event() RETURNS trigger LANGUAGE plpgsql AS
                      $$ BEGIN RETURN NULL; END; $$''')
        db.execute('''CREATE TRIGGER reject_event BEFORE INSERT ON ipam.export_audit
                      FOR EACH ROW EXECUTE FUNCTION pg_temp.reject_event()''')
        self.denied('AUDIT_UNAVAILABLE', api.download, self.actor, job, uid())
        self.assertEqual(['REQUESTED', 'READY'], self.events(job))
        with db.transaction(force_rollback=True):
            self.denied('AUDIT_UNAVAILABLE', api.submit, self.actor, self.payload, uid(), uid())

    def test_scoped_export_receipt_and_audit(self):
        db, api, actor = self.db, self.api, self.actor
        request, download = uid(), uid()
        queued = api.submit(db, actor, self.payload, uid(), request)
        job = queued['job_id']
        self.assertEqual(str(UUID(job)), job)
        self.assertEqual({'as_of', 'job_id', 'expires_at', 'status', 'row_count', 'sha256'}, queued.keys())
        self.assertEqual(('QUEUED', None, None), (queued['status'], queued['row_count'], queued['sha256']))
        self.assertTrue(queued['as_of'].endswith('Z') and queued['expires_at'].endswith('Z'))
        self.assertEqual(timedelta(minutes=15), datetime.fromisoformat(queued['expires_at']) -
                         datetime.fromisoformat(queued['as_of']))
        self.assertTrue(api.run_one(db))
        self.assertFalse(api.run_one(db))
        ready = api.status(db, actor, job)
        data = api.download(db, actor, job, download)
        self.assertIsInstance(data, bytes)
        self.assertEqual(dict(queued, as_of=ready['as_of'], status='READY', row_count=1,
                              sha256=hashlib.sha256(data).hexdigest()), ready)
        self.assertEqual([{'vrf': 'core', 'ip': '10.10.10.2', 'allocation': 'ASSIGNED',
                           'department_code': 'SEC', 'activity': 'SEEN'}], list(csv.DictReader(io.StringIO(data.decode()))))
        self.assertEqual([('ex-one', action, rid, 'core', CORE['cidr'], self.payload['reason'], count)
                          for action, rid, count in [('REQUESTED', request, None), ('READY', request, 1),
                                                     ('DOWNLOADED', download, 1)]],
                         db.execute('''SELECT actor,action,request_id::text,vrf,cidr::text,reason,row_count
                                       FROM ipam.export_audit WHERE job_id=%s ORDER BY id''', (job,)).fetchall())
