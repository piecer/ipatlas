"""Exercise the operator scheduler as a separate process against private PostgreSQL."""
import json
import select
import signal
import subprocess
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta
from secrets import token_urlsafe
from time import monotonic, sleep

from tests.test_accounts import DOCKER, private_db
from tests.test_observation_ops import invoke, operator_env

SCHEDULE = ('schedule', '--ticket', 'NOC-AUTO', '--interval-seconds')


@contextmanager
def scheduler(seconds=1, *, bulk=False, exit_code=0, stop=signal.SIGTERM):
    command = [sys.executable, '-B', '-m', 'ops.observations', *SCHEDULE, str(seconds)]
    if bulk:
        command.append('--bulk')
    with subprocess.Popen(command, env=operator_env(), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, bufsize=0) as worker:
        try:
            yield worker
        finally:
            if worker.poll() is None:
                worker.send_signal(stop)
            try:
                out, err = worker.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.communicate(timeout=5)
                raise
        assert worker.returncode == exit_code and not err, (worker.returncode, err[:200])
        for line in out.splitlines():
            assert json.loads(line)['operation'] == 'publish'


def next_line(worker):
    streams, _, _ = select.select([worker.stdout, worker.stderr], [], [], 12)
    assert streams, 'scheduler produced neither a receipt nor an error'
    for stream in streams:
        line = stream.readline(1024)
        if line:
            return stream, line
    raise AssertionError('scheduler exited before receipt')


def publication(worker):
    stream, line = next_line(worker)
    assert stream is worker.stdout, line[:200]
    receipt = json.loads(line)
    assert receipt['operation'] == 'publish'
    return receipt


def setup_database(test):
    import psycopg

    from ops import accounts
    test.enterContext(private_db())
    with psycopg.connect() as db:
        accounts.install(db)
        accounts.bootstrap(db, token_urlsafe(24))
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('west-hq','10.10.0.0/16')")
    return test.enterContext(psycopg.connect(autocommit=True))


def enqueue(db, count, start=1):
    db.execute('''WITH changed AS (
        INSERT INTO ipam.audit(policy_vrf,version,actor,reason,before_data,after_data)
        SELECT 'west-hq',n,'fixture','approval','{}','{}' FROM generate_series(%s::int,%s::int) n RETURNING id)
        INSERT INTO ipam.outbox(audit_id) SELECT id FROM changed''', (start, start + count - 1))


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class RollupSchedule(unittest.TestCase):
    def test_interval_and_ticket_are_required_and_bounded(self):
        db = setup_database(self)
        invoke('install')
        invalid = [(*SCHEDULE, n) for n in ('-1', '0', '0.5', '86401')]
        for args in (SCHEDULE[:-1], ('schedule', '--interval-seconds', '1'), *invalid):
            proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *args], env=operator_env(),
                                  capture_output=True, timeout=5, check=False)
            self.assertEqual((proc.returncode, proc.stdout), (2, b''))
            self.assertIn(b'schedule:', proc.stderr)
        self.assertEqual(invoke('schedule', '--ticket', 'bad label', '--interval-seconds', '1', status=1),
                         'INVALID_INPUT')
        self.assertEqual(db.execute('SELECT FROM ipam.rollup_head').fetchall(), [])

    def test_exclusive_owner_commits_every_tick_even_without_events_and_releases_on_stop(self):
        db = setup_database(self)
        self.assertEqual(invoke(*SCHEDULE, '1', status=1), 'INSTALL_REQUIRED')
        invoke('install')
        # Make the first transaction outlast a tick, recording a DB clock lower bound on commit.
        db.execute('''CREATE FUNCTION ipam.slow_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_sleep(1.1); NEW.at := clock_timestamp(); RETURN NEW; END $$''')
        db.execute('''CREATE TRIGGER slow_receipt BEFORE INSERT ON ipam.observation_audit
            FOR EACH ROW WHEN (NEW.generation=1) EXECUTE FUNCTION ipam.slow_receipt()''')
        with scheduler(bulk=True) as worker:
            first = publication(worker)
            self.assertEqual(first['generation'], 1)
            (written,), = db.execute('SELECT at FROM ipam.observation_audit WHERE id=%s', (first['audit_id'],)).fetchall()
            self.assertGreater(written - datetime.fromisoformat(first['as_of']), timedelta(seconds=1))
            second = publication(worker)
            self.assertEqual(second['generation'], 2)
            self.assertGreaterEqual(datetime.fromisoformat(second['as_of']) - written, timedelta(seconds=1))
            for row in (first, second):
                self.assertEqual(db.execute('''SELECT actor=session_user,ticket,operation,generation,as_of
                    FROM ipam.observation_audit WHERE id=%s''', (row['audit_id'],)).fetchone(),
                                 (True, 'NOC-AUTO', 'publish', row['generation'], datetime.fromisoformat(row['as_of'])))
        previous = invoke('status')
        self.assertFalse(previous['scheduler_locked'])
        with scheduler(86400, stop=signal.SIGINT) as worker:
            restarted = publication(worker)
            self.assertEqual(restarted['generation'], previous['generation'] + 1)
            self.assertTrue(invoke('status')['scheduler_locked'])
            self.assertEqual(invoke(*SCHEDULE, '1', status=1), 'SCHEDULER_ACTIVE')
            self.assertEqual(db.execute('''SELECT state, xact_start FROM pg_stat_activity
                WHERE application_name='ipatlas-rollup-scheduler' ''').fetchall(), [('idle', None)])
        latest = invoke('status')
        self.assertFalse(latest['scheduler_locked'])
        self.assertEqual(latest['generation'], restarted['generation'])

    def test_busy_publisher_preserves_previous_head_and_retries_at_next_tick(self):
        db = setup_database(self)
        invoke('install')
        first = invoke('publish', '--ticket', 'NOC-38')
        enqueue(db, 1)
        with db.transaction():
            db.execute('LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE')
            worker = self.enterContext(scheduler())
            self.assertEqual(next_line(worker), (worker.stderr, b'PUBLISH_BUSY\n'))
            self.assertEqual(db.execute('SELECT generation FROM ipam.rollup_head').fetchall(), [(first['generation'],)])
            self.assertEqual(db.execute('SELECT published_at FROM ipam.outbox').fetchall(), [(None,)])
            self.assertEqual(db.execute('SELECT id FROM ipam.observation_audit').fetchall(), [(first['audit_id'],)])
        retry = publication(worker)
        self.assertEqual(retry['generation'], first['generation'] + 1)
        self.assertEqual(db.execute('SELECT published_at IS NOT NULL FROM ipam.outbox').fetchall(), [(True,)])

    def test_persistent_contention_exits_without_false_publication(self):
        db = setup_database(self)
        invoke('install')
        with db.transaction():
            db.execute('LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE')
            worker = self.enterContext(scheduler(exit_code=1))
            for code in (b'PUBLISH_BUSY\n', b'PUBLISH_BUSY\n', b'PUBLISH_BUSY_LIMIT\n'):
                self.assertEqual(next_line(worker), (worker.stderr, code))
            self.assertEqual(worker.wait(timeout=5), 1)
        self.assertFalse(invoke('status')['scheduler_locked'])
        self.assertEqual(db.execute('SELECT FROM ipam.rollup_head').fetchall(), [])

    def test_peer_cannot_advance_the_head_after_the_publisher_samples_time(self):
        from unittest.mock import patch

        import psycopg

        from ops import observations
        db = setup_database(self)
        invoke('install')
        original = observations.refresh
        blocked = []

        def compete(connection, at, *, bulk):
            with psycopg.connect() as peer:
                (now,), = peer.execute('SELECT statement_timestamp()').fetchall()
                self.assertGreater(now, at)
                try:
                    original(peer, now)
                except psycopg.errors.LockNotAvailable:
                    blocked.append(True)
            return original(connection, at, bulk=bulk)

        with db.transaction(), patch.object(observations, 'refresh', compete):
            result = observations._publish(db, bulk=True)
        self.assertEqual(blocked, [True])
        self.assertEqual(result['generation'], 1)

    def test_commit_failure_cannot_emit_a_receipt_or_acknowledge_pending_work(self):
        db = setup_database(self)
        invoke('install')
        first = invoke('publish', '--ticket', 'NOC-38')
        enqueue(db, 1)
        # RETURNING succeeds; only COMMIT discovers the fault.
        db.execute('''CREATE FUNCTION ipam.reject_commit() RETURNS trigger LANGUAGE plpgsql
            AS $$ BEGIN RAISE EXCEPTION 'private diagnostic'; END $$''')
        db.execute('''CREATE CONSTRAINT TRIGGER reject_receipt AFTER INSERT ON ipam.observation_audit
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ipam.reject_commit()''')
        self.assertEqual(invoke(*SCHEDULE, '1', status=1), 'OPERATION_FAILED')
        status = invoke('status')
        self.assertEqual((status['generation'], status['pending'], status['scheduler_locked']),
                         (first['generation'], 1, False))
        self.assertEqual(db.execute('SELECT id FROM ipam.observation_audit').fetchall(), [(first['audit_id'],)])
        db.execute('DROP TRIGGER reject_receipt ON ipam.observation_audit')
        with scheduler() as worker:
            self.assertEqual(publication(worker)['generation'], first['generation'] + 1)
        self.assertEqual(invoke('status')['pending'], 0)

    def test_profile_loss_stops_publication_and_denies_status(self):
        db = setup_database(self)
        invoke('install')
        with scheduler(exit_code=1) as worker:
            publication(worker)
            db.execute('UPDATE ipam.login_profile SET local_only=true')
            self.assertEqual(next_line(worker), (worker.stderr, b'PROFILE_REQUIRED\n'))
            self.assertEqual(worker.wait(timeout=5), 1)
        self.assertEqual(invoke('status', status=1), 'PROFILE_REQUIRED')
        self.assertEqual(invoke(*SCHEDULE, '1', status=1), 'PROFILE_REQUIRED')
        self.assertEqual(db.execute('SELECT generation FROM ipam.observation_audit').fetchall(), [(1,)])

    def test_profile_lock_only_needs_the_fixed_version_column_and_status_stays_read_only(self):
        import psycopg

        from ops import observations
        db = setup_database(self)
        invoke('install')
        db.execute('CREATE ROLE reporter')
        db.execute('GRANT USAGE ON SCHEMA ipam TO reporter')
        db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO reporter')
        db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO reporter')
        db.execute('GRANT SELECT ON ipam.outbox,ipam.rollup_head TO reporter')
        with db.transaction():
            db.execute('SET LOCAL ROLE reporter')
            observations._begin(db, 'status')
            self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
            self.assertIsNone(observations._status(db)['generation'])
        with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute('SET LOCAL ROLE reporter')
            observations._begin(db, 'publish')
        db.execute('GRANT UPDATE(version) ON ipam.login_profile TO reporter')
        with db.transaction():
            db.execute('SET LOCAL ROLE reporter')
            observations._begin(db, 'publish')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction(force_rollback=True):
                db.execute('UPDATE ipam.login_profile SET local_only=true')

    def test_status_cannot_mix_old_profile_with_new_head_or_backlog(self):
        from concurrent.futures import ThreadPoolExecutor

        db = setup_database(self)
        invoke('install')
        before = invoke('status')
        with ThreadPoolExecutor(max_workers=1) as pool:
            with db.transaction():
                db.execute('LOCK TABLE ipam.login_user IN ACCESS EXCLUSIVE MODE')
                db.execute('UPDATE ipam.login_profile SET local_only=true')
                db.execute('INSERT INTO ipam.rollup_head(generation,as_of) VALUES (1,clock_timestamp())')
                enqueue(db, 1)
                reading = pool.submit(invoke, 'status')
                deadline = monotonic() + 4
                while not db.execute('''SELECT 1 FROM pg_locks WHERE relation='ipam.login_user'::regclass
                        AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                    self.assertLess(monotonic(), deadline, 'status did not reach the bootstrap check')
                    sleep(0.01)
            self.assertEqual(reading.result(timeout=5), before)
        self.assertEqual(invoke('status', status=1), 'PROFILE_REQUIRED')

    def test_profile_switch_during_bootstrap_check_prevents_publication(self):
        db = setup_database(self)
        invoke('install')
        with scheduler(exit_code=1) as worker:
            first = publication(worker)
            enqueue(db, 1)
            # The old marker is still visible, but the bootstrap check must wait for this commit.
            with db.transaction():
                db.execute('LOCK TABLE ipam.login_user IN ACCESS EXCLUSIVE MODE')
                db.execute('UPDATE ipam.login_profile SET local_only=true')
                deadline = monotonic() + 4
                while not db.execute('''SELECT 1 FROM pg_locks WHERE NOT granted
                        AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                    self.assertLess(monotonic(), deadline, 'next pass did not wait for profile switch')
                    sleep(0.01)
            self.assertEqual(next_line(worker), (worker.stderr, b'PROFILE_REQUIRED\n'))
            self.assertEqual(worker.wait(timeout=5), 1)
        self.assertEqual(db.execute('SELECT id FROM ipam.observation_audit').fetchall(), [(first['audit_id'],)])
        self.assertEqual(db.execute('SELECT generation FROM ipam.rollup_head').fetchall(), [(first['generation'],)])
        self.assertEqual(db.execute('SELECT published_at FROM ipam.outbox').fetchall(), [(None,)])

    def test_stop_during_audit_finishes_only_the_transaction_in_flight(self):
        import psycopg

        db = setup_database(self)
        invoke('install')
        enqueue(db, 1)
        with db.transaction():
            db.execute('LOCK TABLE ipam.observation_audit IN SHARE MODE')
            worker = self.enterContext(scheduler())
            deadline = monotonic() + 4
            while not db.execute('''SELECT 1 FROM pg_locks WHERE relation='ipam.observation_audit'::regclass
                    AND mode='RowExclusiveLock' AND NOT granted
                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone():
                self.assertLess(monotonic(), deadline, 'publisher never reached audit insertion')
                sleep(0.01)
            with self.assertRaises(psycopg.errors.LockNotAvailable), db.transaction(force_rollback=True):
                db.execute('SELECT version FROM ipam.login_profile FOR UPDATE NOWAIT')
            worker.terminate()
            self.assertEqual(db.execute('SELECT FROM ipam.rollup_head').fetchall(), [])
            self.assertEqual(db.execute('SELECT published_at FROM ipam.outbox').fetchall(), [(None,)])
        receipt = publication(worker)
        self.assertEqual(worker.wait(timeout=5), 0)
        self.assertEqual(db.execute('SELECT id,generation FROM ipam.observation_audit').fetchall(),
                         [(receipt['audit_id'], 1)])
        status = invoke('status')
        self.assertEqual((status['generation'], status['pending'], status['scheduler_locked']), (1, 0, False))

    def test_coverage_expires_without_fresh_inputs_or_an_outbox_event(self):
        db = setup_database(self)
        invoke('install')
        db.execute('''INSERT INTO ipam.policy_history(vrf,version,valid_from)
            VALUES ('west-hq',1,now() - interval '40 days')''')
        db.execute('''WITH added AS (INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.8') RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now() - interval '40 days' FROM added''')
        db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
            VALUES ('test','fixture','west-hq','10.10.32.0/24',4)''')
        with scheduler(bulk=True) as worker:
            publication(worker)
            self.assertEqual(db.execute('SELECT activity FROM ipam.rollup').fetchall(), [('UNKNOWN',)])
            # Start the freshness window only after Docker preflight and the worker's first commit.
            (expires,), = db.execute('''INSERT INTO ipam.coverage_interval
                (scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES ('test',now() - interval '31 days',now(),now(),'COMPLETE','OK')
                RETURNING end_at + interval '4 seconds' ''').fetchall()
            self.assertLessEqual(datetime.fromisoformat(publication(worker)['as_of']), expires)
            self.assertEqual(db.execute('SELECT activity FROM ipam.rollup').fetchall(), [('QUIET',)])
            for _ in range(6):
                if datetime.fromisoformat(publication(worker)['as_of']) > expires:
                    break
            else:
                self.fail('no scheduled pass after expiry')
            self.assertEqual(db.execute('SELECT activity FROM ipam.rollup').fetchall(), [('UNKNOWN',)])
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.coverage_interval').fetchone(), (1,))
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.outbox').fetchone(), (0,))

    def test_status_reports_missing_head_and_bounded_pending_without_writes(self):
        db = setup_database(self)
        self.assertEqual(invoke('status', status=1), 'INSTALL_REQUIRED')
        invoke('install')
        empty = {'generation': None, 'as_of': None, 'lag_seconds': None, 'scheduler_locked': False,
                 'pending': 0, 'pending_more': False}
        self.assertEqual(invoke('status'), empty)
        enqueue(db, 1024)
        self.assertEqual(invoke('status'), {**empty, 'pending': 1024})
        enqueue(db, 1, start=1025)
        self.assertEqual(invoke('status'), {**empty, 'pending': 1024, 'pending_more': True})
        published = invoke('publish', '--ticket', 'NOC-38')
        status = invoke('status')
        lag = status['lag_seconds']
        self.assertIs(type(lag), int)
        self.assertGreaterEqual(lag, 0)
        self.assertEqual(status, {**empty, 'generation': published['generation'], 'as_of': published['as_of'],
                                  'lag_seconds': lag, 'pending': 1})
        self.assertEqual(db.execute('SELECT id FROM ipam.observation_audit').fetchall(), [(published['audit_id'],)])
