"""Exercise the operator scheduler as a separate process against private PostgreSQL."""
import json
import select
import signal
import subprocess
import sys
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from time import monotonic, sleep

from tests.test_accounts import DOCKER, private_db
from tests.test_observation_ops import invoke, operator_env

SCHEDULE = ('schedule', '--ticket', 'NOC-AUTO', '--interval-seconds')
DIAGNOSE = ('status', '--diagnose')
RECHECK = ['python', '-m', 'ops.observations', *DIAGNOSE]


@contextmanager
def scheduler(seconds=1, *, bulk=False, exit_code=0, stop=signal.SIGTERM, diagnose=False):
    command = [sys.executable, '-B', '-m', 'ops.observations', *SCHEDULE, str(seconds)]
    if bulk:
        command.append('--bulk')
    if diagnose:
        command.append('--diagnose')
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
    assert line == (json.dumps(receipt, sort_keys=True) + '\n').encode()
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


def reporter(db):
    db.execute('CREATE ROLE reporter LOGIN')
    db.execute('GRANT USAGE ON SCHEMA ipam TO reporter')
    db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO reporter')
    db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO reporter')
    db.execute('GRANT SELECT(audit_id,published_at) ON ipam.outbox TO reporter')
    db.execute('GRANT SELECT(generation,as_of) ON ipam.rollup_head TO reporter')

    def report(*extra, status=0):
        # Validate the private cluster as its owner before selecting the restricted login.
        proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *DIAGNOSE, *extra],
                              env=dict(operator_env(), PGUSER='reporter'), capture_output=True, timeout=20, check=False)
        assert proc.returncode == status, (proc.returncode, proc.stderr[:100])
        if status:
            assert not proc.stdout and proc.stderr == b'OPERATION_FAILED\n'
        else:
            assert not proc.stderr
            return json.loads(proc.stdout)

    return report


class ScheduleBoundary(unittest.TestCase):
    def test_connection_failure_restores_both_signal_handlers(self):
        from importlib.util import find_spec
        from unittest.mock import patch

        import psycopg

        self.assertIsNotNone(find_spec('ops.rollup_schedule'))
        from ops.rollup_schedule import run

        previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        for sig, handler in previous.items():
            self.addCleanup(signal.signal, sig, handler)
        failure = psycopg.OperationalError('connection refused')

        def refuse(**kwargs):
            for sig, handler in previous.items():
                self.assertIsNot(signal.getsignal(sig), handler)
            raise failure

        with (patch.object(psycopg, 'connect', side_effect=refuse) as connect,
              self.assertRaises(psycopg.OperationalError) as caught):
            run(interval_seconds=1, acquire=self.fail, publish=self.fail)
        connect.assert_called_once_with(autocommit=True, connect_timeout=5, application_name='ipatlas-rollup-scheduler')
        self.assertIs(caught.exception, failure)
        for sig, handler in previous.items():
            self.assertIs(signal.getsignal(sig), handler)


class PublicationAge(unittest.TestCase):
    def test_threshold_precedes_integer_display_rounding(self):
        from ops.observations import _publication_state

        at = datetime.fromisoformat('2026-01-01T00:00:00Z')
        for micros, expected in ((-1, 'CLOCK_SKEW'), (0, 'CURRENT'), (300000000, 'CURRENT'), (300000001, 'DELAYED')):
            self.assertEqual(_publication_state(at + timedelta(microseconds=micros), at), expected)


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

    def test_diagnostic_cli_streams_before_first_commit_and_after_restart(self):
        db = setup_database(self)
        invoke('install')

        def attempt():
            return subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *SCHEDULE, '1', '--diagnose'],
                                  env=operator_env(), capture_output=True, timeout=15, check=False)

        with db.transaction():
            db.execute('LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE')
            busy = attempt()
        messages = [{'operation': 'schedule', 'code': code, 'consecutive_busy': n,
                     'last_success': None, 'next_command': RECHECK}
                    for n, code in enumerate(('PUBLISH_BUSY', 'PUBLISH_BUSY', 'PUBLISH_BUSY_LIMIT'), 1)]
        expected = b''.join((json.dumps(m, sort_keys=True) + '\n').encode() for m in messages)
        self.assertEqual((busy.returncode, busy.stdout, busy.stderr), (1, b'', expected))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone(), (0,))

        with scheduler(86400, diagnose=True, stop=signal.SIGINT) as worker:
            first = publication(worker)
            row, = db.execute('SELECT id, generation, as_of FROM ipam.observation_audit').fetchall()
            self.assertEqual(first, {'operation': 'publish', 'audit_id': row[0],
                                     'generation': row[1], 'as_of': row[2].isoformat()})
            other = attempt()
            self.assertEqual((other.returncode, other.stdout, other.stderr), (1, b'', b'SCHEDULER_ACTIVE\n'))
        self.assertFalse(invoke('status')['scheduler_locked'])

    def test_diagnostic_reports_real_busy_exit_and_only_this_workers_success(self):
        db = setup_database(self)
        invoke('install')
        invoke('publish', '--ticket', 'PREVIOUS')
        lock = 'LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE'

        def contention(worker, attempts, last, command):
            for i in range(1, attempts + 1):
                stream, line = next_line(worker)
                self.assertIs(stream, worker.stderr)
                code = 'PUBLISH_BUSY_LIMIT' if i == 3 else 'PUBLISH_BUSY'
                self.assertEqual(json.loads(line), {'operation': 'schedule', 'code': code, 'consecutive_busy': i,
                                                    'last_success': last, 'next_command': command})

        with db.transaction():
            db.execute(lock)
            worker = self.enterContext(scheduler(diagnose=True, exit_code=1))
            contention(worker, 1, None, RECHECK)
        first = publication(worker)
        self.assertEqual(first['generation'], 2)
        followup = [*RECHECK, '--after-generation', '2']
        with db.transaction():
            db.execute(lock)
            enqueue(db, 1)
            contention(worker, 3, {'generation': 2, 'as_of': first['as_of']}, followup)
            self.assertEqual(worker.wait(timeout=5), 1)
        current = invoke(*followup[3:])
        self.assertEqual((current['scheduler_locked'], current['progress'], current['pending']), (False, 'UNCHANGED', 1))
        with scheduler(86400, diagnose=True) as restarted:
            self.assertEqual(publication(restarted)['generation'], 3)
        recovered = invoke(*followup[3:])
        self.assertEqual((recovered['progress'], recovered['pending']), ('ADVANCED', 0))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone(), (3,))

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
        # No promise that a tick arrives within four seconds. Supply one report at
        # the second generation's inclusive boundary, before the bulk source read.
        db.execute('''CREATE FUNCTION ipam.seed_interval() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES ('test',NEW.as_of - interval '31 days',NEW.as_of - interval '4 seconds',
                        NEW.as_of,'COMPLETE','OK');
                RETURN NEW;
            END $$;
            CREATE TRIGGER seed_interval AFTER INSERT ON ipam.rollup_head
            FOR EACH ROW WHEN (NEW.generation=2) EXECUTE FUNCTION ipam.seed_interval()''')
        # A delayed stdout reader may already be several generations behind the
        # live head. Preserve the actual rollup alongside each committed receipt.
        db.execute('''CREATE TABLE ipam.tick_activity(generation bigint PRIMARY KEY, activity text NOT NULL);
            CREATE FUNCTION ipam.capture_tick() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO ipam.tick_activity SELECT generation,activity FROM ipam.rollup;
                RETURN NEW;
            END $$;
            CREATE TRIGGER capture_tick AFTER INSERT ON ipam.observation_audit
            FOR EACH ROW EXECUTE FUNCTION ipam.capture_tick()''')

        def check_tick(receipt, generation, expected):
            at = datetime.fromisoformat(receipt['as_of'])
            self.assertEqual(receipt['generation'], generation)
            self.assertEqual(db.execute('''SELECT generation,as_of,activity FROM ipam.observation_audit
                JOIN ipam.tick_activity USING (generation) WHERE id=%s''', (receipt['audit_id'],)).fetchall(),
                             [(generation, at, expected)])
            return at

        # Force a delay longer than the TTL and let the head advance again
        # before checking the fresh generation, without sleeping in the reader.
        with scheduler(5, bulk=True) as worker:
            first, second, third = (publication(worker) for _ in range(3))
        check_tick(first, 1, 'UNKNOWN')
        fresh = check_tick(second, 2, 'QUIET')
        (expires,), = db.execute("SELECT end_at + interval '4 seconds' FROM ipam.coverage_interval").fetchall()
        self.assertEqual(fresh, expires)
        self.assertGreater(check_tick(third, 3, 'UNKNOWN'), expires)
        self.assertEqual(db.execute('SELECT activity FROM ipam.rollup').fetchall(), [('UNKNOWN',)])
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.coverage_interval').fetchone(), (1,))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.outbox').fetchone(), (0,))

    def test_empty_queue_does_not_prove_publication_after_expiry(self):
        from projections.worker import refresh

        db = setup_database(self)
        invoke('install')
        with db.transaction():
            db.execute('''INSERT INTO ipam.policy_history(vrf,version,valid_from)
                VALUES ('west-hq',1,now()-interval '40 days')''')
            db.execute('''WITH added AS (INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.8') RETURNING id)
                INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now()-interval '40 days' FROM added''')
            db.execute('''INSERT INTO ipam.allocation(address_id,state,valid_from,valid_to)
                SELECT id,'RESERVED',now()-interval '1 hour',now()-interval '1 minute' FROM ipam.address''')
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                VALUES ('test','fixture','west-hq','10.10.32.0/24',300)''')
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES ('test',now()-interval '31 days',now(),now(),'COMPLETE','OK')''')
            db.execute('''INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                SELECT id,'fixture','one',now()-interval '720 hours 1 minute','test' FROM ipam.address''')
            old, = db.execute("SELECT now()-interval '6 minutes'").fetchone()
            refresh(db, old)
        delayed = invoke(*DIAGNOSE)
        self.assertEqual((delayed['publication'], delayed['backlog'], delayed['collection']),
                         ('DELAYED', 'EMPTY', 'NOT_CHECKED'))
        sql = 'SELECT allocation,activity FROM ipam.rollup'
        self.assertEqual(db.execute(sql).fetchall(), [('RESERVED', 'SEEN')])
        invoke('publish', '--bulk', '--ticket', 'NOC-39')
        updated = invoke(*delayed['next_command'][3:])
        self.assertEqual((updated['publication'], updated['backlog'], updated['progress']),
                         ('CURRENT', 'EMPTY', 'ADVANCED'))
        self.assertEqual(db.execute(sql).fetchall(), [('FREE', 'QUIET')])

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

    def test_diagnostic_separates_publication_backlog_and_lock(self):
        from ops.observations import SCHEDULER_LOCK

        db = setup_database(self)
        invoke('install')
        empty = invoke(*DIAGNOSE)
        self.assertEqual(empty, {**invoke('status'), 'checked_at': empty['checked_at'],
                                 'publication': 'UNPUBLISHED', 'lag_limit_seconds': 300, 'backlog': 'EMPTY',
                                 'collection': 'NOT_CHECKED', 'next_command': RECHECK})
        self.assertEqual(datetime.fromisoformat(empty['checked_at']).utcoffset(), timedelta())
        enqueue(db, 1024)
        self.assertEqual(invoke(*DIAGNOSE)['backlog'], 'PENDING')
        enqueue(db, 1, start=1025)
        queued = invoke(*DIAGNOSE)
        self.assertEqual((queued['publication'], queued['backlog'], queued['pending'], queued['pending_more']),
                         ('UNPUBLISHED', 'OVER_LIMIT', 1024, True))
        first = invoke('publish', '--ticket', 'NOC-38')
        db.execute('SELECT pg_advisory_lock(%s,%s)', SCHEDULER_LOCK)
        fresh = invoke(*DIAGNOSE)
        self.assertEqual((fresh['publication'], fresh['generation'], fresh['as_of'], fresh['backlog'],
                          fresh['pending'], fresh['scheduler_locked']),
                         ('CURRENT', 1, datetime.fromisoformat(first['as_of']).astimezone(UTC).isoformat(), 'PENDING', 1, True))
        enqueued = db.execute('SELECT audit_id,published_at FROM ipam.outbox ORDER BY 1').fetchall()
        for delta, expected in ((-301, 'DELAYED'), (60, 'CLOCK_SKEW')):
            db.execute("UPDATE ipam.rollup_head SET as_of=now()+make_interval(secs => %s)", (delta,))
            result = invoke(*DIAGNOSE)
            self.assertEqual((result['publication'], result['scheduler_locked'], result['backlog']),
                             (expected, True, 'PENDING'))
            self.assertEqual(result['lag_seconds'], (datetime.fromisoformat(result['checked_at']) -
                                                     datetime.fromisoformat(result['as_of'])) // timedelta(seconds=1))
        self.assertEqual(db.execute('SELECT audit_id,published_at FROM ipam.outbox ORDER BY 1').fetchall(), enqueued)
        self.assertEqual(db.execute('SELECT id FROM ipam.observation_audit').fetchall(), [(first['audit_id'],)])

    def test_recheck_compares_generations_without_assuming_a_live_scheduler(self):
        db = setup_database(self)
        invoke('install')
        after = '--after-generation'
        bad = [('status', after, '1'), (*DIAGNOSE, after, '1', after, '2')]
        bad.extend((*DIAGNOSE, after, value) for value in ('0', '01', '-2', '9223372036854775808', '1e1'))
        for args in bad:
            self.assertEqual(invoke(*args, status=1), 'INVALID_INPUT')
        missing = invoke(*DIAGNOSE, after, '1')
        self.assertEqual((missing['progress'], missing['next_command']), ('MISSING', [*RECHECK, after, '1']))
        invoke('publish', '--ticket', 'NOC-38')
        first = invoke(*DIAGNOSE)
        self.assertEqual(first['next_command'], [*RECHECK, after, '1'])
        maximum = '9223372036854775807'
        older = invoke(*DIAGNOSE, after, maximum)
        self.assertEqual((older['progress'], older['next_command']), ('REGRESSED', [*RECHECK, after, maximum]))
        check = first['next_command'][3:]
        self.assertEqual(invoke(*check)['progress'], 'UNCHANGED')
        invoke('publish', '--ticket', 'NOC-39')
        result = invoke(*check)
        self.assertEqual((result['after_generation'], result['progress'], result['scheduler_locked'],
                          result['next_command']), (1, 'ADVANCED', False, [*RECHECK, after, '2']))
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone(), (2,))

    def test_diagnostic_requires_unfiltered_snapshot_not_a_write_grant(self):
        db = setup_database(self)
        invoke('install')
        report = reporter(db)
        invoke('publish', '--ticket', 'NOC-38')
        enqueue(db, 1)
        self.assertEqual(report()['publication'], 'CURRENT')
        for table in ('ipam.outbox', 'ipam.rollup_head'):
            with self.subTest(table=table):
                db.execute('ALTER TABLE ' + table + ' ENABLE ROW LEVEL SECURITY')
                report(status=1)
                db.execute('ALTER TABLE ' + table + ' DISABLE ROW LEVEL SECURITY')
