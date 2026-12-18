"""Operator commands run against a disposable database with the dedicated account profile."""
import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
from secrets import token_urlsafe
from tempfile import TemporaryDirectory

from tests.test_accounts import DOCKER, private_db


def operator_env(env=None):
    from ops.recovery import _private_container
    # Test commands must not target an arbitrary account DB from inherited libpq settings.
    settings = dict(os.environ if env is None else env)
    _private_container({**settings, 'IPAM_DISPOSABLE': 'yes'})
    if any(k.startswith('PG') and k not in {'PGHOST', 'PGPORT', 'PGDATABASE', 'PGUSER'} for k in settings):
        raise RuntimeError('unexpected libpq override in test cluster')
    return settings


def invoke(*args, status=0, env=None):
    proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *args], env=operator_env(env),
                          capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != status:
        raise AssertionError((proc.returncode, status, proc.stderr[:200]))
    if status == 1:
        assert not proc.stdout
        return proc.stderr.strip()
    assert not proc.stderr
    return json.loads(proc.stdout)


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Profile(unittest.TestCase):
    def test_audit_install_needs_the_bootstrapped_dedicated_profile(self):
        import psycopg

        from ops import accounts
        with private_db(), psycopg.connect() as db:
            accounts.install(db)
            db.commit()
            self.assertEqual('PROFILE_REQUIRED', invoke('install', status=1))
            accounts.bootstrap(db, token_urlsafe(24))
            db.commit()
            self.assertEqual('INSTALL_REQUIRED', invoke('publish', '--ticket', 'NOC-10', status=1))
            self.assertEqual('PROFILE_REQUIRED', invoke('install', status=1,
                             env={**os.environ, 'IPAM_DISPOSABLE': 'yes'}))
            self.assertEqual((None,), db.execute("SELECT to_regclass('ipam.observation_audit')").fetchone())
            # An accidental demo flag must not turn a dedicated profile into a synthetic target, even before 017.
            wrong = subprocess.run([sys.executable, '-B', '-m', 'connectors.ingest', '--scope', 'test', 'absent.jsonl'],
                                   env={**os.environ, 'IPAM_DISPOSABLE': 'yes'}, check=False,
                                   capture_output=True, text=True, timeout=20)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertIn('ops.observations', wrong.stderr)
            self.assertEqual({'installed': True}, invoke('install'))
            self.assertEqual('ALREADY_INSTALLED', invoke('install', status=1))
            self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone())
        with private_db(synthetic=True), psycopg.connect() as db:
            accounts.install(db, local=True)
            accounts.bootstrap(db, token_urlsafe(24), local=True)
            db.commit()
            clean = os.environ.copy()
            clean.pop('IPAM_DISPOSABLE')
            self.assertEqual('PROFILE_REQUIRED', invoke('install', status=1, env=clean))


def registration(scope, *, vrf='west-hq', cidr='10.10.32.0/24', freshness='300'):
    return ['register', '--ticket', 'NOC-32', '--scope', scope, '--vrf', vrf, '--cidr', cidr,
            '--source', 'branch-flow', '--evidence-type', 'FLOW_SRC', '--freshness-seconds', freshness]


def intake(kind, scope, path, *, status=0):
    return invoke(kind, '--scope', scope, '--ticket', 'NOC-33', str(path), status=status)


def interval(at, scope, quality='COMPLETE'):
    return {'scope_id': scope, 'start_at': (at - timedelta(days=31)).isoformat(), 'end_at': at.isoformat(),
            'completed_at': at.isoformat(), 'quality': quality, 'reason': 'OK' if quality == 'COMPLETE' else 'LINK_DOWN'}


def event(at, key, ip='10.10.32.4'):
    return {'source': 'branch-flow', 'vrf': 'west-hq', 'event_id': key, 'ip': ip, 'observed_at': at.isoformat()}


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Intake(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops import accounts
        cls.enterClassContext(private_db())
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, token_urlsafe(24))
            db.execute("INSERT INTO ipam.vrf VALUES ('west-hq'), ('other')")
            db.execute("INSERT INTO ipam.department VALUES ('HQ-ENG','개발')")
            db.execute("INSERT INTO ipam.pool VALUES ('west-hq','10.10.32.0/20','본사')")
            db.execute("INSERT INTO ipam.address(vrf,ip,pool_root) VALUES ('west-hq','10.10.32.4','10.10.32.0/20')")
            db.execute('''INSERT INTO ipam.pool_leaf VALUES
                ('west-hq','10.10.32.0/20','10.10.32.0/24','DELEGATED','HQ-ENG'),
                ('west-hq','10.10.32.0/20','10.10.33.0/24','FREE',NULL)''')
        invoke('install')

    def test_replay_across_the_repeated_local_hour_preserves_coverage(self):
        import psycopg

        scope = 'fold-32'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            path = Path(folder, 'clock.jsonl')
            # Exercise independent operator processes inheriting a non-UTC database default.
            db.execute("ALTER DATABASE ipatlas SET timezone TO 'America/New_York'")
            try:
                with psycopg.connect() as local:
                    self.assertEqual(local.execute('SHOW timezone').fetchone(), ('America/New_York',))
                row = event(datetime.fromisoformat('2024-11-03T06:00:00Z'), 'fold-event')
                path.write_text(json.dumps(row), encoding='utf-8')
                self.assertEqual(intake('events', scope, path)['accepted'], 1)
                for instant in ['2024-11-03T06:00:00Z', '2024-11-03T01:00:00-05:00']:
                    path.write_text(json.dumps({**row, 'observed_at': instant}), encoding='utf-8')
                    reply = intake('events', scope, path)
                    self.assertEqual((reply['duplicate'], reply['quarantined']), (1, 0))
                self.assertIsNone(db.execute('SELECT FROM ipam.coverage_interval WHERE scope_id=%s', (scope,)).fetchone())
                # Same local clock, different instant: still a real conflict.
                path.write_text(json.dumps({**row, 'observed_at': '2024-11-03T01:00:00-04:00'}), encoding='utf-8')
                self.assertEqual(intake('events', scope, path, status=2)['quarantined'], 1)
                self.assertEqual(db.execute('SELECT quality,reason FROM ipam.coverage_interval WHERE scope_id=%s',
                                            (scope,)).fetchall(), [('INVALID', 'KEY_CONFLICT')])
            finally:
                db.execute('ALTER DATABASE ipatlas RESET timezone')

    def test_batch_receipts_cover_exact_bytes_and_replays(self):
        import psycopg

        scope = 'ingest-32'
        invoke(*registration(scope))
        with psycopg.connect() as db, TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            raw = (json.dumps(event(at, 'unique:42')) + '\r\n').encode()
            path.write_bytes(raw)
            self.assertEqual('UNKNOWN_SCOPE', intake('events', 'missing', path, status=1))
            first = intake('events', scope, path)
            again = intake('events', scope, path)
            self.assertEqual((first['accepted'], first['duplicate'], again['accepted'], again['duplicate']), (1, 0, 0, 1))
            self.assertEqual(db.execute('''SELECT scope_id,sha256,accepted,duplicates,quarantined
                FROM ipam.observation_audit WHERE id=%s''', (first['audit_id'],)).fetchone(),
                             (scope, sha256(raw).digest(), 1, 0, 0))
            self.assertEqual(first['sha256'], sha256(raw).hexdigest())
            self.assertNotEqual(first['audit_id'], again['audit_id'])
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            self.assertEqual(intake('coverage', scope, path)['accepted'], 1)
            path.write_text(json.dumps(interval(at, 'another')), encoding='utf-8')
            refused = intake('coverage', scope, path, status=2)
            self.assertEqual((refused['quarantined'], refused['accepted']), (1, 0))
            self.assertEqual(db.execute('''SELECT quality FROM ipam.coverage_interval WHERE scope_id=%s
                ORDER BY completed_at''', (scope,)).fetchall(), [('COMPLETE',), ('INVALID',)])
            path.write_bytes(b'')
            self.assertEqual('EMPTY_BATCH', intake('events', scope, path, status=1))
            path.write_bytes(b'{}\n' * 10001)
            self.assertEqual('FILE_TOO_LARGE', intake('coverage', scope, path, status=1))
            self.assertEqual('FILE_FAILED', intake('events', scope, folder, status=1))
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchone(), (5,))

    def test_registration_is_mandatory_fixed_and_audited(self):
        import psycopg

        receipt = invoke(*registration('branch'))
        self.assertEqual(receipt['scope_id'], 'branch')
        self.assertEqual(receipt['operation'], 'register')
        self.assertEqual('SCOPE_EXISTS', invoke(*registration('branch', freshness='5'), status=1))
        for invalid in [{'cidr': '10.10.32.0/23'}, {'vrf': 'other'}, {'cidr': '10.10.33.0/24'}]:
            self.assertEqual('NOT_DELEGATED', invoke(*registration('bad', **invalid), status=1))
        for invalid in [{'cidr': '10.10.32.1/24'}, {'cidr': '10.11.0.0/16'}, {'cidr': '10.10.32.1'},
                        {'vrf': 'X'}, {'freshness': '-1'}, {'freshness': '301'}]:
            self.assertEqual('INVALID_INPUT', invoke(*registration('bad', **invalid), status=1))
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT a.actor=session_user,a.ticket,s.vrf,s.network::text,s.source,
                        s.evidence_type,s.mandatory,s.freshness_seconds FROM ipam.observation_audit a
                        JOIN ipam.observation_scope s USING(scope_id) WHERE a.id=%s''', (receipt['audit_id'],)).fetchone(),
                             (True, 'NOC-32', 'west-hq', '10.10.32.0/24', 'branch-flow', 'FLOW_SRC', True, 300))
            self.assertEqual(db.execute("SELECT count(*) FROM ipam.observation_scope WHERE scope_id='bad'").fetchone(),
                             (0,))

    def test_synthetic_cli_and_unlogged_worker_cannot_publish_to_audited_database(self):
        import psycopg

        scope = 'legacy-check'
        invoke(*registration(scope))
        with psycopg.connect() as db, TemporaryDirectory() as folder:
            before = db.execute('SELECT generation FROM ipam.rollup_head').fetchall()
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            path = Path(folder, 'synthetic.jsonl')
            row = interval(at, scope)
            del row['scope_id']
            path.write_text(json.dumps(row), encoding='utf-8')
            for command in [('connectors.ingest', '--scope', scope, '--kind', 'coverage', str(path)),
                            ('projections.worker',), ('projections.worker', '--bulk')]:
                with self.subTest(module=command[0]):
                    proc = subprocess.run([sys.executable, '-B', '-m', *command], check=False,
                                          env={**os.environ, 'IPAM_DISPOSABLE': 'yes'},
                                          text=True, capture_output=True, timeout=20)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertFalse(proc.stdout)
                    self.assertIn('ops.observations', proc.stderr)
            # A partial restore that kept 017 but lost the login marker is not a demo.
            db.execute('ALTER TABLE ipam.login_profile RENAME TO missing_profile')
            db.commit()
            try:
                partial = subprocess.run([sys.executable, '-B', '-m', 'connectors.ingest', '--scope', scope,
                                          '--kind', 'coverage', str(path)], check=False, capture_output=True,
                                         text=True, timeout=20, env={**os.environ, 'IPAM_DISPOSABLE': 'yes'})
                self.assertNotEqual(partial.returncode, 0)
                self.assertIn('ops.observations', partial.stderr)
            finally:
                db.execute('ALTER TABLE ipam.missing_profile RENAME TO login_profile')
                db.commit()
            self.assertEqual(before, db.execute('SELECT generation FROM ipam.rollup_head').fetchall())
            self.assertEqual([], db.execute('SELECT FROM ipam.coverage_interval WHERE scope_id=%s', (scope,)).fetchall())

    def test_concurrent_registration_has_one_policy_and_one_receipt(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        import psycopg

        gate = Barrier(2)

        def run(delay):
            gate.wait(timeout=5)
            return subprocess.run([sys.executable, '-B', '-m', 'ops.observations',
                                   *registration('race', freshness=delay)],
                                  capture_output=True, text=True, check=False, timeout=20)

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(run, ('10', '20')))
        self.assertEqual(sorted(r.returncode for r in replies), [0, 1])
        self.assertEqual(next(r.stderr.strip() for r in replies if r.returncode), 'SCOPE_EXISTS')
        winner = next(json.loads(r.stdout) for r in replies if not r.returncode)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('''SELECT id FROM ipam.observation_audit
                JOIN ipam.observation_scope USING(scope_id) WHERE scope_id='race' ''').fetchall(),
                             [(winner['audit_id'],)])

    def test_publish_checks_the_actual_head_and_rolls_back_on_missing_receipt(self):
        import psycopg

        invoke(*registration('audit-32'))
        first = invoke('publish', '--ticket', 'NOC-35')
        with psycopg.connect(autocommit=True) as db:
            before, = db.execute('SELECT generation,as_of FROM ipam.rollup_head').fetchall()
            self.assertEqual(first['generation'], before[0])
            self.assertEqual(first['as_of'], before[1].isoformat())
            self.assertEqual(db.execute('''SELECT generation,as_of FROM ipam.observation_audit
                WHERE id=%s AND operation='publish' ''', (first['audit_id'],)).fetchone(), before)
            (pending,), = db.execute('''WITH changed AS (
                INSERT INTO ipam.audit(policy_vrf,version,actor,reason,before_data,after_data)
                VALUES ('west-hq',1,'fixture','approval','{}','{}') RETURNING id)
                INSERT INTO ipam.outbox(audit_id) SELECT id FROM changed RETURNING audit_id''').fetchall()
            db.execute('''CREATE FUNCTION ipam.no_receipt() RETURNS trigger LANGUAGE plpgsql
                          AS $$ BEGIN RETURN NULL; END $$''')
            db.execute('''CREATE TRIGGER suppress_receipt BEFORE INSERT ON ipam.observation_audit
                          FOR EACH ROW EXECUTE FUNCTION ipam.no_receipt()''')
            try:
                self.assertEqual('AUDIT_UNAVAILABLE', invoke('publish', '--ticket', 'NOC-36', status=1))
                self.assertEqual(db.execute('SELECT generation,as_of FROM ipam.rollup_head').fetchone(), before)
                self.assertEqual(db.execute('SELECT published_at FROM ipam.outbox WHERE audit_id=%s',
                                            (pending,)).fetchone(), (None,))
                self.assertEqual('AUDIT_UNAVAILABLE', invoke(*registration('lost'), status=1))
                self.assertIsNone(db.execute("SELECT FROM ipam.observation_scope WHERE scope_id='lost'").fetchone())
                with TemporaryDirectory() as directory:
                    path = Path(directory, 'batch.jsonl')
                    path.write_text(json.dumps(event(before[1], 'lost')) + '\n{}\n', encoding='utf-8')
                    self.assertEqual('AUDIT_UNAVAILABLE', intake('events', 'audit-32', path, status=1))
                self.assertIsNone(db.execute("SELECT FROM ipam.observation_event WHERE event_id='lost'").fetchone())
                self.assertIsNone(db.execute("SELECT FROM ipam.coverage_interval WHERE scope_id='audit-32'").fetchone())
                self.assertIsNone(db.execute("SELECT FROM ipam.observation_quarantine WHERE scope_id='audit-32'").fetchone())
            finally:
                db.execute('DROP TRIGGER suppress_receipt ON ipam.observation_audit')
                db.execute('DROP FUNCTION ipam.no_receipt()')
        following = invoke('publish', '--bulk', '--ticket', 'NOC-37')
        self.assertEqual(following['generation'], first['generation'] + 1)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('SELECT published_at IS NOT NULL FROM ipam.outbox WHERE audit_id=%s',
                                        (pending,)).fetchone(), (True,))
