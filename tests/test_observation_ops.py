"""Operator commands run against a disposable database with the dedicated account profile."""
import json
import os
import subprocess
import sys
import unittest
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from importlib.util import find_spec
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


def replacement_pair(case):
    from tests.test_rollup_schedule import setup_database

    db = setup_database(case)
    invoke('install')
    db.execute("INSERT INTO ipam.department VALUES ('HQ-ENG','개발')")
    db.execute("INSERT INTO ipam.pool VALUES ('west-hq','10.10.32.0/24','test')")
    db.execute("INSERT INTO ipam.pool_leaf VALUES ('west-hq','10.10.32.0/24','10.10.32.0/24','DELEGATED','HQ-ENG')")
    db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.4')")
    invoke(*registration('original'))
    invoke(*registration('successor'))
    return db


def replacement_signer(db):
    # No write to the ledger, no hash/session data and no raw collection reasons.
    db.execute('CREATE ROLE signer LOGIN')
    db.execute('GRANT USAGE ON SCHEMA ipam TO signer')
    db.execute('GRANT SELECT(version,local_only), UPDATE(version) ON ipam.login_profile TO signer')
    db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO signer')
    db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO signer')
    db.execute('GRANT SELECT ON ipam.observation_scope,ipam.scope_replacement_request TO signer')
    db.execute('GRANT SELECT(old_scope,new_scope,request_id,effective_at) ON ipam.scope_replacement TO signer')
    db.execute('GRANT SELECT(scope_id,operation) ON ipam.observation_audit TO signer')
    db.execute('GRANT SELECT(vrf,cidr,state) ON ipam.pool_leaf TO signer')
    db.execute('GRANT SELECT(vrf,ip) ON ipam.address TO signer')
    db.execute('GRANT SELECT(scope_id,start_at,end_at,completed_at,quality) ON ipam.coverage_interval TO signer')


def historical_pair(case):
    """Restore synthetic historical receipts in a new private cluster, not via a backdating option."""
    from ops import local

    db = replacement_pair(case)
    local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
    db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.5')")
    cut, = db.execute("SELECT now()-interval '744 hours'").fetchone()
    start = cut - timedelta(days=32)
    with db.transaction():
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('west-hq',1,%s)", (start,))
        db.execute('''INSERT INTO ipam.address_lifecycle(address_id,valid_from)
            SELECT id,%s FROM ipam.address WHERE vrf='west-hq' ''', (start,))
        db.execute('ALTER TABLE ipam.scope_replacement_request DISABLE TRIGGER check_request')
        db.execute('ALTER TABLE ipam.scope_replacement DISABLE TRIGGER check_approval')
        db.execute('''WITH fixture AS (
            INSERT INTO ipam.scope_replacement_request(vrf,old_scope,new_scope,ticket,requester,requester_oid,requested_at)
            VALUES ('west-hq','original','successor','FIX-1','fixture',42,%s::timestamptz-interval '1 minute')
            RETURNING request_id,vrf,old_scope,new_scope)
            INSERT INTO ipam.scope_replacement SELECT *, 'FIX-2','reviewer',%s FROM fixture''', (cut, cut))
        db.execute('ALTER TABLE ipam.scope_replacement ENABLE TRIGGER check_approval')
        db.execute('ALTER TABLE ipam.scope_replacement_request ENABLE TRIGGER check_request')
        db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
            VALUES ('original',%s,%s,now(),'COMPLETE','OK'),('successor',%s,now(),now(),'COMPLETE','OK')''',
                   (start, cut - timedelta(microseconds=1), start))
    return db, cut


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Profile(unittest.TestCase):
    def test_replacement_expires_before_scope_limits_and_preserves_history(self):
        from ipaddress import IPv4Network

        from api.inventory import history
        from auth import Grant, Principal
        from ops.observations import _diagnostic_limits

        db, cut = historical_pair(self)
        tick = timedelta(microseconds=1)
        expires = cut + timedelta(hours=720)
        grant = Grant('review', 'Review', 'west-hq', '10.10.32.4/32', None, frozenset({'history'}))
        actor = Principal('reader', 'Reader', (), (grant,), 1)
        # These reports have no intersection with the old obligation. Their
        # starts and shifted endpoints must not exhaust history's 500 slots.
        db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
            SELECT 'original',ts,ts,now(),'OUTAGE','STOPPED' FROM generate_series(
                %s::timestamptz,%s::timestamptz,interval '1 second') ts''', (expires, expires+timedelta(seconds=500)))
        result = history(db, actor, {'vrf': 'west-hq', 'ip': '10.10.32.4', 'from': (cut-tick).isoformat(),
                                     'to': (expires+timedelta(hours=1)).isoformat()})
        self.assertEqual([(datetime.fromisoformat(i['from']), i['item']['activity']) for i in result['items']],
                         [(cut - tick, 'QUIET'), (cut, 'UNKNOWN'), (expires, 'QUIET')])
        address = ('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.4', '--gaps')
        block = ('block-coverage', '--vrf', 'west-hq', '--cidr', '10.10.32.0/24', '--repair-target', '2')
        self.assertEqual(invoke('scope-status', '--scope', 'original', '--as-of', expires.isoformat(), status=1),
                         'SCOPE_INACTIVE')
        for command in (address, block):
            before = invoke(*command, '--as-of', (expires - tick).isoformat(), status=2)
            self.assertEqual(before['scopes'][0]['required_until_exclusive'], cut.isoformat())
            for at in (expires, expires + tick):
                after = invoke(*command, '--as-of', at.isoformat())
                self.assertEqual([s['scope_id'] for s in after['scopes']], ['successor'])
        # Overlapping /32 requirements remain binding even after the /24 handoff.
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
            SELECT 'extra-'||i,'feed','west-hq','10.10.32.4/32' FROM generate_series(1,31) i""")
        db.execute("""INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
            SELECT 'FIX','register',scope_id FROM ipam.observation_scope WHERE scope_id LIKE 'extra-%'""")
        for command in (address, block):
            self.assertEqual(invoke(*command, '--as-of', (expires-tick).isoformat(), status=1), 'TOO_MANY_SCOPES')
            report = invoke(*command, '--as-of', expires.isoformat(), status=2)
            self.assertEqual(len(report['scopes']), 32)
            self.assertFalse(report['covered'])
        self.assertEqual(report['recovery_target']['minimum_scope_count'], 31)
        limits = _diagnostic_limits(db, 'west-hq', IPv4Network('10.10.32.4/32'))
        self.assertEqual(limits['max_scopes_per_ip'], 33)

    def test_replacement_preserves_event_preview_after_coverage_expiry(self):
        db, cut = historical_pair(self)
        at = cut + timedelta(hours=720)
        cidr = '10.10.32.0/24'
        with TemporaryDirectory() as folder:
            events, coverage = Path(folder, 'events.jsonl'), Path(folder, 'coverage.jsonl')
            events.write_text(json.dumps(event(cut, 'old-late')), encoding='utf-8')
            coverage.write_text(json.dumps(interval(at, 'original')), encoding='utf-8')
            command = ('inspect-events', '--scope', 'original', '--activity-at', at.isoformat(), str(events))
            expected = invoke(*command)['activity_preview']
            self.assertEqual(expected['newly_seen_count'], 1)
            self.assertEqual(invoke(*command, '--activity-cidr', '10.10.33.0/24', status=1), 'OUT_OF_SCOPE')
            preview = invoke(*command, '--activity-cidr', cidr)['activity_preview']
            block = preview.pop('block')
            self.assertEqual(preview, expected)
            self.assertEqual((block['incomplete_count'], block['from_quiet_count']), (0, 1))
            replay = ('inspect-replay', '--scope', 'original', '--preview-at', at.isoformat(), '--cidr', cidr,
                      '--events', str(events), '--coverage', str(coverage))
            report = invoke(*replay)['replay_preview']
            self.assertEqual(report['after_events'], report['after_coverage'])
            self.assertEqual(report['after_events'], {**block['after'], 'incomplete_count': 0})
            self.assertEqual(invoke(*replay, '--faults', status=1), 'SCOPE_INACTIVE')
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_event').fetchone(), (0,))
            self.assertEqual(invoke('inspect-coverage', '--scope', 'original', '--preview-at', at.isoformat(),
                                    '--impact-cidr', cidr, str(coverage), status=1), 'SCOPE_INACTIVE')
            self.assertEqual(intake('events', 'original', events)['accepted'], 1)
            self.assertEqual(intake('coverage', 'original', coverage)['accepted'], 1)
            actual = invoke('block-coverage', '--vrf', 'west-hq', '--cidr', cidr, '--as-of', at.isoformat(), '--activity')
            self.assertEqual(actual['activity'], block['after'])

    def test_replacement_rechecks_requester_and_history_grants(self):
        from ipaddress import IPv4Network

        import psycopg

        from ops import local, observations

        db = replacement_pair(self)
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        db.execute('CREATE ROLE "Scope Writer" LOGIN')
        db.execute('GRANT USAGE ON SCHEMA ipam TO "Scope Writer"')
        db.execute('GRANT SELECT ON ipam.observation_scope,ipam.address TO "Scope Writer"')
        net = IPv4Network('10.10.32.0/24')
        with psycopg.connect(user='Scope Writer', autocommit=True) as writer:
            self.assertEqual(observations._diagnostic_limits(writer, 'west-hq', net)['status'], 'NOT_CHECKED')
            db.execute('GRANT SELECT(old_scope,effective_at) ON ipam.scope_replacement TO "Scope Writer"')
            self.assertEqual(observations._diagnostic_limits(writer, 'west-hq', net)['max_scopes_per_ip'], 3)
            db.execute('''GRANT SELECT ON ipam.login_profile,ipam.pool_leaf,ipam.observation_audit,
                ipam.scope_replacement_request,ipam.scope_replacement TO "Scope Writer"''')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO "Scope Writer"')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO "Scope Writer"')
            db.execute('GRANT UPDATE(version) ON ipam.login_profile TO "Scope Writer"')
            db.execute('GRANT INSERT ON ipam.scope_replacement_request TO "Scope Writer"')
            (request_id, actor, recent), = writer.execute('''INSERT INTO ipam.scope_replacement_request
                (vrf,old_scope,new_scope,ticket,requester,requested_at)
                VALUES ('west-hq','original','successor','FIX-3','other',now()-interval '1 day')
                RETURNING request_id,requester,requested_at>=statement_timestamp()''').fetchall()
            self.assertEqual((actor, recent), ('Scope Writer', True))
        db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
            VALUES ('successor',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        approval = ('approve-replacement', '--vrf', 'west-hq', '--old-scope', 'original', '--new-scope', 'successor',
                    '--request-id', str(request_id), '--ticket', 'FIX-4')
        db.execute('REVOKE USAGE ON SCHEMA ipam FROM "Scope Writer"')
        self.assertEqual(invoke(*approval, status=1), 'REQUEST_EXPIRED_OR_REVOKED')
        db.execute('GRANT USAGE ON SCHEMA ipam TO "Scope Writer"')
        db.execute('REVOKE SELECT(management_cidr) ON ipam.vrf FROM "Scope Writer"')
        self.assertEqual(invoke(*approval, status=1), 'REQUEST_EXPIRED_OR_REVOKED')
        db.execute('GRANT SELECT(management_cidr) ON ipam.vrf TO "Scope Writer"')
        db.execute('REVOKE SELECT ON ipam.pool_leaf FROM "Scope Writer"')
        self.assertEqual(invoke(*approval, status=1), 'REQUEST_EXPIRED_OR_REVOKED')
        db.execute('GRANT SELECT(vrf,cidr,state) ON ipam.pool_leaf TO "Scope Writer"')
        db.execute('REVOKE INSERT ON ipam.scope_replacement_request FROM "Scope Writer"')
        self.assertEqual(invoke(*approval, status=1), 'REQUEST_EXPIRED_OR_REVOKED')
        self.assertEqual(db.execute('TABLE ipam.scope_replacement').fetchall(), [])

    def test_replacement_requires_separate_install_and_distinct_operator_approval(self):
        import psycopg

        from ops import local

        db = replacement_pair(self)
        pair = ('--vrf', 'west-hq', '--old-scope', 'original', '--new-scope', 'successor')
        request = ('request-replacement', *pair, '--ticket', 'NOC-101')
        self.assertEqual(invoke(*request, status=1), 'REPLACEMENT_NOT_INSTALLED')
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        before = db.execute('SELECT * FROM ipam.observation_audit ORDER BY id').fetchall()
        pending = invoke(*request)
        self.assertEqual(pending['status'], 'PENDING')
        approval = ('approve-replacement', *pair, '--request-id', pending['request_id'], '--ticket', 'NOC-102')
        self.assertEqual(invoke(*approval, status=1), 'SEPARATE_APPROVER_REQUIRED')
        self.assertEqual(db.execute('TABLE ipam.scope_replacement').fetchall(), [])
        self.assertEqual(db.execute('SELECT * FROM ipam.observation_audit ORDER BY id').fetchall(), before)
        self.assertEqual(invoke(*approval, '--ticket', 'NOC-103', status=1), 'INVALID_INPUT')
        replacement_signer(db)

        def sign(*args, status=0):
            # Validate the owner connection first, then switch only the synthetic login.
            env = dict(operator_env(), PGUSER='signer')
            proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *args], env=env,
                                  capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(proc.returncode, status, proc.stderr[:100])
            if status:
                self.assertFalse(proc.stdout)
                return proc.stderr.strip()
            self.assertFalse(proc.stderr)
            return json.loads(proc.stdout)

        self.assertEqual(sign(*approval, status=1), 'OPERATION_FAILED')
        db.execute('GRANT INSERT ON ipam.scope_replacement TO signer')
        self.assertEqual(sign(*approval[:4], 'successor', '--new-scope', 'original', *approval[7:], status=1),
                         'UNKNOWN_REQUEST')
        self.assertEqual(sign(*approval, status=1), 'SUCCESSOR_INCOMPLETE')
        db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
            VALUES ('successor',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        db.execute('''CREATE FUNCTION ipam.suppress_receipt() RETURNS trigger LANGUAGE plpgsql AS
                      $$ BEGIN RETURN NULL; END $$''')
        db.execute('''CREATE TRIGGER zz_suppress BEFORE INSERT ON ipam.scope_replacement
                      FOR EACH ROW EXECUTE FUNCTION ipam.suppress_receipt()''')
        self.assertEqual(sign(*approval, status=1), 'AUDIT_UNAVAILABLE')
        self.assertEqual(db.execute('TABLE ipam.scope_replacement').fetchall(), [])
        db.execute('DROP TRIGGER zz_suppress ON ipam.scope_replacement')
        lower, = db.execute('SELECT clock_timestamp()').fetchone()
        result = sign(*approval)
        upper, = db.execute('SELECT clock_timestamp()').fetchone()
        cut = datetime.fromisoformat(result['effective_at'])
        self.assertLessEqual(lower, cut)
        self.assertLessEqual(cut, upper)
        self.assertEqual(result['status'], 'APPLIED')
        self.assertEqual(db.execute('''SELECT r.requester=session_user,r.ticket,h.approver,h.ticket,
            h.old_scope,h.new_scope,h.effective_at FROM ipam.scope_replacement h
            JOIN ipam.scope_replacement_request r USING(request_id)''').fetchall(),
                         [(True, 'NOC-101', 'signer', 'NOC-102', 'original', 'successor', cut)])
        self.assertEqual(sign(*approval, status=1), 'REPLACEMENT_CONFLICT')
        self.assertEqual(db.execute('SELECT * FROM ipam.observation_audit ORDER BY id').fetchall(), before)
        for statement in ('DELETE FROM ipam.scope_replacement', 'DELETE FROM ipam.scope_replacement_request',
                          'TRUNCATE ipam.scope_replacement', 'TRUNCATE ipam.scope_replacement_request CASCADE',
                          "UPDATE ipam.scope_replacement SET ticket='CHANGED'",
                          "UPDATE ipam.scope_replacement_request SET ticket='CHANGED'"):
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(statement)
        self.check_replacement_replay(db, cut, pair)

    def test_replacement_refuses_incompatible_candidates(self):
        from ops import local

        db = replacement_pair(self)
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        for key, options in [('narrower', {'cidr': '10.10.32.4/32'}), ('stricter', {'freshness': '0'}), ('arp', {})]:
            args = registration(key, **options)
            if key == 'arp':
                args[args.index('FLOW_SRC')] = 'ARP'
            invoke(*args)
            self.assertEqual(invoke('request-replacement', '--vrf', 'west-hq', '--old-scope', 'original',
                                    '--new-scope', key, '--ticket', 'NOC-100', status=1), 'INCOMPATIBLE_SCOPES')
        self.assertEqual(db.execute('TABLE ipam.scope_replacement_request').fetchall(), [])

    def check_replacement_replay(self, db, cut, pair):
        # An active scope may tolerate delivery lag. At cutover that same lag
        # becomes an interior gap, even though the successor is complete.
        tick = timedelta(microseconds=1)
        left, right = cut - tick, cut + tick
        block = ('block-coverage', '--vrf', 'west-hq', '--cidr', '10.10.32.0/24', '--activity')
        address = ('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.4', '--gaps')
        scope = ('scope-status', '--scope', 'original', '--faults', '--gaps')

        def report(command, at, status=0):
            return invoke(*command, '--as-of', at.isoformat(), status=status)

        def add(start, end, quality, done):
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES ('original',%s,%s,%s,%s,%s)''',
                       (start, end, done, quality, 'OK' if quality == 'COMPLETE' else 'FAULT'))

        def point(at):
            return db.execute('''SELECT covered,activity,coverage_reason FROM ipam.address a
                CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) WHERE vrf='west-hq' ''', (at,)).fetchone()

        add(cut - timedelta(days=31), left, 'COMPLETE', left)
        self.assertEqual(point(left), (True, 'QUIET', None))
        self.assertTrue(report(address, left)['covered'])
        gap = {'start_at': left.isoformat(), 'end_at': cut.isoformat(), 'start_inclusive': False, 'end_inclusive': False}
        for at in (cut, right):
            self.assertEqual(point(at), (False, 'UNKNOWN', 'COVERAGE_GAP'))
            self.assertEqual(report(scope, at, 2)['gaps'], [gap])
            self.assertEqual(report(address, at, 2)['scopes'][0]['gaps'], [gap])
            self.assertEqual(report(block, at, 2)['activity']['unknown_count'], 1)
        add(cut, cut, 'INVALID', right)
        add(left, right, 'OUTAGE', right)
        add(left, left, 'COMPLETE', right + tick)
        fault = report(scope, right, 2)
        self.assertEqual([f['quality'] for f in fault['faults']], ['OUTAGE'])
        self.assertEqual(fault['faults'][0]['gaps'], [gap])
        self.assertEqual(point(right), (False, 'UNKNOWN', 'OUTAGE'))
        with TemporaryDirectory() as folder:
            path = Path(folder, 'late.jsonl')
            path.write_text(json.dumps({**interval(cut, 'original'), 'start_at': left.isoformat(),
                                        'completed_at': (right + 2*tick).isoformat()}), encoding='utf-8')
            preview = invoke('inspect-coverage', '--scope', 'original', '--preview-at', right.isoformat(),
                             '--faults', '--impact-cidr', '10.10.32.0/24', str(path))['coverage_preview']
            self.assertEqual(preview['block']['newly_covered_count'], 1)
            self.assertEqual(preview['before']['gaps'], [gap])
            self.assertEqual(intake('coverage', 'original', path)['accepted'], 1)
        self.assertEqual(report(scope, right), {'operation': 'scope-status', **preview['after']})
        self.assertEqual(point(right), (True, 'QUIET', None))
        self.assertEqual(report(block, right)['activity']['quiet_count'], 1)
        self.assertEqual(invoke('inspect-replacement', *pair, '--as-of', right.isoformat(), status=1), 'SCOPE_INACTIVE')
        self.assertEqual(invoke('inspect-replacement', *pair, '--as-of', left.isoformat())['status'], 'ALIGNED')

    def test_inspect_source_never_counts_partial_inventory_during_policy_change(self):
        from ipaddress import IPv4Network

        import psycopg

        from ops import observations

        changes = []

        class PolicyChange(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                result = super().execute(query, *args, **kwargs)
                if 'has_column_privilege' in str(query):
                    owner.execute('ALTER TABLE ipam.address ENABLE ROW LEVEL SECURITY')
                    changes.append(True)
                return result

        with private_db(), psycopg.connect(autocommit=True) as owner, psycopg.connect(cursor_factory=PolicyChange) as reader:
            owner.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('policy-check','10.10.0.0/16')")
            owner.execute("""INSERT INTO ipam.address(vrf,ip) VALUES
                ('policy-check','10.10.32.4'), ('policy-check','10.10.32.5')""")
            owner.execute('CREATE ROLE policy_reader')
            owner.execute('GRANT USAGE ON SCHEMA ipam TO policy_reader')
            owner.execute('GRANT SELECT(vrf,ip) ON ipam.address TO policy_reader')
            owner.execute('GRANT SELECT(vrf,mandatory,network) ON ipam.observation_scope TO policy_reader')
            owner.execute("CREATE POLICY single_host ON ipam.address FOR SELECT TO policy_reader USING (ip='10.10.32.4')")
            owner.execute("SET lock_timeout='1s'")
            reader.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            reader.execute('SET LOCAL ROLE policy_reader')
            report = observations._diagnostic_limits(reader, 'policy-check', IPv4Network('10.10.32.0/24'))
            self.assertEqual(changes, [True])
            self.assertEqual(report, {'status': 'NOT_CHECKED', 'scope_limit': 32})

    def test_inspect_replacement_never_reports_partial_inventory_during_policy_change(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import accounts, observations

        # A dedicated test cluster keeps the changed policy out of all other cases.
        with private_db(), psycopg.connect() as owner, psycopg.connect(autocommit=True) as reader:
            with owner.transaction():
                accounts.install(owner)
                accounts.bootstrap(owner, token_urlsafe(24))
            owner.autocommit = True
            invoke('install')
            owner.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('policy-check','10.10.0.0/16')")
            owner.execute("""INSERT INTO ipam.address(vrf,ip) VALUES
                ('policy-check','10.10.32.4'), ('policy-check','10.10.32.5')""")
            owner.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT k,k,'policy-check','10.10.32.0/24' FROM unnest(ARRAY['old','new']) k""")
            owner.execute("""INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope""")
            owner.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT scope_id,now()-interval '31 days',now(),now(),'COMPLETE','OK' FROM ipam.observation_scope""")
            owner.execute('CREATE ROLE policy_reader')
            owner.execute('GRANT USAGE ON SCHEMA ipam TO policy_reader')
            owner.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO policy_reader')
            owner.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO policy_reader')
            owner.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO policy_reader')
            owner.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO policy_reader')
            owner.execute('GRANT SELECT ON ipam.observation_scope TO policy_reader')
            owner.execute('GRANT SELECT(scope_id,start_at,end_at,completed_at,quality) ON ipam.coverage_interval TO policy_reader')
            owner.execute('GRANT SELECT(vrf,ip) ON ipam.address TO policy_reader')
            owner.execute("CREATE POLICY single_host ON ipam.address FOR SELECT TO policy_reader USING (ip='10.10.32.4')")
            owner.execute("SET lock_timeout='1s'")
            (at,), = owner.execute('SELECT min(end_at) FROM ipam.coverage_interval').fetchall()
            args = Namespace(operation='inspect-replacement', vrf='policy-check', old_scope='old', new_scope='new',
                             as_of=[at.isoformat()])
            with reader.transaction():
                reader.execute('SET LOCAL ROLE policy_reader')
                full = observations._execute(reader, args)
                self.assertEqual((full['status'], full['overlap']['shared_count']), ('ALIGNED', 2))

            overlap = observations._replacement_overlap

            def change_policy(*params):
                owner.execute('ALTER TABLE ipam.address ENABLE ROW LEVEL SECURITY')
                return overlap(*params)

            with patch.object(observations, '_replacement_overlap', side_effect=change_policy) as hook:
                with self.assertRaisesRegex(observations.Refused, 'OPERATION_FAILED'), reader.transaction():
                    reader.execute('SET LOCAL ROLE policy_reader')
                    partial = observations._execute(reader, args)
                    self.fail((partial['status'], partial['overlap']['shared_count']))
                hook.assert_called_once()
            with reader.transaction():
                reader.execute('SET LOCAL ROLE policy_reader')
                self.assertEqual(reader.execute('SELECT count(ip) FROM ipam.address').fetchone(), (1,))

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
            self.assertEqual('INSTALL_REQUIRED', invoke('inspect-events', '--scope', 'test', 'absent', status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke('inspect-coverage', '--scope', 'test', 'absent', status=1))
            sample = ('inspect-source', *scope_options('test'), '--kind', 'events', 'absent')
            batch = ('batch-status', '--scope', 'test', '--ticket', 'NOC-33', '--kind', 'events', '--sha256', 'a' * 64)
            self.assertEqual('INSTALL_REQUIRED', invoke(*batch, status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke(*sample, status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke('scope-status', '--scope', 'test', status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke('scope-status', '--scope', 'test', '--gaps', status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke('scope-status', '--scope', 'test', '--faults', status=1))
            replacement = ('inspect-replacement', '--vrf', 'core', '--old-scope', 'old', '--new-scope', 'new')
            self.assertEqual('INSTALL_REQUIRED', invoke(*replacement, status=1))
            address = ('address-coverage', '--vrf', 'core', '--ip', '10.10.32.4')
            self.assertEqual('INSTALL_REQUIRED', invoke(*address, status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke(*address, '--gaps', status=1))
            block = ('block-coverage', '--vrf', 'core', '--cidr', '10.10.32.0/24', '--gaps')
            self.assertEqual('INSTALL_REQUIRED', invoke(*block, status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke(*block, '--assume-recovered', 'test', status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke(*block, '--repair-budget', '2', status=1))
            self.assertEqual('INSTALL_REQUIRED', invoke(*block, '--repair-target', '256', status=1))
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
            self.assertEqual('PROFILE_REQUIRED', invoke('inspect-events', '--scope', 'test', 'absent',
                                                        status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke('inspect-coverage', '--scope', 'test', 'absent',
                                                        status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*sample, status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*replacement, status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*batch, status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke('scope-status', '--scope', 'test', status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke('scope-status', '--scope', 'test', '--gaps', status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke('scope-status', '--scope', 'test', '--faults', status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*address, status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*address, '--gaps', status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*block, status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*block, '--assume-recovered', 'test', status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*block, '--repair-budget', '2', status=1, env=clean))
            self.assertEqual('PROFILE_REQUIRED', invoke(*block, '--repair-target', '256', status=1, env=clean))


def scope_options(scope, *, vrf='west-hq', cidr='10.10.32.0/24', freshness='300'):
    return ['--scope', scope, '--vrf', vrf, '--cidr', cidr,
            '--source', 'branch-flow', '--evidence-type', 'FLOW_SRC', '--freshness-seconds', freshness]


def registration(scope, **options):
    return ['register', '--ticket', 'NOC-32', *scope_options(scope, **options)]


def intake(kind, scope, path, *, status=0):
    return invoke(kind, '--scope', scope, '--ticket', 'NOC-33', str(path), status=status)


def interval(at, scope, quality='COMPLETE'):
    return {'scope_id': scope, 'start_at': (at - timedelta(days=31)).isoformat(), 'end_at': at.isoformat(),
            'completed_at': at.isoformat(), 'quality': quality, 'reason': 'OK' if quality == 'COMPLETE' else 'LINK_DOWN'}


def event(at, key, ip='10.10.32.4'):
    return {'source': 'branch-flow', 'vrf': 'west-hq', 'event_id': key, 'ip': ip, 'observed_at': at.isoformat()}


@unittest.skipUnless(find_spec('psycopg'), 'observation CLI requires psycopg')
class SourceDiagnostics(unittest.TestCase):
    def test_sparse_block_limits_without_the_cli_or_a_database(self):
        from collections import Counter
        from ipaddress import IPv4Network

        self.assertIsNotNone(find_spec('ops.source_diagnostics'))
        from ops.source_diagnostics import block_limits

        block = IPv4Network('10.10.32.0/24')
        left, right = block[4], block[5]
        # One inherited scope per ID, two occupied siblings and one inventory hole.
        weights = Counter({block.supernet(): 31, IPv4Network(left): 1,
                           IPv4Network(right): 1, IPv4Network(block[6]): 1})
        report, depths = block_limits(block, [left, right], weights)
        self.assertEqual(depths, {left: 32, right: 32})
        self.assertEqual(report, {'cidr': str(block), 'address_count': 2, 'scope_count': 33,
                                  'max_scopes_per_ip': 32, 'over_limit_ip_count': 0,
                                  'status': 'NARROW_BLOCK', 'suggested_prefix': 32})


@unittest.skipUnless(find_spec('psycopg'), 'observation CLI requires psycopg')
class RepairBudget(unittest.TestCase):
    def test_every_budget_matches_all_subsets_on_sparse_nested_inventory(self):
        from collections import Counter
        from ipaddress import IPv4Address, IPv4Network
        from itertools import combinations

        from ops.observations import _recovery_choices, _recovery_plan, _recovery_target

        # A broad shared root, duplicate CIDRs, nested siblings and a separate /31.
        policies = [('z', '0/29'), ('b', '0/30'), ('a', '0/30'), ('c', '1/32'),
                    ('f', '4/31'), ('d', '6/31'), ('e', '8/31')]
        networks = [(IPv4Network('10.10.32.' + cidr), {'scope_id': key}) for key, cidr in policies]
        ids = sorted(key for key, _ in policies)
        for hosts in [(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (0, 1, 3, 6, 8), (1, 4, 6, 8), (4, 5, 8, 9), (6, 7, 8, 9)]:
            needs = [{s['scope_id'] for net, s in networks if IPv4Address(f'10.10.32.{n}') in net} for n in hosts]
            groups = Counter(tuple(sorted(keys)) for keys in needs)
            # Score every subset against individual hosts without using the CIDR tree.
            scores = [(size, -sum(need.issubset(choice) for need in needs), choice)
                      for size in range(len(ids) + 1) for choice in combinations(ids, size)]
            choices = _recovery_choices(groups, networks, len(ids))
            for target in range(1, len(hosts) + 1):
                with self.subTest(hosts=hosts, target=target):
                    cost, negative_gain, keys = min(row for row in scores if -row[1] >= target)
                    self.assertEqual(_recovery_target(choices, target, 0), {
                        'target': target, 'status': 'REACHABLE', 'current_covered_count': 0,
                        'maximum_covered_count': len(hosts), 'minimum_scope_count': cost,
                        'scope_ids': list(keys), 'projected_covered_count': -negative_gain})
            for budget in range(1, len(ids) + 1):
                with self.subTest(hosts=hosts, budget=budget):
                    negative_gain, _, keys = min((neg, n, keys) for n, neg, keys in scores if n <= budget)
                    expected = {
                        'budget': budget, 'scope_ids': list(keys), 'newly_covered_count': -negative_gain,
                        'remaining_incomplete_count': len(hosts) + negative_gain}
                    self.assertEqual(_recovery_plan(choices, budget, len(hosts)), expected)
                    limited = _recovery_choices(groups, networks, budget)
                    self.assertEqual(_recovery_plan(limited, budget, len(hosts)), expected)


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
            db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES
                ('west-hq','10.10.0.0/16'), ('other','10.10.0.0/16')""")
            db.execute("INSERT INTO ipam.department VALUES ('HQ-ENG','개발')")
            db.execute("INSERT INTO ipam.pool VALUES ('west-hq','10.10.32.0/20','본사')")
            db.execute("INSERT INTO ipam.address(vrf,ip,pool_root) VALUES ('west-hq','10.10.32.4','10.10.32.0/20')")
            db.execute('''INSERT INTO ipam.pool_leaf VALUES
                ('west-hq','10.10.32.0/20','10.10.32.0/24','DELEGATED','HQ-ENG'),
                ('west-hq','10.10.32.0/20','10.10.33.0/24','FREE',NULL)''')
        invoke('install')

    def coverage_target(self, db, vrf):
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
        db.execute("INSERT INTO ipam.pool VALUES (%s,'10.10.32.0/24','test')", (vrf,))
        db.execute('''INSERT INTO ipam.pool_leaf VALUES
            (%s,'10.10.32.0/24','10.10.32.0/24','DELEGATED','HQ-ENG')''', (vrf,))
        (address,), = db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
            VALUES (%s,'10.10.32.4','10.10.32.0/24') RETURNING id''', (vrf,)).fetchall()
        return address

    def test_management_network_follows_registered_vrf_through_previews_and_intake(self):
        import psycopg

        vrf, scope, ip = 'managed-east', 'east-host', '172.20.255.255'
        cidr = ip + '/32'
        at = datetime(2025, 6, 1, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES
                ('managed-east','172.16.0.0/12'), ('managed-twin','172.20.255.255/32')""")
            db.execute("INSERT INTO ipam.pool VALUES (%s,'172.20.255.0/24','test')", (vrf,))
            db.execute('''INSERT INTO ipam.pool_leaf VALUES
                (%s,'172.20.255.0/24','172.20.255.0/24','DELEGATED','HQ-ENG')''', (vrf,))
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s), ('managed-twin',%s)", (vrf, ip, ip))
            events, coverage = Path(folder, 'events'), Path(folder, 'coverage')
            events.write_text(json.dumps(dict(event(at, 'east-1', ip), vrf=vrf)), encoding='utf-8')
            coverage.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            sample = ('inspect-source', *scope_options(scope, vrf=vrf, cidr=cidr), '--kind', 'events', str(events))
            check = invoke(*sample)
            self.assertEqual((check['would_accept'], check['diagnostic_limits']['address_count']), (1, 1))
            self.assertEqual(invoke(*registration(scope, vrf=vrf, cidr=cidr))['cidr'], cidr)

            point = ('address-coverage', '--vrf', vrf, '--ip', ip, '--as-of', at.isoformat())
            block = ('block-coverage', '--vrf', vrf, '--cidr', cidr, '--as-of', at.isoformat(), '--activity')
            status = ('scope-status', '--scope', scope, '--as-of', at.isoformat())
            self.assertEqual(invoke(*point, status=2)['scopes'][0]['scope_id'], scope)
            self.assertEqual(invoke(*status, status=2)['vrf'], vrf)
            self.assertEqual(invoke(*block, status=2)['activity']['unknown_count'], 1)
            preview = ('--scope', scope, '--preview-at', at.isoformat())
            event_args = ('inspect-events', '--scope', scope, str(events), '--activity-at', at.isoformat(),
                          '--activity-cidr')
            interval_args = ('inspect-coverage', *preview, str(coverage), '--impact-cidr')
            replay_args = ('inspect-replay', *preview, '--events', str(events), '--coverage', str(coverage), '--cidr')
            for command in (event_args, interval_args, replay_args):
                self.assertEqual(invoke(*command, '10.10.32.4/32', status=1), 'INVALID_INPUT')
                self.assertEqual(invoke(*command, '172.20.255.254/32', status=1), 'OUT_OF_SCOPE')
            self.assertEqual(invoke(*event_args, cidr)['activity_preview']['block']['newly_seen_count'], 1)
            self.assertEqual(invoke(*interval_args, cidr)['coverage_preview']['block']['newly_covered_count'], 1)
            projected = invoke(*replay_args, cidr)['replay_preview']['after_coverage']
            self.assertEqual((projected['seen_count'], projected['incomplete_count']), (1, 0))
            self.assertEqual(intake('events', scope, events)['accepted'], 1)
            self.assertEqual(intake('coverage', scope, coverage)['accepted'], 1)
            self.assertTrue(invoke(*status)['covered'])
            self.assertTrue(invoke(*point)['covered'])
            self.assertEqual(invoke(*block)['activity']['seen_count'], 1)
            twin = invoke('block-coverage', '--vrf', 'managed-twin', '--cidr', cidr, '--activity',
                          '--as-of', at.isoformat(), status=2)
            self.assertEqual((twin['no_scope_count'], twin['activity']['seen_count']), (1, 0))
            invoke(*registration('east-next', vrf=vrf, cidr=cidr))
            report = invoke('inspect-replacement', '--vrf', vrf, '--old-scope', scope, '--new-scope', 'east-next',
                            '--as-of', at.isoformat(), status=2)
            self.assertEqual((report['review_reasons'], report['overlap']['shared_count']), (['NEW_INCOMPLETE'], 1))

    def test_management_network_distinguishes_wrong_range_from_an_absent_vrf(self):
        import psycopg

        vrf = 'managed-wrong'
        with psycopg.connect(autocommit=True) as db:
            # Even a stale delegation and ledger host cannot authorize the old default network.
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'172.20.0.0/16')", (vrf,))
            db.execute("INSERT INTO ipam.pool VALUES (%s,'10.10.32.0/24','test')", (vrf,))
            db.execute('''INSERT INTO ipam.pool_leaf VALUES
                (%s,'10.10.32.0/24','10.10.32.0/24','DELEGATED','HQ-ENG')''', (vrf,))
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES (%s,'10.10.32.4')", (vrf,))
            for target in (vrf, 'managed-absent'):
                options = scope_options('managed-invalid', vrf=target)
                for command, missing in [
                        (('register', *options, '--ticket', 'T'), 'NOT_DELEGATED'),
                        (('inspect-source', *options, '--kind', 'events', 'absent'), 'NOT_DELEGATED'),
                        (('address-coverage', '--vrf', target, '--ip', '10.10.32.4'), 'UNKNOWN_ADDRESS'),
                        (('block-coverage', '--vrf', target, '--cidr', '10.10.32.4/32'), 'EMPTY_BLOCK')]:
                    with self.subTest(command=command):
                        self.assertEqual(invoke(*command, status=1), 'INVALID_INPUT' if target == vrf else missing)
            self.assertEqual(invoke('block-coverage', '--vrf', 'managed-absent', '--cidr', '10.10.32.4/32',
                                    '--assume-recovered', 'bad id', status=1), 'INVALID_INPUT')
            self.assertEqual(invoke('inspect-replacement', '--vrf', 'managed-absent', '--old-scope', 'a',
                                    '--new-scope', 'b', status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(db.execute('SELECT scope_id FROM ipam.observation_scope WHERE vrf=%s', (vrf,)).fetchall(), [])

    def test_management_network_rejects_a_receipted_scope_extending_outside_the_vrf(self):
        import psycopg

        vrf, scope = 'managed-legacy', 'legacy-wide'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                VALUES (%s,'branch-flow',%s,'10.0.0.0/8')''', (scope, vrf))
            db.execute("INSERT INTO ipam.observation_audit(ticket,operation,scope_id) VALUES ('T','register',%s)",
                       (scope,))
            # A broader, manually installed requirement must not disappear from an otherwise valid host check.
            for command in [('scope-status', '--scope', scope),
                            ('address-coverage', '--vrf', vrf, '--ip', '10.10.32.4'),
                            ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.4/32')]:
                with self.subTest(command=command):
                    self.assertEqual(invoke(*command, status=1), 'UNKNOWN_SCOPE')
            at = datetime(2025, 6, 1, tzinfo=UTC)
            for kind, row in [('events', dict(event(at, 'managed-legacy'), vrf=vrf)),
                              ('coverage', interval(at, scope))]:
                path = Path(folder, kind)
                path.write_text(json.dumps(row), encoding='utf-8')
                with self.subTest(kind=kind):
                    self.assertEqual(invoke('inspect-' + kind, '--scope', scope, str(path), status=1), 'UNKNOWN_SCOPE')
                    self.assertEqual(intake(kind, scope, path, status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])

    def test_block_coverage_groups_only_adjacent_inventory_with_identical_requirements(self):
        import psycopg

        vrf, cidr = 'block-review', '10.10.32.0/24'
        command = ('block-coverage', '--vrf', vrf, '--cidr', cidr)
        at = datetime(2025, 11, 2, 5, 30, 0, 123456, tzinfo=UTC)
        instant = ('--as-of', '2025-11-02T14:30:00.123456+09:00')
        since = at - timedelta(hours=720)

        def span(first, last, status, *scopes):
            return {'first_ip': f'10.10.32.{first}', 'last_ip': f'10.10.32.{last}',
                    'status': status, 'scope_ids': list(scopes)}

        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)  # .4
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM unnest(ARRAY[255,128,127,6,5,3,1,0]) ips(n)''',
                       (vrf, cidr))
            # No unregistered optional, foreign, or non-inventory scope may leak or block the read.
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                ('block-optional','hidden','block-review','10.10.32.0/24',false),
                ('block-foreign','hidden','other','10.10.32.0/24',true),
                ('block-hole','hidden','block-review','10.10.32.2/32',true)''')
            empty = invoke(*command, status=2)
            self.assertEqual(empty, invoke(*command, '--as-of', empty['as_of'], status=2))
            self.assertEqual((empty['scopes'], empty['no_scope_count']), ([], 9))
            invoke(*registration('block-left', vrf=vrf, cidr='10.10.32.0/25'))
            invoke(*registration('block-small', vrf=vrf, cidr='10.10.32.4/31'))
            invoke(*registration('block-host', vrf=vrf, cidr='10.10.32.5/32'))
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES ('block-left',%s,%s,%s,'COMPLETE','OK'), ('block-small',%s,%s,%s,'OUTAGE','PRIVATE')''',
                       (since, at, at, since, at, at))
            result = invoke(*command, *instant, '--gaps', status=2)
            self.assertEqual(result, {'operation': 'block-coverage', 'vrf': vrf, 'cidr': cidr,
                'as_of': at.isoformat(), 'window_start': since.isoformat(), 'covered': False,
                'address_count': 9, 'not_in_inventory_count': 247, 'incomplete_count': 4, 'no_scope_count': 2,
                'scopes': result['scopes'], 'ranges': [
                    span(0, 1, 'COVERED', 'block-left'), span(3, 3, 'COVERED', 'block-left'),
                    span(4, 4, 'INCOMPLETE', 'block-left', 'block-small'),
                    span(5, 5, 'INCOMPLETE', 'block-host', 'block-left', 'block-small'),
                    span(6, 6, 'COVERED', 'block-left'), span(127, 127, 'COVERED', 'block-left'),
                    span(128, 128, 'NO_SCOPE'), span(255, 255, 'NO_SCOPE')]})
            self.assertNotIn('PRIVATE', json.dumps(result))
            self.assertEqual([(s['scope_id'], s['coverage_reason']) for s in result['scopes']], [
                ('block-host', 'COVERAGE_GAP'), ('block-left', None), ('block-small', 'OUTAGE')])
            host = invoke('address-coverage', '--vrf', vrf, '--ip', '10.10.32.5', *instant, '--gaps', status=2)
            self.assertEqual(host['scopes'], result['scopes'])
            expected = db.execute('''SELECT host(a.ip), e.covered FROM ipam.address a
                CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s ORDER BY a.ip''', (at, vrf)).fetchall()
            actual = [(f'10.10.32.{n}', r['status'] == 'COVERED') for r in result['ranges']
                      for n in range(int(r['first_ip'].split('.')[-1]), int(r['last_ip'].split('.')[-1]) + 1)]
            self.assertEqual(actual, expected)
            # .4 only needs block-small; .5 also needs block-host. No scope at .128 and .255.
            impact = invoke(*command, *instant, '--gaps', '--impact', status=2)
            self.assertEqual(impact.pop('impact'), {
                'single_scope_count': 1, 'multi_scope_count': 1,
                'by_scope': [{'scope_id': 'block-small', 'affected_count': 2, 'sole_count': 1},
                             {'scope_id': 'block-host', 'affected_count': 1, 'sole_count': 0}],
                'shared_groups': [{'scope_ids': ['block-host', 'block-small'], 'address_count': 1}]})
            self.assertEqual(impact, result)
            suggested = invoke(*command, *instant, '--gaps', '--repair-budget', '2', status=2)
            self.assertEqual(suggested.pop('recovery_plan'), {
                'budget': 2, 'scope_ids': ['block-host', 'block-small'], 'newly_covered_count': 2,
                'remaining_incomplete_count': 2})  # .128 and .255 have no required scope.
            self.assertEqual(suggested, result)
            # Five IPs already qualify. Scope repair cannot cover the two without a policy.
            for target, status, keys, projected in [(5, 'ALREADY_MET', [], 5),
                                                    (6, 'REACHABLE', ['block-small'], 6),
                                                    (7, 'REACHABLE', ['block-host', 'block-small'], 7),
                                                    (8, 'UNREACHABLE', [], None)]:
                with self.subTest(target=target):
                    goal = invoke(*command, *instant, '--gaps', '--repair-target', str(target), status=2)
                    self.assertEqual(goal.pop('recovery_target'), {
                        'target': target, 'status': status, 'current_covered_count': 5, 'maximum_covered_count': 7,
                        'minimum_scope_count': None if projected is None else len(keys),
                        'scope_ids': keys, 'projected_covered_count': projected})
                    self.assertEqual(goal, result)
            for detail in result['scopes']:
                detail.pop('gaps')
                detail.pop('gaps_more')
            self.assertEqual(invoke(*command, *instant, status=2), result)
            narrow = invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/30', *instant)
            self.assertTrue(narrow['covered'])
            self.assertEqual((narrow['address_count'], narrow['not_in_inventory_count']), (3, 1))
            self.assertEqual(narrow['ranges'], result['ranges'][:2])
            self.assertEqual(narrow['scopes'], [result['scopes'][1]])
            healthy = invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/30', *instant, '--repair-budget', '1')
            self.assertEqual(healthy.pop('recovery_plan'), {
                'budget': 1, 'scope_ids': [], 'newly_covered_count': 0, 'remaining_incomplete_count': 0})
            self.assertEqual(healthy, narrow)
            # A sparse /30 has three inventory IPs. The real verdict remains healthy (exit 0).
            goal = invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/30', *instant, '--repair-target', '4')
            self.assertEqual(goal.pop('recovery_target'), {
                'target': 4, 'status': 'UNREACHABLE', 'current_covered_count': 3, 'maximum_covered_count': 3,
                'minimum_scope_count': None, 'scope_ids': [], 'projected_covered_count': None})
            self.assertEqual(goal, narrow)

    def test_block_activity_matches_sparse_ledger_without_applying_repair_assumptions(self):
        import psycopg

        vrf, scope, peer = 'read-activity', 'read-left', 'read-peer'
        at = datetime(2025, 11, 2, 6, 30, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/24')
        instant = ('--as-of', '2025-11-02T01:30:00.123456-05:00')
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)  # .4
            twin = self.coverage_target(db, 'read-twin')
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM unnest(ARRAY[0,1,3,5,6,7,128,255]) ips(n)''', (vrf,))
            db.execute('''INSERT INTO ipam.last_observation SELECT id,'branch-flow',%s FROM ipam.address
                WHERE vrf=%s AND ip IN ('10.10.32.0','10.10.32.5')''', (since, vrf))
            db.execute('''INSERT INTO ipam.last_observation SELECT id,'hidden-feed',%s FROM ipam.address
                WHERE id=%s OR (vrf=%s AND ip IN ('10.10.32.0','10.10.32.255'))''', (at, twin, vrf))
            unscoped = invoke(*command, *instant, '--activity', status=2)
            self.assertEqual(unscoped['no_scope_count'], 9)
            self.assertEqual(unscoped['activity'], {'seen_count': 3, 'seen_incomplete_count': 3,
                                                    'quiet_count': 0, 'unknown_count': 6})
            invoke(*registration(scope, vrf=vrf, cidr='10.10.32.0/25'))
            invoke(*registration(peer, vrf=vrf, cidr='10.10.32.4/30'))
            path = Path(folder, 'input.jsonl')
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            intake('coverage', scope, path)
            # .0 matches all three stores. .1 has only an older event behind a newer maximum;
            # .5 only a displaced sample. The twin must not make .4 positive.
            samples = [(0, at - tick), (0, at), (1, since), (1, at + tick), (3, since - tick),
                       (5, at + tick), (6, at + tick), (7, at)]
            rows = [dict(event(when, f'hidden-record-{i}', f'10.10.32.{host}'), vrf=vrf)
                    for i, (host, when) in enumerate(samples)]
            path.write_text('\n'.join(map(json.dumps, rows)), encoding='utf-8')
            self.assertEqual(intake('events', scope, path)['accepted'], len(rows))
            path.unlink()
            extras = ('--gaps', '--impact', '--assume-recovered', peer, '--repair-budget', '1', '--repair-target', '7')
            plain = invoke(*command, *instant, *extras, status=2)
            result = invoke(*command, *instant, *extras, '--activity', status=2)
            self.assertEqual(result['as_of'], at.isoformat())
            self.assertEqual(result['recovery_preview']['remaining_incomplete_count'], 2)
            self.assertEqual((result['incomplete_count'], result['no_scope_count']), (6, 2))
            totals = result.pop('activity')
            self.assertEqual(result, plain)
            self.assertEqual(totals, {'seen_count': 5, 'quiet_count': 1, 'unknown_count': 3, 'seen_incomplete_count': 3})
            self.assertNotIn('hidden-', json.dumps(result))
            for when in (at, at + tick, at - timedelta(hours=1)):
                report = invoke(*command, '--activity', '--as-of', when.isoformat(), status=2)
                evidence = db.execute('''SELECT e.activity,e.covered FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s''', (when, vrf)).fetchall()
                self.assertEqual(report['activity'], {
                    'seen_count': sum(state == 'SEEN' for state, _ in evidence),
                    'quiet_count': evidence.count(('QUIET', True)), 'unknown_count': evidence.count(('UNKNOWN', False)),
                    'seen_incomplete_count': evidence.count(('SEEN', False))})
            self.assertEqual(invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/32', *instant,
                                    '--activity')['activity'], {'seen_count': 1, 'quiet_count': 0, 'unknown_count': 0,
                                                                'seen_incomplete_count': 0})
            self.assertEqual(invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.2/32', '--activity',
                                    status=1), 'EMPTY_BLOCK')
            self.assertEqual(invoke(*command, *instant, *instant, '--activity', status=1), 'INVALID_INPUT')
            for invalid in [('address-coverage', '--vrf', vrf, '--ip', '10.10.32.0', '--activity'),
                            ('scope-status', '--scope', scope, '--activity'), (*command, '--activ')]:
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *invalid], env=operator_env(),
                                      capture_output=True, timeout=20, check=False)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(invalid[-1].encode(), proc.stderr)

    def test_block_activity_binds_current_db_instant_in_one_read_only_history_query(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        calls = []

        class Traced(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                calls.append((query, params))
                return super().execute(query, params, **kwargs)

        vrf, scope = 'block-activity-db', 'block-activity-scope'
        args = Namespace(operation='block-coverage', vrf=vrf, cidr='10.10.32.0/24')
        with psycopg.connect(autocommit=True) as db, psycopg.connect(autocommit=True, cursor_factory=Traced) as reader:
            address = self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            db.execute('CREATE ROLE block_activity_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO block_activity_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO block_activity_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO block_activity_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO block_activity_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO block_activity_reader')
            db.execute('GRANT SELECT(vrf,ip) ON ipam.address TO block_activity_reader')
            db.execute('''GRANT SELECT(scope_id,source,vrf,network,evidence_type,freshness_seconds,mandatory)
                          ON ipam.observation_scope TO block_activity_reader''')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality)
                          ON ipam.coverage_interval TO block_activity_reader''')

            def read(activity):
                args.activity = activity
                calls.clear()
                with reader.transaction():
                    reader.execute('SET LOCAL ROLE block_activity_reader')
                    reader.execute("SET LOCAL TIME ZONE 'America/New_York'")
                    result = observations._execute(reader, args)
                    self.assertEqual(reader.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                return result

            self.assertNotIn('activity', read(False))
            cost = len(calls)
            for grant in ['GRANT SELECT(id) ON ipam.address TO block_activity_reader',
                          'GRANT SELECT(address_id,observed_at) ON ipam.observation_event TO block_activity_reader',
                          'GRANT SELECT(address_id,seen_at) ON ipam.last_observation TO block_activity_reader',
                          'GRANT SELECT(address_id,seen_at) ON ipam.observation_legacy TO block_activity_reader']:
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    read(True)
                db.execute(grant)
            first = read(True)
            self.assertEqual(len(calls), cost + 1)
            self.assertEqual(first['activity']['unknown_count'], 1)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM generate_series(0,255) n WHERE n<>4''', (vrf, args.cidr))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'read-peer-'||n,'other',%s,('10.10.32.0'::inet+n)::cidr FROM generate_series(0,30) n''', (vrf,))
            with self.assertRaisesRegex(observations.Refused, '^UNKNOWN_SCOPE$'):
                read(True)
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s AND scope_id<>%s''', (vrf, scope))
            db.execute("INSERT INTO ipam.last_observation VALUES (%s,'private-source',now())", (address,))
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES (%s, now()-interval '31 days',now(),now(),'COMPLETE','OK')''', (scope,))
            live = read(True)
            self.assertEqual(len(calls), cost + 1)
            history, = [p for q, p in calls if 'ipam.observation_event' in str(q)]
            self.assertEqual(history['at'].isoformat(), live['as_of'])
            self.assertEqual(history['since'].isoformat(), live['window_start'])
            self.assertEqual(len(set(history['ips'])), 256)
            self.assertEqual(live['activity'], {'seen_count': 1, 'quiet_count': 225, 'unknown_count': 30,
                                                'seen_incomplete_count': 1})
            args.as_of = [live['as_of']]
            self.assertEqual(read(True), live)
            invoke(*registration('read-overflow', vrf=vrf))
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                read(True)

    def test_block_impact_predicts_real_repairs_without_counting_shared_hosts_twice(self):
        import psycopg

        vrf = 'block-impact'
        at = datetime(2025, 6, 1, 12, 0, 0, 123456, tzinfo=UTC)
        since = at - timedelta(hours=720)
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/28', '--as-of', at.isoformat())
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)  # Includes .4; leave .2 outside inventory.
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(0,11) n WHERE n NOT IN (2,4)''',
                       (vrf,))
            for key, suffix in [('z-wide', '0/29'), ('a-inner', '0/30'), ('b-tip', '0/32'), ('n-ok', '1/32'),
                                ('m-one', '8/32'), ('f-one', '9/32'), ('ok-only', '10/32')]:
                invoke(*registration(key, vrf=vrf, cidr='10.10.32.' + suffix))

            def repair(key):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,now(),'COMPLETE','OK')''', (key, since, at))

            def covered():
                return {ip for ip, in db.execute('''SELECT host(a.ip) FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s AND e.covered''', (at, vrf))}

            repair('n-ok')  # .1 and .3 have different memberships but the same two blockers.
            repair('ok-only')
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT 'z-wide',%s,%s,%s,q,'PRIVATE' FROM (VALUES ('DELAYED'),('OUTAGE')) f(q)''', (since, at, at))
            plain = invoke(*command, status=2)
            result = invoke(*command, '--impact', status=2)
            impact = result.pop('impact')
            self.assertEqual(result, plain)
            self.assertEqual((result['incomplete_count'], result['no_scope_count']), (10, 1))
            self.assertEqual((impact['single_scope_count'], impact['multi_scope_count']), (6, 3))
            self.assertEqual([(s['scope_id'], s['sole_count'], s['affected_count']) for s in impact['by_scope']],
                             [('z-wide', 4, 7), ('f-one', 1, 1), ('m-one', 1, 1), ('a-inner', 0, 3), ('b-tip', 0, 1)])
            self.assertEqual(impact['shared_groups'], [
                {'scope_ids': ['a-inner', 'z-wide'], 'address_count': 2},
                {'scope_ids': ['a-inner', 'b-tip', 'z-wide'], 'address_count': 1}])
            before = covered()
            self.assertEqual(before, {'10.10.32.10'})

            def simulate(*keys):
                flags = [arg for key in keys for arg in ('--assume-recovered', key)]
                result = invoke(*command, *flags, status=2)
                prediction = result.pop('recovery_preview')
                self.assertEqual(result, plain)
                return prediction

            preview = simulate('z-wide', 'a-inner')
            self.assertEqual(preview, {
                'newly_covered_count': 6, 'remaining_incomplete_count': 4,
                'steps': [
                    {'scope_id': 'z-wide', 'newly_covered_count': 4, 'remaining_incomplete_count': 6,
                     'newly_covered_ranges': [{'first_ip': '10.10.32.4', 'last_ip': '10.10.32.7'}]},
                    {'scope_id': 'a-inner', 'newly_covered_count': 2, 'remaining_incomplete_count': 4,
                     'newly_covered_ranges': [{'first_ip': '10.10.32.1', 'last_ip': '10.10.32.1'},
                                              {'first_ip': '10.10.32.3', 'last_ip': '10.10.32.3'}]}],
                'remaining_impact': {'single_scope_count': 3, 'multi_scope_count': 0, 'shared_groups': [],
                                     'by_scope': [{'scope_id': key, 'sole_count': 1, 'affected_count': 1}
                                                  for key in ('b-tip', 'f-one', 'm-one')]}})
            reverse = simulate('a-inner', 'z-wide')
            self.assertEqual([s['newly_covered_count'] for s in reverse['steps']], [0, 6])
            self.assertEqual(reverse['steps'][0]['newly_covered_ranges'], [])
            self.assertEqual(reverse['remaining_impact'], preview['remaining_impact'])
            # Removing one blocker merges two previously distinct sets of outstanding requirements.
            tip = simulate('b-tip')
            self.assertEqual(tip['remaining_impact']['shared_groups'], [
                {'scope_ids': ['a-inner', 'z-wide'], 'address_count': 3}])
            self.assertEqual(tip['remaining_incomplete_count'], 10)
            all_scopes = simulate('a-inner', 'b-tip', 'z-wide', 'm-one', 'f-one')
            self.assertEqual(all_scopes['remaining_incomplete_count'], 1)  # .11 still has NO_SCOPE.
            for row in impact['by_scope']:
                with self.subTest(scope=row['scope_id']), db.transaction(force_rollback=True):
                    repair(row['scope_id'])
                    self.assertEqual(len(covered() - before), row['sole_count'])
            repair('z-wide')
            self.assertEqual(covered() - before, {f'10.10.32.{n}' for n in (4, 5, 6, 7)})
            repair('a-inner')
            self.assertEqual(covered() - before, {f'10.10.32.{n}' for n in (1, 3, 4, 5, 6, 7)})
            actual = invoke(*command, '--impact', status=2)
            self.assertEqual((actual['incomplete_count'], actual['impact']),
                             (preview['remaining_incomplete_count'], preview['remaining_impact']))
            for key in ('b-tip', 'f-one', 'm-one'):
                repair(key)
            remaining = invoke(*command, '--impact', status=2)
            self.assertEqual(remaining['impact'], all_scopes['remaining_impact'])
            self.assertEqual((remaining['incomplete_count'], remaining['no_scope_count']), (1, 1))
            self.assertEqual(remaining['impact'], {'single_scope_count': 0, 'multi_scope_count': 0,
                                                   'by_scope': [], 'shared_groups': []})

    def test_block_repair_budget_can_beat_the_top_single_repairs(self):
        import psycopg

        vrf = 'repair-budget'
        at = datetime(2025, 6, 1, 12, 0, 0, 123456, tzinfo=UTC)
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/28', '--as-of', at.isoformat(), '--impact')
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(0,14) n WHERE n NOT IN (4,12)''',
                       (vrf,))
            # The first eight IPs need both feeds. The two /31s can each clear two on their own.
            for key, suffix in [('pair-z', '0/29'), ('pair-a', '0/29'), ('solo-z', '8/31'), ('solo-a', '10/31')]:
                invoke(*registration(key, vrf=vrf, cidr='10.10.32.' + suffix))
            baseline = invoke(*command, status=2)
            self.assertEqual([s['sole_count'] for s in baseline['impact']['by_scope']], [2, 2, 0, 0])
            self.assertEqual((baseline['no_scope_count'], baseline['not_in_inventory_count']), (2, 2))
            self.assertEqual((baseline['address_count'], baseline['incomplete_count']), (14, 14))
            for budget, keys, gain in [(1, ['solo-a'], 2), (2, ['pair-a', 'pair-z'], 8),
                                       (3, ['pair-a', 'pair-z', 'solo-a'], 10),
                                       (32, ['pair-a', 'pair-z', 'solo-a', 'solo-z'], 12)]:
                with self.subTest(budget=budget), db.transaction(force_rollback=True):
                    report = invoke(*command, '--repair-budget', str(budget), status=2)
                    plan = report.pop('recovery_plan')
                    self.assertEqual(report, baseline)
                    self.assertEqual(plan, {'budget': budget, 'scope_ids': keys, 'newly_covered_count': gain,
                                            'remaining_incomplete_count': 14 - gain})
                    # Aim just below the best gain, even when the comparison budget is too small.
                    goal = invoke(*command, '--repair-budget', '1', '--repair-target', str(gain - 1), status=2)
                    self.assertEqual(goal.pop('recovery_plan')['scope_ids'], ['solo-a'])
                    target = goal.pop('recovery_target')
                    self.assertEqual(goal, baseline)
                    self.assertEqual((target['minimum_scope_count'], target['scope_ids']), (len(keys), keys))
                    db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                        SELECT k,%s,%s,now(),'COMPLETE','OK' FROM unnest(%s::text[]) k''',
                               (at - timedelta(hours=720), at, plan['scope_ids']))
                    (covered,), = db.execute('''SELECT count(*) FROM ipam.address a
                        CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s AND e.covered''', (at, vrf)).fetchall()
                    self.assertEqual(covered, plan['newly_covered_count'])
                    self.assertEqual(covered, target['projected_covered_count'])

    def test_block_repair_budget_requires_one_bounded_decimal_count(self):
        import psycopg

        vrf = 'repair-limit'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.4/32', '--repair-budget')
        for value in ('0', '33', '-1', '01', '+1', '１', '1 ', '1_0', '1.5', ''):
            with self.subTest(value=value):
                self.assertEqual(invoke(*command, value, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*command, '1', '--repair-budget', '2', status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*command, '1', status=2)['recovery_plan'], {
            'budget': 1, 'scope_ids': [], 'newly_covered_count': 0, 'remaining_incomplete_count': 1})

    def test_block_repair_target_requires_one_canonical_total(self):
        import psycopg

        vrf = 'target-limit'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.4/32', '--repair-target')
        for value in ('0', '257', '-1', '01', '+1', '１', '1 ', '1_0', '1.5', ''):
            with self.subTest(value=value):
                self.assertEqual(invoke(*command, value, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*command, '1', '--repair-target', '1', status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*command, '1', status=2)['recovery_target'], {
            'target': 1, 'status': 'UNREACHABLE', 'current_covered_count': 0, 'maximum_covered_count': 0,
            'minimum_scope_count': None, 'scope_ids': [], 'projected_covered_count': None})

    def test_block_recovery_sorts_tied_remaining_groups_by_scope_ids_not_ip(self):
        import psycopg

        vrf = 'repair-ties'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                VALUES (%s,'10.10.32.5','10.10.32.0/24')''', (vrf,))
        for key, suffix in [('repair', '0/24'), ('both', '4/31'), ('z-low', '4/32'), ('a-high', '5/32')]:
            invoke(*registration(key, vrf=vrf, cidr='10.10.32.' + suffix))
        report = invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.4/31', '--impact',
                        '--assume-recovered', 'repair', status=2)
        self.assertEqual(report['impact']['shared_groups'], [
            {'scope_ids': ['a-high', 'both', 'repair'], 'address_count': 1},
            {'scope_ids': ['both', 'repair', 'z-low'], 'address_count': 1}])
        self.assertEqual(report['recovery_preview']['remaining_impact']['shared_groups'], [
            {'scope_ids': ['a-high', 'both'], 'address_count': 1},
            {'scope_ids': ['both', 'z-low'], 'address_count': 1}])

    def test_block_recovery_rejects_duplicate_invalid_and_unrelated_scopes_without_partial_results(self):
        import psycopg

        vrf = 'repair-plan'
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/24', '--impact', '--gaps')
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                ('plan-optional','hidden','repair-plan','10.10.32.0/24',false),
                ('plan-foreign','hidden','other','10.10.32.0/24',true)''')
            invoke(*registration('plan-hole', vrf=vrf, cidr='10.10.32.5/32'))
            self.assertEqual(invoke(*command, '--assume-recovered', 'plan-hole', status=1), 'NOT_A_BLOCKER')
            invoke(*registration('plan-ok', vrf=vrf))
            invoke(*registration('plan-bad', vrf=vrf))
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES ('plan-ok',now()-interval '31 days',now(),now(),'COMPLETE','OK')''')
            first = (*command, '--assume-recovered', 'plan-bad')
            for name in ('plan-optional', 'plan-foreign', 'plan-hole', 'plan-ok', 'plan-missing', 'Plan-bad'):
                with self.subTest(name=name):
                    self.assertEqual(invoke(*first, '--assume-recovered', name, status=1), 'NOT_A_BLOCKER')
            for name in ('plan-bad', '', 'plan-bad ', 'a' * 65, 'a\n'):
                with self.subTest(name=name):
                    self.assertEqual(invoke(*first, '--assume-recovered', name, status=1), 'INVALID_INPUT')
            too_many = [arg for i in range(33) for arg in ('--assume-recovered', f'plan-{i}')]
            self.assertEqual(invoke(*command, *too_many, status=1), 'INVALID_INPUT')

    def test_block_coverage_requires_a_single_canonical_nonempty_target(self):
        import psycopg

        vrf, cidr = 'block-args', '10.10.32.4/32'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
        command = ('block-coverage', '--vrf', vrf, '--cidr', cidr)
        result = invoke(*command, status=2)
        self.assertEqual((result['address_count'], result['no_scope_count'], result['not_in_inventory_count']),
                         (1, 1, 0))
        for duplicate in [('--cidr', '10.10.32.0/24'), ('--vrf', 'west-hq'),
                          ('--as-of', '2025-01-31T00:00:00Z', '--as-of', '2025-02-01T00:00:00Z')]:
            with self.subTest(duplicate=duplicate):
                self.assertEqual(invoke(*command, *duplicate, status=1), 'INVALID_INPUT')
        for invalid in ['10.10.32.0/23', '10.10.32.4/24', '10.10.32.4', '10.10.32.0/255.255.255.0',
                        '10.10.32.0/024', '10.11.0.0/24', '::/128', '10.10.32.0/24 ']:
            with self.subTest(invalid=invalid):
                self.assertEqual(invoke('block-coverage', '--vrf', vrf, '--cidr', invalid, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke('block-coverage', '--vrf', 'West', '--cidr', cidr, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/30', status=1), 'EMPTY_BLOCK')
        self.assertEqual(invoke(*command, '--as-of', '9999-12-31T00:00:00Z', status=1), 'INVALID_INPUT')

    def test_block_coverage_uses_one_snapshot_for_membership_and_repair(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        vrf, scope = 'block-snapshot', 'block-original'
        args = Namespace(operation='block-coverage', vrf=vrf, cidr='10.10.32.0/24', gaps=True,
                         as_of=['2025-12-01T00:00:00.000001Z'], impact=True, activity=True)
        with psycopg.connect(autocommit=True) as writer, psycopg.connect(autocommit=True) as reader:
            self.coverage_target(writer, vrf)
            invoke(*registration(scope, vrf=vrf))
            classify = observations._coverage

            def change(db, scopes, **kwargs):
                self.assertEqual(scopes, [scope])
                with writer.transaction():
                    writer.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                        VALUES (%s,'2025-10-31 00:00Z','2025-12-02 00:00Z',now(),'COMPLETE','OK')''', (scope,))
                    writer.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                        VALUES (%s,'10.10.32.5','10.10.32.0/24')''', (vrf,))
                    writer.execute('''INSERT INTO ipam.last_observation
                        SELECT id,'other','2025-12-01 00:00Z' FROM ipam.address WHERE vrf=%s''', (vrf,))
                    writer.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        VALUES ('block-new','feed',%s,'10.10.32.5/32')''', (vrf,))
                    writer.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                        VALUES ('TEST','register','block-new')''')
                return classify(db, scopes, **kwargs)

            with reader.transaction():
                baseline = observations._execute(reader, args)
            with reader.transaction(), patch.object(observations, '_coverage', change):
                args.assume_recovered = [scope]
                args.repair_budget = 1
                args.repair_target = 1
                before = observations._execute(reader, args)
            self.assertEqual(before.pop('recovery_target')['scope_ids'], [scope])
            self.assertEqual(before.pop('recovery_plan')['scope_ids'], [scope])
            self.assertEqual(before.pop('recovery_preview')['remaining_incomplete_count'], 0)
            self.assertEqual(before, baseline)
            with reader.transaction(), self.assertRaisesRegex(observations.Refused, '^NOT_A_BLOCKER$'):
                observations._execute(reader, args)
            args.assume_recovered = None
            with reader.transaction():
                after = observations._execute(reader, args)
            self.assertEqual(after['recovery_plan']['scope_ids'], ['block-new'])
            self.assertEqual(after['recovery_target']['status'], 'ALREADY_MET')
            self.assertEqual(before['as_of'], after['as_of'])
            self.assertEqual((before['address_count'], after['address_count']), (1, 2))
            self.assertEqual(before['activity'], {'seen_count': 0, 'quiet_count': 0, 'unknown_count': 1,
                                                  'seen_incomplete_count': 0})
            self.assertEqual(after['activity'], {'seen_count': 2, 'quiet_count': 0, 'unknown_count': 0,
                                                 'seen_incomplete_count': 1})
            self.assertEqual([(r['first_ip'], r['status']) for r in before['ranges']], [('10.10.32.4', 'INCOMPLETE')])
            self.assertEqual([(r['first_ip'], r['status']) for r in after['ranges']],
                             [('10.10.32.4', 'COVERED'), ('10.10.32.5', 'INCOMPLETE')])
            self.assertEqual([(s['scope_id'], len(s['gaps'])) for s in before['scopes']], [(scope, 1)])
            self.assertEqual([(s['scope_id'], len(s['gaps'])) for s in after['scopes']], [('block-new', 1), (scope, 0)])
            for report, key in [(before, scope), (after, 'block-new')]:
                self.assertEqual(report['impact']['by_scope'], [{'scope_id': key, 'affected_count': 1, 'sole_count': 1}])

    def test_block_coverage_caps_distinct_scopes_across_the_whole_target(self):
        import psycopg

        vrf = 'block-limit'
        command = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/24', '--gaps')
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(0,31) n WHERE n<>4''', (vrf,))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'single-' || n,'feed',%s,('10.10.32.0'::inet+n)::cidr FROM generate_series(0,32) n''', (vrf,))
            self.assertEqual(invoke(*command, status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(invoke(*command, '--impact', status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(invoke(*command, '--assume-recovered', 'single-0', status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(invoke(*command, '--repair-budget', '1', status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(invoke(*command, '--repair-target', '1', status=1), 'UNKNOWN_SCOPE')
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s''', (vrf,))
            before = db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone()
            report = invoke(*command, status=2)  # .32 has a scope but no inventory yet.
            self.assertEqual([r['scope_ids'] for r in report['ranges']], [[f'single-{n}'] for n in range(32)])
            self.assertEqual(len(report['scopes']), 32)
            half = invoke(*command, '--repair-budget', '16', status=2)['recovery_plan']
            self.assertEqual(half['scope_ids'], sorted(f'single-{n}' for n in range(32))[:16])
            self.assertEqual((half['newly_covered_count'], half['remaining_incomplete_count']), (16, 16))
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root) VALUES (%s,'10.10.32.32','10.10.32.0/24')''', (vrf,))
            self.assertEqual(invoke(*command, status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(invoke(*command, '--impact', status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(invoke(*command, '--assume-recovered', 'single-0', status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(invoke(*command, '--repair-budget', '32', status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(invoke(*command, '--repair-target', '1', status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(before, db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone())

    def test_address_coverage_matches_all_required_scopes_not_only_the_longest_prefix(self):
        import psycopg

        vrf, ip = 'nested', '10.10.32.4'
        command = ('address-coverage', '--vrf', vrf, '--ip', ip)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            address = self.coverage_target(db, vrf)
            # Optional, foreign and non-containing scopes must neither qualify nor block this address.
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                ('not-required','hidden','nested','10.10.32.0/24',false),
                ('elsewhere','hidden','other','10.10.32.0/24',true),
                ('neighbour','hidden','nested','10.10.32.128/25',true)''')

            def check(reason):
                result = invoke(*command, status=2 if reason else 0)
                at = datetime.fromisoformat(result['as_of'])
                expected = db.execute('SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)',
                                      (address, at)).fetchone()
                self.assertEqual((result['covered'], result['coverage_reason']), expected)
                self.assertEqual(result, {'operation': command[0], 'vrf': vrf, 'ip': ip, 'as_of': at.isoformat(),
                                          'window_start': (at - timedelta(hours=720)).isoformat(),
                                          'covered': reason is None, 'coverage_reason': reason,
                                          'scopes': result['scopes']})
                return result['scopes']

            self.assertEqual(check('NO_SCOPE'), [])
            invoke(*registration('wide', vrf=vrf))
            invoke(*registration('host', vrf=vrf, cidr=ip + '/32'))
            path = Path(folder, 'coverage.jsonl')

            def apply(scope, quality='COMPLETE'):
                (now,), = db.execute('SELECT clock_timestamp()').fetchall()
                path.write_text(json.dumps(interval(now, scope, quality)), encoding='utf-8')
                intake('coverage', scope, path)

            apply('wide', 'OUTAGE')
            host, wide = check('COVERAGE_GAP')
            self.assertEqual([host['scope_id'], wide['scope_id']], ['host', 'wide'])
            self.assertEqual([host['coverage_reason'], wide['coverage_reason']], ['COVERAGE_GAP', 'OUTAGE'])
            apply('host')
            host, wide = check('OUTAGE')
            self.assertTrue(host['covered'])
            self.assertIsNotNone(wide['fault'])
            for item in (host, wide):
                single = invoke('scope-status', '--scope', item['scope_id'], status=0 if item['covered'] else 2)
                self.assertEqual(item, {k: v for k, v in single.items()
                                        if k not in ('operation', 'vrf', 'as_of', 'window_start')})
            apply('wide')
            self.assertEqual([item['covered'] for item in check(None)], [True, True])

    def test_address_gaps_explain_each_scope_without_changing_the_summary(self):
        import psycopg

        vrf, ip = 'address-gaps', '10.10.32.4'
        at = datetime(2025, 11, 2, 5, 30, 0, 123456, tzinfo=UTC)
        since, split = at - timedelta(hours=720), at - timedelta(hours=1)
        tick = timedelta(microseconds=1)
        command = ('address-coverage', '--vrf', vrf, '--ip', ip, '--as-of', '2025-11-02T14:30:00.123456+09:00')
        with psycopg.connect(autocommit=True) as db:
            address = self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                ('gaps-optional','hidden','address-gaps','10.10.32.0/24',false),
                ('gaps-next','hidden','address-gaps','10.10.32.128/25',true),
                ('gaps-foreign','hidden','other','10.10.32.0/24',true)''')
            empty = invoke(*command, '--gaps', status=2)
            self.assertEqual(empty, invoke(*command, status=2))
            self.assertEqual((empty['coverage_reason'], empty['scopes']), ('NO_SCOPE', []))
            invoke(*registration('gaps-wide', vrf=vrf))
            invoke(*registration('gaps-host', vrf=vrf, cidr=ip + '/32'))
            invoke(*registration('gaps-mid', vrf=vrf, cidr='10.10.32.0/25'))

            def add(scope, lo, hi, done, quality='COMPLETE'):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,%s,%s)''',
                           (scope, lo, hi, done, quality, 'OK' if quality == 'COMPLETE' else 'PRIVATE_NOTE'))

            add('gaps-wide', since, at, at, 'OUTAGE')
            add('gaps-wide', since, at, at)  # Equal completion cannot repair an outage.
            add('gaps-wide', since, split, at + tick)
            add('gaps-host', since, split, split)
            add('gaps-host', split + tick, at, at)
            add('gaps-mid', since, at, at)
            plain = invoke(*command, status=2)
            result = invoke(*command, '--gaps', status=2)
            self.assertEqual(result['as_of'], at.isoformat())
            self.assertEqual((result['covered'], result['coverage_reason']), db.execute(
                'SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)', (address, at)).fetchone())
            self.assertNotIn('PRIVATE_NOTE', json.dumps(result))
            self.assertEqual([(s['scope_id'], s['coverage_reason']) for s in result['scopes']],
                             [('gaps-host', 'COVERAGE_GAP'), ('gaps-mid', None), ('gaps-wide', 'OUTAGE')])
            self.assertEqual([s['gaps'] for s in result['scopes']], [
                [{'start_at': split.isoformat(), 'end_at': (split + tick).isoformat(),
                  'start_inclusive': False, 'end_inclusive': False}], [],
                [{'start_at': split.isoformat(), 'end_at': at.isoformat(),
                  'start_inclusive': False, 'end_inclusive': True}]])
            for item in result['scopes']:
                single = invoke('scope-status', '--scope', item['scope_id'], '--gaps', '--as-of', at.isoformat(),
                                status=0 if item['covered'] else 2)
                self.assertEqual(item, {k: v for k, v in single.items()
                                        if k not in ('operation', 'vrf', 'as_of', 'window_start')})
                self.assertFalse(item.pop('gaps_more'))
                item.pop('gaps')
            self.assertEqual(result, plain)

    def test_address_gaps_use_the_classification_snapshot_or_refuse_the_whole_report(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        import psycopg

        from ops import observations

        vrf, ip = 'gap-repair', '10.10.32.4'
        command = ('address-coverage', '--vrf', vrf, '--ip', ip, '--gaps', '--as-of', '2025-01-31T00:00:00Z')
        with psycopg.connect(autocommit=True) as writer:
            self.coverage_target(writer, vrf)
            invoke(*registration('repair-a', vrf=vrf))
            invoke(*registration('repair-b', vrf=vrf, cidr=ip + '/32'))
            explain = observations._scope_gaps

            def recover(reader, rows):
                writer.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES ('repair-b','2025-01-01 00:00Z','2025-01-31 00:00Z',now(),'COMPLETE','OK')''')
                return explain(reader, rows)

            output = StringIO()
            with patch.object(sys, 'argv', ['observations', *command]), redirect_stdout(output), \
                    patch.object(observations, '_scope_gaps', recover):
                self.assertEqual(observations.main(), 2)
            before = json.loads(output.getvalue())
            after = invoke(*command, status=2)
            self.assertEqual(before['as_of'], after['as_of'])
            full = [{'start_at': before['window_start'], 'end_at': before['as_of'],
                     'start_inclusive': True, 'end_inclusive': True}]
            self.assertEqual([s['gaps'] for s in before['scopes']], [full, full])
            self.assertEqual([s['gaps'] for s in after['scopes']], [full, []])

            # Force the second verdict to disagree with the actual subtraction. Never print the first alone.
            def inconsistent(reader, rows):
                self.assertIsNone(rows[1]['issue'])
                rows[1]['issue'] = 'COVERAGE_GAP'
                return explain(reader, rows)

            output, errors = StringIO(), StringIO()
            with patch.object(sys, 'argv', ['observations', *command]), redirect_stdout(output), \
                    redirect_stderr(errors), patch.object(observations, '_scope_gaps', inconsistent):
                self.assertEqual(observations.main(), 1)
            self.assertEqual((output.getvalue(), errors.getvalue()), ('', 'GAP_CHECK_FAILED\n'))
            self.assertEqual(writer.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id IN '
                                            "('repair-a','repair-b')").fetchall(), [('register',), ('register',)])

    def test_coverage_as_of_uses_exact_effective_time_for_nested_scopes_and_gaps(self):
        import psycopg

        vrf, ip = 'lookback', '10.10.32.4'
        wide, host = 'lookback-wide', 'lookback-host'
        address = ('address-coverage', '--vrf', vrf, '--ip', ip)
        scope = ('scope-status', '--scope', host, '--gaps')
        tick = timedelta(microseconds=1)
        with psycopg.connect(autocommit=True) as db:
            key = self.coverage_target(db, vrf)
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            at = now.astimezone(UTC).replace(microsecond=123456) - timedelta(days=2)
            portal = at.isoformat().replace('+00:00', 'Z')
            empty = invoke(*address, '--as-of', portal, status=2)
            self.assertEqual((empty['as_of'], empty['coverage_reason'], empty['scopes']),
                             (at.isoformat(), 'NO_SCOPE', []))
            invoke(*registration(wide, vrf=vrf))
            invoke(*registration(host, vrf=vrf, cidr=ip + '/32'))

            def report(name, start, end, done, quality='COMPLETE'):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,%s,%s)''',
                           (name, start, end, done, quality, 'OK' if quality == 'COMPLETE' else 'PRIVATE_NOTE'))

            def check(instant, reason):
                kst = instant.astimezone(timezone(timedelta(hours=9))).isoformat()
                status = 2 if reason else 0
                both = invoke(*address, '--as-of', kst, status=status)
                one = invoke(*scope, '--as-of', instant.isoformat().replace('+00:00', 'Z'), status=status)
                expected = db.execute('SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)',
                                      (key, instant)).fetchone()
                self.assertEqual(expected, (reason is None, reason))
                self.assertEqual([s['scope_id'] for s in both['scopes']], [host, wide])
                self.assertTrue(both['scopes'][1]['covered'])
                for result in (both, one):
                    self.assertEqual(result['as_of'], instant.isoformat())
                    self.assertEqual(result['window_start'], (instant - timedelta(hours=720)).isoformat())
                    self.assertEqual((result['covered'], result['coverage_reason']), expected)
                    self.assertNotIn('PRIVATE_NOTE', json.dumps(result))
                self.assertEqual(both['scopes'][0], {k: one[k] for k in both['scopes'][0]})
                return one['gaps']

            start = at - timedelta(days=31)
            report(wide, start, now, now)
            report(host, start, at, at)
            limit = at + timedelta(seconds=300)
            self.assertEqual(check(limit, None), [])
            self.assertEqual(check(limit + tick, 'STALE'), [{'start_at': at.isoformat(),
                'end_at': (limit + tick).isoformat(), 'start_inclusive': False, 'end_inclusive': True}])
            # A later report corrects effective time, even though it was received after the chosen instant.
            report(host, at, at + timedelta(hours=1), now - timedelta(hours=1), 'OUTAGE')
            self.assertEqual(check(at - tick, None), [])
            self.assertEqual(check(at, 'OUTAGE'), [{'start_at': at.isoformat(), 'end_at': at.isoformat(),
                                                   'start_inclusive': True, 'end_inclusive': True}])
            report(host, at, now, now)
            self.assertEqual(check(at, None), [])
            edge = at - timedelta(hours=720)
            report(host, edge, edge, now, 'INVALID')
            self.assertEqual(check(at, 'INVALID'), [{'start_at': edge.isoformat(), 'end_at': edge.isoformat(),
                                                     'start_inclusive': True, 'end_inclusive': True}])
            self.assertEqual(check(at + tick, None), [])
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=ANY(%s)',
                                        ([host, wide],)).fetchall(), [('register',), ('register',)])

    def test_coverage_as_of_rejects_invalid_or_future_instants_without_defaulting_to_now(self):
        import psycopg

        vrf = 'invalid-at'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            (future,), = db.execute("SELECT clock_timestamp() + interval '1 day'").fetchall()
        invoke(*registration(vrf, vrf=vrf))
        for command in [('scope-status', '--scope', vrf, '--gaps'),
                        ('address-coverage', '--vrf', vrf, '--ip', '10.10.32.4')]:
            for text in ['', '2026-01-02T00:00:00', '2026-01-02T00:00Z', '2026-02-30T00:00:00Z',
                         '2026-01-02T00:00:00.1234567Z', '0001-01-01T00:00:00Z', future.isoformat()]:
                with self.subTest(command=command[0], text=text):
                    self.assertEqual(invoke(*command, '--as-of', text, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke(*command, '--as-of', future.isoformat(), '--as-of', '2026-01-02T00:00:00Z',
                                    status=1), 'INVALID_INPUT')
        earliest = invoke('scope-status', '--scope', vrf, '--as-of', '0001-01-31T00:00:00Z', status=2)
        self.assertEqual(earliest['window_start'], '0001-01-01T00:00:00+00:00')

    def test_address_coverage_keeps_scope_selection_and_intervals_in_one_snapshot(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        vrf, scope = 'snapshot', 'before-refresh'
        args = Namespace(operation='address-coverage', vrf=vrf, ip='10.10.32.4')
        with psycopg.connect(autocommit=True) as writer, psycopg.connect(autocommit=True) as reader:
            self.coverage_target(writer, vrf)
            invoke(*registration(scope, vrf=vrf))
            coverage = observations._coverage

            def concurrent_import(db, scopes, **kwargs):
                self.assertEqual(scopes, [scope])
                with writer.transaction():
                    writer.execute('''INSERT INTO ipam.coverage_interval
                        (scope_id,start_at,end_at,completed_at,quality,reason)
                        VALUES (%s,now()-interval '31 days',now(),now(),'COMPLETE','OK')''', (scope,))
                    writer.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        VALUES ('after-refresh','feed',%s,'10.10.32.4/32')''', (vrf,))
                    writer.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                        VALUES ('TEST','register','after-refresh')''')
                return coverage(db, scopes, **kwargs)

            with reader.transaction(), patch.object(observations, '_coverage', concurrent_import):
                before = observations._execute(reader, args)
            self.assertEqual([(r['scope_id'], r['covered']) for r in before['scopes']], [(scope, False)])
            with reader.transaction():
                after = observations._execute(reader, args)
            self.assertEqual([(r['scope_id'], r['covered']) for r in after['scopes']],
                             [('after-refresh', False), (scope, True)])
            self.assertFalse(before['covered'] or after['covered'])

    def test_address_coverage_never_reports_a_partial_or_unregistered_set(self):
        import psycopg

        vrf = 'many'
        command = ('address-coverage', '--vrf', vrf, '--ip', '10.10.32.4')
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'required-' || n, 'feed', %s, '10.10.32.0/24' FROM generate_series(1,32) n''', (vrf,))
            self.assertEqual(invoke(*command, status=1), 'UNKNOWN_SCOPE')
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope
                WHERE vrf=%s AND scope_id<>'required-32' ''', (vrf,))
            self.assertEqual(invoke(*command, status=1), 'UNKNOWN_SCOPE')
            self.assertEqual(invoke(*command, '--gaps', status=1), 'UNKNOWN_SCOPE')
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                          VALUES ('TEST','register','required-32')''')
            before = db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone()
            rows = invoke(*command, status=2)['scopes']
            self.assertEqual([r['scope_id'] for r in rows], sorted('required-' + str(n) for n in range(1, 33)))
            self.assertTrue(all(r['coverage_reason'] == 'COVERAGE_GAP' for r in rows))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                VALUES ('extra','feed',%s,'10.10.32.4/32')''', (vrf,))
            self.assertEqual(invoke(*command, status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(invoke(*command, '--gaps', status=1), 'TOO_MANY_SCOPES')
            self.assertEqual(before, db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone())

    def test_address_gaps_bound_each_scope_in_one_extra_statement(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        calls = []

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                calls.append(query)
                return super().execute(query, *args, **kwargs)

        vrf = 'fragmented-host'
        at = datetime(2025, 6, 1, 12, 0, 0, 123456, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(0,255) n WHERE n<>4''', (vrf,))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'frag-' || n, 'feed', %s, '10.10.32.0/24' FROM generate_series(1,32) n''', (vrf,))
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s''', (vrf,))
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT scope_id,t,t,t,'COMPLETE','OK' FROM ipam.observation_scope
                CROSS JOIN LATERAL generate_series(%s::timestamptz -
                    CASE WHEN scope_id='frag-1' THEN interval '31 hours' ELSE interval '32 hours' END,
                    %s::timestamptz, interval '1 hour') AS points(t) WHERE vrf=%s''', (at, at, vrf))
        args = Namespace(operation='address-coverage', vrf=vrf, ip='10.10.32.4', as_of=[at.isoformat()])
        with psycopg.connect(autocommit=True, cursor_factory=CountingCursor) as reader:
            with reader.transaction():
                plain = observations._execute(reader, args)
            baseline = len(calls)
            calls.clear()
            with reader.transaction():
                args.gaps = True
                expanded = observations._execute(reader, args)
            self.assertEqual(len(calls), baseline + 1)
            calls.clear()
            with reader.transaction():
                block = observations._execute(reader, Namespace(operation='block-coverage', vrf=vrf,
                    cidr='10.10.32.0/24', as_of=args.as_of, gaps=True))
            self.assertEqual(len(calls), baseline + 1)  # No per-host or per-scope SQL loop.
            self.assertEqual(block['scopes'], expanded['scopes'])
            self.assertEqual(block['incomplete_count'], 256)
            self.assertEqual(block['ranges'], [{'first_ip': '10.10.32.0', 'last_ip': '10.10.32.255',
                'status': 'INCOMPLETE', 'scope_ids': [s['scope_id'] for s in expanded['scopes']]}])
            calls.clear()
            with reader.transaction():
                ranked = observations._execute(reader, Namespace(operation='block-coverage', vrf=vrf,
                    cidr='10.10.32.0/24', as_of=args.as_of, gaps=True, impact=True))
            self.assertEqual(len(calls), baseline + 1)
            keys = block['ranges'][0]['scope_ids']
            self.assertEqual(ranked.pop('impact'), {
                'single_scope_count': 0, 'multi_scope_count': 256,
                'by_scope': [{'scope_id': key, 'affected_count': 256, 'sole_count': 0} for key in keys],
                'shared_groups': [{'scope_ids': keys, 'address_count': 256}]})
            self.assertEqual(ranked, block)
            calls.clear()
            with reader.transaction():
                simulated = observations._execute(reader, Namespace(operation='block-coverage', vrf=vrf,
                    cidr='10.10.32.0/24', as_of=args.as_of, gaps=True, assume_recovered=keys))
            self.assertEqual(len(calls), baseline + 1)
            forecast = simulated.pop('recovery_preview')
            self.assertEqual(simulated, block)
            self.assertEqual([step['scope_id'] for step in forecast['steps']], keys)
            self.assertEqual([step['newly_covered_count'] for step in forecast['steps']], [0] * 31 + [256])
            self.assertEqual((forecast['remaining_incomplete_count'], forecast['newly_covered_count']), (0, 256))
            for limit, selected, gain in [(31, [], 0), (32, keys, 256)]:
                calls.clear()
                with reader.transaction():
                    proposed = observations._execute(reader, Namespace(operation='block-coverage', vrf=vrf,
                        cidr='10.10.32.0/24', as_of=args.as_of, gaps=True, repair_budget=limit))
                self.assertEqual(len(calls), baseline + 1)
                self.assertEqual(proposed.pop('recovery_plan'), {
                    'budget': limit, 'scope_ids': selected, 'newly_covered_count': gain,
                    'remaining_incomplete_count': 256 - gain})
                self.assertEqual(proposed, block)
            calls.clear()
            with reader.transaction(), patch.object(observations, '_recovery_choices',
                                                    wraps=observations._recovery_choices) as solve:
                both = observations._execute(reader, Namespace(operation='block-coverage', vrf=vrf,
                    cidr='10.10.32.0/24', as_of=args.as_of, gaps=True, repair_budget=31, repair_target=1))
            solve.assert_called_once()
            self.assertEqual(len(calls), baseline + 1)
            self.assertEqual(both.pop('recovery_plan')['scope_ids'], [])
            self.assertEqual(both.pop('recovery_target'), {
                'target': 1, 'status': 'REACHABLE', 'current_covered_count': 0, 'maximum_covered_count': 256,
                'minimum_scope_count': 32, 'scope_ids': keys, 'projected_covered_count': 256})
            self.assertEqual(both, block)
        self.assertEqual(len(expanded['scopes']), 32)
        for item in expanded['scopes']:
            more = item['scope_id'] != 'frag-1'
            self.assertIs(item.pop('gaps_more'), more)
            first = at - timedelta(hours=32 if more else 31)
            self.assertEqual(item.pop('gaps'), [
                {'start_at': (first + timedelta(hours=i - 1)).isoformat() if i else expanded['window_start'],
                 'end_at': (first + timedelta(hours=i)).isoformat(),
                 'start_inclusive': i == 0, 'end_inclusive': False} for i in range(32)])
        self.assertEqual(expanded, plain)

    def test_address_coverage_requires_one_exact_inventory_host(self):
        for vrf, ip in [('West-HQ', '10.10.32.4'), ('west-hq', '10.10.32.4/32'), ('west-hq', '10.10.32.4 '),
                        ('west-hq', '10.11.0.1'), ('west-hq', '::1'), ('west-hq', '10.10.032.4')]:
            with self.subTest(vrf=vrf, ip=ip):
                self.assertEqual(invoke('address-coverage', '--vrf', vrf, '--ip', ip, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke('address-coverage', '--vrf', 'other', '--ip', '10.10.32.4', status=1),
                         'UNKNOWN_ADDRESS')

    def test_inspect_replacement_keeps_old_gaps_until_its_own_replay(self):
        import psycopg

        vrf, old, new = 'compare-history', 'z-original', 'a-successor'
        at = datetime(2025, 11, 2, 5, 30, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)
        command = ('inspect-replacement', '--vrf', vrf, '--old-scope', old, '--new-scope', new)
        with psycopg.connect(autocommit=True) as db:
            address = self.coverage_target(db, vrf)
            invoke(*registration(old, vrf=vrf))
            options = registration(new, vrf=vrf)
            options[options.index('--source') + 1] = 'new-feed'
            invoke(*options)

            def add(scope, start, end, done, quality='COMPLETE'):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,%s,%s)''',
                           (scope, start, end, done, quality, 'OK' if quality == 'COMPLETE' else 'PRIVATE_NOTE'))

            def check(when, reasons):
                args = ('--as-of', when.astimezone(timezone(timedelta(hours=9))).isoformat())
                report = invoke(*command, *args, status=2 if reasons else 0)
                expected = {'operation': 'inspect-replacement', 'vrf': vrf, 'as_of': when.isoformat(),
                            'window_start': (when - timedelta(hours=720)).isoformat(),
                            'status': 'REVIEW' if reasons else 'ALIGNED', 'review_reasons': reasons,
                            'overlap': {'relation': 'SAME', 'cidr': '10.10.32.0/24', 'shared_count': 1,
                                        'old_only_count': 0, 'new_only_count': 0}}
                for side, scope in [('old', old), ('new', new)]:
                    result = invoke('scope-status', '--scope', scope, '--gaps', '--faults', *args,
                                    status=2 if side.upper() + '_INCOMPLETE' in reasons else 0)
                    result.pop('operation')
                    expected[side] = result
                self.assertEqual(report, expected)
                self.assertNotIn('PRIVATE_NOTE', json.dumps(report))
                self.assertEqual(db.execute('SELECT covered FROM ipam.evidence_at(%s,%s)', (address, when)).fetchone(),
                                 (not reasons,))
                return report

            add(old, since - tick, at + tick, at + tick)
            empty = check(at, ['NEW_INCOMPLETE'])
            self.assertEqual(empty['new']['coverage_reason'], 'COVERAGE_GAP')
            add(old, at, at + tick, at + tick, 'OUTAGE')
            add(new, since - tick, at + tick, at + 2*tick)
            check(at - tick, [])
            fault = check(at, ['OLD_INCOMPLETE'])
            self.assertEqual(fault['old']['gaps'], [{'start_at': at.isoformat(), 'end_at': at.isoformat(),
                                                     'start_inclusive': True, 'end_inclusive': True}])
            self.assertTrue(fault['new']['covered'])
            add(old, at, at, at + 3*tick)
            partial = check(at + tick, ['OLD_INCOMPLETE'])
            self.assertFalse(partial['old']['gaps'][0]['start_inclusive'])
            add(old, at, at + tick, at + 4*tick)
            check(at + tick, [])
            check(at - tick, [])

    def test_inspect_replacement_distinguishes_cidr_from_shared_inventory(self):
        import psycopg

        vrf = 'pair-members'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            self.coverage_target(db, 'pair-neighbour')  # Same IP in another VRF.
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM unnest(ARRAY[0,127,255]) n''', (vrf,))
            for key, cidr in [('wide', '0/24'), ('left', '0/25'), ('right', '128/25'), ('empty', '6/32'),
                              ('empty2', '6/32'), ('arp', '0/24')]:
                options = registration('pair-' + key, vrf=vrf, cidr='10.10.32.' + cidr)
                if key == 'arp':
                    options[options.index('--evidence-type') + 1] = 'ARP'
                    options[options.index('--freshness-seconds') + 1] = '0'
                invoke(*options)
            at = datetime(2025, 6, 1, tzinfo=UTC)
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT scope_id,%s,%s,%s,'COMPLETE','OK' FROM ipam.observation_scope WHERE vrf=%s''',
                       (at - timedelta(hours=720), at, at, vrf))
            for old, new, relation, common, shared, lost, gained, reasons in [
                    ('wide', 'left', 'NARROWER', '10.10.32.0/25', 3, 1, 0, ['CIDR_CHANGED']),
                    ('left', 'wide', 'WIDER', '10.10.32.0/25', 3, 0, 1, ['CIDR_CHANGED']),
                    ('left', 'right', 'DISJOINT', None, 0, 3, 1, ['CIDR_CHANGED', 'NO_SHARED_ADDRESS']),
                    ('empty', 'empty2', 'SAME', '10.10.32.6/32', 0, 0, 0, ['NO_SHARED_ADDRESS']),
                    ('wide', 'arp', 'SAME', '10.10.32.0/24', 4, 0, 0, ['EVIDENCE_TYPE_CHANGED', 'FRESHNESS_CHANGED'])]:
                with self.subTest(old=old, new=new):
                    report = invoke('inspect-replacement', '--vrf', vrf, '--old-scope', 'pair-' + old,
                                    '--new-scope', 'pair-' + new, '--as-of', at.isoformat(), status=2)
                    self.assertEqual(report['overlap'], {'relation': relation, 'cidr': common, 'shared_count': shared,
                                                         'old_only_count': lost, 'new_only_count': gained})
                    self.assertEqual((report['status'], report['review_reasons']), ('REVIEW', reasons))
                    self.assertTrue(report['old']['covered'] and report['new']['covered'])

    def test_inspect_replacement_refuses_ambiguous_targets_without_partial_results(self):
        import psycopg

        vrf, old, new = 'pair-target', 'target-old', 'target-new'
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            invoke(*registration(old, vrf=vrf))
            invoke(*registration(new, vrf=vrf))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                ('target-foreign','private','other','10.10.32.0/24',true),
                ('target-optional','private',%s,'10.10.32.0/24',false),
                ('target-outside','private',%s,'10.0.0.0/8',true),
                ('target-legacy','private',%s,'10.10.32.0/24',true),
                ('target-bad',repeat('x',65),%s,'10.10.32.0/24',true)''', (vrf,) * 4)
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope
                WHERE scope_id IN ('target-foreign','target-optional','target-outside','target-bad')''')
            (future,), = db.execute("SELECT now() + interval '1 day'").fetchall()
        base = ('inspect-replacement', '--vrf', vrf, '--old-scope', old, '--new-scope')
        for key in ['target-foreign', 'target-legacy', 'target-optional', 'target-outside', 'target-bad', 'absent']:
            self.assertEqual(invoke(*base, key, status=1), 'UNKNOWN_SCOPE')
        at = ('--as-of', '2025-06-01T00:00:00Z')
        for tail in [(old,), ('bad scope',), (new, '--new-scope', new), (new, '--old-scope', old), (new, '--vrf', vrf),
                     (new, *at, *at), (new, '--as-of', future.isoformat()), (new, '--as-of', '2025-06-01')]:
            self.assertEqual(invoke(*base, *tail, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*base, new, status=1, env={**os.environ, 'IPAM_DISPOSABLE': 'yes'}), 'PROFILE_REQUIRED')
        for extra in ['--apply', '--ticket', '--gaps', '--new']:
            result = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *base, new, extra],
                                    env=operator_env(), capture_output=True, timeout=30, check=False)
            self.assertEqual((result.returncode, result.stdout), (2, b''))
            self.assertIn(extra.encode(), result.stderr)

    def test_inspect_replacement_uses_one_read_only_snapshot_for_both_scopes_and_inventory(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        vrf, old, new = 'replacement-read', 'original-feed', 'candidate-feed'
        args = Namespace(operation='inspect-replacement', vrf=vrf, old_scope=old, new_scope=new, as_of=None)
        command = (args.operation, '--vrf', vrf, '--old-scope', old, '--new-scope', new)
        with psycopg.connect(autocommit=True) as db, psycopg.connect(autocommit=True) as reader:
            self.coverage_target(db, vrf)
            invoke(*registration(old, vrf=vrf))
            invoke(*registration(new, vrf=vrf))
            db.execute('CREATE ROLE replacement_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO replacement_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO replacement_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO replacement_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO replacement_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO replacement_reader')
            db.execute('GRANT SELECT ON ipam.observation_scope TO replacement_reader')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality)
                          ON ipam.coverage_interval TO replacement_reader''')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), reader.transaction():
                reader.execute('SET LOCAL ROLE replacement_reader')
                observations._execute(reader, args)
            db.execute('GRANT SELECT(vrf,ip) ON ipam.address TO replacement_reader')
            with db.transaction(force_rollback=True), self.assertRaisesRegex(observations.Refused, 'OPERATION_FAILED'):
                db.execute('ALTER TABLE ipam.coverage_interval ENABLE ROW LEVEL SECURITY')
                db.execute('SET LOCAL ROLE replacement_reader')
                observations._inspect_replacement(db, args)

            original = observations._scope_status

            def concurrent(conn, scope, at, **kwargs):
                result = original(conn, scope, at, **kwargs)
                if scope == old:
                    invoke(*registration('concurrent-third', vrf=vrf))
                    db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                        VALUES (%s,'10.10.32.8','10.10.32.0/24')''', (vrf,))
                    db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                        VALUES (%s,now()-interval '31 days',now(),now(),'COMPLETE','OK')''', (new,))
                return result

            with reader.transaction(), patch.object(observations, '_scope_status', side_effect=concurrent):
                reader.execute('SET LOCAL ROLE replacement_reader')
                reader.execute("SET LOCAL TIME ZONE 'Asia/Seoul'")
                report = observations._execute(reader, args)
                self.assertEqual(reader.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
            self.assertTrue(report['as_of'].endswith('+00:00'))
            for key in ('as_of', 'window_start'):
                self.assertEqual((report['old'][key], report['new'][key]), (report[key], report[key]))
            self.assertEqual(report['review_reasons'], ['OLD_INCOMPLETE', 'NEW_INCOMPLETE'])
            self.assertEqual(report['overlap']['shared_count'], 1)
            later = invoke(*command, '--as-of', report['as_of'], status=2)
            self.assertEqual(later['overlap']['shared_count'], 2)
            self.assertEqual(later['review_reasons'], ['OLD_INCOMPLETE'])
            self.assertNotIn('concurrent-third', json.dumps(later))

    def test_inspect_replacement_bounds_each_sides_faults_and_preserves_ledger(self):
        import psycopg

        vrf, old, new = 'pair-bound', 'cap-old', 'cap-new'
        at = datetime(2025, 6, 1, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db:
            self.coverage_target(db, vrf)
            for scope in (old, new):
                invoke(*registration(scope, vrf=vrf))
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    SELECT %s, t, t, %s::timestamptz + interval '1 second', 'COMPLETE','OK'
                    FROM generate_series(%s::timestamptz-interval '33 hours',%s::timestamptz,interval '1 hour') p(t)''',
                           (scope, at, at, at))
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    SELECT %s,%s::timestamptz-n*interval '1 hour',%s,%s,'DELAYED','PRIVATE_FAILURE'
                    FROM generate_series(33,65) n''', (scope, at, at, at))
            query = '''SELECT (SELECT count(*) FROM ipam.observation_scope),
                              (SELECT count(*) FROM ipam.observation_event),
                              (SELECT count(*) FROM ipam.coverage_interval),
                              (SELECT count(*) FROM ipam.observation_quarantine),
                              (SELECT count(*) FROM ipam.observation_audit), last_value, is_called
                       FROM ipam.observation_audit_id_seq'''
            before = db.execute(query).fetchone()
            report = invoke('inspect-replacement', '--vrf', vrf, '--old-scope', old, '--new-scope', new,
                            '--as-of', at.isoformat(), status=2)
            self.assertEqual(db.execute(query).fetchone(), before)
            self.assertEqual(report['review_reasons'], ['OLD_INCOMPLETE', 'NEW_INCOMPLETE'])
            self.assertNotIn('PRIVATE_FAILURE', json.dumps(report))
            for side in ('old', 'new'):
                status = report[side]
                self.assertEqual((len(status['faults']), status['faults_more']), (32, True))
                self.assertEqual(status['gaps'], status['faults'][0]['gaps'])
                for fault in status['faults']:
                    self.assertEqual((len(fault['gaps']), fault['gaps_more']), (32, True))

    def test_scope_status_reads_only_the_registered_scope_and_does_not_publish(self):
        import psycopg

        scope = 'status-32'
        invoke(*registration(scope))
        command = ('scope-status', '--scope', scope)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            db.execute("SET TIME ZONE 'Asia/Seoul'")
            (before,), = db.execute('SELECT clock_timestamp()').fetchall()
            report = invoke(*command, status=2)
            (after,), = db.execute('SELECT clock_timestamp()').fetchall()
            at = datetime.fromisoformat(report['as_of'])
            self.assertLessEqual(before, at)
            self.assertLessEqual(at, after)
            self.assertEqual(report, {
                'operation': 'scope-status', 'scope_id': scope, 'vrf': 'west-hq', 'cidr': '10.10.32.0/24',
                'source': 'branch-flow', 'evidence_type': 'FLOW_SRC', 'freshness_seconds': 300,
                'as_of': at.isoformat(), 'window_start': (at - timedelta(hours=720)).isoformat(),
                'last_complete_end': None, 'covered': False, 'coverage_reason': 'COVERAGE_GAP', 'fault': None})
            path = Path(folder, 'status.jsonl')
            path.write_text(json.dumps(interval(after, scope)), encoding='utf-8')
            intake('coverage', scope, path)
            peer = 'status-overlap'
            invoke(*registration(peer))
            path.write_text(json.dumps(interval(after, peer, 'OUTAGE')), encoding='utf-8')
            intake('coverage', peer, path)
            # A later full replay for a different scope on the same network cannot repair this outage.
            (later,), = db.execute('SELECT clock_timestamp()').fetchall()
            path.write_text(json.dumps({**interval(after, scope), 'completed_at': later.isoformat()}), encoding='utf-8')
            intake('coverage', scope, path)
            rollup = invoke('status')
            good = invoke(*command)
            self.assertEqual((good['covered'], good['coverage_reason'], good['last_complete_end'], good['fault']),
                             (True, None, after.astimezone(UTC).isoformat(), None))
            self.assertEqual(invoke('scope-status', '--scope', peer, status=2)['coverage_reason'], 'OUTAGE')
            self.assertEqual(invoke('status')['generation'], rollup['generation'])
            self.assertEqual(db.execute('''SELECT operation FROM ipam.observation_audit
                WHERE scope_id=%s ORDER BY id''', (scope,)).fetchall(), [('register',), ('coverage',), ('coverage',)])

    def test_scope_status_requires_a_receipt_and_only_coverage_read_privileges(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        scope = 'status-reader'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db:
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                VALUES ('unregistered','legacy','west-hq','10.10.32.0/24')''')
            for name, error in [('unregistered', 'UNKNOWN_SCOPE'), ('missing', 'UNKNOWN_SCOPE'),
                                ('x' * 65, 'INVALID_INPUT'), ('a\n', 'INVALID_INPUT')]:
                self.assertEqual(invoke('scope-status', '--scope', name, status=1), error)
                self.assertEqual(invoke('scope-status', '--scope', name, '--gaps', status=1), error)
                self.assertEqual(invoke('scope-status', '--scope', name, '--faults', '--gaps', status=1), error)
            self.assertEqual(invoke('scope-status', '--scope', scope, status=1,
                                    env={**os.environ, 'IPAM_DISPOSABLE': 'yes'}), 'PROFILE_REQUIRED')
            db.execute('CREATE ROLE scope_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO scope_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO scope_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO scope_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO scope_reader')
            db.execute('GRANT SELECT ON ipam.observation_scope TO scope_reader')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality)
                          ON ipam.coverage_interval TO scope_reader''')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute('SET LOCAL ROLE scope_reader')
                observations._execute(db, Namespace(operation='scope-status', scope=scope))
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO scope_reader')
            with db.transaction():
                db.execute('SET LOCAL ROLE scope_reader')
                db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                report = observations._execute(db, Namespace(operation='scope-status', scope=scope, gaps=True))
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual(report['coverage_reason'], 'COVERAGE_GAP')
                self.assertTrue(report['as_of'].endswith('+00:00'))
                self.assertEqual(report['gaps'][0]['end_at'], report['as_of'])
            # No access to private reasons, the address ledger, observation events or write privileges.
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT %s, now(), now(), now(), q, 'PRIVATE_NOTE' FROM (VALUES ('OUTAGE'), ('INVALID')) f(q)''', (scope,))
            with db.transaction():
                db.execute('SET LOCAL ROLE scope_reader')
                db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                args = Namespace(operation='scope-status', scope=scope, faults=True, gaps=True)
                report = observations._execute(db, args)
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual([f['quality'] for f in report['faults']], ['INVALID', 'OUTAGE'])
                self.assertNotIn('PRIVATE_NOTE', json.dumps(report))
                self.assertTrue(all(f['gaps'] == report['gaps'] for f in report['faults']))
            self.coverage_target(db, 'reader')
            invoke(*registration('reader-32', vrf='reader'))
            args = Namespace(operation='address-coverage', vrf='reader', ip='10.10.32.4')
            block = Namespace(operation='block-coverage', vrf='reader', cidr='10.10.32.0/24', gaps=True, impact=True)
            plan = Namespace(**vars(block), assume_recovered=['reader-32'])
            budget = Namespace(**vars(block), repair_budget=1)
            target = Namespace(**vars(block), repair_target=1)
            for request in (args, block, plan, budget, target):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                    db.execute('SET LOCAL ROLE scope_reader')
                    observations._execute(db, request)
            db.execute('GRANT SELECT(vrf,ip) ON ipam.address TO scope_reader')
            with db.transaction():
                db.execute('SET LOCAL ROLE scope_reader')
                report = observations._execute(db, args)
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual([s['scope_id'] for s in report['scopes']], ['reader-32'])
            args.gaps = True
            for request in (args, block, plan, budget, target, Namespace(operation='scope-status', scope=scope, gaps=True)):
                with db.transaction():
                    db.execute('SET LOCAL ROLE scope_reader')
                    db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                    request.as_of = ['2025-11-02T01:30:00.000001-04:00']
                    report = observations._execute(db, request)
                    if request is plan:
                        self.assertFalse(report['covered'])
                        self.assertEqual(report['recovery_preview']['newly_covered_count'], 1)
                    if request is budget:
                        self.assertEqual(report['recovery_plan']['scope_ids'], ['reader-32'])
                    if request is target:
                        self.assertEqual(report['recovery_target']['scope_ids'], ['reader-32'])
                    self.assertEqual(report['as_of'], '2025-11-02T05:30:00.000001+00:00')
                    detail = report if request.operation == 'scope-status' else report['scopes'][0]
                    self.assertEqual(detail['gaps'], [{'start_at': report['window_start'], 'end_at': report['as_of'],
                                                       'start_inclusive': True, 'end_inclusive': True}])
                    self.assertFalse(detail['gaps_more'])
                    self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))

    def test_scope_status_matches_evidence_across_gaps_faults_and_partial_replays(self):
        import psycopg

        scope = 'status-only'
        with psycopg.connect(autocommit=True) as db:
            db.execute("SET TIME ZONE 'Asia/Seoul'")
            # Exactly one required scope for this address: compare at the CLI's actual DB timestamp.
            address = self.coverage_target(db, scope)
            invoke(*registration(scope, vrf=scope))
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            start = now - timedelta(days=31)
            split, end = now - timedelta(hours=4), now - timedelta(hours=2)
            tick = timedelta(microseconds=1)

            def add(lo, hi, done, quality='COMPLETE'):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,%s,%s)''',
                           (scope, lo, hi, done, quality, 'OK' if quality == 'COMPLETE' else 'PRIVATE_NOTE'))

            def check(reason, fault=None):
                report = invoke('scope-status', '--scope', scope, status=2 if reason else 0)
                expected = db.execute('SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)',
                                      (address, datetime.fromisoformat(report['as_of']))).fetchone()
                self.assertEqual(expected, (reason is None, reason))
                self.assertEqual((report['covered'], report['coverage_reason']), expected)
                self.assertEqual(report['fault'], fault)
                self.assertNotIn('PRIVATE_NOTE', json.dumps(report))

            add(start, start, start, 'INVALID')  # Outside the window.
            add(start, split, split)
            check('STALE')
            add(split + tick, now, now)
            check('COVERAGE_GAP')  # Fresh tail, but an interior hole even at 1µs.
            add(split, split + tick, end)
            check(None)
            add(start, end, end, 'OUTAGE')
            fault = {'start_at': start.astimezone(UTC).isoformat(),
                     'end_at': end.astimezone(UTC).isoformat(),
                     'completed_at': end.astimezone(UTC).isoformat()}
            add(start, end, end)  # Equal completion does not repair the outage.
            check('OUTAGE', fault)
            add(start, split - tick, end + tick)
            check('OUTAGE', fault)
            add(split - tick, split + tick, now)  # Together with the fresh tail, later reports span the fault.
            check(None)

    def test_scope_gaps_locate_missing_history_and_stale_tail_without_changing_the_decision(self):
        import psycopg

        scope = 'gaps-only'
        with psycopg.connect(autocommit=True) as db:
            address = self.coverage_target(db, scope)
            invoke(*registration(scope, vrf=scope))
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            start, split = now - timedelta(days=31), now - timedelta(hours=4)
            tick = timedelta(microseconds=1)

            def complete(lo, hi):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,'COMPLETE','OK')''', (scope, lo, hi, hi))

            def check(reason):
                report = invoke('scope-status', '--scope', scope, '--gaps', status=2 if reason else 0)
                expected = db.execute('SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)',
                                      (address, datetime.fromisoformat(report['as_of']))).fetchone()
                self.assertEqual((report['covered'], report['coverage_reason']), expected)
                self.assertEqual(report['coverage_reason'], reason)
                self.assertFalse(report['gaps_more'])
                return report

            empty = check('COVERAGE_GAP')
            self.assertEqual(empty['gaps'], [{'start_at': empty['window_start'], 'end_at': empty['as_of'],
                                               'start_inclusive': True, 'end_inclusive': True}])
            complete(start, split)
            stale = check('STALE')
            self.assertEqual(stale['gaps'], [{'start_at': split.isoformat(), 'end_at': stale['as_of'],
                                               'start_inclusive': False, 'end_inclusive': True}])
            middle = now - timedelta(hours=1)
            complete(split + tick, middle)
            both = check('COVERAGE_GAP')
            self.assertEqual(both['gaps'], [
                {'start_at': split.isoformat(), 'end_at': (split + tick).isoformat(),
                 'start_inclusive': False, 'end_inclusive': False},
                {'start_at': middle.isoformat(), 'end_at': both['as_of'],
                 'start_inclusive': False, 'end_inclusive': True}])
            complete(split + tick, now)
            hole = check('COVERAGE_GAP')
            self.assertEqual(hole['gaps'], [{'start_at': split.isoformat(), 'end_at': (split + tick).isoformat(),
                                              'start_inclusive': False, 'end_inclusive': False}])
            complete(split, split + tick)
            self.assertEqual(check(None)['gaps'], [])
            self.assertNotIn('gaps', invoke('scope-status', '--scope', scope))

    def test_scope_gaps_clip_the_selected_fault_and_ignore_early_and_foreign_completions(self):
        import psycopg

        scope, peer = 'gap-outage', 'gap-peer'
        invoke(*registration(scope))
        invoke(*registration(peer))
        with psycopg.connect(autocommit=True) as db:
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            start = now - timedelta(days=31)
            split, end = now - timedelta(hours=3), now - timedelta(hours=2)
            tick = timedelta(microseconds=1)

            def add(lo, hi, done, quality='COMPLETE', target=scope):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,%s,%s)''',
                           (target, lo, hi, done, quality, 'OK' if quality == 'COMPLETE' else 'PRIVATE_NOTE'))

            def check(reason):
                report = invoke('scope-status', '--scope', scope, '--gaps', status=2 if reason else 0)
                self.assertEqual(report['coverage_reason'], reason)
                self.assertNotIn('PRIVATE_NOTE', json.dumps(report))
                self.assertNotIn(peer, json.dumps(report))
                self.assertFalse(report['gaps_more'])
                return report

            add(start, end, end, 'OUTAGE')
            add(start, end, end)  # Equal completion never supersedes a fault.
            add(start, now, now, target=peer)
            add(split, end, now)
            partial = check('OUTAGE')
            self.assertEqual(partial['fault']['start_at'], start.isoformat())
            self.assertEqual(partial['gaps'], [{'start_at': partial['window_start'], 'end_at': split.isoformat(),
                                                 'start_inclusive': True, 'end_inclusive': False}])
            add(start, split - tick, now)
            self.assertEqual(check('OUTAGE')['gaps'], [
                {'start_at': (split - tick).isoformat(), 'end_at': split.isoformat(),
                 'start_inclusive': False, 'end_inclusive': False}])
            add(now, now, now, 'SAMPLED')
            self.assertEqual(check('SAMPLED')['gaps'], [
                {'start_at': now.isoformat(), 'end_at': now.isoformat(),
                 'start_inclusive': True, 'end_inclusive': True}])
            (later,), = db.execute('SELECT clock_timestamp()').fetchall()
            add(end, now, later)
            self.assertEqual(check('OUTAGE')['gaps'], [
                {'start_at': (split - tick).isoformat(), 'end_at': split.isoformat(),
                 'start_inclusive': False, 'end_inclusive': False}])
            add(split - tick, split, later)
            self.assertEqual(check(None)['gaps'], [])

    def test_scope_faults_preserve_the_selected_issue_and_distinguish_each_repair_window(self):
        import psycopg

        scope, peer = 'multi-fault', 'other-feed'
        at = datetime(2025, 11, 2, 5, 30, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)
        command = ('scope-status', '--scope', scope, '--as-of', at.astimezone(timezone(timedelta(hours=9))).isoformat())
        with psycopg.connect(autocommit=True) as db:
            address = self.coverage_target(db, scope)
            invoke(*registration(scope, vrf=scope))
            invoke(*registration(peer))

            def add(lo, hi, done, quality, *, target=scope, note='HIDDEN_REASON'):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,%s,%s,%s)''', (target, lo, hi, done, quality, 'OK' if quality == 'COMPLETE' else note))
                return {'start_at': lo.isoformat(), 'end_at': hi.isoformat(), 'completed_at': done.isoformat()}

            def check(reason, expected):
                status = 2 if reason else 0
                plain = invoke(*command, status=status)
                self.assertNotIn('faults', plain)
                self.assertNotIn('faults_more', plain)
                verdict = db.execute('SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)', (address, at)).fetchone()
                self.assertEqual(verdict, (reason is None, reason))
                self.assertEqual((plain['covered'], plain['coverage_reason']), verdict)
                report = invoke(*command, '--faults', status=status)
                self.assertEqual(report, {**plain, 'faults': expected, 'faults_more': False})
                self.assertNotIn('HIDDEN', json.dumps(report))
                self.assertNotIn(peer, json.dumps(report))

            check('COVERAGE_GAP', [])
            add(since, at, at, 'COMPLETE')
            check(None, [])
            add(since - tick, since - tick, at + 9 * tick, 'INVALID')
            add(at + tick, at + tick, at + 9 * tick, 'SAMPLED')
            add(since, at, at + 9 * tick, 'INVALID', target=peer)
            old = add(since - tick, at, at, 'DELAYED')
            add(since - tick, at, at, 'DELAYED', note='HIDDEN_DUPLICATE')
            newer = add(since, at + tick, at + 2 * tick, 'OUTAGE')
            add(at, at, at + tick, 'INVALID')  # Repaired by a strictly later report.
            add(at, at, at + 2 * tick, 'COMPLETE')  # Same completion cannot repair OUTAGE.
            add(since, at, at + 9 * tick, 'COMPLETE', target=peer)
            expected = [dict(newer, quality='OUTAGE'), dict(old, quality='DELAYED')]
            check('OUTAGE', expected)
            self.assertEqual(invoke(*command, status=2)['fault'], newer)
            add(since, at - tick, at + 3 * tick, 'COMPLETE')
            check('OUTAGE', expected)
            gaps = invoke(*command, '--gaps', status=2)
            self.assertNotIn('faults', gaps)
            self.assertNotIn('faults_more', gaps)
            self.assertEqual(gaps['gaps'], [{'start_at': (at - tick).isoformat(), 'end_at': at.isoformat(),
                                             'start_inclusive': False, 'end_inclusive': True}])
            # The two windows clip to identical bounds, but only the older one has its last tick repaired.
            expanded = invoke(*command, '--gaps', '--faults', status=2)
            self.assertEqual(expanded, {**gaps, 'faults_more': False, 'faults': [
                {**expected[0], 'gaps': gaps['gaps'], 'gaps_more': False},
                {**expected[1], 'gaps': [dict(gaps['gaps'][0], end_inclusive=False)], 'gaps_more': False}]})
            add(at - tick, at, at + 4 * tick, 'COMPLETE')
            check(None, [])
            self.assertEqual(invoke(*command, '--faults', '--gaps'),
                             {**invoke(*command, '--gaps'), 'faults': [], 'faults_more': False})

    def test_primary_fault_selection_does_not_spill_large_tied_histories(self):
        self.check_primary_fault_cost()

    def test_replacement_keeps_primary_fault_cost_bounded(self):
        from ops import local

        replacement_pair(self)  # Separate 025 cluster, never upgrade the shared legacy fixture.
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        self.check_primary_fault_cost()

    def check_primary_fault_cost(self):
        import psycopg
        from psycopg import sql

        from ops import observations

        # Capture the actual classification query and its binds, not a hand-written approximation.
        statements = []

        class Capture(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                result = super().execute(query, params, **kwargs)
                if self.description and {'scope_id', 'issue', 'completed_at'} <= {col.name for col in self.description}:
                    statements.append((sql.SQL(query) if isinstance(query, str) else query, params))
                return result

        scope = 'tied-history'
        invoke(*registration(scope))
        at = datetime(2025, 10, 30, 9, tzinfo=UTC)
        start = at - timedelta(days=1)
        with psycopg.connect(cursor_factory=Capture) as db, db.transaction(force_rollback=True):
            db.execute("SET LOCAL work_mem='64kB'")
            db.execute('SET LOCAL jit=off')
            # Reverse the last tie-breaker. The first 32 reports each have two private reasons.
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT %s,%s,%s::timestamptz + n * interval '1 second',%s,'OUTAGE',note
                FROM generate_series(4096,1,-1) numbers(n) CROSS JOIN (VALUES ('FIRST'),('SECOND')) reasons(note)
                WHERE n<=32 OR note='FIRST' ''', (scope, start, start, at))
            db.execute('ANALYZE ipam.coverage_interval')
            primary, (detail,) = observations._coverage(db, [scope], gaps=True, as_of=at)
            (query, params), = statements
            explain = sql.SQL('EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) ') + query
            (document,), = db.execute(explain, params, prepare=False).fetchall()
            plan = document[0]['Plan']
            self.assertEqual(plan['Actual Rows'], 1)
            self.assertEqual((plan['Temp Read Blocks'], plan['Temp Written Blocks']), (0, 0))
            self.assertEqual(detail['fault']['end_at'], (start + timedelta(seconds=1)).isoformat())
            self.assertEqual(primary['coverage_reason'], 'OUTAGE')
            expanded, (again,) = observations._coverage(db, [scope], gaps=True, as_of=at, faults=True)
            self.assertEqual(again, detail)
            self.assertTrue(expanded['faults_more'])
            self.assertEqual([f['end_at'] for f in expanded['faults']],
                             [(start + timedelta(seconds=n)).isoformat() for n in range(1, 33)])

            # Mixed completions but only one fault cutoff: one shared union
            # still suffices. The first 16 are repaired, the 17th is not.
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES (%s,%s,%s,%s,'COMPLETE','OK'), (%s,%s,%s,%s,'COMPLETE','OK')""",
                       (scope, at - timedelta(hours=720), at, at, scope, start,
                        start + timedelta(seconds=16), at + timedelta(microseconds=1)))
            _, (detail,) = observations._coverage(db, [scope], gaps=True, as_of=at)
            self.assertEqual(detail['fault']['end_at'], (start + timedelta(seconds=17)).isoformat())
            (document,), = db.execute(explain, params, prepare=False).fetchall()
            plan = document[0]['Plan']
            self.assertEqual((plan['Temp Read Blocks'], plan['Temp Written Blocks']), (0, 0))
            # A later full report also retires mixed fault cutoffs without a sort.
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES (%s,%s,%s,%s,'INVALID','FAULT'), (%s,%s,%s,%s,'COMPLETE','OK')""",
                       (scope, start, at, at + timedelta(seconds=1), scope, at - timedelta(hours=720),
                        at, at + timedelta(seconds=2)))
            self.assertTrue(observations._coverage(db, [scope], as_of=at)[0]['covered'])
            (document,), = db.execute(explain, params, prepare=False).fetchall()
            plan = document[0]['Plan']
            self.assertEqual((plan['Temp Read Blocks'], plan['Temp Written Blocks']), (0, 0))

    def test_scope_faults_bound_reports_and_gaps_independently_in_one_batch(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                calls.append(query)
                return super().execute(query, *args, **kwargs)

        calls = []
        scope = 'bounded-faults'
        invoke(*registration(scope))
        at = datetime(2025, 6, 1, 12, 0, 0, 123456, tzinfo=UTC)
        args = Namespace(operation='scope-status', scope=scope, faults=True, as_of=[at.isoformat()])
        with psycopg.connect(autocommit=True) as db, psycopg.connect(autocommit=True, cursor_factory=CountingCursor) as reader:
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT %s, t, t, %s::timestamptz + interval '1 second', 'COMPLETE', 'OK'
                FROM generate_series(%s::timestamptz - interval '32 hours',%s::timestamptz,interval '1 hour') p(t)''',
                       (scope, at, at, at))
            for count in (32, 33):
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    SELECT %s,%s::timestamptz - n * interval '1 hour',%s,%s,'OUTAGE','HIDDEN'
                    FROM generate_series(1,%s) AS numbers(n) ON CONFLICT DO NOTHING''', (scope, at, at, at, count))
                calls.clear()
                with reader.transaction():
                    args.gaps = False
                    plain = observations._execute(reader, args)
                baseline = len(calls)
                calls.clear()
                with reader.transaction():
                    args.gaps = True
                    report = observations._execute(reader, args)
                self.assertEqual(len(calls), baseline + 1)
                self.assertIs(report['faults_more'], count > 32)
                self.assertEqual(len(report['faults']), 32)
                self.assertEqual(report['gaps'], report['faults'][0]['gaps'])
                self.assertEqual(report['gaps_more'], report['faults'][0]['gaps_more'])
                self.assertNotIn('HIDDEN', json.dumps(report))
                for i, fault in enumerate(report['faults']):
                    hours = count - i
                    self.assertEqual(fault['start_at'], (at - timedelta(hours=hours)).isoformat())
                    self.assertEqual(len(fault['gaps']), min(32, hours))
                    self.assertIs(fault['gaps_more'], hours > 32)
                    for j, gap in enumerate(fault['gaps']):
                        start = at - timedelta(hours=hours - j)
                        self.assertEqual(gap, {'start_at': start.isoformat(), 'end_at': (start + timedelta(hours=1)).isoformat(),
                                               'start_inclusive': hours == 33 and j == 0, 'end_inclusive': False})
                    self.assertEqual({k: v for k, v in fault.items() if k not in ('gaps', 'gaps_more')}, plain['faults'][i])

    def test_scope_faults_use_one_read_snapshot_when_both_edges_are_repaired(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        scope = 'edges-snapshot'
        invoke(*registration(scope))
        at = datetime(2025, 1, 31, tzinfo=UTC)
        since = at - timedelta(hours=720)
        args = Namespace(operation='scope-status', scope=scope, faults=True, gaps=True, as_of=[at.isoformat()])
        with psycopg.connect(autocommit=True) as reader, psycopg.connect(autocommit=True) as writer:
            writer.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                SELECT %s, t, t, %s, 'SAMPLED','HIDDEN' FROM unnest(%s::timestamptz[]) p(t)''', (scope, at, [since, at]))
            explain = observations._scope_gaps

            def recover(db, rows):
                writer.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,%s,now(),'COMPLETE','OK')''', (scope, since, at))
                return explain(db, rows)

            with reader.transaction(), patch.object(observations, '_scope_gaps', recover):
                before = observations._execute(reader, args)
            self.assertEqual([f['gaps'] for f in before['faults']], [
                [{'start_at': t.isoformat(), 'end_at': t.isoformat(), 'start_inclusive': True, 'end_inclusive': True}]
                for t in (since, at)])
            with reader.transaction():
                after = observations._execute(reader, args)
            self.assertEqual(before['as_of'], after['as_of'])
            self.assertEqual((after['covered'], after['faults'], after['gaps']), (True, [], []))
            self.assertEqual(writer.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                            (scope,)).fetchall(), [('register',)])

    def test_scope_faults_only_accept_a_single_registered_scope(self):
        scope = 'fault-scope'
        invoke(*registration(scope))
        for command in [('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.4'),
                        ('block-coverage', '--vrf', 'west-hq', '--cidr', '10.10.32.0/24'), ('status',)]:
            proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *command, '--faults'],
                                  env=operator_env(), capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual((proc.returncode, proc.stdout), (2, ''))
            self.assertIn('unrecognized arguments: --faults', proc.stderr)
        invoke(*registration('another-fault-scope'))
        for flags in [(), ('--gaps',), ('--faults',), ('--faults', '--gaps')]:
            self.assertEqual(invoke('scope-status', *flags, '--scope', 'another-fault-scope', '--scope', scope,
                                    status=1), 'INVALID_INPUT')

    def test_scope_gaps_are_ordered_and_report_if_truncated(self):
        import psycopg

        scope = 'fragmented'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db:
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            for count in (32, 33):
                points = [now - timedelta(hours=i) for i in reversed(range(count))]
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    SELECT %s,t,t,t,'COMPLETE','OK' FROM unnest(%s::timestamptz[]) AS points(t)
                    ON CONFLICT DO NOTHING''', (scope, points))
                report = invoke('scope-status', '--scope', scope, '--gaps', status=2)
                self.assertEqual(report['coverage_reason'], 'COVERAGE_GAP')
                self.assertEqual(report['gaps_more'], count > 32)
                self.assertEqual(report['gaps'], [
                    {'start_at': points[i - 1].isoformat() if i else report['window_start'],
                     'end_at': points[i].isoformat(), 'start_inclusive': i == 0, 'end_inclusive': False}
                    for i in range(32)])
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])

    def test_scope_gaps_keep_the_original_snapshot_when_recovery_commits_during_lookup(self):
        self.check_recovery_snapshot('gap-snapshot', historical=False)

    def test_coverage_as_of_keeps_one_snapshot_during_repair(self):
        self.check_recovery_snapshot('historical-snapshot', historical=True)

    def check_recovery_snapshot(self, scope, *, historical):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        invoke(*registration(scope))
        args = Namespace(operation='scope-status', scope=scope, gaps=True)
        with psycopg.connect(autocommit=True) as reader, psycopg.connect(autocommit=True) as writer:
            if historical:
                (now,), = writer.execute('SELECT clock_timestamp()').fetchall()
                args.as_of = [(now.astimezone(UTC) - timedelta(hours=1)).isoformat()]
            explain = observations._scope_gaps

            def recover(db, rows):
                writer.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,now()-interval '31 days',now(),now(),'COMPLETE','OK')''', (scope,))
                return explain(db, rows)

            with reader.transaction(), patch.object(observations, '_scope_gaps', recover):
                before = observations._execute(reader, args)
            self.assertFalse(before['covered'])
            self.assertEqual(before['gaps'], [{'start_at': before['window_start'], 'end_at': before['as_of'],
                                               'start_inclusive': True, 'end_inclusive': True}])
            with reader.transaction():
                after = observations._execute(reader, args)
            if historical:
                self.assertEqual(before['as_of'], args.as_of[0])
                self.assertEqual(after['as_of'], before['as_of'])
            self.assertTrue(after['covered'])
            self.assertEqual(after['gaps'], [])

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
                invalid = invoke('scope-status', '--scope', scope, status=2)
                self.assertEqual(invalid['coverage_reason'], 'INVALID')
                self.assertIsNotNone(invalid['fault'])
                self.assertNotIn('KEY_CONFLICT', json.dumps(invalid))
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

    def test_unsafe_batch_is_a_file_failure_not_quarantine_or_an_import_receipt(self):
        import psycopg

        scope = 'file-boundary'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'export.jsonl')
            link = path.with_suffix('.link')
            link.symlink_to(path)
            fifo = path.with_suffix('.pipe')
            os.mkfifo(fifo)
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            query = '''SELECT (SELECT count(*) FROM ipam.observation_event),
                              (SELECT count(*) FROM ipam.last_observation),
                              (SELECT count(*) FROM ipam.coverage_interval),
                              (SELECT count(*) FROM ipam.observation_quarantine),
                              (SELECT count(*) FROM ipam.observation_audit), last_value
                       FROM ipam.observation_audit_id_seq'''
            before = db.execute(query).fetchone()
            for kind, row in [('events', event(at, 'file-key')), ('coverage', interval(at, scope))]:
                raw = json.dumps(row).encode() + b'\r\n{}\n'
                path.write_bytes(raw)
                digest = sha256(raw).hexdigest()
                for bad in (link, fifo):
                    self.assertEqual(invoke('inspect-source', *scope_options('file-candidate'),
                                            '--kind', kind, str(bad), status=1), 'FILE_FAILED')
                    self.assertEqual(invoke('inspect-' + kind, '--scope', scope, str(bad), status=1), 'FILE_FAILED')
                    self.assertEqual(invoke(kind, '--ticket', 'NOC-33', '--scope', scope,
                                            '--expect-sha256', digest, str(bad), status=1), 'FILE_FAILED')
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(db.execute(query).fetchone(), before)
                status = invoke('batch-status', '--scope', scope, '--ticket', 'NOC-33', '--kind', kind,
                                '--sha256', digest, status=2)
                self.assertEqual(status['status'], 'NO_MATCH')
            # A closed regular file still uses normal per-row validation and audit semantics.
            result = intake('coverage', scope, path, status=2)
            self.assertEqual((result['accepted'], result['quarantined']), (1, 1))
            self.assertEqual(result['sha256'], sha256(path.read_bytes()).hexdigest())

    def test_batch_status_recovers_exact_receipt_without_the_input_file_or_a_second_import(self):
        import psycopg

        scope = 'lost-receipt'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'private-input.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            raw = json.dumps(event(at, 'private-id')).encode() + b'\r\n'
            path.write_bytes(raw)
            digest = invoke('inspect-events', '--scope', scope, str(path))['sha256']
            first = intake('events', scope, path)
            path.rename(path.with_suffix('.archived'))
            audit_id = first['audit_id']
            (recorded,), = db.execute('SELECT at FROM ipam.observation_audit WHERE id=%s', (audit_id,)).fetchall()
            exact = ('batch-status', '--ticket', 'NOC-33', '--scope', scope, '--kind', 'events', '--sha256', digest)
            expected = {'operation': 'batch-status', 'kind': 'events', 'scope_id': scope, 'sha256': digest,
                        'status': 'ONE_MATCH', 'more': False,
                        'receipts': [{'audit_id': audit_id, 'recorded_at': recorded.astimezone(UTC).isoformat(),
                                      'accepted': 1, 'duplicate': 0, 'quarantined': 0}]}
            self.assertEqual(invoke(*exact), expected)
            for old, new in [('NOC-33', 'NOC-34'), (scope, 'another'), ('events', 'coverage'), (digest, '0' * 64)]:
                different = [new if arg == old else arg for arg in exact]
                self.assertEqual(invoke(*different, status=2), {
                    **expected, 'status': 'NO_MATCH', 'scope_id': different[4], 'kind': different[6],
                    'sha256': different[8], 'receipts': []})
            self.assertEqual(invoke(*exact), expected)
            self.assertEqual(db.execute('''SELECT id FROM ipam.observation_audit
                WHERE scope_id=%s AND operation<>'register' ''', (scope,)).fetchall(), [(audit_id,)])
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_event WHERE scope_id=%s',
                                        (scope,)).fetchone(), (1,))

    def test_batch_status_distinguishes_quarantine_replay_and_truncation(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        scope = 'receipt-replays'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'reports.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            path.write_text(json.dumps(interval(at, scope, 'OUTAGE')) + '\n{}\n', encoding='utf-8')
            first = intake('coverage', scope, path, status=2)
            command = ('batch-status', '--ticket', 'NOC-33', '--scope', scope,
                       '--kind', 'coverage', '--sha256', first['sha256'])
            result = invoke(*command, status=2)
            self.assertEqual(result['status'], 'ONE_MATCH')
            self.assertEqual(result['receipts'][0]['quarantined'], 1)
            self.assertEqual(result['receipts'][0]['accepted'], 1)
            self.assertNotIn('covered', result)
            # A clean repeat is ambiguous too: report separately, never combine row counts.
            path.write_text(json.dumps(interval(at, scope, 'OUTAGE')), encoding='utf-8')
            clean = intake('coverage', scope, path)
            clean_command = (*command[:-1], clean['sha256'])
            self.assertEqual(invoke(*clean_command)['receipts'][0]['duplicate'], 1)
            ids = [clean['audit_id']]
            args = Namespace(operation='coverage', ticket='NOC-33', scope=scope, path=path,
                             expect_sha256=clean['sha256'])
            for count in range(2, 12):
                with db.transaction():
                    repeat = observations._execute(db, args)
                ids.append(repeat['audit_id'])
                if count in (2, 10, 11):
                    replay = invoke(*clean_command, status=2)
                    self.assertEqual(replay['status'], 'MULTIPLE_MATCHES')
                    self.assertEqual(replay['more'], count > 10)
                    self.assertEqual([r['audit_id'] for r in replay['receipts']], ids[::-1][:10])
                    self.assertTrue(all((r['accepted'], r['duplicate'], r['quarantined']) == (0, 1, 0)
                                        for r in replay['receipts']))
            self.assertEqual(invoke(*command, status=2), result)

    def test_batch_status_uses_session_login_and_only_profile_and_receipt_reads(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        scope = 'personal-batch'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'feed.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            path.write_text(json.dumps(event(at, 'private-owner-id')), encoding='utf-8')
            receipt = intake('events', scope, path)
            args = Namespace(operation='batch-status', ticket='NOC-33', scope=scope,
                             kind='events', sha256=receipt['sha256'])
            db.execute('CREATE ROLE receipt_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO receipt_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO receipt_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO receipt_reader')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute('SET LOCAL ROLE receipt_reader')
                observations._execute(db, args)
            db.execute('''GRANT SELECT(id,at,actor,ticket,operation,scope_id,sha256,accepted,duplicates,quarantined)
                          ON ipam.observation_audit TO receipt_reader''')
            with db.transaction():
                db.execute('SET LOCAL ROLE receipt_reader')
                db.execute("SET LOCAL TIME ZONE 'Asia/Seoul'")
                mine = observations._execute(db, args)
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual(mine['receipts'][0]['audit_id'], receipt['audit_id'])
                self.assertTrue(mine['receipts'][0]['recorded_at'].endswith('+00:00'))
            with db.transaction():
                db.execute('SET LOCAL SESSION AUTHORIZATION receipt_reader')
                other = observations._execute(db, args)
                self.assertEqual(other, {**mine, 'status': 'NO_MATCH', 'receipts': []})

    def test_batch_status_never_calls_an_in_flight_or_rolled_back_import_committed(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        scope = 'in-flight'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as writer, TemporaryDirectory() as directory:
            path = Path(directory, 'feed.jsonl')
            (at,), = writer.execute('SELECT clock_timestamp()').fetchall()
            raw = json.dumps(event(at, 'in-flight-event')).encode()
            path.write_bytes(raw)
            args = Namespace(operation='events', ticket='NOC-33', scope=scope, path=path,
                             expect_sha256=sha256(raw).hexdigest())
            command = ('batch-status', '--ticket', args.ticket, '--scope', scope,
                       '--kind', args.operation, '--sha256', args.expect_sha256)
            with writer.transaction(force_rollback=True):
                observations._execute(writer, args)
                self.assertEqual(invoke(*command, status=2)['status'], 'NO_MATCH')
            self.assertEqual(invoke(*command, status=2)['status'], 'NO_MATCH')
            with writer.transaction():
                committed = observations._execute(writer, args)
                self.assertEqual(invoke(*command, status=2)['status'], 'NO_MATCH')
            self.assertEqual(invoke(*command)['receipts'][0]['audit_id'], committed['audit_id'])

    def test_batch_status_rejects_invalid_identifiers_and_digest(self):
        command = ['batch-status', '--scope', 'branch', '--ticket', 'NOC-33', '--kind', 'events', '--sha256', 'a' * 64]
        for field, value in [('--ticket', 'invalid ticket'), ('--scope', 'b' * 65), ('--sha256', 'x' * 64),
                             ('--sha256', 'A' * 64), ('--sha256', 'a' * 63), ('--sha256', 'a' * 64 + '\n')]:
            invalid = command.copy()
            invalid[invalid.index(field) + 1] = value
            self.assertEqual(invoke(*invalid, status=1), 'INVALID_INPUT')

    def test_reviewed_bytes_only_and_late_replay_preserve_original_observation_time(self):
        import psycopg

        scope = 'checked-32'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'export.jsonl')
            (at,), = db.execute("SELECT clock_timestamp() - interval '1 day'").fetchall()
            raw = json.dumps({**event(at, 'checked-late'), 'scope_id': scope}).encode() + b'\r\n'
            path.write_bytes(raw)
            check = invoke('inspect-events', '--scope', scope, str(path))
            self.assertEqual((check['would_accept'], check['would_quarantine'], check['issues']), (1, 0, {}))
            self.assertEqual(check['sha256'], sha256(raw).hexdigest())
            command = ('events', '--ticket', 'NOC-40', '--scope', scope, str(path), '--expect-sha256')
            for malformed in ('', 'f' * 63, 'G' * 64, check['sha256'] + '\n'):
                self.assertEqual(invoke(*command, malformed, status=1), 'INVALID_INPUT')
            path.write_bytes(raw.replace(b'\r\n', b'\n'))
            self.assertEqual(invoke(*command, check['sha256'], status=1), 'FILE_CHANGED')
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])
            self.assertFalse(db.execute('SELECT FROM ipam.observation_event WHERE scope_id=%s', (scope,)).fetchall())
            path.write_bytes(raw)
            first = invoke(*command, check['sha256'])
            again = invoke(*command, check['sha256'])
            self.assertEqual((first['accepted'], again['duplicate']), (1, 1))
            self.assertEqual(db.execute('SELECT observed_at FROM ipam.observation_event WHERE scope_id=%s',
                                        (scope,)).fetchall(), [(at,)])
            self.assertEqual(db.execute('SELECT sha256 FROM ipam.observation_audit WHERE id=%s',
                                        (first['audit_id'],)).fetchone(), (sha256(raw).digest(),))
            self.assertFalse(db.execute('SELECT FROM ipam.coverage_interval WHERE scope_id=%s', (scope,)).fetchall())
            after = invoke('inspect-events', '--scope', scope, str(path))
            self.assertEqual(after, {**check, 'would_accept': 0, 'would_duplicate': 1})

    def test_checked_bytes_do_not_bypass_a_later_cross_scope_conflict(self):
        import psycopg

        target, other = 'checked-target', 'checked-other'
        invoke(*registration(target))
        invoke(*registration(other))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'batch.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            row = event(at, 'quoted,"한글",{1}')
            path.write_text(json.dumps({**row, 'scope_id': target}), encoding='utf-8')
            check = invoke('inspect-events', '--scope', target, str(path))
            self.assertEqual(check['would_accept'], 1)
            peer = Path(directory, 'peer.jsonl')
            peer.write_text(json.dumps({**row, 'scope_id': other}), encoding='utf-8')
            self.assertEqual(intake('events', other, peer)['accepted'], 1)
            changed = invoke('inspect-events', '--scope', target, str(path), status=2)
            self.assertEqual(changed, {**check, 'would_accept': 0, 'would_quarantine': 1,
                                       'issues': {'KEY_CONFLICT': {'count': 1, 'first_line': 1}}})
            self.assertFalse(db.execute('SELECT FROM ipam.coverage_interval WHERE scope_id IN (%s,%s)',
                                        (target, other)).fetchall())
            result = invoke('events', '--scope', target, '--ticket', 'NOC-42', '--expect-sha256', check['sha256'],
                            str(path), status=2)
            self.assertEqual((result['accepted'], result['quarantined']), (0, 1))
            self.assertEqual(db.execute('''SELECT scope_id,quality FROM ipam.coverage_interval
                WHERE scope_id IN (%s,%s) ORDER BY scope_id''', (target, other)).fetchall(),
                             [(other, 'INVALID'), (target, 'INVALID')])

    def test_inspect_source_cli_keeps_exact_streams_and_exit_codes(self):
        import psycopg

        vrf, scope = 'sample-wire', 'wire-candidate'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            self.coverage_target(db, vrf)
            path = Path(directory, 'sample.jsonl')
            raw = json.dumps(interval(datetime(2025, 1, 1, tzinfo=UTC), scope, 'OUTAGE')).encode() + b'\r\n'
            path.write_bytes(raw)
            command = [sys.executable, '-B', '-m', 'ops.observations', 'inspect-source',
                       *scope_options(scope, vrf=vrf), '--kind', 'coverage', str(path)]

            def check(code, report=None, error=b''):
                proc = subprocess.run(command, env=operator_env(), capture_output=True, timeout=30, check=False)
                output = b'' if report is None else (json.dumps(report, sort_keys=True) + '\n').encode()
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (code, output, error))

            def expected(count):
                block = {'cidr': '10.10.32.0/24', 'address_count': 1, 'scope_count': count,
                         'max_scopes_per_ip': count, 'over_limit_ip_count': 0,
                         'status': 'WITHIN_LIMIT', 'suggested_prefix': None}
                limits = {'status': 'WITHIN_LIMIT', 'scope_limit': 32, 'address_count': 1,
                          'max_scopes_per_ip': count, 'blocks': [block]}
                return {'operation': 'inspect-source', 'kind': 'coverage', 'scope_id': scope,
                        'vrf': vrf, 'source': 'branch-flow', 'cidr': '10.10.32.0/24', 'evidence_type': 'FLOW_SRC',
                        'freshness_seconds': 300, 'sha256': sha256(raw).hexdigest(), 'diagnostic_limits': limits,
                        'overlaps_mandatory': count > 1, 'rows': 1, 'would_accept': 1, 'would_duplicate': 0,
                        'would_quarantine': 0, 'issues': {}, 'quality_counts': {'OUTAGE': 1}}

            check(0, expected(1))  # A valid outage is not a sample error.
            invoke(*registration('wire-existing', vrf=vrf))
            check(2, expected(2))  # Mandatory overlap alone requires review, still with JSON.
            invoke(*registration(scope, vrf=vrf))
            path.unlink()
            check(1, error=b'SCOPE_EXISTS\n')  # Refuse before opening the now absent file.

    def test_inspect_source_matches_registered_checks_without_binding_the_scope(self):
        import psycopg

        vrf, scope = 'candidate', 'proposed-32'
        options = scope_options(scope, vrf=vrf, freshness='90')
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            self.coverage_target(db, vrf)
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            good = dict(event(at, 'private-sample-key'), vrf=vrf, scope_id=scope)
            events = [good, good, {**good, 'observed_at': (at - timedelta(hours=1)).isoformat()},
                      {**good, 'ip': '10.10.32.5'}, {**good, 'source': 'wrong-source'}]
            outage = dict(interval(at, scope, 'OUTAGE'), reason='PRIVATE_CAUSE')
            coverage = [outage, outage, interval(at, scope), {**outage, 'scope_id': 'unrelated'}]
            query = '''SELECT (SELECT count(*) FROM ipam.observation_scope),
                              (SELECT count(*) FROM ipam.observation_event),
                              (SELECT count(*) FROM ipam.coverage_interval),
                              (SELECT count(*) FROM ipam.observation_quarantine),
                              (SELECT count(*) FROM ipam.observation_audit), last_value, is_called
                       FROM ipam.observation_audit_id_seq'''
            before = db.execute(query).fetchone()
            reports = {}
            for kind, rows in [('events', events), ('coverage', coverage)]:
                raw = b'\r\n'.join(json.dumps(r).encode() for r in rows)
                path = Path(directory, kind + '.jsonl')
                path.write_bytes(raw)
                result = invoke('inspect-source', *options, '--kind', kind, str(path), status=2)
                expected = {'operation': 'inspect-source', 'kind': kind, 'scope_id': scope, 'vrf': vrf,
                            'source': 'branch-flow', 'evidence_type': 'FLOW_SRC', 'cidr': '10.10.32.0/24',
                            'freshness_seconds': 90, 'overlaps_mandatory': False, 'sha256': sha256(raw).hexdigest(),
                            'diagnostic_limits': {'status': 'WITHIN_LIMIT', 'scope_limit': 32, 'address_count': 1,
                                'max_scopes_per_ip': 1, 'blocks': [
                                    {'cidr': '10.10.32.0/24', 'address_count': 1, 'scope_count': 1,
                                     'max_scopes_per_ip': 1, 'over_limit_ip_count': 0,
                                     'status': 'WITHIN_LIMIT', 'suggested_prefix': None}]},
                            'rows': len(rows), 'would_duplicate': 1}
                if kind == 'events':
                    expected.update(would_accept=1, would_quarantine=3, issues={
                        'KEY_CONFLICT': {'first_line': 3, 'count': 1}, 'UNKNOWN_ADDRESS': {'first_line': 4, 'count': 1},
                        'OUT_OF_SCOPE': {'first_line': 5, 'count': 1}})
                else:
                    expected.update(would_accept=2, would_quarantine=1, quality_counts={'COMPLETE': 1, 'OUTAGE': 2},
                                    issues={'OUT_OF_SCOPE': {'first_line': 4, 'count': 1}})
                self.assertEqual(result, expected)
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(invoke('inspect-' + kind, '--scope', scope, str(path), status=1), 'UNKNOWN_SCOPE')
                reports[kind] = result
            self.assertEqual(db.execute(query).fetchone(), before)
            invoke('register', '--ticket', 'NOC-32', *options)
            for kind, report in reports.items():
                path = Path(directory, kind + '.jsonl')
                self.assertEqual(invoke('inspect-source', *options, '--kind', kind, str(path), status=1), 'SCOPE_EXISTS')
                after = invoke('inspect-' + kind, '--scope', scope, str(path), status=2)
                extra = {'operation', 'kind', 'freshness_seconds', 'overlaps_mandatory', 'diagnostic_limits'}
                self.assertEqual(after, {'operation': 'inspect-' + kind,
                                         **{k: v for k, v in report.items() if k not in extra}})

    def test_inspect_source_separates_point_and_block_limits_before_registration(self):
        import psycopg

        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'sample.jsonl')
            for stacked in (False, True):
                vrf = 'limit-point' if stacked else 'limit-block'
                scope, proposed = vrf + '-new', '10.10.32.4/32'
                self.coverage_target(db, vrf)
                # In the dispersed case no existing mandatory scope in this VRF covers .4.
                db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                    SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(5,36) n''', (vrf,))
                db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                    (%s,'hidden-source',%s,'10.10.32.200/32',true), (%s,'optional',%s,'10.10.32.0/24',false),
                    (%s,'another-vrf','other','10.10.32.0/24',true)''',
                    (vrf + '-hole', vrf, vrf + '-optional', vrf, vrf + '-peer'))
                (at,), = db.execute('SELECT clock_timestamp()').fetchall()
                path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
                options = scope_options(scope, vrf=vrf, cidr=proposed)
                for count, first, last in [(31, 5, 34), (32, 35, 35), (33, 36, 36)]:
                    db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        SELECT %s || n,'hidden-source',%s, CASE WHEN %s THEN '10.10.32.4/32'::cidr
                            ELSE ('10.10.32.0'::inet+n)::cidr END FROM generate_series(%s::int,%s::int) n''',
                               (vrf + '-private-', vrf, stacked, first, last))
                    warning = stacked or count > 32
                    report = invoke('inspect-source', *options, '--kind', 'coverage', str(path), status=2 if warning else 0)
                    self.assertIn('diagnostic_limits', report)
                    self.assertEqual(report['overlaps_mandatory'], stacked)
                    self.assertNotIn('private-', json.dumps(report))
                    self.assertNotIn('hidden-source', json.dumps(report))
                    limits = report['diagnostic_limits']
                    self.assertEqual(limits['status'], 'REVIEW' if count > 32 else 'WITHIN_LIMIT')
                    self.assertEqual(limits['address_count'], 1)
                    self.assertEqual(limits['max_scopes_per_ip'], count if stacked else 1)
                    block, = limits['blocks']
                    self.assertEqual(block['address_count'], 33)
                    self.assertEqual(block['scope_count'], count)
                    self.assertEqual(block['max_scopes_per_ip'], count if stacked else 1)
                    self.assertEqual(block['over_limit_ip_count'], int(stacked and count > 32))
                    if count <= 32:
                        self.assertEqual(block['status'], 'WITHIN_LIMIT')
                        self.assertIsNone(block['suggested_prefix'])
                    elif stacked:
                        self.assertEqual(block['status'], 'ADDRESS_LIMIT_EXCEEDED')
                        self.assertIsNone(block['suggested_prefix'])
                    else:
                        self.assertEqual(block['status'], 'NARROW_BLOCK')
                        self.assertEqual(block['suggested_prefix'], 27)

                # The check is advisory. Only registration changes the existing diagnostics.
                db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                    SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s''', (vrf,))
                command = ('block-coverage', '--vrf', vrf, '--cidr')
                self.assertEqual(len(invoke(*command, '10.10.32.0/24', status=2)['scopes']), 32)
                invoke(*registration(scope, vrf=vrf, cidr=proposed))
                self.assertEqual(invoke(*command, '10.10.32.0/24', status=1), 'TOO_MANY_SCOPES')
                if stacked:
                    self.assertEqual(invoke('address-coverage', '--vrf', vrf, '--ip', '10.10.32.4', status=1),
                                     'TOO_MANY_SCOPES')
                    self.assertEqual(invoke(*command, proposed, status=1), 'TOO_MANY_SCOPES')
                else:
                    self.assertEqual(invoke(*command, '10.10.32.0/26', status=1), 'TOO_MANY_SCOPES')
                    for first, size in [(0, 28), (32, 5)]:
                        subset = invoke(*command, f'10.10.32.{first}/27', status=2)
                        self.assertEqual(len(subset['scopes']), size)

    def test_inspect_source_counts_siblings_ancestors_and_empty_inventory_per_block(self):
        import psycopg

        vrf, scope = 'sparse-limits', 'sparse-proposal'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
            db.execute("INSERT INTO ipam.pool VALUES (%s,'10.10.32.0/22','test')", (vrf,))
            db.execute('''INSERT INTO ipam.pool_leaf VALUES
                (%s,'10.10.32.0/22','10.10.32.0/22','DELEGATED','HQ-ENG')''', (vrf,))
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/22' FROM unnest(ARRAY[0,255,256,257,1023]) n''', (vrf,))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'sparse-wide-'||n,'feed',%s,'10.0.0.0/8' FROM generate_series(1,30) n''', (vrf,))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network) VALUES
                ('sparse-gap','feed',%s,'10.10.32.1/32'), ('sparse-left','feed',%s,'10.10.33.0/32'),
                ('sparse-right','feed',%s,'10.10.33.1/32'), ('sparse-tail','feed',%s,'10.10.35.254/31'),
                ('sparse-end','feed',%s,'10.10.35.255/32')''', (vrf,) * 5)
            path = Path(directory, 'sample.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')

            def inspect(cidr):
                result = invoke('inspect-source', *scope_options(scope, vrf=vrf, cidr=cidr),
                                '--kind', 'coverage', str(path), status=2)
                return result['diagnostic_limits']

            limits = inspect('10.10.32.0/22')
            self.assertEqual((limits['status'], limits['address_count'], limits['max_scopes_per_ip']), ('REVIEW', 5, 33))
            self.assertEqual([(b['cidr'], b['address_count'], b['scope_count'], b['max_scopes_per_ip'],
                               b['status'], b['suggested_prefix']) for b in limits['blocks']], [
                ('10.10.32.0/24', 2, 31, 31, 'WITHIN_LIMIT', None),
                ('10.10.33.0/24', 2, 33, 32, 'NARROW_BLOCK', 32),
                ('10.10.34.0/24', 0, 0, None, 'EMPTY_BLOCK', None),
                ('10.10.35.0/24', 1, 33, 33, 'ADDRESS_LIMIT_EXCEEDED', None)])
            # Not even the proposed scope consumes a slot when it covers only a hole.
            hole = inspect('10.10.32.1/32')
            self.assertEqual((hole['status'], hole['address_count'], hole['max_scopes_per_ip']), ('REVIEW', 0, None))
            self.assertEqual(hole['blocks'][0]['scope_count'], 30)
            # An overloaded neighbour must not inflate the proposed range's own peak.
            db.execute("INSERT INTO ipam.address(vrf,ip,pool_root) VALUES (%s,'10.10.35.254','10.10.32.0/22')", (vrf,))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                VALUES ('sparse-extra','feed',%s,'10.10.35.255/32')''', (vrf,))
            sibling = inspect('10.10.35.254/32')
            self.assertEqual((sibling['status'], sibling['address_count'], sibling['max_scopes_per_ip']), ('REVIEW', 1, 32))
            self.assertEqual(sibling['blocks'][0]['max_scopes_per_ip'], 33)
            self.assertEqual(sibling['blocks'][0]['status'], 'ADDRESS_LIMIT_EXCEEDED')

    def test_inspect_source_warns_for_an_empty_proposal_even_without_overlap(self):
        import psycopg

        vrf, scope = 'empty-proposal', 'empty-host'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            self.coverage_target(db, vrf)  # Only .4 is in the ledger.
            path = Path(directory, 'sample.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            options = scope_options(scope, vrf=vrf, cidr='10.10.32.5/32')
            result = invoke('inspect-source', *options, '--kind', 'coverage', str(path), status=2)
            self.assertFalse(result['overlaps_mandatory'])
            self.assertEqual((result['would_accept'], result['would_quarantine']), (1, 0))
            limits = result['diagnostic_limits']
            self.assertEqual((limits['status'], limits['address_count'], limits['max_scopes_per_ip']), ('REVIEW', 0, None))
            block, = limits['blocks']
            self.assertEqual((block['status'], block['address_count'], block['scope_count']), ('WITHIN_LIMIT', 1, 0))

    def test_inspect_source_limits_use_set_queries_for_a_full_inventory(self):
        from ipaddress import IPv4Network

        import psycopg

        from ops import observations

        calls = []

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                calls.append(query)
                return super().execute(query, *args, **kwargs)

        vrf = 'dense-limits'
        with psycopg.connect(cursor_factory=CountingCursor) as db, db.transaction(force_rollback=True):
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
            db.execute('''INSERT INTO ipam.address(vrf,ip)
                SELECT %s,'10.10.0.0'::inet+n FROM generate_series(0,65535) n''', (vrf,))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'dense-'||n,'feed',%s,('10.10.0.0'::inet+n*256)::cidr FROM generate_series(0,255) n''', (vrf,))
            calls.clear()
            limits = observations._diagnostic_limits(db, vrf, IPv4Network('10.10.0.0/16'))
            self.assertLessEqual(len(calls), 3)
            self.assertEqual((limits['status'], limits['address_count'], limits['max_scopes_per_ip']),
                             ('WITHIN_LIMIT', 65536, 2))
            self.assertEqual(limits['blocks'], [
                {'cidr': f'10.10.{n}.0/24', 'address_count': 256, 'scope_count': 2, 'max_scopes_per_ip': 2,
                 'over_limit_ip_count': 0, 'status': 'WITHIN_LIMIT', 'suggested_prefix': None} for n in range(256)])

    def test_inspect_source_flags_only_mandatory_intersections_and_preserves_key_ownership(self):
        import psycopg

        vrf, scope = 'proposed-net', 'new-source'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            self.coverage_target(db, vrf)
            path = Path(directory, 'sample.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            row = event(at, 'shared-source-key')
            path.write_text(json.dumps(row), encoding='utf-8')
            invoke(*registration('other-owner'))
            intake('events', 'other-owner', path)
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,mandatory) VALUES
                ('optional','optional',%s,'10.10.32.0/24',false), ('other-host','peer',%s,'10.10.32.5/32',true)''',
                       (vrf, vrf))

            def inspect(cidr, status):
                return invoke('inspect-source', *scope_options(scope, vrf=vrf, cidr=cidr), '--kind', 'events',
                              str(path), status=status)

            path.write_text(json.dumps(dict(row, vrf=vrf)), encoding='utf-8')
            conflict = inspect('10.10.32.4/32', 2)
            self.assertFalse(conflict['overlaps_mandatory'])
            self.assertEqual(conflict['issues'], {'KEY_CONFLICT': {'count': 1, 'first_line': 1}})
            self.assertNotIn('other-owner', json.dumps(conflict))
            path.write_text(json.dumps(dict(row, vrf=vrf, event_id='another-key')), encoding='utf-8')
            self.assertFalse(inspect('10.10.32.4/32', 0)['overlaps_mandatory'])
            wider = inspect('10.10.32.0/24', 2)
            self.assertTrue(wider['overlaps_mandatory'])
            self.assertEqual(wider['issues'], {})
            self.assertNotIn('other-host', json.dumps(wider))
            invoke(*registration('overlapping', vrf=vrf))
            self.assertTrue(inspect('10.10.32.4/32', 2)['overlaps_mandatory'])
            self.assertEqual(db.execute('''SELECT count(*) FROM ipam.observation_quarantine
                WHERE scope_id='other-owner' ''').fetchone(), (0,))

    def test_inspect_source_reads_one_snapshot_even_when_the_scope_is_registered_mid_check(self):
        from argparse import Namespace
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        import psycopg

        from ops import observations

        vrf, scope = 'sample-reader', 'sample-before-race'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            self.coverage_target(db, vrf)
            path = Path(directory, 'input.jsonl')
            args = Namespace(operation='inspect-source', scope=scope, vrf=vrf, cidr='10.10.32.0/24',
                             source='branch-flow', evidence_type='FLOW_SRC', freshness_seconds=300,
                             kind='coverage', path=path)
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            db.execute('CREATE ROLE sample_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO sample_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO sample_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO sample_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO sample_reader')
            db.execute('GRANT SELECT(vrf,cidr,state) ON ipam.pool_leaf TO sample_reader')
            db.execute('GRANT SELECT(scope_id,vrf,network,mandatory) ON ipam.observation_scope TO sample_reader')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality,reason)
                          ON ipam.coverage_interval TO sample_reader''')
            path.write_text(json.dumps(interval(at, scope, 'OUTAGE')), encoding='utf-8')
            sample = invoke('inspect-source', *scope_options(scope, vrf=vrf), '--kind', 'coverage', str(path))
            self.assertEqual(sample['quality_counts'], {'OUTAGE': 1})
            self.assertNotIn('covered', sample)
            # The old coverage-only role can still check the sample, not the address ledger.
            unchecked = {**sample, 'diagnostic_limits': {'status': 'NOT_CHECKED', 'scope_limit': 32}}
            output = StringIO()
            argv = ['observations', 'inspect-source', *scope_options(scope, vrf=vrf), '--kind', 'coverage', str(path)]
            with psycopg.connect() as reader, patch.object(sys, 'argv', argv), redirect_stdout(output), \
                    patch.object(psycopg, 'connect', return_value=reader):
                reader.execute('SET LOCAL ROLE sample_reader')
                self.assertEqual(observations.main(), 2)
            self.assertEqual(json.loads(output.getvalue()), unchecked)
            with db.transaction():
                db.execute('SET LOCAL ROLE sample_reader')
                result = observations._execute(db, args)
                self.assertEqual(result, unchecked)
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
            db.execute('GRANT SELECT(ip) ON ipam.address TO sample_reader')
            with db.transaction():
                db.execute('SET LOCAL ROLE sample_reader')
                self.assertEqual(observations._execute(db, args), unchecked)
            db.execute('GRANT SELECT(vrf) ON ipam.address TO sample_reader')
            with db.transaction():
                db.execute('SET LOCAL ROLE sample_reader')
                self.assertEqual(observations._execute(db, args), sample)
            for statement in ('ALTER TABLE ipam.address ENABLE ROW LEVEL SECURITY',
                              'ALTER TABLE ipam.observation_scope ENABLE ROW LEVEL SECURITY'):
                with db.transaction(force_rollback=True):
                    db.execute(statement)
                    db.execute('SET LOCAL ROLE sample_reader')
                    self.assertEqual(observations._diagnostic_limits(db, vrf, observations.IPv4Network(args.cidr)),
                                     unchecked['diagnostic_limits'])
            args.kind = 'events'
            path.write_text(json.dumps(dict(event(at, 'registered-mid-check'), vrf=vrf)), encoding='utf-8')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute('SET LOCAL ROLE sample_reader')
                observations._execute(db, args)
            db.execute('GRANT SELECT(vrf,ip,id) ON ipam.address TO sample_reader')
            db.execute('''GRANT SELECT(source,event_id,address_id,observed_at,scope_id,evidence_type)
                          ON ipam.observation_event TO sample_reader''')
            batch = observations._batch

            def register_and_import(file):
                invoke(*registration(scope, vrf=vrf))
                self.assertEqual(intake('events', scope, file)['accepted'], 1)
                return batch(file)

            with db.transaction(), patch.object(observations, '_batch', side_effect=register_and_import) as read:
                db.execute('SET LOCAL ROLE sample_reader')
                result = observations._execute(db, args)
                read.assert_called_once_with(path)
                self.assertEqual((result['would_accept'], result['would_duplicate']), (1, 0))
                self.assertFalse(result['overlaps_mandatory'])
                self.assertEqual(result['diagnostic_limits'], sample['diagnostic_limits'])
            self.assertEqual(invoke('inspect-source', *scope_options(scope, vrf=vrf), '--kind', 'events',
                                    str(path), status=1), 'SCOPE_EXISTS')
            self.assertEqual(invoke('inspect-events', '--scope', scope, str(path))['would_duplicate'], 1)
            self.assertEqual(invoke(*registration(scope, vrf=vrf), status=1), 'SCOPE_EXISTS')

    def test_inspect_source_obeys_registration_and_file_limits(self):
        from connectors.ingest import MAX_BYTES, MAX_LINES

        with TemporaryDirectory() as directory:
            path = Path(directory, 'input.jsonl')

            def check(scope='sample-limits', **options):
                return invoke('inspect-source', *scope_options(scope, **options), '--kind', 'events', str(path), status=1)

            self.assertEqual(check(), 'FILE_FAILED')
            self.assertEqual(check('bad scope'), 'INVALID_INPUT')
            self.assertEqual(check(freshness='301'), 'INVALID_INPUT')
            self.assertEqual(check(cidr='10.10.32.4/24'), 'INVALID_INPUT')
            self.assertEqual(check(cidr='10.10.33.0/24'), 'NOT_DELEGATED')
            self.assertEqual(check(vrf='other'), 'NOT_DELEGATED')
            path.write_bytes(b'')
            self.assertEqual(check(), 'EMPTY_BATCH')
            for raw in (b'x' * (MAX_BYTES + 1), b'\n' * (MAX_LINES + 1)):
                path.write_bytes(raw)
                self.assertEqual(check(), 'FILE_TOO_LARGE')

    def test_inspect_replay_matches_each_checked_import_and_never_double_counts_a_repair(self):
        import psycopg

        scope, vrf, cidr = 'replay-wide', 'replay-map', '10.10.32.0/29'
        at = datetime(2025, 11, 2, 6, 30, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM unnest(ARRAY[0,1,3,5,6,7,8]) ips(n)''', (vrf,))
            invoke(*registration(scope, vrf=vrf))
            invoke(*registration('private-replay-peer', vrf=vrf, cidr='10.10.32.6/31'))
            db.execute('''INSERT INTO ipam.last_observation SELECT id,'private-feed',%s FROM ipam.address
                WHERE vrf=%s AND ip='10.10.32.0' ''', (since, vrf))
            events, coverage = Path(folder, 'private-events'), Path(folder, 'private-intervals')
            command = ('inspect-replay', '--scope', scope, '--cidr', cidr, '--preview-at',
                       '2025-11-02T01:30:00.123456-05:00', '--events', str(events), '--coverage', str(coverage))

            def actual():
                rows = db.execute('''SELECT e.activity,e.covered FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s AND a.ip <<= %s::cidr''',
                                  (at, vrf, cidr)).fetchall()
                totals = {'seen_count': sum(state == 'SEEN' for state, _ in rows),
                          'quiet_count': rows.count(('QUIET', True)), 'unknown_count': rows.count(('UNKNOWN', False)),
                          'seen_incomplete_count': rows.count(('SEEN', False))}
                block = invoke('block-coverage', '--vrf', vrf, '--cidr', cidr, '--activity', '--as-of', at.isoformat(),
                               status=2)  # The /31 never recovers.
                self.assertEqual(block['activity'], totals)
                return {**totals, 'incomplete_count': block['incomplete_count']}

            def check(samples, row):
                events.write_bytes(b'\r\n'.join(json.dumps(item).encode() for item in samples))
                coverage.write_text((json.dumps(row) + '\n') * 2, encoding='utf-8')
                files = [('events', events), ('coverage', coverage)]
                plain = {kind: invoke('inspect-' + kind, '--scope', scope, str(path)) for kind, path in files}
                before = actual()
                report = invoke(*command)
                for private in ('private-', '10.10.32.1', str(folder)):
                    self.assertNotIn(private, json.dumps(report))
                preview = report.pop('replay_preview')
                self.assertEqual(report, {'operation': 'inspect-replay', **plain})
                self.assertEqual(actual(), before)
                stages = {'before': before}
                for kind, path in files:
                    receipt = invoke(kind, '--scope', scope, '--ticket', 'NOC-77', str(path),
                                     '--expect-sha256', report[kind]['sha256'])
                    self.assertEqual((receipt['accepted'], receipt['duplicate'], receipt['quarantined']),
                                     (plain[kind]['would_accept'], plain[kind]['would_duplicate'], 0))
                    stages['after_' + kind] = actual()
                self.assertEqual(preview, {'as_of': at.isoformat(), 'window_start': since.isoformat(),
                                           'cidr': cidr, 'address_count': 7, 'not_in_inventory_count': 1, **stages})
                replay = invoke(*command)
                self.assertEqual((replay['events']['would_accept'], replay['coverage']['would_accept']), (0, 0))
                for key in stages:
                    self.assertEqual(replay['replay_preview'][key], stages['after_coverage'])
                return stages

            def sample(host, stamp, key):
                return dict(event(stamp, 'private-key-' + key, f'10.10.32.{host}'), vrf=vrf)

            edge = sample(1, since, 'lower')
            rows = [edge, edge, sample(1, at, 'again'), sample(0, at, 'known'), sample(6, at, 'peer'),
                    sample(8, at, 'outside'), sample(3, since - tick, 'old'), sample(4, at + tick, 'future')]
            complete = interval(at, scope)
            stages = check(rows, complete)
            # A separate interval preview would count .1 as becoming quiet. After events it stays SEEN.
            self.assertEqual(stages['after_events'], {'seen_count': 3, 'quiet_count': 0, 'unknown_count': 4,
                                                       'seen_incomplete_count': 3, 'incomplete_count': 7})
            self.assertEqual(stages['after_coverage'], {'seen_count': 3, 'quiet_count': 3, 'unknown_count': 1,
                                                         'seen_incomplete_count': 1, 'incomplete_count': 2})
            outage = check([sample(4, at, 'late')], interval(at, scope, 'OUTAGE'))
            self.assertEqual(outage['after_coverage']['seen_incomplete_count'], 4)
            self.assertEqual(outage['after_coverage']['unknown_count'], 3)
            partial = check([edge], dict(complete, start_at=(at - timedelta(hours=1)).isoformat(),
                                         completed_at=(at + tick).isoformat()))
            self.assertEqual(partial['before'], partial['after_coverage'])
            restored = check([edge], dict(complete, completed_at=(at + tick * 2).isoformat()))
            self.assertEqual(restored['after_coverage']['incomplete_count'], 2)

    def test_inspect_replay_faults_match_checked_imports_without_exposing_peer_failures(self):
        import psycopg

        scope, vrf, peer = 'replay-selected', 'replay-faults', 'private-replay-fault'
        at = datetime(2025, 1, 31, 0, 0, 0, 123456, tzinfo=UTC)
        tick = timedelta(microseconds=1)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            db.execute("INSERT INTO ipam.address(vrf,ip,pool_root) VALUES (%s,'10.10.32.5','10.10.32.0/24')", (vrf,))
            invoke(*registration(scope, vrf=vrf))
            invoke(*registration(peer, vrf=vrf, cidr='10.10.32.5/32'))
            events, coverage = Path(folder, 'events'), Path(folder, 'coverage')
            events.write_text(json.dumps(dict(event(at, 'private-replay-key'), vrf=vrf)), encoding='utf-8')
            coverage.write_text(json.dumps(interval(at, peer, 'DELAYED')), encoding='utf-8')
            intake('coverage', peer, coverage)
            command = ('inspect-replay', '--scope', scope, '--cidr', '10.10.32.4/31', '--preview-at', at.isoformat(),
                       '--events', str(events), '--coverage', str(coverage))
            check = ('scope-status', '--scope', scope, '--as-of', at.isoformat(), '--gaps', '--faults')

            def apply(*rows, covered=False):
                coverage.write_text('\n'.join(json.dumps(row) for row in rows), encoding='utf-8')
                plain = invoke(*command)
                report = invoke(*command, '--faults')
                for private in ('private-', 'LINK_DOWN', 'DELAYED', 'HIDDEN'):
                    self.assertNotIn(private, json.dumps(report))
                preview = report['replay_preview'].pop('scope_coverage')
                self.assertEqual(report, plain)
                standalone = invoke('inspect-coverage', '--scope', scope, str(coverage),
                                    '--preview-at', at.isoformat(), '--faults')
                self.assertEqual(preview, standalone['coverage_preview'])
                self.assertEqual(invoke(*check, status=2), {'operation': 'scope-status', **preview['before']})
                for kind, path in [('events', events), ('coverage', coverage)]:
                    invoke(kind, '--scope', scope, '--ticket', 'NOC-79', str(path), '--expect-sha256', report[kind]['sha256'])
                    after = kind == 'coverage'
                    self.assertEqual(invoke(*check, status=0 if after and covered else 2),
                                     {'operation': 'scope-status', **preview['after' if after else 'before']})
                return preview, report['replay_preview']['after_coverage']

            old = interval(at, scope, 'OUTAGE')
            new = dict(old, completed_at=(at + tick).isoformat())
            point = dict(interval(at, scope), start_at=at.isoformat(), completed_at=new['completed_at'])
            first, _ = apply(old, new, dict(new, reason='HIDDEN'), point)
            self.assertEqual(first['before']['coverage_reason'], 'COVERAGE_GAP')
            faults = first['after']['faults']
            self.assertEqual([f['completed_at'] for f in faults], [new['completed_at'], old['completed_at']])
            self.assertEqual([f['gaps'][0]['end_inclusive'] for f in faults], [True, False])
            duplicate, _ = apply(old, point)
            self.assertEqual(duplicate['before'], duplicate['after'])
            repair, final = apply(dict(interval(at, scope), completed_at=(at + 2 * tick).isoformat()), covered=True)
            self.assertTrue(repair['after']['covered'])
            self.assertEqual(repair['after']['faults'], [])
            self.assertEqual(final, {'seen_count': 1, 'quiet_count': 0, 'unknown_count': 1,
                                     'seen_incomplete_count': 0, 'incomplete_count': 1})

    def test_inspect_replay_refuses_ambiguous_inputs_and_suppresses_both_projections(self):
        import psycopg

        from connectors.ingest import MAX_BYTES, MAX_LINES

        scope, vrf, cidr = 'replay-args', 'replay-args', '10.10.32.4/31'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf, cidr=cidr))
            events, coverage = Path(folder, 'events'), Path(folder, 'coverage')
            first = dict(event(at, 'private-event'), vrf=vrf)
            valid = json.dumps(first).encode()
            conflict = json.dumps(dict(first, observed_at=(at - timedelta(hours=1)).isoformat())).encode()
            complete = json.dumps(interval(at, scope)).encode()
            events.write_bytes(valid)
            coverage.write_bytes(complete)
            flags = {'--scope': scope, '--cidr': cidr, '--preview-at': at.isoformat(),
                     '--events': str(events), '--coverage': str(coverage)}

            def command(options):
                return ['inspect-replay', *(v for pair in options.items() for v in pair)]

            args = command(flags)
            for flag, value in flags.items():
                self.assertEqual(invoke(*args, flag, value, status=1), 'INVALID_INPUT')
                missing = command({k: v for k, v in flags.items() if k != flag})
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *missing], env=operator_env(),
                                      capture_output=True, timeout=20, check=False)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(flag.encode(), proc.stderr)
            for flag, value, error in [('--scope', 'missing-replay', 'UNKNOWN_SCOPE'),
                                       ('--scope', 'bad name', 'INVALID_INPUT'), ('--cidr', '10.10.32.4/24', 'INVALID_INPUT'),
                                       ('--cidr', '10.10.32.0/24', 'OUT_OF_SCOPE'), ('--cidr', '10.10.32.5/32', 'EMPTY_BLOCK'),
                                       ('--preview-at', '9999-01-01T00:00:00Z', 'INVALID_INPUT'),
                                       ('--coverage', str(events), 'INVALID_INPUT')]:
                self.assertEqual(invoke(*command({**flags, flag: value}), status=1), error)
            link = Path(folder, 'link')
            link.symlink_to(events)
            for flag, path, good in [('--events', events, valid), ('--coverage', coverage, complete)]:
                self.assertEqual(invoke(*command({**flags, flag: str(link)}), status=1), 'FILE_FAILED')
                for data, error in [(b'', 'EMPTY_BATCH'), (b'\n' * (MAX_LINES + 1), 'FILE_TOO_LARGE'),
                                    (b'x' * (MAX_BYTES + 1), 'FILE_TOO_LARGE')]:
                    path.write_bytes(data)
                    self.assertEqual(invoke(*args, status=1), error)
                path.write_bytes(good)
            for bad_events, bad_coverage in [(True, False), (False, True), (True, True)]:
                events.write_bytes(valid + (b'\n' + conflict if bad_events else b''))
                coverage.write_bytes(complete + (b'\n{}' if bad_coverage else b''))
                report = invoke(*args, status=2)
                self.assertIsNone(report['replay_preview'])
                self.assertEqual(invoke(*args, '--faults', status=2), report)
                empty = command({**flags, '--cidr': '10.10.32.5/32'})
                self.assertEqual(invoke(*empty, '--faults', status=2), report)
                for kind, path, bad in [('events', events, bad_events), ('coverage', coverage, bad_coverage)]:
                    self.assertEqual(report[kind], invoke('inspect-' + kind, '--scope', scope, str(path),
                                                          status=2 if bad else 0))
            self.assertEqual(invoke(*command({**flags, '--cidr': '10.10.32.0/24'}), status=1), 'OUT_OF_SCOPE')
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])
            self.assertEqual(db.execute('''SELECT (SELECT count(*) FROM ipam.observation_event WHERE scope_id=%s),
                (SELECT count(*) FROM ipam.coverage_interval WHERE scope_id=%s),
                (SELECT count(*) FROM ipam.observation_quarantine WHERE scope_id=%s)''', (scope,) * 3).fetchone(), (0, 0, 0))

    def test_inspect_replay_reads_each_file_once_and_keeps_one_snapshot_during_both_imports(self):
        from argparse import Namespace
        from unittest.mock import call, patch

        import psycopg

        from ops import observations

        vrf, scope = 'replay-race', 'replay-race'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            events, coverage = Path(folder, 'events'), Path(folder, 'coverage')
            files = [(events, 'events', dict(event(at, 'race-event'), vrf=vrf)),
                     (coverage, 'coverage', interval(at, scope))]
            for path, _, row in files:
                path.write_text(json.dumps(row), encoding='utf-8')
            args = Namespace(operation='inspect-replay', scope=scope, preview_at=[at.isoformat()],
                             cidr='10.10.32.4/32', events=events, coverage=coverage)

            def inspect():
                with db.transaction():
                    result = observations._execute(db, args)
                    self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                return result

            baseline = inspect()
            read = observations._batch

            def replace(path):
                raw = read(path)
                kind = path.name
                self.assertEqual(invoke(kind, '--ticket', 'NOC-78', '--scope', scope, str(path),
                                        '--expect-sha256', baseline[kind]['sha256'])['accepted'], 1)
                path.write_bytes(raw + b'\r\n')
                return raw

            with patch.object(observations, '_batch', side_effect=replace) as probe:
                self.assertEqual(inspect(), baseline)
            self.assertEqual(probe.call_args_list, [call(events), call(coverage)])
            fresh = inspect()
            for path, kind, _ in files:
                self.assertNotEqual(baseline[kind]['sha256'], fresh[kind]['sha256'])
                self.assertEqual(fresh[kind]['would_duplicate'], 1)
                self.assertEqual(invoke(kind, '--ticket', 'NOC-78', '--scope', scope, str(path),
                                        '--expect-sha256', baseline[kind]['sha256'], status=1), 'FILE_CHANGED')
            self.assertEqual(fresh['replay_preview']['before'], baseline['replay_preview']['after_coverage'])
            self.assertEqual(fresh['replay_preview']['before']['seen_count'], 1)
            self.assertEqual(fresh['replay_preview']['before']['incomplete_count'], 0)

    def test_inspect_replay_faults_keep_capped_gaps_in_one_snapshot_during_recovery(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        vrf, scope = 'replay-snapshot', 'replay-cutoffs'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        tick = timedelta(microseconds=1)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            events, coverage = Path(folder, 'events'), Path(folder, 'coverage')
            events.write_text(json.dumps(dict(event(at, 'snapshot-event'), vrf=vrf)), encoding='utf-8')
            faults = [dict(interval(at, scope, 'OUTAGE'), completed_at=(at + i * tick).isoformat())
                      for i in range(33)]
            points = [dict(interval(at, scope), start_at=t.isoformat(), end_at=t.isoformat(),
                           completed_at=(at + 33 * tick).isoformat())
                      for t in (at - timedelta(hours=i) for i in range(33))]
            coverage.write_text('\n'.join(map(json.dumps, faults + points)), encoding='utf-8')
            args = Namespace(operation='inspect-replay', scope=scope, preview_at=[at.isoformat()],
                             cidr='10.10.32.4/32', events=events, coverage=coverage, faults=True)

            def inspect():
                with db.transaction():
                    return observations._execute(db, args)['replay_preview']

            baseline = inspect()
            expanded = baseline['scope_coverage']['after']
            self.assertTrue(expanded['faults_more'])
            self.assertEqual([f['completed_at'] for f in expanded['faults']],
                             [row['completed_at'] for row in faults[:0:-1]])
            for fault in expanded['faults']:
                self.assertEqual((len(fault['gaps']), fault['gaps_more']), (32, True))
            explain = observations._scope_gaps
            repair = Path(folder, 'repair')
            repair.write_text(json.dumps(interval(at + 34 * tick, scope)), encoding='utf-8')

            def recover(reader, rows, **kwargs):
                if kwargs.get('proposal'):
                    self.assertEqual(intake('coverage', scope, repair)['accepted'], 1)
                return explain(reader, rows, **kwargs)

            with patch.object(observations, '_scope_gaps', side_effect=recover) as probe:
                self.assertEqual(inspect(), baseline)
            self.assertEqual(probe.call_count, 2)
            fresh = inspect()
            self.assertEqual(fresh['after_coverage']['incomplete_count'], 0)
            for side in fresh['scope_coverage'].values():
                self.assertTrue(side['covered'])
                self.assertEqual((side['faults'], side['faults_more'], side['gaps']), ([], False, []))

    def test_inspect_replay_bounds_history_and_needs_only_combined_read_grants(self):
        from argparse import Namespace

        import psycopg

        from connectors.ingest import MAX_LINES
        from ops import observations

        calls = []

        class Traced(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                calls.append((query, params))
                return super().execute(query, params, **kwargs)

        vrf, scope, cidr = 'replay-limit', 'replay-limit', '10.10.32.0/24'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder, \
                psycopg.connect(autocommit=True, cursor_factory=Traced) as reader:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            events, coverage = Path(folder, 'events'), Path(folder, 'coverage')
            args = Namespace(operation='inspect-replay', scope=scope, preview_at=[at.isoformat()], cidr=cidr,
                             events=events, coverage=coverage)
            db.execute('CREATE ROLE replay_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO replay_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO replay_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO replay_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO replay_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO replay_reader')
            db.execute('GRANT SELECT(id,vrf,ip) ON ipam.address TO replay_reader')
            db.execute('''GRANT SELECT(scope_id,source,vrf,network,evidence_type,freshness_seconds,mandatory)
                          ON ipam.observation_scope TO replay_reader''')
            db.execute('''GRANT SELECT(source,event_id,address_id,observed_at,scope_id,evidence_type)
                          ON ipam.observation_event TO replay_reader''')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality,reason)
                          ON ipam.coverage_interval TO replay_reader''')

            def read(*, faults=False, block=cidr):
                args.faults, args.cidr = faults, block
                calls.clear()
                with reader.transaction():
                    reader.execute('SET LOCAL ROLE replay_reader')
                    return observations._execute(reader, args)

            def sample(i):
                return json.dumps(dict(event(at, f'check-{i}', f'10.10.32.{i % 256}'), vrf=vrf))

            row = json.dumps(interval(at, scope)) + '\n'
            coverage.write_text(row, encoding='utf-8')
            events.write_text(sample(4) + '\n{}', encoding='utf-8')
            self.assertIsNone(read()['replay_preview'])
            self.assertIsNone(read(faults=True)['replay_preview'])
            self.assertFalse(any('AS issue' in str(q) for q, _ in calls))
            events.write_text(sample(4), encoding='utf-8')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                read()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                read(faults=True)
            db.execute('GRANT SELECT(address_id,seen_at) ON ipam.last_observation,ipam.observation_legacy TO replay_reader')
            self.assertEqual(read()['replay_preview']['after_coverage']['seen_count'], 1)
            cost = len(calls)
            self.assertTrue(read(faults=True)['replay_preview']['scope_coverage']['after']['covered'])
            expanded_cost = len(calls)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM generate_series(0,255) n WHERE n<>4''', (vrf, cidr))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'pair-peer-'||n,'other',%s,('10.10.32.0'::inet+n)::cidr FROM generate_series(0,30) n''', (vrf,))
            with self.assertRaisesRegex(observations.Refused, '^UNKNOWN_SCOPE$'):
                read()
            with self.assertRaisesRegex(observations.Refused, '^UNKNOWN_SCOPE$'):
                read(faults=True)
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s AND scope_id<>%s''', (vrf, scope))
            coverage.write_text(row * MAX_LINES, encoding='utf-8')
            events.write_text('\n'.join(sample(i) for i in range(MAX_LINES)), encoding='utf-8')
            report = read()
            self.assertEqual(len(calls), cost)
            self.assertEqual(report['events']['would_accept'], MAX_LINES)
            self.assertEqual(report['coverage']['would_duplicate'], MAX_LINES - 1)
            self.assertLess(len(json.dumps(report)), 2048)
            self.assertEqual(report['replay_preview']['after_events']['seen_incomplete_count'], 256)
            self.assertEqual(report['replay_preview']['after_coverage']['seen_incomplete_count'], 31)
            history, = [p for q, p in calls if 'ipam.observation_legacy' in str(q)]
            self.assertEqual(len(history['ids']), 256)
            expanded = read(faults=True)
            self.assertEqual(len(calls), expanded_cost + 2)  # One peer query and its UTC setting.
            checked = [p[-2] for q, p in calls if 'AS issue' in str(q)]
            self.assertEqual([sorted(ids) for ids in checked],
                             [[scope], sorted(f'pair-peer-{i}' for i in range(31)), [scope]])
            self.assertTrue(expanded['replay_preview'].pop('scope_coverage')['after']['covered'])
            self.assertEqual(expanded, report)

            # Check the whole files, but never probe history outside the requested /31.
            step = timedelta(hours=720) / MAX_LINES
            parts = [json.dumps(dict(interval(at, scope), start_at=(at - (i + 1) * step).isoformat(),
                                     end_at=(at - i * step).isoformat())) for i in range(MAX_LINES)]
            expected = {key for key, in db.execute('''SELECT id FROM ipam.address
                WHERE vrf=%s AND ip IN ('10.10.32.32','10.10.32.33')''', (vrf,))}
            self.assertEqual(len(expected), 2)
            for missing in (False, True):
                if missing:
                    parts.pop(MAX_LINES // 2)
                coverage.write_text('\n'.join(parts), encoding='utf-8')
                narrow = read(faults=True, block='10.10.32.32/31')
                self.assertEqual(narrow['events']['would_accept'], MAX_LINES)
                self.assertEqual(narrow['coverage']['would_accept'], len(parts))
                history, = [p for q, p in calls if 'ipam.observation_legacy' in str(q)]
                self.assertCountEqual(history['ids'], expected)
                result = narrow['replay_preview']
                self.assertEqual(result['after_coverage']['seen_incomplete_count'], 2 if missing else 0)
                after = result['scope_coverage']['after']
                self.assertEqual((after['covered'], len(after['gaps']), after['faults']), (not missing, int(missing), []))
            invoke(*registration('replay-overflow', vrf=vrf))
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                read()
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                read(faults=True)

    def test_event_activity_at_matches_checked_import_across_history_and_both_window_edges(self):
        import psycopg

        scope, vrf = 'activity-32', 'activity-history'
        at = datetime(2025, 3, 1, 6, 0, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)

        def sample(n, when, key):
            return dict(event(when, 'private-activity-' + key, f'10.10.32.{n}'), vrf=vrf)

        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            self.coverage_target(db, vrf)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(5,10) n''', (vrf,))
            invoke(*registration(scope, vrf=vrf))
            path = Path(directory, 'events.jsonl')
            # .4 has a historical event behind a later maximum. .5 has only a v1
            # maximum from another source. .6 has a displaced v1 sample. .7 is stale.
            db.execute('''INSERT INTO ipam.last_observation(address_id,source,seen_at)
                SELECT id,CASE WHEN ip='10.10.32.5' THEN 'foreign-source' ELSE 'branch-flow' END,
                       CASE WHEN ip='10.10.32.7' THEN %s ELSE %s END
                FROM ipam.address WHERE vrf=%s AND ip BETWEEN '10.10.32.5' AND '10.10.32.7' ''',
                       (since - tick, since, vrf))
            old = sample(4, since, 'old')
            seed = [old, sample(4, at + tick, 'later'), sample(6, at + tick, 'displace')]
            path.write_text('\n'.join(map(json.dumps, seed)), encoding='utf-8')
            self.assertEqual(intake('events', scope, path)['accepted'], 3)

            def seen():
                return {ip for ip, in db.execute('''SELECT host(a.ip) FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s AND e.activity='SEEN' ''', (at, vrf))}

            before = seen()
            self.assertEqual(before, {'10.10.32.4', '10.10.32.5', '10.10.32.6'})
            edge = sample(7, since, 'lower')
            rows = [old, sample(4, at, 'four'), sample(5, at, 'five'), sample(6, at, 'six'), edge, edge,
                    sample(8, at + tick, 'later-eight'), sample(8, at, 'upper'), sample(8, at - tick, 'inside'),
                    sample(9, at + tick, 'later-nine'), sample(10, since - tick, 'too-old')]
            path.write_bytes(b'\r\n'.join(json.dumps(row).encode() for row in rows))
            command = ('inspect-events', '--scope', scope, str(path))
            plain = invoke(*command)
            instant = ('--activity-at', '2025-03-01T15:00:00.123456+09:00')
            report = invoke(*command, *instant)
            self.assertNotIn('private-activity', json.dumps(report))
            self.assertNotIn('foreign-source', json.dumps(report))
            self.assertNotIn('10.10.32.7', json.dumps(report))
            activity = report.pop('activity_preview')
            self.assertEqual(report, plain)
            self.assertEqual((report['would_accept'], report['would_duplicate']), (9, 2))
            self.assertEqual(activity, {'as_of': at.isoformat(), 'window_start': since.isoformat(),
                'accepted_before_window': 1, 'accepted_in_window': 6, 'accepted_after_as_of': 2,
                'in_window_address_count': 5, 'already_seen_count': 3, 'newly_seen_count': 2})
            self.assertEqual(seen(), before)
            actual = invoke('events', '--scope', scope, '--ticket', 'NOC-60', '--expect-sha256', report['sha256'], str(path))
            self.assertEqual((actual['accepted'], actual['duplicate']), (9, 2))
            added = seen() - before
            self.assertEqual(added, {'10.10.32.7', '10.10.32.8'})
            self.assertEqual(len(added), activity['newly_seen_count'])
            replay = invoke(*command, *instant)
            self.assertEqual(replay['would_duplicate'], len(rows))
            self.assertEqual(replay['activity_preview'], {k: v if k in ('as_of', 'window_start') else 0
                                                          for k, v in activity.items()})

    def test_event_activity_block_matches_checked_import_for_quiet_unknown_and_seen(self):
        import psycopg

        vrf, scope, peer = 'activity-impact', 'activity-wide', 'private-activity-peer'
        at = datetime(2025, 11, 2, 6, 30, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)
        cidr = '10.10.32.0/29'

        def sample(n, when, name):
            return dict(event(when, 'private-entry-' + name, f'10.10.32.{n}'), vrf=vrf)

        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)  # .4
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM unnest(ARRAY[0,1,3,5,6,7,8]) ips(n)''', (vrf,))
            self.coverage_target(db, 'activity-twin')
            invoke(*registration(scope, vrf=vrf))
            invoke(*registration(peer, vrf=vrf, cidr='10.10.32.4/30'))
            path = Path(folder, 'events.jsonl')
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            intake('coverage', scope, path)
            # Different source, same VRF at .1. The same IP as .4 in another VRF must not count.
            db.execute('''INSERT INTO ipam.last_observation SELECT id,'other-source',%s FROM ipam.address
                WHERE (vrf=%s AND ip='10.10.32.1') OR (vrf='activity-twin' AND ip='10.10.32.4')''', (since, vrf))
            old = sample(5, since, 'old')
            path.write_text('\n'.join(map(json.dumps, [old, sample(5, at + tick, 'newer')])), encoding='utf-8')
            intake('events', scope, path)
            first = sample(0, since, 'first')
            rows = [first, first, sample(0, at, 'again'), sample(1, at, 'known'), sample(3, since - tick, 'early'),
                    sample(4, at, 'upper'), old, sample(6, at + tick, 'late'), sample(8, at, 'outside')]
            path.write_bytes(b'\r\n'.join(json.dumps(row).encode() for row in rows))
            args = ('inspect-events', '--scope', scope, '--activity-at', '2025-11-02T01:30:00.123456-05:00', str(path))

            def actual():
                return {ip: (state, covered) for ip, state, covered in db.execute('''
                    SELECT host(a.ip),e.activity,e.covered FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e
                    WHERE a.vrf=%s AND a.ip <<= %s::cidr''', (at, vrf, cidr))}

            before = actual()
            ordinary = invoke(*args)
            result = invoke(*args, '--activity-cidr', cidr)
            block = result['activity_preview'].pop('block')
            self.assertEqual(result, ordinary)
            self.assertEqual(ordinary['activity_preview']['newly_seen_count'], 3)  # Includes .8.
            # This host has only a duplicate in the file but historical evidence behind a later maximum.
            untouched = invoke(*args, '--activity-cidr', '10.10.32.5/32')
            host = untouched['activity_preview'].pop('block')
            self.assertEqual(untouched, ordinary)
            self.assertEqual(host['before'], host['after'])
            self.assertEqual((host['before']['seen_incomplete_count'], host['newly_seen_count']), (1, 0))
            self.assertEqual(block, {
                'cidr': cidr, 'address_count': 7, 'not_in_inventory_count': 1, 'incomplete_count': 4,
                'before': {'seen_count': 2, 'quiet_count': 2, 'unknown_count': 3, 'seen_incomplete_count': 1},
                'after': {'seen_count': 4, 'quiet_count': 1, 'unknown_count': 2, 'seen_incomplete_count': 2},
                'newly_seen_count': 2, 'from_quiet_count': 1, 'from_unknown_count': 1})
            for private in [peer, 'private-entry-', 'other-source', '10.10.32.4']:
                self.assertNotIn(private, json.dumps(result))
            self.assertEqual(actual(), before)
            verify = ('block-coverage', '--vrf', vrf, '--cidr', cidr, '--activity', '--as-of', at.isoformat())
            self.assertEqual(invoke(*verify, status=2)['activity'], block['before'])
            receipt = invoke('events', '--scope', scope, '--ticket', 'NOC-62', '--expect-sha256', result['sha256'], str(path))
            self.assertEqual((receipt['accepted'], receipt['duplicate'], receipt['quarantined']), (7, 2, 0))
            self.assertEqual(invoke(*verify, status=2)['activity'], block['after'])
            after = actual()
            self.assertEqual({ip: (before[ip], after[ip]) for ip in before if before[ip] != after[ip]}, {
                '10.10.32.0': (('QUIET', True), ('SEEN', True)), '10.10.32.4': (('UNKNOWN', False), ('SEEN', False))})
            for key, values in [('before', before), ('after', after)]:
                states = [state for state, _ in values.values()]
                for state in ['SEEN', 'QUIET', 'UNKNOWN']:
                    self.assertEqual(block[key][state.lower() + '_count'], states.count(state))
                self.assertEqual(block[key]['seen_incomplete_count'], list(values.values()).count(('SEEN', False)))
            repeated = invoke(*args, '--activity-cidr', cidr)['activity_preview']
            self.assertEqual((repeated['already_seen_count'], repeated['newly_seen_count']), (0, 0))
            replay = repeated['block']
            self.assertEqual(replay, {**block, 'before': block['after'], 'newly_seen_count': 0,
                                      'from_quiet_count': 0, 'from_unknown_count': 0})

    def test_event_activity_block_requires_one_contained_block_and_never_projects_quarantine(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        scope, vrf, cidr = 'activity-narrow', 'activity-args-vrf', '10.10.32.4/31'
        at = '2025-01-31T00:00:00Z'
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf, cidr=cidr))
            path = Path(folder, 'input.jsonl')
            row = dict(event(datetime.fromisoformat(at), 'narrow-key'), vrf=vrf)
            path.write_text(json.dumps(row), encoding='utf-8')
            command = ('inspect-events', '--scope', scope, str(path))
            timed = (*command, '--activity-at', at)
            flagged = (*timed, '--activity-cidr', cidr)
            for args in [(*command, '--activity-cidr', cidr), (*flagged, '--activity-cidr', cidr),
                         (*flagged, '--activity-at', at), (*flagged, '--scope', scope)]:
                self.assertEqual(invoke(*args, status=1), 'INVALID_INPUT')
            for text in ['10.10.32.0/23', '10.10.32.5/31', '10.10.32.4', '10.11.0.0/24', '::/128', '']:
                self.assertEqual(invoke(*timed, '--activity-cidr', text, status=1), 'INVALID_INPUT')
            for text in ['10.10.32.0/24', '10.10.32.6/31']:
                self.assertEqual(invoke(*timed, '--activity-cidr', text, status=1), 'OUT_OF_SCOPE')
            for args in [(*timed, '--activity-cidr'), ('inspect-coverage', '--scope', scope, str(path),
                                                      '--activity-cidr', cidr)]:
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *args],
                                      env=operator_env(), capture_output=True, timeout=20, check=False)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(b'--activity-cidr', proc.stderr)
            self.assertEqual(invoke(*timed, '--activity-cidr', '10.10.32.5/32', status=1), 'EMPTY_BLOCK')
            one = invoke(*timed, '--activity-cidr', '10.10.32.4/32')['activity_preview']['block']
            self.assertEqual((one['address_count'], one['from_unknown_count']), (1, 1))
            path.write_text(json.dumps(row) + '\n{}', encoding='utf-8')
            self.assertEqual(invoke(*timed, '--activity-cidr', '10.10.32.0/24', status=1), 'OUT_OF_SCOPE')
            bad = invoke(*flagged, status=2)
            self.assertIsNone(bad['activity_preview'])
            self.assertEqual(bad, invoke(*timed, status=2))
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])
            args = Namespace(operation='inspect-events', scope=scope, path=path, activity_cidr=cidr)
            with db.transaction(), self.assertRaisesRegex(observations.Refused, '^INVALID_INPUT$'):
                observations._execute(db, args)

    def test_event_activity_block_caps_peers_and_keeps_evidence_in_one_read_only_snapshot(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from connectors.ingest import MAX_LINES
        from ops import observations

        scope, vrf, cidr = 'activity-bound', 'activity-map', '10.10.32.0/24'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        calls = []

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                calls.append((query, params))
                return super().execute(query, params, **kwargs)

        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder, \
                psycopg.connect(autocommit=True, cursor_factory=CountingCursor) as reader:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            path = Path(folder, 'sample.jsonl')
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            intake('coverage', scope, path)
            args = Namespace(operation='inspect-events', path=path, scope=scope, activity_at=[at.isoformat()],
                             activity_cidr=cidr)
            db.execute('CREATE ROLE activity_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO activity_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO activity_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO activity_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO activity_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO activity_reader')
            db.execute('GRANT SELECT(id,vrf,ip) ON ipam.address TO activity_reader')
            db.execute('''GRANT SELECT(scope_id,source,vrf,evidence_type,network,mandatory,freshness_seconds)
                          ON ipam.observation_scope TO activity_reader''')
            db.execute('''GRANT SELECT(source,event_id,address_id,observed_at,scope_id,evidence_type)
                          ON ipam.observation_event TO activity_reader''')

            def inspect():
                calls.clear()
                with reader.transaction():
                    reader.execute('SET LOCAL ROLE activity_reader')
                    result = observations._execute(reader, args)
                    self.assertEqual(reader.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                return result

            def row(i):
                return json.dumps(dict(event(at, f'activity-map-{i}', f'10.10.32.{i % 256}'), vrf=vrf))

            path.write_text(row(4) + '\n{}', encoding='utf-8')
            self.assertIsNone(inspect()['activity_preview'])
            db.execute('GRANT SELECT(address_id,seen_at) ON ipam.last_observation,ipam.observation_legacy TO activity_reader')
            path.write_text(row(4), encoding='utf-8')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                inspect()
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality)
                          ON ipam.coverage_interval TO activity_reader''')
            one = inspect()['activity_preview']['block']
            self.assertEqual((one['from_quiet_count'], one['not_in_inventory_count']), (1, 255))
            single = len(calls)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM generate_series(0,255) n WHERE n<>4''', (vrf, cidr))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'activity-peer-'||n,'other',%s,('10.10.32.0'::inet+n)::cidr FROM generate_series(0,30) n''', (vrf,))
            with self.assertRaisesRegex(observations.Refused, '^UNKNOWN_SCOPE$'):
                inspect()
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s AND scope_id<>%s''', (vrf, scope))
            db.execute("""INSERT INTO ipam.last_observation SELECT id,'other',%s FROM ipam.address
                          WHERE vrf=%s AND ip='10.10.32.0'""", (at, vrf))
            path.write_text('\n'.join(row(i) for i in range(MAX_LINES)), encoding='utf-8')
            baseline = inspect()
            self.assertEqual(len(calls), single)
            bindings, = [p for _, p in calls if isinstance(p, dict) and 'block' in p]
            self.assertEqual(len(bindings['ids']), 256)
            self.assertEqual(set(bindings['ids']), set(bindings['block']))
            self.assertLess(len(json.dumps(baseline)), 1536)
            self.assertEqual(baseline['would_accept'], MAX_LINES)
            block = baseline['activity_preview']['block']
            self.assertEqual((block['from_quiet_count'], block['from_unknown_count']), (225, 30))
            self.assertEqual(block['after']['seen_incomplete_count'], 31)
            classify = observations._coverage

            def concurrent(*args, **kwargs):
                with db.transaction():
                    db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                        VALUES ('activity-peer-1',%s,%s,%s,'COMPLETE','OK')''', (at - timedelta(days=31), at, at))
                    db.execute("""INSERT INTO ipam.last_observation SELECT id,'other',%s FROM ipam.address
                                  WHERE vrf=%s AND ip='10.10.32.2'""", (at, vrf))
                return classify(*args, **kwargs)

            with patch.object(observations, '_coverage', side_effect=concurrent) as probe:
                self.assertEqual(inspect(), baseline)
            probe.assert_called_once()
            fresh = inspect()['activity_preview']['block']
            self.assertEqual((fresh['from_quiet_count'], fresh['from_unknown_count']), (226, 28))
            self.assertEqual(fresh['before']['seen_incomplete_count'], 2)
            invoke(*registration('activity-overflow', vrf=vrf))
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                inspect()

    def test_event_activity_at_requires_one_scope_and_one_valid_instant(self):
        scope = 'activity-args'
        invoke(*registration(scope))
        with TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            at = '2025-01-31T00:00:00Z'
            path.write_text(json.dumps(event(datetime.fromisoformat(at), 'activity-args-key')), encoding='utf-8')
            command = ('inspect-events', '--scope', scope, str(path))
            self.assertEqual(invoke('inspect-events', '--scope', 'missing-activity', '--scope', scope, str(path)),
                             invoke(*command))
            for values in [('',), ('2025-01-31T00:00:00',), ('2025-01-31T00:00Z',), ('0001-01-01T00:00:00Z',),
                           ('2025-01-31T00:00:00.1234567Z',), ('9999-12-31T00:00:00Z',),
                           (at, '--activity-at', at), (at, '--scope', scope)]:
                with self.subTest(values=values):
                    self.assertEqual(invoke(*command, '--activity-at', *values, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke('inspect-events', '--scope', 'missing-activity', '--activity-at', at,
                                    str(path), status=1), 'UNKNOWN_SCOPE')
            for invalid in [(*command, '--activity-at'), ('inspect-coverage', '--scope', scope, str(path),
                                                         '--activity-at', at)]:
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *invalid], check=False,
                                      env=operator_env(), capture_output=True, timeout=20)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(b'--activity-at', proc.stderr)

    def test_event_activity_at_uses_one_snapshot_for_key_owners_and_positive_history(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from connectors import preview
        from ops import observations

        scope = 'activity-snapshot'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, scope)
            invoke(*registration(scope, vrf=scope))
            path = Path(folder, 'events.jsonl')
            winner = dict(event(at, 'activity-racing-key'), vrf=scope)
            raw = json.dumps(winner).encode() + b'\r\n'
            path.write_bytes(raw)
            args = Namespace(operation='inspect-events', scope=scope, path=path, activity_at=[at.isoformat()])
            compare = preview.project_activity

            def concurrent(reader, accepted, instant):
                self.assertEqual(intake('events', scope, path)['accepted'], 1)
                path.write_text(json.dumps(dict(winner, event_id='activity-next-key')), encoding='utf-8')
                return compare(reader, accepted, instant)

            with db.transaction(), patch.object(preview, 'project_activity', side_effect=concurrent) as probe:
                first = observations._execute(db, args)
            probe.assert_called_once()
            self.assertEqual(first['sha256'], sha256(raw).hexdigest())
            self.assertEqual((first['would_accept'], first['activity_preview']['newly_seen_count']), (1, 1))
            self.assertEqual(invoke('events', '--scope', scope, '--ticket', 'NOC-61', '--expect-sha256',
                                    first['sha256'], str(path), status=1), 'FILE_CHANGED')
            with db.transaction():
                second = observations._execute(db, args)
            self.assertEqual((second['would_accept'], second['activity_preview']['already_seen_count'],
                              second['activity_preview']['newly_seen_count']), (1, 1, 0))

    def test_read_only_inspection_bounds_and_registered_scope(self):
        from argparse import Namespace

        import psycopg

        from connectors.ingest import MAX_BYTES, MAX_LINES
        from connectors.preview import inspect_events
        from ops import observations

        scope = 'large-32'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'batch.jsonl')
            command = ('inspect-events', '--scope', scope, str(path))
            self.assertEqual(invoke(*command, status=1), 'FILE_FAILED')
            self.assertEqual(invoke('inspect-events', '--scope', 'not registered', str(path), status=1), 'INVALID_INPUT')
            self.assertEqual(invoke('inspect-events', '--scope', 'not-registered', str(path), status=1), 'UNKNOWN_SCOPE')
            path.write_bytes(b'')
            self.assertEqual(invoke(*command, status=1), 'EMPTY_BATCH')
            for data in (b'x' * (MAX_BYTES + 1), b'\n' * (MAX_LINES + 1)):
                path.write_bytes(data)
                self.assertEqual(invoke(*command, status=1), 'FILE_TOO_LARGE')
                with self.assertRaisesRegex(ValueError, 'FILE_TOO_LARGE'):
                    inspect_events(None, data, scope_id=scope)
            path.write_bytes(b'\n' * MAX_LINES)
            invalid = invoke(*command, status=2)
            self.assertEqual(invalid['issues'], {'INVALID_ROW': {'count': MAX_LINES, 'first_line': 1}})
            self.assertEqual(invalid['would_quarantine'], MAX_LINES)
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            raw = b''.join(json.dumps(event(at, f'large-{i}')).encode() + b'\n' for i in range(MAX_LINES))
            path.write_bytes(raw)
            db.execute('CREATE ROLE preview_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO preview_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO preview_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO preview_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO preview_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO preview_reader')
            db.execute('GRANT SELECT(scope_id,source,vrf,evidence_type,network) ON ipam.observation_scope TO preview_reader')
            db.execute('''GRANT SELECT(source,event_id,address_id,observed_at,scope_id,evidence_type)
                          ON ipam.observation_event TO preview_reader''')
            db.execute('GRANT SELECT(id,vrf,ip) ON ipam.address TO preview_reader')
            with db.transaction():
                db.execute('SET LOCAL ROLE preview_reader')
                report = observations._execute(db, Namespace(operation='inspect-events', scope=scope, path=path))
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual(report['would_accept'], MAX_LINES)
                self.assertEqual(report['issues'], {})
                self.assertLess(len(json.dumps(report)), 1024)
                with self.assertRaisesRegex(ValueError, 'UNKNOWN_SCOPE'):
                    inspect_events(db, raw, scope_id='missing')

            calls = []

            class CountingCursor(psycopg.Cursor):
                def execute(self, query, *args, **kwargs):
                    calls.append(query)
                    return super().execute(query, *args, **kwargs)

            def project():
                calls.clear()
                with db.transaction():
                    db.execute('SET LOCAL ROLE preview_reader')
                    db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                    args = Namespace(operation='inspect-events', scope=scope, path=path, activity_at=[at.isoformat()])
                    result = observations._execute(db, args)
                    self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                return result

            db.cursor_factory = CountingCursor
            one = raw.splitlines()[0]
            path.write_bytes(one + b'\n{}')
            self.assertIsNone(project()['activity_preview'])  # No history access on quarantine.
            path.write_bytes(one)
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                project()
            db.execute('GRANT SELECT(address_id,seen_at) ON ipam.last_observation TO preview_reader')
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                project()
            db.execute('GRANT SELECT(address_id,seen_at) ON ipam.observation_legacy TO preview_reader')
            first = project()['activity_preview']
            single = len(calls)
            self.assertGreater(single, 0)
            path.write_bytes(raw)
            expanded = project()
            self.assertEqual(len(calls), single)
            self.assertLess(len(json.dumps(expanded)), 1024)
            self.assertEqual(first['in_window_address_count'], 1)
            self.assertEqual(expanded.pop('activity_preview'), {**first, 'accepted_in_window': MAX_LINES})
            self.assertEqual(expanded, report)
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.observation_event WHERE scope_id=%s',
                                        (scope,)).fetchone(), (0,))

    def test_inspection_predicts_real_ingest_without_writing_or_disclosing_rows(self):
        import psycopg

        scope = 'inspect-32'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'input.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            old = event(at, 'inspect-old')
            path.write_text(json.dumps(old), encoding='utf-8')
            self.assertEqual(intake('events', scope, path)['accepted'], 1)
            new = {**event(at - timedelta(days=1), 'inspect-new'), 'scope_id': scope}
            different = (at - timedelta(days=3)).isoformat()
            rows = [old, new, new, {**new, 'observed_at': different}, {**old, 'observed_at': different},
                    {**new, 'ip': '10.10.32.29'}, {**new, 'vrf': 'other'}, interval(at, scope),
                    event(at + timedelta(days=1), 'inspect-future'), {**new, 'scope_id': 'other'}]
            raw = b'\r\n'.join([*(json.dumps(row).encode() for row in rows), b'\xff', b'x' * 4097])
            path.write_bytes(raw)
            query = '''SELECT (SELECT count(*) FROM ipam.observation_event),
                              (SELECT count(*) FROM ipam.observation_quarantine),
                              (SELECT count(*) FROM ipam.coverage_interval),
                              (SELECT count(*) FROM ipam.observation_audit),
                              (SELECT last_value FROM ipam.observation_audit_id_seq)'''
            before = db.execute(query).fetchone()
            result = invoke('inspect-events', '--scope', scope, str(path), status=2)
            projected = invoke('inspect-events', '--scope', scope, str(path), '--activity-at', at.isoformat(), status=2)
            self.assertEqual(projected, {**result, 'activity_preview': None})
            self.assertEqual(result, {
                'operation': 'inspect-events', 'sha256': sha256(raw).hexdigest(), 'scope_id': scope,
                'vrf': 'west-hq', 'cidr': '10.10.32.0/24', 'source': 'branch-flow', 'evidence_type': 'FLOW_SRC',
                'rows': 12, 'would_accept': 1, 'would_duplicate': 2, 'would_quarantine': 9,
                'issues': {'KEY_CONFLICT': {'count': 2, 'first_line': 4}, 'UNKNOWN_ADDRESS': {'count': 1, 'first_line': 6},
                           'OUT_OF_SCOPE': {'count': 2, 'first_line': 7}, 'INVALID_ROW': {'count': 2, 'first_line': 8},
                           'FUTURE': {'count': 1, 'first_line': 9}, 'LINE_TOO_LONG': {'count': 1, 'first_line': 12}},
            })
            self.assertEqual(db.execute(query).fetchone(), before)
            self.assertEqual(path.read_bytes(), raw)
            actual = intake('events', scope, path, status=2)
            self.assertEqual((actual['accepted'], actual['duplicate'], actual['quarantined']),
                             (result['would_accept'], result['would_duplicate'], result['would_quarantine']))
            self.assertEqual(actual['sha256'], result['sha256'])
            self.assertEqual(db.execute('''SELECT reason,count(*),min(line_no) FROM ipam.observation_quarantine
                WHERE scope_id=%s GROUP BY reason ORDER BY reason''', (scope,)).fetchall(),
                             sorted((reason, info['count'], info['first_line']) for reason, info in result['issues'].items()))

    def test_file_impact_predicts_both_directions_without_bridging_holes_or_other_faults(self):
        from ipaddress import IPv4Address

        import psycopg

        vrf, cidr = 'file-impact', '10.10.32.0/24'
        scope, peer = 'file-left', 'file-private-peer'
        at = datetime(2025, 3, 1, 6, 0, 0, 123456, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)  # .4
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM unnest(ARRAY[0,1,3,5,6,255]) ips(n)''', (vrf, cidr))
            invoke(*registration(scope, vrf=vrf, cidr='10.10.32.0/25'))
            invoke(*registration(peer, vrf=vrf, cidr='10.10.32.4/32'))
            invoke(*registration('file-healthy', vrf=vrf, cidr='10.10.32.1/32'))
            path = Path(folder, 'input.jsonl')
            path.write_text(json.dumps(interval(at, 'file-healthy')), encoding='utf-8')
            intake('coverage', 'file-healthy', path)
            command = ('inspect-coverage', '--scope', scope, str(path), '--preview-at', at.isoformat())

            def covered():
                return {ip for ip, in db.execute('''SELECT host(a.ip) FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s AND e.covered''', (at, vrf))}

            def check(row, gained, lost):
                path.write_text(json.dumps(row), encoding='utf-8')
                before = covered()
                ordinary = invoke(*command)
                report = invoke(*command, '--impact-cidr', cidr)
                impact = report['coverage_preview'].pop('block')
                self.assertEqual(report, ordinary)
                self.assertNotIn(peer, json.dumps(impact))
                self.assertEqual(covered(), before)
                invoke('coverage', '--scope', scope, '--ticket', 'NOC-56', '--expect-sha256', report['sha256'], str(path))
                after = covered()
                self.assertEqual((len(after - before), len(before - after)), (gained, lost))
                for name, expected in [('newly_covered_ranges', after - before), ('newly_incomplete_ranges', before - after)]:
                    actual = [str(IPv4Address(n)) for span in impact[name]
                              for n in range(int(IPv4Address(span['first_ip'])), int(IPv4Address(span['last_ip'])) + 1)]
                    self.assertEqual(actual, sorted(expected, key=IPv4Address))
                # Adjacent .0 and .1 change together but have different mandatory scope sets.
                ranges = [{'first_ip': f'10.10.32.{lo}', 'last_ip': f'10.10.32.{hi}'}
                          for lo, hi in [(0, 0), (1, 1), (3, 3), (5, 6)]]
                self.assertEqual(impact, {
                    'cidr': cidr, 'address_count': 7, 'not_in_inventory_count': 249, 'no_scope_count': 1,
                    'before_incomplete_count': 7 - len(before), 'after_incomplete_count': 7 - len(after),
                    'newly_covered_count': gained, 'newly_incomplete_count': lost,
                    'newly_covered_ranges': ranges if gained else [], 'newly_incomplete_ranges': ranges if lost else []})

            whole = interval(at, scope)
            check(whole, 5, 0)  # .4 still needs the /32; .255 has no policy.
            check(whole, 0, 0)
            check(interval(at, scope, 'OUTAGE'), 0, 5)
            later = {**whole, 'completed_at': (at + timedelta(microseconds=1)).isoformat()}
            check({**later, 'end_at': (at - timedelta(hours=1)).isoformat()}, 0, 0)
            check(later, 5, 0)

    def test_file_impact_activity_matches_changed_hosts_across_checked_imports(self):
        import psycopg

        vrf, scope, peer = 'transition-map', 'transition-wide', 'transition-private-peer'
        at = datetime(2025, 11, 2, 6, 30, 0, 123456, tzinfo=UTC)
        since, tick = at - timedelta(hours=720), timedelta(microseconds=1)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)  # .4
            self.coverage_target(db, 'transition-twin')
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,'10.10.32.0/24' FROM unnest(ARRAY[0,1,3,5,6,7,8]) ips(n)''', (vrf,))
            invoke(*registration(scope, vrf=vrf, cidr='10.10.32.0/29'))
            invoke(*registration(peer, vrf=vrf, cidr='10.10.32.7/32'))
            # .7 stays blocked and .8 has no scope. Neither positive may enter the breakdown.
            db.execute('''INSERT INTO ipam.last_observation SELECT id,'private-source',%s FROM ipam.address
                WHERE (vrf=%s AND ip IN ('10.10.32.3','10.10.32.7','10.10.32.8'))
                   OR (vrf='transition-twin' AND ip='10.10.32.4')''', (at, vrf))
            db.execute('''INSERT INTO ipam.last_observation SELECT id,'branch-flow',%s FROM ipam.address
                WHERE vrf=%s AND ip='10.10.32.1' ''', (since, vrf))
            # .0 has an event and .1 a displaced legacy value at the lower bound, behind newer maxima.
            rows = [dict(event(when, f'private-probe-{i}', f'10.10.32.{n}'), vrf=vrf) for i, (n, when) in
                    enumerate([(0, since), (0, at + tick), (1, at + tick), (5, since - tick), (6, at + tick)])]
            path = Path(folder, 'batch.jsonl')
            path.write_text('\n'.join(map(json.dumps, rows)), encoding='utf-8')
            self.assertEqual(intake('events', scope, path)['accepted'], len(rows))
            command = ('inspect-coverage', '--scope', scope, str(path), '--preview-at', '2025-11-02T01:30:00.123456-05:00',
                       '--impact-cidr', '10.10.32.0/24')
            verify = ('block-coverage', '--vrf', vrf, '--cidr', '10.10.32.0/24', '--activity', '--as-of', at.isoformat())

            def evidence():
                return {ip: (state, ok) for ip, state, ok in db.execute('''
                    SELECT host(a.ip),e.activity,e.covered FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id,%s) e WHERE a.vrf=%s''', (at, vrf))}

            def check(row, gained, lost, *options):
                path.write_text(json.dumps(row) + '\n', encoding='utf-8')
                before = evidence()
                plain = invoke(*command, *options)
                result = invoke(*command, *options, '--activity')
                block = result['coverage_preview']['block']
                transitions = block.pop('activity')
                self.assertEqual(result, plain)
                self.assertEqual((block['newly_covered_count'], block['newly_incomplete_count']), (gained, lost))
                for private in [peer, 'private-source', 'private-probe-']:
                    self.assertNotIn(private, json.dumps(plain))
                self.assertEqual(evidence(), before)
                old = invoke(*verify, status=2)['activity']
                receipt = invoke('coverage', '--scope', scope, '--ticket', 'NOC-63',
                                 '--expect-sha256', result['sha256'], str(path))
                self.assertEqual(receipt['accepted'], result['would_accept'])
                after = evidence()
                delta = transitions['unknown_to_quiet_count'] - transitions['quiet_to_unknown_count']
                self.assertEqual(invoke(*verify, status=2)['activity'], {
                    'seen_count': old['seen_count'], 'quiet_count': old['quiet_count'] + delta,
                    'unknown_count': old['unknown_count'] - delta,
                    'seen_incomplete_count': old['seen_incomplete_count'] + transitions['seen_newly_incomplete_count']
                                             - transitions['seen_newly_covered_count']})
                changes = [(before[ip], after[ip]) for ip in before if before[ip] != after[ip]]
                self.assertEqual(len(changes), gained + lost)
                self.assertEqual(transitions, {
                    'unknown_to_quiet_count': changes.count((('UNKNOWN', False), ('QUIET', True))),
                    'quiet_to_unknown_count': changes.count((('QUIET', True), ('UNKNOWN', False))),
                    'seen_newly_covered_count': changes.count((('SEEN', False), ('SEEN', True))),
                    'seen_newly_incomplete_count': changes.count((('SEEN', True), ('SEEN', False)))})
                self.assertEqual(transitions['seen_newly_covered_count'] + transitions['unknown_to_quiet_count'], gained)
                self.assertEqual(transitions['seen_newly_incomplete_count'] + transitions['quiet_to_unknown_count'], lost)
                self.assertEqual(transitions['seen_newly_covered_count'], 3 if gained else 0)
                self.assertEqual(transitions['seen_newly_incomplete_count'], 3 if lost else 0)

            whole = interval(at, scope)
            check(whole, 6, 0)
            check(whole, 0, 0, '--faults')  # Exact duplicate.
            check(interval(at, scope, 'OUTAGE'), 0, 6, '--faults')
            check(dict(whole, start_at=(at - timedelta(hours=1)).isoformat(), completed_at=(at + tick).isoformat()), 0, 0)
            check(dict(whole, completed_at=(at + tick * 2).isoformat()), 6, 0, '--faults')

    def test_file_impact_activity_requires_timed_impact_and_suppresses_quarantine(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        scope, vrf, cidr = 'transition-args', 'transition-args', '10.10.32.4/32'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            path = Path(folder, 'input.jsonl')
            row = json.dumps(interval(at, scope))
            path.write_text(row, encoding='utf-8')
            command = ('inspect-coverage', '--scope', scope, str(path), '--activity')
            timed = ('--preview-at', at.isoformat())
            impact = ('--impact-cidr', cidr)
            for flags in [(), timed, impact, (*timed, *impact, *impact), (*timed, *impact, *timed),
                          (*timed, *impact, '--scope', scope), (*timed, '--impact-cidr', '10.10.32.4/24')]:
                self.assertEqual(invoke(*command, *flags, status=1), 'INVALID_INPUT')
            for key in ('preview_at', 'impact_cidr'):
                args = Namespace(operation='inspect-coverage', scope=scope, path=path, activity=True,
                                 preview_at=[at.isoformat()], impact_cidr=cidr)
                setattr(args, key, None)
                with db.transaction(), self.assertRaisesRegex(observations.Refused, '^INVALID_INPUT$'):
                    observations._execute(db, args)
            one = invoke(*command, *timed, *impact)['coverage_preview']['block']
            self.assertEqual((one['newly_covered_count'], one['activity']['unknown_to_quiet_count']), (1, 1))
            for target, error in [('10.10.32.5/32', 'EMPTY_BLOCK'), ('10.10.33.0/24', 'OUT_OF_SCOPE')]:
                self.assertEqual(invoke(*command, *timed, '--impact-cidr', target, status=1), error)
            path.write_text(row + '\n{}', encoding='utf-8')
            bad = invoke(*command, *timed, *impact, '--faults', status=2)
            self.assertIsNone(bad['coverage_preview'])
            self.assertEqual(bad, invoke(*command[:-1], *timed, *impact, '--faults', status=2))
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])
            for invalid in [('inspect-events', '--scope', scope, str(path), '--activity'),
                            (*command[:-1], *timed, *impact, '--activ')]:
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *invalid],
                                      env=operator_env(), capture_output=True, timeout=20, check=False)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(invalid[-1].encode(), proc.stderr)

    def test_file_impact_activity_uses_one_bounded_history_query_in_the_coverage_snapshot(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from connectors.ingest import MAX_LINES
        from ops import observations

        calls = []

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                calls.append((query, params))
                return super().execute(query, params, **kwargs)

        scope, vrf, cidr = 'transition-bound', 'transition-bound', '10.10.32.0/24'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder, \
                psycopg.connect(autocommit=True, cursor_factory=CountingCursor) as reader:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            path = Path(folder, 'intervals.jsonl')
            row = json.dumps(interval(at, scope)) + '\n'
            args = Namespace(operation='inspect-coverage', scope=scope, path=path, preview_at=[at.isoformat()],
                             impact_cidr=cidr, activity=True)
            db.execute('CREATE ROLE transition_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO transition_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO transition_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO transition_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO transition_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO transition_reader')
            db.execute('''GRANT SELECT(scope_id,source,vrf,network,evidence_type,freshness_seconds,mandatory)
                          ON ipam.observation_scope TO transition_reader''')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality,reason)
                          ON ipam.coverage_interval TO transition_reader''')

            def inspect():
                calls.clear()
                with reader.transaction():
                    reader.execute('SET LOCAL ROLE transition_reader')
                    result = observations._execute(reader, args)
                    self.assertEqual(reader.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                return result['coverage_preview']

            path.write_text(row + '{}', encoding='utf-8')
            self.assertIsNone(inspect())  # No inventory or history grants on a rejected file.
            path.write_text(row, encoding='utf-8')
            db.execute('GRANT SELECT(vrf,ip) ON ipam.address TO transition_reader')
            args.activity = False
            ordinary = inspect()
            base_cost = len(calls)
            args.activity = True
            for grant in ['GRANT SELECT(id) ON ipam.address TO transition_reader',
                          'GRANT SELECT(address_id,observed_at) ON ipam.observation_event TO transition_reader',
                          'GRANT SELECT(address_id,seen_at) ON ipam.last_observation TO transition_reader',
                          'GRANT SELECT(address_id,seen_at) ON ipam.observation_legacy TO transition_reader']:
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    inspect()
                db.execute(grant)
            one = inspect()
            self.assertEqual(len(calls), base_cost + 1)
            self.assertEqual(one['block'].pop('activity')['unknown_to_quiet_count'], 1)
            self.assertEqual(one, ordinary)
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM generate_series(0,255) n WHERE n<>4''', (vrf, cidr))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'transition-peer-'||n,'other',%s,('10.10.32.0'::inet+n)::cidr FROM generate_series(0,30) n''',
                       (vrf,))
            with self.assertRaisesRegex(observations.Refused, '^UNKNOWN_SCOPE$'):
                inspect()
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s AND scope_id<>%s''', (vrf, scope))
            path.write_text(row * MAX_LINES, encoding='utf-8')
            baseline = inspect()
            self.assertEqual(len(calls), base_cost + 1)
            self.assertEqual(baseline['block']['activity']['unknown_to_quiet_count'], 225)
            self.assertLess(len(json.dumps(baseline['block']['activity'])), 180)
            history, = [p for q, p in calls if 'ipam.observation_event' in str(q)]
            self.assertEqual({str(ip) for ip in history['ips']}, {f'10.10.32.{n}' for n in range(31, 256)})
            classify = observations._file_impact

            def concurrent(*args, **kwargs):
                with db.transaction():
                    db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                        VALUES ('transition-peer-0',%s,%s,%s,'COMPLETE','OK')''', (at - timedelta(days=31), at, at))
                    db.execute("""INSERT INTO ipam.last_observation SELECT id,'other',%s FROM ipam.address
                                  WHERE vrf=%s AND ip IN ('10.10.32.0','10.10.32.31')""", (at, vrf))
                return classify(*args, **kwargs)

            with patch.object(observations, '_file_impact', side_effect=concurrent) as probe:
                self.assertEqual(inspect(), baseline)
            probe.assert_called_once()
            fresh = inspect()['block']
            self.assertEqual(fresh['newly_covered_count'], 226)
            self.assertEqual(fresh['activity'], {'unknown_to_quiet_count': 224, 'quiet_to_unknown_count': 0,
                                                 'seen_newly_covered_count': 2, 'seen_newly_incomplete_count': 0})
            args.faults = True
            self.assertEqual(inspect()['block'], fresh)
            invoke(*registration('transition-overflow', vrf=vrf))
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                inspect()

    def test_file_impact_requires_one_relevant_block_and_an_explicit_instant(self):
        import psycopg

        scope, vrf, cidr = 'file-target', 'file-args', '10.10.32.0/24'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf, cidr='10.10.32.4/31'))
            path = Path(folder, 'input.jsonl')
            row = json.dumps(interval(at, scope))
            path.write_text(row, encoding='utf-8')
            command = ('inspect-coverage', '--scope', scope, str(path))
            preview = (*command, '--preview-at', at.isoformat())
            block = (*preview, '--impact-cidr', cidr)
            self.assertEqual(invoke(*command, '--impact-cidr', cidr, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke(*block, '--impact-cidr', cidr, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke(*block, '--scope', scope, status=1), 'INVALID_INPUT')
            for text in ['10.10.32.0/23', '10.10.32.4/24', '10.10.32.4', '10.11.0.0/24', '::/128', '']:
                self.assertEqual(invoke(*preview, '--impact-cidr', text, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke(*preview, '--impact-cidr', '10.10.32.5/32', status=1), 'EMPTY_BLOCK')
            self.assertEqual(invoke(*preview, '--impact-cidr', '10.10.33.0/24', status=1), 'OUT_OF_SCOPE')
            one = invoke(*preview, '--impact-cidr', '10.10.32.4/32')['coverage_preview']['block']
            self.assertEqual((one['address_count'], one['newly_covered_count']), (1, 1))
            # Overlapping CIDRs alone are insufficient: an inventory IP must require this scope.
            invoke(*registration('file-hole', vrf=vrf, cidr='10.10.32.5/32'))
            path.write_text(json.dumps(interval(at, 'file-hole')), encoding='utf-8')
            self.assertEqual(invoke('inspect-coverage', '--scope', 'file-hole', str(path), '--preview-at',
                                    at.isoformat(), '--impact-cidr', cidr, status=1), 'OUT_OF_SCOPE')
            path.write_text(row + '\n{}', encoding='utf-8')
            self.assertEqual(invoke(*preview, '--impact-cidr', 'invalid', status=1), 'INVALID_INPUT')
            rejected = invoke(*block, status=2)
            self.assertEqual(rejected, invoke(*preview, status=2))
            self.assertIsNone(rejected['coverage_preview'])
            for invalid in [(*preview, '--impact-cidr'), ('inspect-events', '--scope', scope, str(path),
                                                         '--impact-cidr', cidr)]:
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *invalid], check=False,
                                      env=operator_env(), capture_output=True, timeout=20)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(b'--impact-cidr', proc.stderr)
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])

    def test_file_impact_uses_one_inventory_snapshot_and_bounded_queries_with_minimal_grants(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        calls = []

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                calls.append(query)
                return super().execute(query, *args, **kwargs)

        scope, vrf, cidr = 'file-wide', 'file-bound', '10.10.32.0/24'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder, \
                psycopg.connect(autocommit=True, cursor_factory=CountingCursor) as reader:
            self.coverage_target(db, vrf)
            invoke(*registration(scope, vrf=vrf))
            path = Path(folder, 'input.jsonl')
            path.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
            args = Namespace(operation='inspect-coverage', scope=scope, path=path, preview_at=[at.isoformat()])
            db.execute('CREATE ROLE file_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO file_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO file_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO file_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO file_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO file_reader')
            db.execute('''GRANT SELECT(scope_id,source,vrf,network,evidence_type,freshness_seconds,mandatory)
                          ON ipam.observation_scope TO file_reader''')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality,reason)
                          ON ipam.coverage_interval TO file_reader''')

            def inspect():
                calls.clear()
                with reader.transaction():
                    reader.execute('SET LOCAL ROLE file_reader')
                    result = observations._execute(reader, args)
                    self.assertEqual(reader.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                return result['coverage_preview']

            plain = inspect()
            args.faults = True
            for view in inspect().values():
                self.assertEqual((view['faults'], view['faults_more']), ([], False))
            args.impact_cidr = cidr
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                inspect()
            args.faults = False
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                inspect()
            db.execute('GRANT SELECT(vrf,ip) ON ipam.address TO file_reader')
            first = inspect()
            queries = len(calls)
            self.assertGreater(queries, 0)
            self.assertEqual(first.pop('block')['newly_covered_count'], 1)
            self.assertEqual(first, plain)
            args.faults = True
            self.assertEqual(inspect()['block']['newly_covered_count'], 1)
            single_scope_queries = len(calls)
            args.faults = False
            db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT %s,'10.10.32.0'::inet+n,%s FROM generate_series(0,255) n WHERE n<>4''', (vrf, cidr))
            db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                SELECT 'file-peer-'||n,'private',%s,('10.10.32.0'::inet+n)::cidr FROM generate_series(0,30) n''', (vrf,))
            with self.assertRaisesRegex(observations.Refused, '^UNKNOWN_SCOPE$'):
                inspect()
            db.execute('''INSERT INTO ipam.observation_audit(ticket,operation,scope_id)
                SELECT 'TEST','register',scope_id FROM ipam.observation_scope WHERE vrf=%s AND scope_id<>%s''', (vrf, scope))
            baseline = inspect()
            self.assertEqual(len(calls), queries)
            self.assertEqual(baseline['block']['newly_covered_ranges'],
                             [{'first_ip': '10.10.32.31', 'last_ip': '10.10.32.255'}])
            self.assertEqual(baseline['block']['newly_covered_count'], 225)
            args.faults = True
            self.assertEqual(inspect()['block'], baseline['block'])
            self.assertGreater(len(calls), single_scope_queries)  # Classify peers only if present.
            self.assertLessEqual(len(calls), single_scope_queries + 2)  # Time zone and one set query.
            args.faults = False
            classify = observations._coverage

            def recover(reader, scopes, **kwargs):
                if not kwargs.get('proposal'):
                    db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                        VALUES ('file-peer-0',%s,%s,%s,'COMPLETE','OK')''', (at - timedelta(days=31), at, at))
                return classify(reader, scopes, **kwargs)

            with patch.object(observations, '_coverage', recover):
                self.assertEqual(inspect(), baseline)
            self.assertEqual(inspect()['block']['newly_covered_count'], 226)
            invoke(*registration('file-overflow', vrf=vrf))
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                inspect()
            args.faults = True
            with self.assertRaisesRegex(observations.Refused, '^TOO_MANY_SCOPES$'):
                inspect()

    def test_preview_faults_preserve_individual_cutoffs_and_match_checked_imports(self):
        scope = 'file-cutoffs'
        invoke(*registration(scope))
        at = datetime(2025, 1, 31, 0, 0, 0, 123456, tzinfo=UTC)
        tick = timedelta(microseconds=1)
        with TemporaryDirectory() as folder:
            path = Path(folder, 'intervals.jsonl')
            command = ('inspect-coverage', '--scope', scope, '--preview-at', at.isoformat(), str(path))
            check = ('scope-status', '--scope', scope, '--as-of', at.isoformat(), '--gaps', '--faults')

            def apply(*rows, covered=False):
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
                plain = invoke(*command)
                report = invoke(*command, '--faults')
                preview = report['coverage_preview']
                self.assertNotIn('LINK_DOWN', json.dumps(report))
                self.assertNotIn('HIDDEN', json.dumps(report))
                current = invoke(*check, status=2)
                self.assertEqual(current.pop('operation'), 'scope-status')
                self.assertEqual(preview['before'], current)
                receipt = invoke('coverage', '--scope', scope, '--ticket', 'NOC-57',
                                 '--expect-sha256', report['sha256'], str(path))
                self.assertEqual((receipt['accepted'], receipt['duplicate']),
                                 (report['would_accept'], report['would_duplicate']))
                actual = invoke(*check, status=0 if covered else 2)
                self.assertEqual(actual.pop('operation'), 'scope-status')
                self.assertEqual(preview['after'], actual)
                for view in preview.values():
                    self.assertFalse(view.pop('faults_more'))
                    view.pop('faults')
                self.assertEqual(report, plain)
                return actual['faults']

            # Identical spans and qualities, with two distinct deadlines and a private reason alias.
            old = interval(at, scope, 'OUTAGE')
            new = dict(old, completed_at=(at + tick).isoformat())
            equal = dict(interval(at, scope), start_at=at.isoformat(), completed_at=new['completed_at'])
            faults = apply(old, new, dict(new, reason='HIDDEN'), new, equal)
            self.assertEqual([f['completed_at'] for f in faults], [new['completed_at'], old['completed_at']])
            self.assertEqual([f['gaps'][0]['end_inclusive'] for f in faults], [True, False])
            self.assertEqual(apply(old, equal), faults)  # Exact replay of committed keys.
            self.assertEqual(apply(dict(interval(at, scope), completed_at=new['completed_at'])), faults[:1])
            self.assertEqual(apply(dict(interval(at, scope), completed_at=(at + 2 * tick).isoformat()),
                                   covered=True), [])

    def test_preview_faults_require_preview_at_and_never_project_quarantined_input(self):
        scope = 'file-invalid-faults'
        invoke(*registration(scope))
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            path.write_text(json.dumps(interval(at, scope, 'OUTAGE')) + '\n{}', encoding='utf-8')
            command = ('inspect-coverage', '--scope', scope, str(path))
            self.assertEqual(invoke(*command, '--faults', status=1), 'INVALID_INPUT')
            timed = (*command, '--preview-at', at.isoformat())
            self.assertEqual(invoke(*timed, '--faults', '--scope', scope, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke(*timed, '--faults', '--preview-at', at.isoformat(), status=1), 'INVALID_INPUT')
            plain = invoke(*timed, status=2)
            self.assertIsNone(plain['coverage_preview'])
            self.assertEqual(invoke(*timed, '--faults', status=2), plain)
            self.assertEqual(invoke(*timed, '--faults', '--impact-cidr', '10.10.32.0/24', status=2), plain)
            proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', 'inspect-events', '--scope',
                                   scope, str(path), '--faults'], env=operator_env(), capture_output=True,
                                  timeout=20, check=False)
            self.assertEqual((proc.returncode, proc.stdout), (2, b''))
            self.assertIn(b'unrecognized arguments: --faults', proc.stderr)

    def test_preview_faults_show_only_the_selected_scope_alongside_block_impact(self):
        import psycopg

        scope, vrf, peer = 'file-selected', 'file-reports', 'file-neighbour'
        at = datetime(2025, 1, 31, tzinfo=UTC)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            self.coverage_target(db, vrf)
            db.execute("INSERT INTO ipam.address(vrf,ip,pool_root) VALUES (%s,'10.10.32.5','10.10.32.0/24')", (vrf,))
            invoke(*registration(scope, vrf=vrf))
            invoke(*registration(peer, vrf=vrf, cidr='10.10.32.5/32'))
            path = Path(folder, 'input.jsonl')
            for target, quality in [(scope, 'OUTAGE'), (peer, 'DELAYED')]:
                path.write_text(json.dumps(interval(at, target, quality)), encoding='utf-8')
                intake('coverage', target, path)
            path.write_text(json.dumps(interval(at + timedelta(seconds=1), scope)), encoding='utf-8')
            command = ('inspect-coverage', '--scope', scope, str(path), '--preview-at', at.isoformat())
            impact = ('--impact-cidr', '10.10.32.0/24')
            base = invoke(*command, *impact)['coverage_preview']['block']
            combined = invoke(*command, '--faults', *impact)
            self.assertEqual(combined['coverage_preview'].pop('block'), base)
            self.assertEqual(combined, invoke(*command, '--faults'))
            self.assertEqual(base['newly_covered_ranges'], [{'first_ip': '10.10.32.4', 'last_ip': '10.10.32.4'}])
            self.assertNotIn(peer, json.dumps(combined))
            self.assertNotIn('DELAYED', json.dumps(combined))
            self.assertEqual([f['quality'] for f in combined['coverage_preview']['before']['faults']], ['OUTAGE'])
            self.assertEqual(combined['coverage_preview']['after']['faults'], [])

    def test_preview_faults_bound_each_side_and_promote_previously_hidden_reports(self):
        from argparse import Namespace

        import psycopg

        from ops import observations

        calls = []

        class CountingCursor(psycopg.Cursor):
            def execute(self, query, *args, **kwargs):
                calls.append(query)
                return super().execute(query, *args, **kwargs)

        scope = 'file-many-faults'
        invoke(*registration(scope))
        at = datetime(2025, 6, 1, tzinfo=UTC)
        tick = timedelta(microseconds=1)
        with TemporaryDirectory() as folder, psycopg.connect(autocommit=True, cursor_factory=CountingCursor) as db:
            path = Path(folder, 'input.jsonl')
            args = Namespace(operation='inspect-coverage', scope=scope, path=path, preview_at=[at.isoformat()], faults=True)

            def project(rows):
                path.write_text(''.join(json.dumps(r) + '\n' for r in rows), encoding='utf-8')
                calls.clear()
                with db.transaction():
                    return observations._execute(db, args)

            # The oldest report extends outside all newer reports and survives their repair.
            older = interval(at, scope, 'SAMPLED')
            start = at - timedelta(hours=34)
            outages = [dict(interval(at, scope, 'OUTAGE'), start_at=start.isoformat(),
                            completed_at=(at + i * tick).isoformat()) for i in range(1, 34)]
            points = [dict(interval(at, scope), start_at=t.isoformat(), end_at=t.isoformat(),
                           completed_at=(at + 34 * tick).isoformat())
                      for t in (at - timedelta(hours=i) for i in range(33))]
            project(outages[:1] + points)
            single = len(calls)
            self.assertGreater(single, 0)
            for n, m in [(32, 32), (32, 33), (33, 32), (33, 33)]:
                result = project(outages[:n] + points[:m])
                self.assertEqual(len(calls), single)
                view = result['coverage_preview']['after']
                self.assertEqual(view['faults_more'], n > 32)
                self.assertEqual([f['completed_at'] for f in view['faults']],
                                 [o['completed_at'] for o in outages[:n][::-1][:32]])
                self.assertEqual(view['gaps'], view['faults'][0]['gaps'])
                for fault in view['faults']:
                    self.assertEqual((len(fault['gaps']), fault['gaps_more']), (32, m > 32))
            batch = project([older, *outages, *points])
            invoke('coverage', '--scope', scope, '--ticket', 'NOC-58', '--expect-sha256', batch['sha256'], str(path))
            repair = dict(interval(at, scope), start_at=start.isoformat(), completed_at=(at + 35 * tick).isoformat())
            report = project([repair])
            preview = report['coverage_preview']
            self.assertEqual(preview['before'], batch['coverage_preview']['after'])
            self.assertTrue(preview['before']['faults_more'])
            self.assertFalse(preview['after']['faults_more'])
            self.assertEqual([f['quality'] for f in preview['after']['faults']], ['SAMPLED'])
            self.assertEqual(preview['after']['gaps'], [{'start_at': preview['after']['window_start'],
                'end_at': start.isoformat(), 'start_inclusive': True, 'end_inclusive': False}])
            invoke('coverage', '--scope', scope, '--ticket', 'NOC-59', '--expect-sha256', report['sha256'], str(path))
            actual = invoke('scope-status', '--scope', scope, '--as-of', at.isoformat(), '--faults', '--gaps', status=2)
            actual.pop('operation')
            self.assertEqual(preview['after'], actual)

    def test_coverage_preview_at_matches_each_checked_import_at_the_same_instant(self):
        import psycopg

        scope = 'inspect-effect'
        at = datetime.fromisoformat('2025-03-01T06:00:00.123456Z')
        tick = timedelta(microseconds=1)
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            address = self.coverage_target(db, scope)
            invoke(*registration(scope, vrf=scope))
            path = Path(folder, 'intervals.jsonl')
            inspect = ('inspect-coverage', '--scope', scope, str(path))
            status = ('scope-status', '--scope', scope, '--gaps', '--as-of', at.isoformat())
            previous = invoke(*status, status=2)
            self.assertEqual(previous['coverage_reason'], 'COVERAGE_GAP')

            def check(reason, *rows):
                nonlocal previous
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
                plain = invoke(*inspect)
                result = invoke(*inspect, '--preview-at', '2025-03-01T15:00:00.123456+09:00')
                projection = result.pop('coverage_preview')
                self.assertEqual(result, plain)
                self.assertNotIn('LINK_DOWN', json.dumps(projection))
                self.assertEqual({'operation': 'scope-status', **projection['before']}, previous)
                self.assertEqual(projection['after']['coverage_reason'], reason)
                receipt = invoke('coverage', '--ticket', 'NOC-48', '--scope', scope,
                                 '--expect-sha256', result['sha256'], str(path))
                self.assertEqual((receipt['accepted'], receipt['duplicate']),
                                 (result['would_accept'], result['would_duplicate']))
                previous = invoke(*status, status=2 if reason else 0)
                self.assertEqual({'operation': 'scope-status', **projection['after']}, previous)
                self.assertEqual(db.execute('SELECT covered,coverage_reason FROM ipam.evidence_at(%s,%s)',
                                            (address, at)).fetchone(), (reason is None, reason))
                return previous['gaps']

            whole = interval(at, scope)
            check('STALE', interval(at - timedelta(hours=1), scope))
            check(None, whole, whole)
            check(None, whole)  # Already committed.
            outage = interval(at, scope, 'OUTAGE')
            check('OUTAGE', outage, whole)  # Equal completion cannot repair a fault.
            repair = {**whole, 'completed_at': (at + tick).isoformat()}
            split = at - timedelta(hours=2)
            gaps = check('OUTAGE', {**repair, 'end_at': split.isoformat()},
                         {**repair, 'start_at': (split + tick).isoformat()})
            self.assertEqual(gaps, [{'start_at': split.isoformat(), 'end_at': (split + tick).isoformat(),
                                     'start_inclusive': False, 'end_inclusive': False}])
            check(None, {**repair, 'start_at': split.isoformat(), 'end_at': (split + tick).isoformat()})

    def test_coverage_preview_matches_scoped_writer_and_reports_quality_without_raw_rows(self):
        import psycopg

        scope = 'inspect-intervals'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'intervals.jsonl')
            at = datetime.fromisoformat('2024-11-03T06:00:00Z')
            old = interval(at, scope)
            path.write_text(json.dumps(old), encoding='utf-8')
            self.assertEqual(intake('coverage', scope, path)['accepted'], 1)
            gap = interval(at, scope, 'OUTAGE')
            missing = dict(old)
            del missing['scope_id']
            rows = [{**old, 'end_at': '2024-11-03T01:00:00-05:00'}, gap, gap,
                    {**gap, 'reason': 'OTHER_PRIVATE_REASON'}, interval(at, scope, 'DELAYED'),
                    interval(at, scope, 'INVALID'), interval(at, scope, 'SAMPLED'),
                    missing, {**old, 'scope_id': 'foreign'}, {**gap, 'reason': 'OK'},
                    {**old, 'completed_at': old['start_at']}, {**old, 'start_at': 'bad'},
                    interval(datetime.fromisoformat('9999-01-01T00:00:00Z'), scope)]
            raw = b'\r\n'.join([*(json.dumps(row).encode() for row in rows), b'\xff', b'x' * 4097])
            path.write_bytes(raw)
            query = '''SELECT (SELECT count(*) FROM ipam.coverage_interval),
                              (SELECT count(*) FROM ipam.observation_quarantine),
                              (SELECT count(*) FROM ipam.observation_audit),
                              (SELECT last_value FROM ipam.observation_audit_id_seq)'''
            before = db.execute(query).fetchone()
            preview = invoke('inspect-coverage', '--scope', scope, str(path), status=2)
            self.assertEqual(preview, {
                'operation': 'inspect-coverage', 'sha256': sha256(raw).hexdigest(), 'scope_id': scope,
                'vrf': 'west-hq', 'cidr': '10.10.32.0/24', 'source': 'branch-flow', 'evidence_type': 'FLOW_SRC',
                'rows': 15, 'would_accept': 5, 'would_duplicate': 2, 'would_quarantine': 8,
                'quality_counts': {'COMPLETE': 1, 'OUTAGE': 3, 'DELAYED': 1, 'INVALID': 1, 'SAMPLED': 1},
                'issues': {'OUT_OF_SCOPE': {'count': 2, 'first_line': 8},
                           'INVALID_QUALITY': {'count': 1, 'first_line': 10},
                           'INVALID_INTERVAL': {'count': 1, 'first_line': 11},
                           'INVALID_ROW': {'count': 2, 'first_line': 12},
                           'FUTURE': {'count': 1, 'first_line': 13},
                           'LINE_TOO_LONG': {'count': 1, 'first_line': 15}},
            })
            projected = invoke('inspect-coverage', '--scope', scope, '--preview-at', at.isoformat(), str(path), status=2)
            self.assertEqual(projected, {**preview, 'coverage_preview': None})
            self.assertEqual(db.execute(query).fetchone(), before)
            self.assertEqual(path.read_bytes(), raw)
            receipt = intake('coverage', scope, path, status=2)
            self.assertEqual((receipt['accepted'], receipt['duplicate'], receipt['quarantined']),
                             (preview['would_accept'], preview['would_duplicate'], preview['would_quarantine']))
            self.assertEqual(db.execute('''SELECT reason, count(*), min(line_no) FROM ipam.observation_quarantine
                WHERE scope_id=%s GROUP BY reason ORDER BY reason''', (scope,)).fetchall(),
                             sorted((key, v['count'], v['first_line']) for key, v in preview['issues'].items()))

    def test_coverage_preview_at_requires_one_registered_scope_and_one_past_instant(self):
        scope = 'inspect-instant'
        invoke(*registration(scope))
        with TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            at = '2025-01-31T00:00:00Z'
            path.write_text(json.dumps(interval(datetime.fromisoformat(at), scope)), encoding='utf-8')
            command = ('inspect-coverage', str(path), '--scope', scope, '--preview-at')
            for args in [('2025-01-31T00:00:00',), ('2025-01-31T00:00:00.1234567Z',), ('9999-01-01T00:00:00Z',),
                         (at, '--preview-at', at), (at, '--scope', scope)]:
                with self.subTest(args=args):
                    self.assertEqual(invoke(*command, *args, status=1), 'INVALID_INPUT')
            self.assertEqual(invoke('inspect-coverage', str(path), '--scope', 'absent', '--preview-at', at,
                                    status=1), 'UNKNOWN_SCOPE')
            for args in [command, ('inspect-events', str(path), '--scope', scope, '--preview-at', at)]:
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *args],
                                      env=operator_env(), capture_output=True, timeout=20, check=False)
                self.assertEqual((proc.returncode, proc.stdout), (2, b''))
                self.assertIn(b'--preview-at', proc.stderr)

    def test_coverage_preview_at_projects_only_latest_completion_per_span_and_quality(self):
        import psycopg

        from connectors.ingest import MAX_LINES
        from connectors.preview import inspect_coverage_candidates

        scope = 'inspect-repeat'
        invoke(*registration(scope))
        at = datetime(2025, 2, 1, tzinfo=UTC)
        start = at - timedelta(days=31)
        tick = timedelta(microseconds=1)
        with psycopg.connect() as db, TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            rows = [{**interval(at, scope, 'OUTAGE' if i % 2 else 'COMPLETE'),
                     'completed_at': (at + i * tick).isoformat()} for i in reversed(range(MAX_LINES))]
            data = b'\n'.join(json.dumps(row).encode() for row in rows)
            path.write_bytes(data)
            counts, facts = inspect_coverage_candidates(db, data, scope_id=scope)
            self.assertEqual(counts['would_accept'], MAX_LINES)
            self.assertEqual(facts, {(start, at, at + (MAX_LINES - 1) * tick, 'OUTAGE'),
                                     (start, at, at + (MAX_LINES - 2) * tick, 'COMPLETE')})
            report = invoke('inspect-coverage', '--scope', scope, '--preview-at', at.isoformat(), str(path))
            after = report['coverage_preview']['after']
            self.assertEqual(after['coverage_reason'], 'OUTAGE')
            self.assertEqual(after['fault']['completed_at'], rows[0]['completed_at'])
            self.assertEqual(after['last_complete_end'], at.isoformat())
            expanded = invoke('inspect-coverage', '--scope', scope, '--preview-at', at.isoformat(), '--faults', str(path))
            self.assertEqual(expanded['would_accept'], MAX_LINES)
            projected = expanded['coverage_preview']['after']
            self.assertEqual([f['completed_at'] for f in projected['faults']], [rows[0]['completed_at']])
            self.assertFalse(projected['faults_more'])

    def test_coverage_preview_at_does_not_rescan_a_wholly_later_replay_per_fault(self):
        import psycopg
        from psycopg import sql

        from connectors.ingest import MAX_LINES
        from ops import observations

        statements = []

        class Capture(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                result = super().execute(query, params, **kwargs)
                if self.description and {'scope_id', 'issue', 'completed_at'} <= {c.name for c in self.description}:
                    statements.append((query, params))
                return result

        def visits(node):
            rows = node['Actual Rows'] + node.get('Rows Removed by Filter', 0)
            return rows * node['Actual Loops'] + sum(visits(child) for child in node.get('Plans', []))

        scope = 'inspect-overlap'
        invoke(*registration(scope))
        at = datetime(2025, 2, 1, tzinfo=UTC)
        # Distinct overlapping intervals, not repeated copies of the same span.
        facts = {(at - timedelta(hours=720, seconds=i), at, at + timedelta(microseconds=i),
                  'OUTAGE' if i < MAX_LINES // 2 else 'COMPLETE') for i in range(MAX_LINES)}
        with psycopg.connect(cursor_factory=Capture) as db:
            db.execute('SET TRANSACTION READ ONLY')
            summary, _ = observations._coverage(db, [scope], as_of=at, proposal=(scope, facts))
            self.assertTrue(summary['covered'])
            (query, params), = statements
            explain = sql.SQL('EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) ') + query
            (document,), = db.execute(explain, params, prepare=False).fetchall()
            # Guard physical work, not a particular plan shape, query count or wall clock.
            self.assertLess(visits(document[0]['Plan']), MAX_LINES * 20)

    def test_mixed_preview_does_not_rescan_the_batch_for_each_repaired_fault(self):
        import psycopg
        from psycopg import sql

        from ops import observations

        statements = []

        class Capture(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                result = super().execute(query, params, **kwargs)
                if self.description and {'scope_id', 'issue', 'completed_at'} <= {c.name for c in self.description}:
                    statements.append((query, params))
                return result

        def visits(node):
            rows = node['Actual Rows'] + node.get('Rows Removed by Filter', 0)
            return rows * node['Actual Loops'] + sum(visits(child) for child in node.get('Plans', []))

        scope = 'mixed-recovery'
        invoke(*registration(scope))
        at = datetime(2025, 2, 1, tzinfo=UTC)
        tick = timedelta(microseconds=1)
        start, pivot = at - timedelta(hours=720), at - timedelta(hours=1)
        n = 1024
        with psycopg.connect(cursor_factory=Capture) as db:
            db.execute("SET LOCAL statement_timeout = '30s'")
            db.execute('SET LOCAL jit = off')
            db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                VALUES (%s,%s,%s,%s,'COMPLETE','OK'), (%s,%s,%s,%s,'COMPLETE','OK')''',
                       (scope, start, at, at, scope, pivot, at, at + 3 * n * tick))
            facts = {(start - i * tick, at, at + i * tick, 'OUTAGE') for i in range(1, n + 1)}
            facts.update((start - i * tick, pivot, at + (n + i) * tick, 'COMPLETE') for i in range(1, n + 1))
            # Both the DB and file are needed to close this window. Equal-time
            # failures must stay distinct even when their clipped spans match.
            facts.update((start - i * tick, at, at + 2 * n * tick, 'DELAYED') for i in (0, 1))
            result, _ = observations._coverage(db, [scope], as_of=at, faults=True, gaps=True, proposal=(scope, facts))
            self.assertEqual([f['start_at'] for f in result['faults']], [(start - tick).isoformat(), start.isoformat()])
            self.assertFalse(result['faults_more'])
            for fault in result['faults']:
                self.assertEqual(fault['gaps'], [{'start_at': start.isoformat(), 'end_at': pivot.isoformat(),
                                                  'start_inclusive': True, 'end_inclusive': False}])
            (query, params), = statements
            explain = sql.SQL('EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) ') + query
            (document,), = db.execute(explain, params, prepare=False).fetchall()
            work = visits(document[0]['Plan'])
            self.assertGreaterEqual(work, len(facts))
            self.assertLess(work, len(facts) * 30)

    def test_coverage_preview_at_uses_the_checked_bytes_and_one_snapshot_during_recovery(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations

        scope = 'inspect-snapshot'
        invoke(*registration(scope))
        at = datetime(2025, 6, 1, tzinfo=UTC)
        split = at - timedelta(hours=1)
        with psycopg.connect(autocommit=True) as reader, TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            raw = json.dumps(interval(split, scope)).encode() + b'\r\n'
            path.write_bytes(raw)
            args = Namespace(operation='inspect-coverage', scope=scope, path=path, preview_at=[at.isoformat()])
            read = observations._batch

            def replace(file):
                data = read(file)
                file.write_text(json.dumps(interval(at, scope)), encoding='utf-8')
                self.assertEqual(intake('coverage', scope, file)['accepted'], 1)
                return data

            with reader.transaction(), patch.object(observations, '_batch', side_effect=replace) as load:
                result = observations._execute(reader, args)
            load.assert_called_once_with(path)
            self.assertEqual(result['sha256'], sha256(raw).hexdigest())
            report = result['coverage_preview']
            self.assertEqual(report['before']['coverage_reason'], 'COVERAGE_GAP')
            self.assertEqual(report['after']['coverage_reason'], 'STALE')
            self.assertEqual(report['after']['gaps'], [{'start_at': split.isoformat(), 'end_at': at.isoformat(),
                                                       'start_inclusive': False, 'end_inclusive': True}])
            self.assertTrue(invoke('scope-status', '--scope', scope, '--as-of', at.isoformat())['covered'])
            self.assertEqual(invoke('coverage', '--scope', scope, '--ticket', 'NOC-48', '--expect-sha256',
                                    result['sha256'], str(path), status=1), 'FILE_CHANGED')

    def test_coverage_digest_guards_reviewed_outage_before_any_writes(self):
        import psycopg

        scope = 'checked-intervals'
        invoke(*registration(scope))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            path = Path(folder, 'report.jsonl')
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            raw = json.dumps(interval(now, scope, 'OUTAGE')).encode() + b'\r\n'
            path.write_bytes(raw)
            preview = invoke('inspect-coverage', '--scope', scope, str(path))
            self.assertEqual(preview['quality_counts'], {'OUTAGE': 1})
            command = ('coverage', '--ticket', 'NOC-46', '--scope', scope, str(path), '--expect-sha256')
            self.assertEqual(invoke(*command, 'x' * 64, status=1), 'INVALID_INPUT')
            for data, code in [(b'', 'EMPTY_BATCH'), (b'\n' * 10001, 'FILE_TOO_LARGE'),
                               (json.dumps(interval(now, scope)).encode(), 'FILE_CHANGED'),
                               (raw.replace(b'\r\n', b'\n'), 'FILE_CHANGED')]:
                path.write_bytes(data)
                self.assertEqual(invoke(*command, preview['sha256'], status=1), code)
            self.assertFalse(db.execute('SELECT FROM ipam.coverage_interval WHERE scope_id=%s', (scope,)).fetchall())
            self.assertEqual(db.execute('SELECT operation FROM ipam.observation_audit WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('register',)])
            path.write_bytes(raw)
            receipt = invoke(*command, preview['sha256'])
            self.assertEqual((receipt['accepted'], receipt['sha256']), (1, preview['sha256']))
            self.assertEqual(db.execute('''SELECT operation,scope_id,sha256 FROM ipam.observation_audit
                WHERE id=%s''', (receipt['audit_id'],)).fetchone(), ('coverage', scope, sha256(raw).digest()))
            replay = invoke('inspect-coverage', '--scope', scope, str(path))
            self.assertEqual(replay, {**preview, 'would_accept': 0, 'would_duplicate': 1})
            self.assertEqual(invoke(*command, preview['sha256'])['duplicate'], 1)
            self.assertEqual(db.execute('SELECT quality FROM ipam.coverage_interval WHERE scope_id=%s',
                                        (scope,)).fetchall(), [('OUTAGE',)])

    def test_coverage_preview_is_bounded_and_needs_only_interval_read_access(self):
        from argparse import Namespace

        import psycopg

        from connectors.ingest import MAX_LINES
        from ops import observations

        scope, peer = 'interval-reader', 'other-intervals'
        for key in (scope, peer):
            invoke(*registration(key))
        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as directory:
            path = Path(directory, 'intervals.jsonl')
            inspect = ('inspect-coverage', '--scope', scope, str(path))
            self.assertEqual(invoke('inspect-coverage', '--scope', 'absent', str(path), status=1), 'UNKNOWN_SCOPE')
            path.write_bytes(b'\n' * MAX_LINES)
            bad = invoke(*inspect, status=2)
            self.assertEqual((bad['would_quarantine'], bad['quality_counts']), (MAX_LINES, {}))
            at = datetime.fromisoformat('2024-11-03T06:00:00Z')
            for key, instant in [(scope, at), (peer, at + timedelta(seconds=1))]:
                path.write_text(json.dumps(interval(instant, key)), encoding='utf-8')
                self.assertEqual(intake('coverage', key, path)['accepted'], 1)
            path.write_bytes(b''.join(json.dumps(interval(at + timedelta(seconds=i), scope)).encode() + b'\n'
                                      for i in range(MAX_LINES)))
            db.execute('CREATE ROLE interval_reader')
            db.execute('GRANT USAGE ON SCHEMA ipam TO interval_reader')
            db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO interval_reader')
            db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO interval_reader')
            db.execute('GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO interval_reader')
            db.execute('GRANT SELECT(operation,scope_id) ON ipam.observation_audit TO interval_reader')
            db.execute('GRANT SELECT ON ipam.observation_scope TO interval_reader')
            db.execute('''GRANT SELECT(scope_id,start_at,end_at,completed_at,quality,reason)
                          ON ipam.coverage_interval TO interval_reader''')
            with db.transaction():
                db.execute('SET LOCAL ROLE interval_reader')
                db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                report = observations._execute(db, Namespace(operation='inspect-coverage', scope=scope, path=path))
                self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual((report['would_accept'], report['would_duplicate']), (MAX_LINES - 1, 1))
                self.assertEqual(report['quality_counts'], {'COMPLETE': MAX_LINES})
                self.assertLess(len(json.dumps(report)), 1024)

            calls = []

            class CountingCursor(psycopg.Cursor):
                def execute(self, query, *args, **kwargs):
                    calls.append(query)
                    return super().execute(query, *args, **kwargs)

            def fragmented(count):
                # Point reports leave open gaps after the previously committed interval.
                end = at + timedelta(seconds=MAX_LINES)
                points = [(at + timedelta(seconds=i)).isoformat() for i in range(1, count + 1)]
                path.write_text(''.join(json.dumps({**interval(end, scope), 'start_at': t, 'end_at': t}) + '\n'
                                        for t in points), encoding='utf-8')
                calls.clear()
                with db.transaction():
                    db.execute('SET LOCAL ROLE interval_reader')
                    db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                    args = Namespace(operation='inspect-coverage', scope=scope, path=path, preview_at=[end.isoformat()])
                    result = observations._execute(db, args)
                    self.assertEqual(db.execute('SHOW transaction_read_only').fetchone(), ('on',))
                    self.assertEqual(db.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                self.assertEqual(result['would_accept'], count)
                self.assertLess(len(json.dumps(result)), 8192)
                projected = result['coverage_preview']
                self.assertEqual(projected['before']['coverage_reason'], 'STALE')
                after = projected['after']
                self.assertEqual(after['coverage_reason'], 'COVERAGE_GAP')
                self.assertEqual(after['gaps_more'], count > 32)
                self.assertEqual(after['gaps'][0], {'start_at': at.isoformat(), 'end_at': points[0],
                                                   'start_inclusive': False, 'end_inclusive': False})
                return len(calls), len(after['gaps'])

            db.cursor_factory = CountingCursor
            single, _ = fragmented(1)
            self.assertGreater(single, 0)
            self.assertEqual(fragmented(MAX_LINES), (single, 32))

    def test_interrupted_and_continuous_exports_converge_at_the_same_cutoff(self):
        import psycopg

        with psycopg.connect(autocommit=True) as db, TemporaryDirectory() as folder:
            path = Path(folder, 'batch.jsonl')
            (at,), = db.execute('SELECT clock_timestamp()').fetchall()
            earlier, later = at - timedelta(hours=3), at - timedelta(hours=1)

            def checked(kind, scope, *rows):
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
                check = invoke('inspect-' + kind, '--scope', scope, str(path))
                receipt = invoke(kind, '--scope', scope, '--ticket', 'NOC-47',
                                 '--expect-sha256', check['sha256'], str(path))
                self.assertEqual((receipt['accepted'], receipt['duplicate']),
                                 (check['would_accept'], check['would_duplicate']))
                return receipt

            def evidence(vrf, cutoff):
                return db.execute('''SELECT e.* FROM ipam.address a
                    CROSS JOIN LATERAL ipam.evidence_at(a.id, %s) e WHERE a.vrf=%s ORDER BY a.ip''',
                                  (cutoff, vrf)).fetchall()

            for vrf in ('continuous', 'interrupted'):
                db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
                db.execute("INSERT INTO ipam.pool VALUES (%s,'10.10.32.0/24','test')", (vrf,))
                db.execute('''INSERT INTO ipam.pool_leaf VALUES
                    (%s,'10.10.32.0/24','10.10.32.0/24','DELEGATED','HQ-ENG')''', (vrf,))
                db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root) VALUES
                    (%s,'10.10.32.4','10.10.32.0/24'), (%s,'10.10.32.8','10.10.32.0/24')''', (vrf, vrf))
                invoke(*registration(vrf, vrf=vrf))
                old = {**event(earlier, vrf + '-old'), 'vrf': vrf}
                new = {**event(later, vrf + '-new'), 'vrf': vrf}
                if vrf == 'continuous':
                    checked('events', vrf, old, new)
                else:
                    checked('coverage', vrf, interval(at - timedelta(minutes=5), vrf, 'OUTAGE'))
                    self.assertEqual(checked('events', vrf, new, old, new)['duplicate'], 1)
                    self.assertEqual(evidence(vrf, at), [(later, 'branch-flow', False, 'SEEN', 'OUTAGE'),
                                                        (None, None, False, 'UNKNOWN', 'OUTAGE')])
                checked('coverage', vrf, interval(at, vrf))

            for cutoff in (earlier, later, at):
                expected = [(min(cutoff, later), 'branch-flow', True, 'SEEN', None),
                            (None, None, True, 'QUIET', None)]
                self.assertEqual(evidence('continuous', cutoff), expected)
                self.assertEqual(evidence('interrupted', cutoff), expected)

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
                    path.write_text(json.dumps(interval(before[1], 'audit-32')), encoding='utf-8')
                    preview = invoke('inspect-coverage', '--scope', 'audit-32', str(path))
                    self.assertEqual(invoke('coverage', '--scope', 'audit-32', '--ticket', 'NOC-36',
                                            '--expect-sha256', preview['sha256'], str(path), status=1),
                                     'AUDIT_UNAVAILABLE')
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
