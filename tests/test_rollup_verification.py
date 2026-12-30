"""Compare one committed /24 bitmap slice with the ledger at that generation's instant."""
import json
import subprocess
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.test_accounts import DOCKER
from tests.test_observation_ops import event, invoke, operator_env, registration
from tests.test_rollup_schedule import enqueue, setup_database

BLOCK = '10.10.32.0/24'
COMMAND = ('verify-rollup', '--vrf', 'west-hq', '--cidr', BLOCK)
ALL_FIELDS = ['managing_department_code', 'using_department_code', 'department_code', 'allocation', 'activity']


def enroll(db, hosts):
    db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('west-hq',1,now()-interval '40 days')")
    db.execute('''WITH added AS (
        INSERT INTO ipam.address(vrf,ip) SELECT 'west-hq','10.10.32.0'::inet+n FROM unnest(%s::int[]) n RETURNING id)
        INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now()-interval '40 days' FROM added''', (hosts,))


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class RollupVerification(unittest.TestCase):
    def test_management_network_limits_the_selected_vrf_before_comparing_a_generation(self):
        db = setup_database(self)
        invoke('install')
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('east-hq','172.20.0.0/16')")
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('east-hq',1,now()-interval '1 day')")
        db.execute('''WITH added AS (
            INSERT INTO ipam.address(vrf,ip) VALUES ('east-hq','172.20.0.0') RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now()-interval '1 day' FROM added''')
        east = ('verify-rollup', '--vrf', 'east-hq', '--cidr')
        self.assertEqual(invoke(*east, BLOCK, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*east, '172.20.0.0/32', status=2)['status'], 'UNPUBLISHED')
        generation = invoke('publish', '--ticket', 'T')['generation']
        for cidr in ('172.20.0.0/24', '172.20.0.0/32'):
            report = invoke(*east, cidr, '--expect-generation', str(generation))
            self.assertEqual((report['status'], report['comparison']['matched_count']), ('MATCH', 1))
            self.assertEqual(invoke(*COMMAND[:-1], cidr, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*east, '172.21.0.0/32', status=1), 'INVALID_INPUT')

    def test_replacement_rechecks_the_published_instant_after_late_replay(self):
        from projections.worker import refresh
        from tests.test_observation_ops import historical_pair, intake, interval

        db, cut = historical_pair(self)
        tick = timedelta(microseconds=1)
        expiry = cut + timedelta(hours=720)

        def publish(at, activity, *, bulk=False):
            generation = refresh(db, at, bulk=bulk)
            self.assertEqual(db.execute('SELECT activity,count FROM ipam.rollup').fetchall(), [(activity, 2)])
            pin = (*COMMAND, '--expect-generation', str(generation), '--details')
            report = invoke(*pin)
            self.assertEqual((report['generation'], report['as_of'], report['status'], report['comparison']['matched_count']),
                             (generation, at.isoformat(), 'MATCH', 2))
            return pin

        publish(cut - tick, 'QUIET')
        publish(cut, 'UNKNOWN', bulk=True)
        pin = publish(expiry - tick, 'UNKNOWN')
        # Only the retired source can close its interior gap. Its late report
        # changes the historical comparison, not the already published bits.
        before = db.execute('TABLE ipam.rollup').fetchall()
        history = db.execute('TABLE ipam.coverage_interval').fetchall()
        with TemporaryDirectory() as directory:
            path = Path(directory, 'replay.jsonl')
            path.write_text(json.dumps({**interval(cut, 'original'), 'start_at': (cut - tick).isoformat(),
                                        'completed_at': expiry.isoformat()}), encoding='utf-8')
            self.assertEqual(intake('coverage', 'original', path)['accepted'], 1)
        changed = invoke(*pin, status=2)
        self.assertEqual((changed['status'], changed['as_of']), ('DIFFERENT', (expiry - tick).isoformat()))
        self.assertEqual(changed['comparison']['details'], [
            {'ip': f'10.10.32.{host}', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
             'published_memberships': 1, 'changed_fields': ['activity']} for host in (4, 5)])
        self.assertEqual(db.execute('TABLE ipam.rollup').fetchall(), before)
        self.assertCountEqual(db.execute('SELECT * FROM ipam.coverage_interval WHERE end_at<>%s', (cut,)).fetchall(),
                              history)
        publish(expiry - tick, 'QUIET', bulk=True)
        publish(expiry, 'QUIET')

    def test_details_distinguish_absent_incomplete_and_duplicate_hosts_without_double_counting(self):
        db = setup_database(self)
        invoke('install')
        self.assertEqual(invoke(*COMMAND, '--details', status=2), invoke(*COMMAND, status=2))
        enroll(db, [0, 2, 10, 255])
        pin = ('--expect-generation', '1')
        db.execute('INSERT INTO ipam.rollup_head VALUES (1,statement_timestamp())')
        db.execute("""INSERT INTO ipam.address(vrf,ip) VALUES
            ('west-hq','10.10.32.1'),('west-hq','10.10.32.3'),('west-hq','10.10.32.8')""")
        # Seed the full generation in one INSERT, just like the regional trigger expects.
        db.execute('''INSERT INTO ipam.rollup(generation,vrf,block,department_code,allocation,activity,count,members)
            SELECT 1,'west-hq','10.10.32.0/24',dept,state,activity,count(*),bit_or(set_bit(B'0'::bit(256),n,1))
            FROM (VALUES (NULL,'FREE','UNKNOWN',ARRAY[1,2,3,255]),
                         ('private-1','RESERVED','SEEN',ARRAY[0,3,4,255]),
                         ('private-2','RESERVED','SEEN',ARRAY[4]),
                         ('private-3','RESERVED','SEEN',ARRAY[4])) AS groups(dept,state,activity,hosts)
            CROSS JOIN unnest(hosts) n GROUP BY dept,state,activity''')
        self.assertEqual(invoke(*COMMAND[:-1], '10.10.32.2/32', *pin, '--details')['comparison']['details'], [])
        plain = invoke(*COMMAND, *pin, status=2)
        detailed = invoke(*COMMAND, *pin, '--details', status=2)
        self.assertNotIn('private-', json.dumps(detailed))
        counts = detailed['comparison']
        issues = counts.pop('details')
        self.assertEqual(detailed, plain)
        self.assertEqual((counts['difference_count'], counts['history_incomplete_count']), (6, 3))
        self.assertEqual(issues, [
            {'ip': f'10.10.32.{host}', 'reason': reason, 'ledger_status': ledger,
             'published_memberships': memberships, 'changed_fields': changes}
            for host, reason, ledger, memberships, changes in [
                (0, 'CHANGED', 'COMPLETE', 1, ['department_code', 'allocation', 'activity']),
                (1, 'UNEXPECTED', 'INCOMPLETE', 1, []),
                (3, 'DUPLICATE', 'INCOMPLETE', 2, []),
                (4, 'DUPLICATE', 'ABSENT', 3, []),
                (8, 'HISTORY_INCOMPLETE', 'INCOMPLETE', 0, []),
                (10, 'MISSING', 'COMPLETE', 0, []),
                (255, 'DUPLICATE', 'COMPLETE', 2, []),
            ]])
        for cidr, status, subset in [('10.10.32.8/31', 'HISTORY_INCOMPLETE', issues[4:5]),
                                     ('10.10.32.6/31', 'EMPTY', []),
                                     ('10.10.32.254/31', 'DIFFERENT', issues[-1:])]:
            part = invoke(*COMMAND[:-1], cidr, *pin, '--details', status=2)
            self.assertEqual((part['status'], part['comparison']['details']), (status, subset))

    def test_one_scope_one_generation_and_no_caller_chosen_clock(self):
        db = setup_database(self)
        invoke('install')
        for args in [(*COMMAND, '--vrf', 'west-hq'), (*COMMAND, '--cidr', BLOCK),
                     ('verify-rollup', '--vrf', 'Not valid', '--cidr', BLOCK)]:
            self.assertEqual(invoke(*args, status=1), 'INVALID_INPUT')
        for cidr in ('10.10.32.0/23', '10.10.32.4/24', '10.11.32.4/32', '10.10.32.4', '::/128'):
            self.assertEqual(invoke(*COMMAND[:-1], cidr, status=1), 'INVALID_INPUT')
        for extra in [('--as-of', '2025-02-01T00:00:00Z'), ('--ticket', 'T'), ('--bulk',), ('--expect-gen', '1')]:
            proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *COMMAND, *extra],
                                  env=operator_env(), capture_output=True, timeout=10, check=False)
            self.assertEqual((proc.returncode, proc.stdout), (2, b''))
        pin = (*COMMAND, '--expect-generation')
        self.assertEqual(invoke(*pin, '1', status=1), 'GENERATION_MISMATCH')
        enroll(db, [4])
        invoke('publish', '--ticket', 'T')
        self.assertEqual(invoke(*pin, '1'), invoke(*COMMAND))
        for value in ('0', '-1', '+1', '01', '１', '1 ', '1_0', '9223372036854775808', '9' * 80):
            self.assertEqual(invoke(*pin, value, status=1), 'INVALID_INPUT')
        self.assertEqual(invoke(*pin, '1', '--expect-generation', '1', status=1), 'INVALID_INPUT')
        invoke('publish', '--bulk', '--ticket', 'T')
        self.assertEqual(invoke(*pin, '1', status=1), 'GENERATION_MISMATCH')
        self.assertEqual(invoke(*pin, '9223372036854775807', status=1), 'GENERATION_MISMATCH')
        db.execute("UPDATE ipam.rollup_head SET as_of=now()+interval '1 day'")
        self.assertEqual(invoke(*pin, '2', status=1), 'INVALID_ROLLUP_TIME')

    def test_checked_late_event_changes_one_member_even_with_an_empty_outbox(self):
        db = setup_database(self)
        self.assertEqual(invoke(*COMMAND, status=1), 'INSTALL_REQUIRED')
        invoke('install')
        base = {'operation': 'verify-rollup', 'vrf': 'west-hq', 'cidr': BLOCK}
        self.assertEqual(invoke(*COMMAND, status=2),
                         {**base, 'generation': None, 'as_of': None, 'status': 'UNPUBLISHED', 'comparison': None})
        enroll(db, [0, 4, 255])
        db.execute("INSERT INTO ipam.department VALUES ('HQ-ENG','개발')")
        db.execute("INSERT INTO ipam.pool VALUES ('west-hq','10.10.32.0/24','test')")
        db.execute("INSERT INTO ipam.pool_leaf VALUES ('west-hq','10.10.32.0/24','10.10.32.0/24','DELEGATED','HQ-ENG')")
        invoke(*registration('verify-source'))
        first = invoke('publish', '--ticket', 'NOC-1')
        at = datetime.fromisoformat(first['as_of']).astimezone(UTC)
        base.update(generation=first['generation'], as_of=at.isoformat())
        fields = {'managing_department_code': 0, 'using_department_code': 0, 'department_code': 0,
                  'allocation': 0, 'activity': 0}
        counts = {'ledger_count': 3, 'history_incomplete_count': 0, 'published_count': 3,
                  'matched_count': 3, 'difference_count': 0, 'missing_count': 0, 'unexpected_count': 0,
                  'duplicate_count': 0, 'changed_count': 0, 'field_differences': fields}
        matched = {**base, 'status': 'MATCH', 'comparison': counts}
        self.assertEqual(invoke(*COMMAND), matched)
        with TemporaryDirectory() as directory:
            path = Path(directory, 'events')
            # A later maximum does not affect this generation. A late arrival at
            # the lower edge does, even when hidden behind that maximum.
            for stamp, key in [(at + timedelta(microseconds=1), 'newer'), (at - timedelta(hours=720), 'late')]:
                self.assertEqual(invoke(*COMMAND), matched)
                path.write_text(json.dumps(event(stamp, key)), encoding='utf-8')
                digest = invoke('inspect-events', '--scope', 'verify-source', str(path))['sha256']
                receipt = invoke('events', '--scope', 'verify-source', '--ticket', 'NOC-2',
                                 '--expect-sha256', digest, str(path))
                self.assertEqual(receipt['accepted'], 1)
        self.assertEqual(invoke('status')['pending'], 0)
        changed = {**counts, 'matched_count': 2, 'difference_count': 1, 'changed_count': 1,
                   'field_differences': {**fields, 'activity': 1}}
        self.assertEqual(invoke(*COMMAND, status=2), {**base, 'status': 'DIFFERENT', 'comparison': changed})
        self.assertEqual(invoke(*COMMAND, '--details', status=2)['comparison']['details'], [
            {'ip': '10.10.32.4', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
             'published_memberships': 1, 'changed_fields': ['activity']}])
        second = invoke('publish', '--ticket', 'NOC-3', '--bulk')
        self.assertEqual(invoke(*COMMAND, '--details')['comparison']['details'], [])
        self.assertEqual(invoke(*COMMAND), {**matched, 'generation': second['generation'],
                                           'as_of': datetime.fromisoformat(second['as_of']).astimezone(UTC).isoformat()})

    def test_equal_group_totals_do_not_hide_swapped_hosts_holes_or_duplicate_members(self):
        db = setup_database(self)
        invoke('install')
        enroll(db, [0, 1, 127, 128, 255])
        db.execute("INSERT INTO ipam.department VALUES ('private-owner','Owner'), ('private-use','User')")
        db.execute('''INSERT INTO ipam.department_history(code,name,valid_from)
            SELECT code,name,now()-interval '40 days' FROM ipam.department''')
        db.execute("INSERT INTO ipam.prefix VALUES ('west-hq','10.10.32.0/32','private-owner',now()-interval '1 day')")
        db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
            SELECT id,'ASSIGNED','private-use',now()-interval '1 day' FROM ipam.address WHERE ip='10.10.32.0' ''')
        db.execute('''INSERT INTO ipam.last_observation SELECT id,'private-feed',now() FROM ipam.address
            WHERE ip='10.10.32.0' ''')
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('other','10.10.0.0/16')")
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('other','10.10.32.0'), ('west-hq','10.10.33.0')")
        invoke('publish', '--bulk', '--ticket', 'T')
        self.assertEqual(invoke(*COMMAND)['comparison']['matched_count'], 5)
        # Deliberately perturb only the disposable /24 masks, not the group keys or counts.
        db.execute('''UPDATE ipam.rollup SET members=set_bit(set_bit(members,0,get_bit(members,255)),255,get_bit(members,0))''')
        swapped = invoke(*COMMAND, status=2)
        self.assertEqual(swapped['status'], 'DIFFERENT')
        self.assertNotIn('private-', json.dumps(swapped))
        counts = swapped['comparison']
        self.assertEqual((counts['matched_count'], counts['changed_count'], counts['difference_count']), (3, 2, 2))
        self.assertEqual(counts['field_differences'], {'managing_department_code': 2, 'using_department_code': 2,
                                                       'department_code': 2, 'allocation': 2, 'activity': 2})
        for host in (0, 255):
            one = invoke(*COMMAND[:-1], f'10.10.32.{host}/32', '--details', status=2)
            self.assertEqual(one['comparison']['changed_count'], 1)
            self.assertEqual(one['comparison']['details'], [
                {'ip': f'10.10.32.{host}', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
                 'published_memberships': 1, 'changed_fields': ALL_FIELDS}])
        self.assertEqual(invoke(*COMMAND[:-1], '10.10.32.128/26')['comparison']['matched_count'], 1)
        self.assertEqual(invoke(*COMMAND[:-1], '10.10.32.2/31', status=2)['status'], 'EMPTY')
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.254')")
        self.assertEqual(invoke(*COMMAND[:-1], '10.10.32.254/32', status=2)['status'], 'HISTORY_INCOMPLETE')
        db.execute('''UPDATE ipam.rollup SET members=set_bit(set_bit(members,127,0),129,1)
            WHERE allocation='FREE' ''')
        db.execute("UPDATE ipam.rollup SET members=set_bit(members,128,1),count=count+1 WHERE allocation='ASSIGNED'")
        damaged = invoke(*COMMAND, status=2)
        self.assertEqual(damaged['status'], 'DIFFERENT')
        self.assertEqual(damaged['comparison'], {**counts, 'matched_count': 1, 'difference_count': 5,
                         'history_incomplete_count': 1, 'missing_count': 1, 'unexpected_count': 1, 'duplicate_count': 1})
        pair = invoke(*COMMAND[:-1], '10.10.32.128/31', status=2)['comparison']
        self.assertEqual((pair['duplicate_count'], pair['unexpected_count'], pair['changed_count']), (1, 1, 0))
        self.assertEqual(invoke(*COMMAND[:-1], '10.10.32.127/32', status=2)['comparison']['missing_count'], 1)

    def test_excess_groups_refuse_partial_results_without_poisoning_other_slices(self):
        db = setup_database(self)
        invoke('install')
        enroll(db, [0, 255])
        db.execute('INSERT INTO ipam.rollup_head VALUES (1,statement_timestamp())')
        # Even a damaged parent block cannot supply an extra member to the
        # requested /32. The 257th group in the other slice must not be ignored.
        db.execute('''INSERT INTO ipam.rollup(generation,vrf,block,department_code,allocation,activity,count,members)
            SELECT 1,'west-hq','10.10.32.0/24',CASE WHEN n>0 THEN 'private-'||n END,'FREE','UNKNOWN',1,
                   set_bit(B'0'::bit(256),CASE WHEN n>0 THEN 0 ELSE 255 END,1)
            FROM generate_series(0,257) n''')
        for net in (BLOCK, '10.10.32.0/32'):
            self.assertEqual(invoke(*COMMAND[:-1], net, status=1), 'OPERATION_FAILED')
            self.assertEqual(invoke(*COMMAND[:-1], net, '--details', status=1), 'OPERATION_FAILED')
        self.assertEqual(invoke(*COMMAND[:-1], '10.10.32.255/32')['comparison']['matched_count'], 1)
        db.execute("DELETE FROM ipam.rollup WHERE department_code='private-257'")
        counts = invoke(*COMMAND[:-1], '10.10.32.0/32', status=2)['comparison']
        self.assertEqual((counts['published_count'], counts['duplicate_count'], counts['difference_count']), (1, 1, 1))

    def test_reader_does_not_mix_generations_or_ack_pending_work(self):
        from argparse import Namespace
        from unittest.mock import patch

        import psycopg

        from ops import observations
        from projections import verification

        db = setup_database(self)
        invoke('install')
        enroll(db, list(range(256)))
        first = invoke('publish', '--ticket', 'T')
        enqueue(db, 1)
        db.execute("""UPDATE ipam.rollup SET activity='SEEN', allocation='ASSIGNED',
            managing_department_code='private-owner', using_department_code='private-user', department_code='private'""")
        before = invoke(*COMMAND, status=2)
        self.assertEqual(before['comparison']['changed_count'], 256)
        self.assertEqual(invoke('status')['pending'], 1)
        self.assertEqual(db.execute('SELECT id FROM ipam.observation_audit').fetchall(), [(first['audit_id'],)])
        db.execute('''CREATE ROLE verifier;
            GRANT USAGE ON SCHEMA ipam TO verifier;
            GRANT SELECT(version,local_only) ON ipam.login_profile TO verifier;
            GRANT SELECT(subject,must_change) ON ipam.login_user TO verifier;
            GRANT SELECT(vrf,management_cidr,deleted_at) ON ipam.vrf TO verifier;
            GRANT SELECT ON ipam.rollup_head, ipam.address, ipam.address_lifecycle, ipam.allocation,
                ipam.prefix, ipam.policy_history, ipam.department_history, ipam.observation_scope,
                ipam.coverage_interval, ipam.last_observation, ipam.observation_legacy, ipam.observation_event TO verifier''')
        calls = []

        class Trace(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                calls.append(query)
                return super().execute(query, params, **kwargs)

        def read(net, *, details=False):
            args = Namespace(operation='verify-rollup', vrf='west-hq', cidr=net, expect_generation=['1'], details=details)
            with reader.transaction():
                reader.execute('SET LOCAL ROLE verifier')
                calls.clear()
                return observations._execute(reader, args)

        original = verification.compare_block

        def publish_between(connection, *args, **kwargs):
            self.assertEqual(connection.execute('SHOW transaction_read_only').fetchone(), ('on',))
            self.assertEqual(connection.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
            self.assertEqual(invoke('publish', '--ticket', 'T', '--bulk')['generation'], 2)
            return original(connection, *args, **kwargs)

        with psycopg.connect(autocommit=True, cursor_factory=Trace) as reader:
            reader.execute("SET TIME ZONE 'America/New_York'")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                read(BLOCK)
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                read(BLOCK, details=True)
            db.execute('''GRANT SELECT(generation,vrf,block,members,managing_department_code,using_department_code,
                department_code,allocation,activity) ON ipam.rollup TO verifier''')
            self.assertEqual(read('10.10.32.255/32')['comparison']['changed_count'], 1)
            cost = len(calls)
            self.assertEqual(read(BLOCK), before)
            self.assertEqual(len(calls), cost)
            self.assertEqual(sum('ipam.inventory_at' in str(q) for q in calls), 1)
            detailed = read(BLOCK, details=True)
            self.assertEqual(len(calls), cost)
            self.assertEqual(sum('ipam.inventory_at' in str(q) for q in calls), 1)
            expected = [{'ip': f'10.10.32.{n}', 'reason': 'CHANGED', 'ledger_status': 'COMPLETE',
                         'published_memberships': 1, 'changed_fields': ALL_FIELDS} for n in range(256)]
            self.assertEqual(detailed, {**before, 'comparison': {**before['comparison'], 'details': expected}})
            proc = subprocess.run([sys.executable, '-B', '-m', 'ops.observations', *COMMAND, '--details'],
                                  env=operator_env(), capture_output=True, timeout=15, check=False)
            self.assertEqual((proc.returncode, proc.stderr), (2, b''))
            self.assertLess(len(proc.stdout), 64 * 1024)
            self.assertEqual(json.loads(proc.stdout), detailed)
            self.assertNotIn(b'private', proc.stdout)
            self.assertEqual(invoke('status')['pending'], 1)
            with patch.object(verification, 'compare_block', side_effect=publish_between) as check:
                self.assertEqual(read(BLOCK, details=True), detailed)
                check.assert_called_once()
            with self.assertRaisesRegex(observations.Refused, '^GENERATION_MISMATCH$'):
                read(BLOCK, details=True)
        self.assertEqual(invoke(*COMMAND)['comparison']['matched_count'], 256)
        self.assertEqual(invoke('status')['pending'], 0)
