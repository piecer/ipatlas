"""Full-scope post-cutover reports on real, disposable HTTP profiles."""
import os
import unittest
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta

from tests.test_live_read import LIVE, Client


@unittest.skipUnless(LIVE, 'requires seeded v2 server')
class NoFollowup(Client):
    def test_default_profile_does_not_offer_handover_data(self):
        from ops.http_test import serve

        with serve() as self.url:
            self.assertNotIn('followup', self.call('session'))
            self.call('followup', status=404)


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class FollowupRehearsal(Client):
    def test_unelapsed_checkpoints_and_unpublished_changes(self):
        from ops import cutover, s5
        from ops.http_test import serve
        from ops.simulation import tick
        from tests.test_s5 import sandbox

        with sandbox(), serve(writes=True) as self.url:
            self.assertIs(self.call('session').get('followup'), True)
            self.call('followup', status=409)
            cutover.legacy_assign('10.10.10.129')
            cutover.freeze()
            cutover.activate()
            first = self.call('followup')
            self.assertEqual(('rehearsal', 'ATLAS', 'HOLD', False),
                             tuple(first[k] for k in ('profile', 'phase', 'decision', 'production_ready')))
            self.assertTrue(first['publication']['matches'])
            start = datetime.fromisoformat(first['started_at'])
            baseline, day, week, current = first['checkpoints']
            self.assertEqual(baseline['at'], first['started_at'])
            self.assertEqual(current['at'], first['as_of'])
            for hours, point in [(24, day), (168, week)]:
                self.assertEqual(start + timedelta(hours=hours), datetime.fromisoformat(point['at']))
                self.assertIsNone(point['snapshot'])
            self.assertIsNone(current['snapshot']['feedback'])
            self.assertEqual(baseline['snapshot'], current['snapshot'])
            self.assertEqual(sum(d['total'] for d in current['snapshot']['departments']), 16)
            receipt = s5._approve(self, s5._submit(self, 131))
            cutover.stop()
            stopped = self.call('followup')
            self.assertFalse(stopped['publication']['matches'])
            self.assertEqual(stopped['phase'], 'STOPPED')
            self.assertEqual(stopped['checkpoints'][0], baseline)
            tick()
            cutover.replay([receipt])
            self.assertEqual(self.call('followup')['phase'], 'REPLAYED')
            cutover.reopen([receipt])
            returned = self.call('followup')
            self.assertEqual(returned['phase'], 'RETURNED')
            self.assertTrue(returned['publication']['matches'])
            self.assertEqual(returned['decision'], 'HOLD')


@unittest.skipUnless(os.getenv('IPATLAS_MIXED_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes',
                     'requires isolated mixed inventory')
class FollowupHistory(Client):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        cls.url = cls.enterClassContext(serve())

    def test_scoped_reports_reject_injected_controls(self):
        for role, status in [(None, 401), ('viewer', 403), ('access', 403), ('auditor', 403),
                             ('soc', 404), ('security', 404)]:
            with self.subTest(role=role):
                if role:
                    self.assertNotIn('followup', self.call('session', role=role))
                error = self.call('followup', role=role, status=status, headers={'X-User': 'manager'})
                self.assertEqual(set(error), {'code', 'request_id', 'as_of'})
        for key in ('actor', 'cidr', 'vrf', 'as_of', 'phase', 'started_at'):
            self.call('followup', {key: 'override'}, status=422)
        self.assertIs(self.call('session', role='approver')['followup'], True)
        self.assertEqual(self.call('followup', role='approver')['decision'], 'HOLD')

    def test_feedback_window_and_each_department_against_live_address_history(self):
        report = self.call('followup')
        self.assertEqual((report['vrf'], report['cidr']), ('lab', '10.10.10.128/28'))
        self.assertEqual(report['profile'], 'synthetic-history')
        self.assertIs(report['publication']['matches'], True)
        self.assertIs(report['production_ready'], False)
        self.assertEqual(report['decision'], 'HOLD')
        feedback = [point['snapshot']['feedback'] for point in report['checkpoints']]
        self.assertEqual(feedback, [{'inquiries': 0, 'misjudgments': 0, 'open': 0},
                                    {'inquiries': 1, 'misjudgments': 1, 'open': 1},
                                    {'inquiries': 2, 'misjudgments': 1, 'open': 1}, None])
        origin = datetime.fromisoformat(report['started_at'])
        for point, hours in zip(report['checkpoints'], [0, 24, 168, None], strict=True):
            if hours is not None:
                self.assertEqual(datetime.fromisoformat(point['at']), origin + timedelta(hours=hours))
            else:
                self.assertEqual(point['at'], report['as_of'])
            query = {'vrf': 'lab', 'cidr': report['cidr'], 'as_of': point['at']}
            rows = self.call('addresses', query)['items']
            self.assertEqual(len(rows), 16)
            departments = point['snapshot']['departments']
            self.assertCountEqual([d['code'] for d in departments], {r['department_code'] for r in rows})
            for d in departments:
                matching = [r for r in rows if r['department_code'] == d['code']]
                counts = Counter((r['allocation'], r['activity']) for r in matching)
                self.assertEqual(d['name'], matching[0]['department'])
                self.assertEqual(d['total'], len(matching))
                for kind in ('assigned', 'reserved', 'free', 'blocked'):
                    self.assertEqual(d[kind], sum(r['allocation'] == kind.upper() for r in matching))
                for activity in ('seen', 'quiet', 'unknown'):
                    self.assertEqual(d['assigned_' + activity], counts['ASSIGNED', activity.upper()])
                self.assertEqual(d['uncovered'], sum(not r['covered'] for r in matching))
                self.assertEqual(d['free_seen'], counts['FREE', 'SEEN'])

    def test_closed_schema_on_real_responses(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        report = self.call('followup')
        for route, key, value in [([], 'scope', 'private'), ([], 'decision', 'GO'), ([], 'production_ready', True),
                                  (['publication'], 'matches', 1), (['checkpoints', 0], 'key', 'current'),
                                  (['checkpoints', 0], 'snapshot', None),
                                  (['checkpoints', 2, 'snapshot', 'feedback'], 'open', -1),
                                  (['checkpoints', 1, 'snapshot', 'departments', 0], 'assigned_seen', 17),
                                  (['checkpoints', 1, 'snapshot', 'departments', 0], 'ip', 'private')]:
            with self.subTest(key=key), self.assertRaises(ValidationError):
                mutated = deepcopy(report)
                target = mutated
                for segment in route:
                    target = target[segment]
                target[key] = value
                validate('/api/v2/followup', 'get', 200, mutated)

    def test_whole_history_grant_can_be_split_but_not_filled_by_other_scopes(self):
        import psycopg

        from api.followup import eligible
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            def allowed():
                return eligible(resolve(db, 'viewer'))

            def grant(vrf, cidr, code=None):
                db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                              VALUES ('observers',%s,%s,%s,ARRAY['read','history'])""", (vrf, cidr, code))

            grant('core', '10.10.10.128/28')
            grant('lab', '10.10.10.128/29')
            grant('lab', '10.10.10.136/29', 'QA')
            self.assertFalse(allowed())
            grant('lab', '10.10.10.136/29')
            self.assertTrue(allowed())

    def test_equal_totals_cannot_hide_swapped_addresses_or_gaps(self):
        import psycopg

        from api.followup import report
        from api.inputs import Problem
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            def read():
                return report(db, resolve(db, 'manager'), {}, 'synthetic-history')

            original = read()
            self.assertTrue(original['publication']['matches'])
            with db.transaction(force_rollback=True):
                changes = db.execute("""UPDATE ipam.rollup SET members=set_bit(set_bit(members,128,get_bit(members,129)),
                                             129,get_bit(members,128)) WHERE vrf='lab' AND block='10.10.10.0/24'
                                             AND get_bit(members,128)<>get_bit(members,129)""")
                self.assertEqual(2, changes.rowcount)
                self.assertFalse(read()['publication']['matches'])
            with db.transaction(force_rollback=True):
                db.execute("UPDATE ipam.rollup_head SET as_of=now()-interval '301 seconds'")
                self.assertEqual(read()['publication']['lag_seconds'], 301)
            with db.transaction(force_rollback=True):
                db.execute('DELETE FROM ipam.rollup_head')
                with self.assertRaisesRegex(Problem, 'ROLLUP_NOT_READY'):
                    read()
            with db.transaction(force_rollback=True):
                db.execute("DELETE FROM ipam.address_lifecycle WHERE address_id=(SELECT id FROM ipam.address "
                           "WHERE vrf='lab' AND ip='10.10.10.129')")
                with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                    read()
            with db.transaction(force_rollback=True):
                db.execute('DELETE FROM ipam_demo.followup_feed')
                self.assertTrue(all(p['snapshot']['feedback'] is None for p in read()['checkpoints']))
            with db.transaction(force_rollback=True):
                db.execute("UPDATE ipam.department_history SET name=repeat('가',257) WHERE code='QA'")
                with self.assertRaisesRegex(Problem, 'HISTORY_INCOMPLETE'):
                    read()
            with db.transaction(force_rollback=True):
                db.execute("UPDATE ipam.access_grant SET department_code='QA' WHERE vrf='lab' AND group_id='operations'")
                with self.assertRaisesRegex(Problem, 'NOT_FOUND'):
                    read()
            self.assertEqual(original, read())

    def test_observed_free_and_incomplete_coverage_are_not_unused_assignments(self):
        import psycopg

        from api.followup import report
        from auth.policy import resolve

        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("""INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                          SELECT id,'IPFIX','followup:free',now(),'labIPFIX' FROM ipam.address
                          WHERE vrf='lab' AND ip='10.10.10.129'""")
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('labARP',now()-interval '1 second',now(),clock_timestamp(),'OUTAGE','GAP')""")
            data = report(db, resolve(db, 'manager'), {}, 'synthetic-history')
            row, = data['checkpoints'][-1]['snapshot']['departments']
            self.assertEqual((row['uncovered'], row['free_seen'], row['assigned_quiet']), (16, 1, 0))
            self.assertEqual((row['assigned_seen'], row['assigned_unknown']), (5, 1))
            self.assertFalse(data['publication']['matches'])
