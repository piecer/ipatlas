"""Scoped planning rollups on the seeded, disposable v2 server."""
import unittest
from collections import Counter

from tests.test_live_read import CORE, LIVE, SeededHTTP


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class PlanningRollups(SeededHTTP):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        super().setUpClass()
        cls.url = cls.enterClassContext(serve())

    def test_names_only_for_returned_visible_keys(self):
        query = {**CORE, 'department_code': 'SEC'}
        legacy = self.call('rollups', query)
        self.assertNotIn('department_names', legacy)
        named = self.call('rollups', {**query, 'names': 'true'})
        sec = [{'code': 'SEC', 'name': '보안팀'}]
        self.assertEqual(sec, named.pop('department_names'))
        for response in (legacy, named):
            response.pop('lag_seconds')
        self.assertEqual(legacy, named)

        for group, expected in [('department', sec), ('using', sec), ('managing', [])]:
            result = self.call('rollups', {'vrf': 'core', 'group_by': group, 'names': 'true'},
                               role='security')
            self.assertEqual(1, result['total'])
            self.assertEqual(expected, result['department_names'])
            self.assertEqual({None if group == 'managing' else 'SEC'}, {g['key'] for g in result['groups']})
        result = self.call('rollups', {**query, 'group_by': 'managing', 'names': 'true'})
        self.assertEqual([{'code': 'IDC', 'name': 'IDC운영팀'}], result['department_names'])
        empty = self.call('rollups', {**CORE, 'names': 'true', 'department_code': 'DEV'}, role='security')
        self.assertEqual([], empty['department_names'])

    def test_invalid_names(self):
        for args in ({'names': 'false'}, {'names': '1'}, {'names': 'True'},
                     {'group_by': 'block', 'names': 'true'}, {'group_by': 'total', 'names': 'true'}):
            with self.subTest(args=args):
                self.call('rollups', {**CORE, **args}, status=422)

    def test_names_follow_generation_time_and_omit_gaps(self):
        import psycopg

        from api.inventory import rollups
        from auth.policy import resolve

        # Keep the synthetic history changes local to this transaction.
        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("""UPDATE ipam.department_history SET name='이전 명칭', valid_to=now()
                          WHERE code='SEC' AND valid_to IS NULL""")
            db.execute("""UPDATE ipam.department_history SET valid_to=(SELECT as_of FROM ipam.rollup_head)
                          WHERE code='DEV' AND valid_to IS NULL""")
            result = rollups(db, resolve(db, 'manager'), {'vrf': 'core', 'names': 'true'})
            keys = {r['key'] for r in result['groups']}
            self.assertIn('DEV', keys)
            self.assertIn({'code': 'SEC', 'name': '이전 명칭'}, result['department_names'])
            self.assertCountEqual(keys - {'DEV', None}, [r['code'] for r in result['department_names']])

    def test_block_filter_cannot_probe_masked_manager(self):
        query = {**CORE, 'group_by': 'block', 'filter_role': 'managing'}
        for code in ('IDC', 'SEC', 'DEV'):
            hidden = self.call('rollups', {**query, 'department_code': code}, role='security')
            self.assertEqual([], hidden['groups'])
            self.assertEqual(0, hidden['total'])
        masked = self.call('rollups', {**query, 'department_code': '-'}, role='security')
        self.assertEqual(1, masked['total'])
        self.assertEqual([CORE['cidr']], [r['key'] for r in masked['groups']])
        self.call('rollups', {**query, 'department_code': '-', 'vrf': 'lab'}, role='security', status=404)

    def test_block_filters_recompose_visible_groups(self):
        for role, vrf, total in [('manager', 'core', 256), ('security', 'core', 1), ('viewer', 'lab', 128)]:
            scope = {'vrf': vrf, 'cidr': '10.10.0.0/16'}
            for field in ('department', 'managing', 'using'):
                with self.subTest(role=role, field=field):
                    summary = self.call('rollups', {**scope, 'group_by': field, 'names': 'true'}, role=role)
                    self.assertEqual(total, summary['total'])
                    keys = {g['key'] for g in summary['groups']}
                    self.assertCountEqual(keys - {None}, [d['code'] for d in summary['department_names']])
                    counts = Counter()
                    for key in keys:
                        query = {**scope, 'group_by': 'block', 'department_code': key or '-'}
                        blocks = self.call('rollups', {**query, 'filter_role': field}, role=role)
                        self.assertEqual(summary['generation'], blocks['generation'])
                        self.assertEqual(summary['as_of'], blocks['as_of'])
                        self.assertNotIn('department_names', blocks)
                        self.assertEqual(blocks['total'], sum(r['count'] for r in blocks['groups']))
                        for row in blocks['groups']:
                            self.assertEqual(CORE['cidr'], row['key'])
                            counts[key, row['allocation'], row['activity']] += row['count']
                        if field == 'department':
                            self.assertEqual(self.call('rollups', query, role=role)['groups'], blocks['groups'])
                    expected = {(r['key'], r['allocation'], r['activity']): r['count'] for r in summary['groups']}
                    self.assertEqual(expected, counts)

    def test_invalid_role_filter(self):
        query = {**CORE, 'group_by': 'block', 'department_code': 'SEC', 'filter_role': 'using'}
        for args in ({**CORE, 'group_by': 'block', 'filter_role': 'using'},
                     {**CORE, 'filter_role': 'department', 'department_code': 'SEC'},
                     {**query, 'group_by': 'total'}, {**query, 'group_by': 'managing'},
                     {**query, 'names': 'true'}, {**query, 'filter_role': 'block'},
                     {**query, 'filter_role': ''}, [*query.items(), ('filter_role', 'managing')]):
            with self.subTest(args=args):
                self.call('rollups', args, status=422)

    def test_review_only_exposes_flags_for_current_visible_request_scope(self):
        from dataclasses import replace

        import psycopg

        from api.inputs import Cursors
        from api.inventory import addresses
        from auth.policy import resolve

        query = {**CORE, 'review': 'true', 'activity': 'QUIET', 'allocation': 'ASSIGNED'}
        response = self.call('addresses', query)
        flags = {row['ip']: row for row in response['restrictions']}
        self.assertCountEqual(flags, (item['ip'] for item in response['items']))
        self.assertEqual({'ip': '10.10.10.7', 'protected': True, 'scheduled': False}, flags['10.10.10.7'])
        self.assertFalse(flags['10.10.10.3']['protected'])
        self.assertNotIn('restrictions', self.call('addresses', CORE))
        self.call('addresses', query, role='security', status=403)
        self.call('addresses', query, role='approver', status=403)
        for bad in ({'cidr': '10.10.0.0/16'}, {'review': 'false'}, {'limit': '128'},
                    {'cursor': 'bad'}, {'as_of': response['as_of']}):
            self.call('addresses', {**query, **bad}, status=422)
        with psycopg.connect() as db, db.transaction(force_rollback=True):
            db.execute("""INSERT INTO ipam.allocation(address_id,state,valid_from)
                          SELECT id,'ASSIGNED',now()+interval '1 day' FROM ipam.address
                          WHERE vrf='core' AND ip='10.10.10.4'""")
            actor = resolve(db, 'manager')
            narrow = replace(actor, grants=tuple(replace(grant, department_code='IDC', cidr='10.10.10.0/30')
                             if 'request' in grant.actions else grant for grant in actor.grants))
            args = {**CORE, 'review': 'true'}
            allowed = addresses(db, narrow, args, Cursors())
            # .2 and .3 are managed by IDC but assigned to other departments.
            self.assertEqual({'10.10.10.0', '10.10.10.1'}, {r['ip'] for r in allowed['restrictions']})
            full = addresses(db, actor, args, Cursors())
            self.assertEqual(['10.10.10.4'], [r['ip'] for r in full['restrictions'] if r['scheduled']])
