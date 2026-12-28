"""Dashboard totals and spatial evidence against the published, authorized inventory."""
import unittest
from itertools import groupby
from unittest.mock import patch

from tests.test_accounts import DOCKER
from tests.test_live_read import CORE, LIVE, Client, SeededHTTP

AREA = {'vrf': 'core', 'cidr': '10.10.0.0/16'}


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class Dashboard(SeededHTTP):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        super().setUpClass()
        cls.url = cls.enterClassContext(serve())

    def test_same_generation_two_axes_and_visible_sequence(self):
        report = self.call('dashboard', AREA)
        self.assertEqual(report['total'], 256)
        for field, axis in [('blocks', 'block'), ('departments', 'department')]:
            query = {**AREA, 'group_by': axis}
            if axis == 'department':
                query['names'] = 'true'
            rollup = self.call('rollups', query)
            for key in ('as_of', 'generation', 'vrf', 'total'):
                self.assertEqual(report[key], rollup[key])
            self.assertEqual(report[field], rollup['groups'])
        self.assertEqual(report['department_names'], rollup['department_names'])
        items = self.call('addresses', CORE)['items']
        runs = groupby(items, lambda item: item['allocation'] == 'FREE' and item['activity'] == 'QUIET')
        longest = max(len(list(group)) for quiet, group in runs if quiet)
        self.assertEqual([{'block': CORE['cidr'], 'longest': longest}], report['spans'])

    def test_scoped_before_counting_or_naming(self):
        restricted = self.call('dashboard', AREA, role='security')
        self.assertEqual(1, restricted['total'])
        self.assertEqual(['SEC'], [r['code'] for r in restricted['department_names']])
        self.assertNotIn('IDC', str(restricted))
        self.assertEqual([], restricted['spans'])
        lab = self.call('dashboard', {**AREA, 'vrf': 'lab'}, role='viewer')
        self.assertEqual(128, lab['total'])
        self.assertEqual(128, sum(row['count'] for row in lab['blocks']))
        self.call('dashboard', AREA, role='viewer', status=404)
        self.call('dashboard', AREA, role=None, status=401)
        self.call('dashboard', AREA, role='access', status=403)

    def test_closed_scope(self):
        for query in [CORE, {'vrf': 'core'}, {**AREA, 'cidr': '0.0.0.0/0'}, {**AREA, 'cidr': '10.10.1.0/16'},
                      {**AREA, 'group_by': 'using'}, {**AREA, 'department_code': 'DEV'}]:
            self.call('dashboard', query, status=422)
        self.call('dashboard', {**AREA, 'vrf': 'other'}, status=404)

    def test_verification_pins_visible_generation_and_rejects_department_only_history(self):
        head = self.call('dashboard', AREA)
        query = {**CORE, 'generation': head['generation']}
        path = 'dashboard/verification'
        self.assertEqual(self.call(path, query), {**query, 'as_of': head['as_of'], 'matched_count': 256,
                                                  'difference_count': 0, 'history_incomplete_count': 0, 'details': []})
        self.assertEqual(self.call(path, {**query, 'cidr': '10.10.10.255/32'}, role='soc')['matched_count'], 1)
        for role, code in [(None, 401), ('viewer', 403), ('access', 403), ('auditor', 403), ('security', 404)]:
            self.call(path, query, role=role, status=code)
        self.call(path, {**query, 'vrf': 'lab'}, role='soc', status=404)
        self.call(path, {**query, 'cidr': '10.10.10.2/32'}, role='security', status=404)
        self.call(path, {**query, 'generation': head['generation'] + 1}, role='security', status=404)
        self.assertEqual(self.call(path, {**query, 'generation': head['generation'] + 1}, status=409)['code'],
                         'GENERATION_MISMATCH')
        for bad in [CORE, {**query, 'as_of': head['as_of']}, {**query, 'cidr': AREA['cidr']},
                    {**query, 'cidr': '10.10.10.1/24'}, [*query.items(), ('generation', '2')],
                    *({**query, 'generation': n} for n in ('0', '01', '１', '+1', 2**53))]:
            self.call(path, bad, status=422)

    def test_ledger_pair_is_one_pinned_ip_under_one_unrestricted_grant(self):
        from datetime import datetime

        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        head = self.call('dashboard', AREA)
        path = 'dashboard/ledger-pair'
        query = {'vrf': 'core', 'ip': '10.10.10.2', 'generation': head['generation']}
        result = self.call(path, query, role='soc')
        self.assertGreaterEqual(datetime.fromisoformat(result['as_of']), datetime.fromisoformat(head['as_of']))
        fields = ('managing_department_code', 'using_department_code', 'department_code', 'allocation', 'activity')
        expected = {**query, 'published_at': head['as_of'], 'as_of': result['as_of']}
        for name, when in [('at_publication', head['as_of']), ('current', result['as_of'])]:
            item, = self.call('addresses', {'vrf': 'core', 'ip': query['ip'], 'as_of': when}, role='soc')['items']
            expected[name] = {key: item[key] for key in fields}
        self.assertEqual(result, expected)
        for key in ('at_publication', 'current'):
            for invalid in [None, {**result[key], 'purpose': 'private'}, {**result[key], 'activity': 'OTHER'},
                            {**result[key], 'department_code': 'x' * 129}]:
                with self.assertRaises(ValidationError):
                    validate('/api/v2/' + path, 'get', 200, {**result, key: invalid})
        with self.assertRaises(ValidationError):
            validate('/api/v2/' + path, 'get', 200, {**result, 'published_group': {}})
        for role, code in [(None, 401), ('viewer', 403), ('access', 403), ('auditor', 403), ('security', 404)]:
            self.call(path, query, role=role, status=code)
        self.call(path, {**query, 'vrf': 'lab'}, role='soc', status=404)
        stale = {**query, 'generation': head['generation'] + 1}
        self.call(path, stale, role='security', status=404)
        self.assertEqual(self.call(path, stale, status=409)['code'], 'GENERATION_MISMATCH')
        for invalid in [{**query, 'as_of': head['as_of']}, {**query, 'cidr': CORE['cidr']},
                        {**query, 'ip': '10.10.10.2/32'}, {**query, 'ip': '10.10.10.02'}, {**query, 'ip': '::1'},
                        {**query, 'include_matches': 'true'}, [*query.items(), ('ip', query['ip'])],
                        *({**query, 'generation': n} for n in ('0', '01', '１', '+1', 2**53))]:
            self.call(path, invalid, status=422)

    def test_ledger_timeline_is_opt_in_under_the_same_grant_and_generation(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        path = 'dashboard/ledger-pair'
        query = {'vrf': 'core', 'ip': '10.10.10.2', 'generation': self.call('dashboard', AREA)['generation'],
                 'include_timeline': 'true'}
        pair = self.call(path, query, role='soc')
        self.assertEqual(pair['timeline'], {'status': 'COMPLETE', 'changes': []})
        self.assertEqual(pair['at_publication'], pair['current'])
        for role, status in [(None, 401), ('viewer', 403), ('security', 404)]:
            self.call(path, query, role=role, status=status)
        stale = {**query, 'generation': query['generation'] + 1}
        self.call(path, stale, role='security', status=404)
        self.assertEqual(self.call(path, stale, status=409)['code'], 'GENERATION_MISMATCH')
        for invalid in [{**query, 'include_timeline': value} for value in ('false', '1', 'TRUE', '')]:
            self.call(path, invalid, status=422)
        self.call(path, [*query.items(), ('include_timeline', 'true')], status=422)
        self.call(path, {**query, 'as_of': pair['as_of']}, status=422)
        event = {'at': pair['as_of'], 'values': pair['current']}
        for bad in [None, {}, {'status': 'COMPLETE'}, {'status': 'UNKNOWN'},
                    {'status': 'HISTORY_INCOMPLETE', 'changes': []},
                    {'status': 'COMPLETE', 'changes': [event] * 500},
                    {'status': 'COMPLETE', 'changes': [{**event, 'source': 'private'}]},
                    {'status': 'COMPLETE', 'changes': [{**event, 'values': {**pair['current'], 'purpose': 'private'}}]}]:
            with self.assertRaises(ValidationError):
                validate('/api/v2/' + path, 'get', 200, {**pair, 'timeline': bad})

    def test_incomplete_spatial_view_does_not_mean_zero_capacity(self):
        with patch('api.dashboard.spans', return_value=[]):
            self.call('dashboard', AREA, status=503)

    def test_longest_quiet_run_must_fit_in_a_full_24_even_for_partial_grants(self):
        from api.inventory import rollups

        def quiet_only(db, actor, params):
            result = rollups(db, actor, params)
            key = CORE['cidr'] if params['group_by'] == 'block' else None
            row = {'key': key, 'allocation': 'FREE', 'activity': 'QUIET', 'count': count}
            return {**result, 'total': count, 'groups': [row], 'department_names': []}

        with patch('api.dashboard.rollups', side_effect=quiet_only):
            for count, longest, status in [(256, 256, 200), (256, 1, 503), (256, 255, 503),
                                           (255, 128, 200), (255, 127, 503), (128, 1, 200)]:
                spans = [{'block': CORE['cidr'], 'longest': longest}]
                with self.subTest(count=count, longest=longest), patch('api.dashboard.spans', return_value=spans):
                    result = self.call('dashboard', AREA, status=status)
                    if status == 200:
                        self.assertEqual(result['spans'], spans)

    def test_inconsistent_axes_are_not_combined(self):
        from api.inventory import rollups

        def swap(db, actor, params):
            result = rollups(db, actor, params)
            if params['group_by'] == 'department':
                row = next(r for r in result['groups'] if r['activity'] == 'UNKNOWN')
                row['activity'] = 'QUIET'
            return result

        with patch('api.dashboard.rollups', side_effect=swap):
            self.call('dashboard', AREA, status=503)


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class VerificationSnapshot(Client):
    def test_full_ipv4_grant_reads_sparse_endpoints_and_masked_rollups(self):
        import psycopg

        from ops.http_test import serve
        from projections.worker import refresh
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        db = self.enterContext(psycopg.connect(autocommit=True))
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('wide','0.0.0.0/0')")
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('wide',1,'2024-01-01Z')")
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
            ('managers','wide','0.0.0.0/0',ARRAY['read','history']),
            ('security-team','wide','255.255.255.255/32',ARRAY['read'])""")
        db.execute("""WITH added AS (INSERT INTO ipam.address(vrf,ip) VALUES
            ('wide','0.0.0.0'), ('wide','255.255.255.254'), ('wide','255.255.255.255') RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2024-01-01Z' FROM added""")
        refresh(db, db.execute('SELECT clock_timestamp()').fetchone()[0], bulk=True)
        self.url = self.enterContext(serve())
        query = {'vrf': 'wide', 'cidr': '0.0.0.0/0'}
        first = self.call('addresses', dict(query, limit=2))
        second = self.call('addresses', dict(query, limit=2, cursor=first['next_cursor']))
        self.assertEqual([r['ip'] for r in first['items'] + second['items']],
                         ['0.0.0.0', '255.255.255.254', '255.255.255.255'])
        for role, whole, last in [('manager', 3, 2), ('security', 1, 1)]:
            for axis in ['total', 'department', 'block']:
                self.assertEqual(self.call('rollups', dict(query, group_by=axis), role=role)['total'], whole)
            self.assertEqual(self.call('rollups', dict(query, cidr='255.255.255.255/32'), role=role)['total'], 1)
            self.assertEqual(self.call('dashboard', dict(query, cidr='255.255.0.0/16'), role=role)['total'], last)

    def test_timeline_includes_last_tick_and_reversions_but_never_bridges_a_gap(self):
        from datetime import timedelta

        import psycopg

        from api import dashboard
        from api.inventory import utc
        from ops.http_test import serve
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        db = self.enterContext(psycopg.connect(autocommit=True))
        self.url = self.enterContext(serve())
        ip = '10.10.22.253'
        (aid,), = db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('core',%s) RETURNING id", (ip,)).fetchall()
        (generation, start), = db.execute('SELECT generation, as_of FROM ipam.rollup_head').fetchall()
        args = {'vrf': 'core', 'ip': ip, 'generation': generation, 'include_timeline': 'true'}
        a, b, c, end, outside = [start + timedelta(microseconds=i) for i in range(1, 6)]
        db.execute('INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,%s)', (aid, start))
        db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from,valid_to)
            VALUES (%s,'ASSIGNED','DEV','one',%s,%s), (%s,'ASSIGNED','DEV','two',%s,%s),
                   (%s,'BLOCKED',NULL,'outside',%s,NULL)''', (aid, a, b, aid, b, c, aid, outside))
        db.execute("INSERT INTO ipam.prefix VALUES ('core',%s,'SEC',%s,%s)", (ip, a, c))
        db.execute('''INSERT INTO ipam.last_observation VALUES (%s,'old',%s), (%s,'new',%s)''',
                   (aid, c - timedelta(hours=720, microseconds=1), aid, end))
        # Freeze the server's read clock, not the request, to hit exact boundaries.
        pin = dashboard._pinned_head

        def clock(*params):
            gen, published, actual = pin(*params)
            self.assertLess(end, actual)
            return gen, published, end

        path = 'dashboard/ledger-pair'
        with patch('api.dashboard._pinned_head', side_effect=clock):
            pair = self.call(path, args)
            prior = pair['at_publication']
            self.assertEqual(prior, pair['current'])
            self.assertEqual(prior['activity'], 'SEEN')
            self.assertEqual(pair['timeline'], {'status': 'COMPLETE', 'changes': [
                {'at': utc(a), 'values': {**prior, 'allocation': 'ASSIGNED', 'using_department_code': 'DEV',
                                          'department_code': 'DEV', 'managing_department_code': 'SEC'}},
                {'at': utc(c), 'values': {**prior, 'activity': 'UNKNOWN'}},
                {'at': utc(end), 'values': prior}]})
            # Every two-tick read must agree with both independent point reads,
            # including expiry at 720 hours + 1µs and the next tick's observation.
            target = {'vrf': 'core', 'ip': ip}
            tick = timedelta(microseconds=1)
            for at in (a, c, end):
                window = {'from': utc(at - tick), 'to': utc(at + tick)}
                intervals = self.call('history', {**target, **window})['items']
                left, right = intervals
                self.assertEqual((left['from'], left['to'], right['from'], right['to']),
                                 (window['from'], utc(at), utc(at), window['to']))
                for interval in intervals:
                    point, = self.call('addresses', {**target, 'as_of': interval['from']})['items']
                    self.assertEqual(interval['item'], point)
            self.assertEqual([entry['item']['source'] for entry in intervals], ['old', 'new'])
            db.execute('UPDATE ipam.address_lifecycle SET valid_to=%s WHERE address_id=%s', (b, aid))
            db.execute('INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,%s)', (aid, c))
            gap, recovered = self.call('history', {**target, 'from': utc(b), 'to': utc(end)})['items']
            self.assertEqual((gap['code'], gap['item'], recovered['from']), ('HISTORY_INCOMPLETE', None, utc(c)))
            self.assertEqual(self.call(path, args), {**pair, 'timeline': {'status': 'HISTORY_INCOMPLETE'}})
            db.execute('UPDATE ipam.address_lifecycle SET valid_to=%s WHERE address_id=%s AND valid_from=%s',
                       (end, aid, c))
            self.assertEqual(self.call(path, args, status=409)['code'], 'HISTORY_INCOMPLETE')

    def test_timeline_limits_apply_to_raw_boundaries_before_coalescing(self):
        from datetime import timedelta

        import psycopg
        from fastapi.responses import JSONResponse

        from api import dashboard
        from ops.http_test import serve
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        db = self.enterContext(psycopg.connect(autocommit=True))
        self.url = self.enterContext(serve())
        ip = '10.10.22.254'
        (aid,), = db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('core',%s) RETURNING id", (ip,)).fetchall()
        db.execute("INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,'2020-01-01Z')", (aid,))
        (gen, now), = db.execute('SELECT generation, as_of FROM ipam.rollup_head').fetchall()
        path = 'dashboard/ledger-pair'
        args = {'vrf': 'core', 'ip': ip, 'generation': gen, 'include_timeline': 'true'}
        start = now - timedelta(days=366)
        db.execute('UPDATE ipam.rollup_head SET as_of=%s', (start,))
        pin = dashboard._pinned_head
        with patch('api.dashboard._pinned_head', side_effect=lambda *p: (*pin(*p)[:2], now)):
            self.assertEqual(self.call(path, args)['timeline'], {'status': 'COMPLETE', 'changes': []})
            codes = [chr(0x20000 + i) * 128 for i in (1, 2)]
            for code in codes:
                db.execute('INSERT INTO ipam.department VALUES (%s,%s)', (code, '테스트'))
                db.execute("INSERT INTO ipam.department_history(code,name,valid_from) VALUES (%s,'테스트','2020-01-01Z')",
                           (code,))
            db.execute("INSERT INTO ipam.prefix VALUES ('core',%s,%s,%s,NULL)", (ip, codes[0], start))
            db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,valid_from,valid_to)
                SELECT %s, 'ASSIGNED', CASE WHEN i%%2=1 THEN %s ELSE %s END,
                       %s+i*interval '1 second', %s+(i+1)*interval '1 second'
                FROM generate_series(1,498) i''', (aid, *codes, start, start))
            result = self.call(path, args)
            self.assertEqual(len(result['timeline']['changes']), 499)
            self.assertEqual(result['timeline']['changes'][-1]['values'], result['current'])
            self.assertLess(len(JSONResponse(result).body), 1024 * 1024)
            db.execute("UPDATE ipam.allocation SET state='BLOCKED', department_code=NULL WHERE address_id=%s", (aid,))
            db.execute("INSERT INTO ipam.last_observation VALUES (%s,'sample',%s)", (aid, now))
            with self.subTest('500 boundaries after publication'):
                self.assertEqual(self.call(path, args)['timeline'], {'status': 'RANGE_TOO_DENSE'})
            db.execute("UPDATE ipam.rollup_head SET as_of=as_of-interval '1 microsecond'")
            self.assertEqual(self.call(path, args)['timeline'], {'status': 'RANGE_TOO_LONG'})

    def test_ledger_pair_does_not_mix_publications_or_return_one_sided_history(self):
        import psycopg

        from api import dashboard
        from ops.http_test import serve
        from projections.worker import refresh
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        db = self.enterContext(psycopg.connect(autocommit=True))
        self.url = self.enterContext(serve())
        ip = '10.10.22.255'
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
            ('security-team','core','10.10.22.0/24',ARRAY['read']),
            ('security-team','core','10.10.22.255/32',ARRAY['read','history'])""")
        (aid,), = db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('core',%s) RETURNING id", (ip,)).fetchall()
        path = 'dashboard/ledger-pair'
        head = self.call('dashboard', AREA)
        query = {'vrf': 'core', 'ip': ip, 'generation': head['generation']}
        self.call(path, {**query, 'ip': '10.10.22.254'}, role='security', status=404)
        self.assertEqual(self.call(path, query, role='security', status=409)['code'], 'HISTORY_INCOMPLETE')
        db.execute('INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,clock_timestamp())', (aid,))
        self.assertEqual(self.call(path, query, status=409)['code'], 'HISTORY_INCOMPLETE')
        db.execute("UPDATE ipam.address_lifecycle SET valid_from='2020-01-01Z',valid_to=now() WHERE address_id=%s", (aid,))
        self.assertEqual(self.call(path, query, status=409)['code'], 'HISTORY_INCOMPLETE')
        db.execute('UPDATE ipam.address_lifecycle SET valid_to=NULL WHERE address_id=%s', (aid,))
        (assigned,), = db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
            VALUES (%s,'ASSIGNED','SEC','private-purpose',clock_timestamp()) RETURNING valid_from""", (aid,)).fetchall()
        read = dashboard._ledger_at

        def replace(reader, *args):
            result = read(reader, *args)
            if args[-1].isoformat().replace('+00:00', 'Z') == head['as_of']:
                self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
                db.execute("UPDATE ipam.allocation SET department_code='DEV' WHERE address_id=%s", (aid,))
                (now,), = db.execute('SELECT clock_timestamp()').fetchall()
                self.assertGreater(refresh(db, now, bulk=True), head['generation'])
            return result

        with patch('api.dashboard._ledger_at', side_effect=replace) as lookup:
            result = self.call(path, {**query, 'include_timeline': 'true'}, role='security')
            self.assertEqual(lookup.call_count, 2)
        self.assertEqual(result['timeline'], {'status': 'COMPLETE', 'changes': [
            {'at': assigned.isoformat().replace('+00:00', 'Z'), 'values': result['current']}]})
        self.assertEqual(result['published_at'], head['as_of'])
        self.assertEqual(result['at_publication']['allocation'], 'FREE')
        self.assertIsNone(result['at_publication']['using_department_code'])
        self.assertEqual(result['current']['allocation'], 'ASSIGNED')
        self.assertEqual(result['current']['using_department_code'], 'SEC')
        self.assertNotIn('private-purpose', str(result))
        self.assertEqual(self.call(path, query, status=409)['code'], 'GENERATION_MISMATCH')
        query['generation'] = self.call('dashboard', AREA)['generation']
        self.assertEqual(self.call(path, query)['current']['using_department_code'], 'DEV')
        self.call(path, {**query, 'ip': '10.10.22.253'}, status=404)
        for length in (128, 129):
            code = '부' * length
            db.execute('INSERT INTO ipam.department VALUES (%s, %s)', (code, '테스트'))
            db.execute("INSERT INTO ipam.department_history(code,name,valid_from) VALUES (%s,'테스트','2020-01-01Z')",
                       (code,))
            db.execute('UPDATE ipam.allocation SET department_code=%s WHERE address_id=%s', (code, aid))
            if length == 128:
                self.assertEqual(self.call(path, query)['current']['using_department_code'], code)
            else:
                self.assertNotIn(code, str(self.call(path, query, status=503)))

    def test_match_evidence_is_opt_in_and_bound_to_the_authorized_slice(self):
        import psycopg

        from ops.http_test import serve
        from projections.worker import refresh
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        db = self.enterContext(psycopg.connect(autocommit=True))
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
            ('security-team','core','10.10.20.128/25',ARRAY['read','history'])""")
        db.execute("""WITH added AS (INSERT INTO ipam.address(vrf,ip)
            SELECT 'core','10.10.20.0'::inet+n FROM unnest(ARRAY[127,128,255]) n RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now()-interval '1 day' FROM added""")
        (now,), = db.execute('SELECT clock_timestamp()').fetchall()
        generation = refresh(db, now, bulk=True)
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('core','10.10.20.130')")
        self.url = self.enterContext(serve())
        path = 'dashboard/verification'
        query = {'vrf': 'core', 'cidr': '10.10.20.128/25', 'generation': generation}
        plain = self.call(path, query, role='security')
        self.assertNotIn('matched_ips', plain)
        self.assertEqual(plain['matched_count'], 2)
        self.assertEqual([(i['ip'], i['reason']) for i in plain['details']], [('10.10.20.130', 'HISTORY_INCOMPLETE')])
        rich = {**query, 'include_matches': 'true'}
        self.assertEqual(self.call(path, rich, role='security'),
                         {**plain, 'matched_ips': ['10.10.20.128', '10.10.20.255']})
        for host, expected in [(128, ['10.10.20.128']), (129, []), (130, []), (255, ['10.10.20.255'])]:
            self.assertEqual(self.call(path, {**rich, 'cidr': f'10.10.20.{host}/32'}, role='security')['matched_ips'],
                             expected)
        self.call(path, {**rich, 'cidr': '10.10.20.0/24'}, role='security', status=404)
        self.call(path, {**rich, 'generation': generation + 1}, role='security', status=409)
        for value in ('false', 'True', '1', ''):
            self.call(path, {**query, 'include_matches': value}, status=422)
        self.call(path, [*rich.items(), ('include_matches', 'true')], status=422)

    def test_partial_rights_and_concurrent_replacement_do_not_widen_a_comparison(self):
        import psycopg

        from ops.http_test import serve
        from projections.verification import compare_block
        from projections.worker import refresh
        from tests.test_pools import sandbox

        self.enterContext(sandbox())
        db = self.enterContext(psycopg.connect(autocommit=True))
        self.url = self.enterContext(serve())
        head = self.call('dashboard', AREA)
        path = 'dashboard/verification'
        query = {**CORE, 'generation': head['generation']}
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
            ('security-team','core','10.10.10.128/25',ARRAY['read','history']),
            ('security-team','core','10.10.10.0/24',ARRAY['read'])""")
        db.execute("""UPDATE ipam.rollup SET activity=CASE WHEN activity='SEEN' THEN 'QUIET' ELSE 'SEEN' END,
                   allocation=CASE WHEN allocation='FREE' THEN 'RESERVED' ELSE 'FREE' END,
                   managing_department_code='private-owner',using_department_code='private-user',
                   department_code='private-'||ctid::text WHERE vrf='core'""")
        with patch('api.dashboard.compare_block', wraps=compare_block) as compare:
            self.call(path, query, role='security', status=404)
            self.call(path, {**query, 'cidr': '10.10.10.2/32'}, role='security', status=404)
            compare.assert_not_called()
            half = self.call(path, {**query, 'cidr': '10.10.10.128/25'}, role='security')
            compare.assert_called_once()
        self.assertEqual([i['ip'] for i in half['details']], [f'10.10.10.{i}' for i in range(128, 256)])
        self.assertEqual((half['difference_count'], half['matched_count']), (128, 0))
        self.assertNotIn('private-', str(half))

        def replace(reader, *args, **kwargs):
            self.assertEqual(reader.execute('SHOW transaction_isolation').fetchone(), ('repeatable read',))
            (now,), = db.execute('SELECT clock_timestamp()').fetchall()
            self.assertGreater(refresh(db, now, bulk=True), head['generation'])
            return compare_block(reader, *args, **kwargs)

        with patch('api.dashboard.compare_block', side_effect=replace) as compare:
            result = self.call(path, {**query, 'include_matches': 'true'})
            compare.assert_called_once()
        self.assertEqual(result['matched_ips'], [])
        self.assertEqual((result['generation'], result['as_of']), (head['generation'], head['as_of']))
        self.assertEqual((result['difference_count'], len(result['details'])), (256, 256))
        self.assertTrue(all(len(item['changed_fields']) == 5 for item in result['details']))
        self.assertNotIn('private-', str(result))
        self.assertEqual(result['details'][128:], half['details'])
        self.assertEqual(self.call(path, query, status=409)['code'], 'GENERATION_MISMATCH')
        query['generation'] = self.call('dashboard', AREA)['generation']
        self.assertEqual(self.call(path, query)['details'], [])
        self.assertEqual(self.call(path, {**query, 'include_matches': 'true'})['matched_ips'],
                         [f'10.10.10.{i}' for i in range(256)])
        db.execute("UPDATE ipam.rollup_head SET as_of=now()+interval '1 day'")
        self.assertEqual(self.call(path, query, status=503)['code'], 'ROLLUP_NOT_READY')
