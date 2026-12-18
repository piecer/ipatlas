"""Exercise the real v2 server against a disposable, freshly seeded database."""
import json
import os
import unittest
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError
from uuid import UUID

LIVE = os.getenv('IPATLAS_LIVE_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes'
CORE = {'vrf': 'core', 'cidr': '10.10.10.0/24'}


class Client(unittest.TestCase):
    url: str

    def call(self, path, args=None, *, role='manager', status=200, body=None, headers=None, route=None):
        from contracts.check_v2 import validate
        suffix = '?' + urlencode(args) if args else ''
        url = self.url + '/api/v2/' + path + suffix
        request = Request(url, data=json.dumps(body).encode() if body is not None else None)
        if role:
            request.add_header('Authorization', 'Bearer demo-' + role)
        request.add_header('Content-Type', 'application/json')
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            response = build_opener(ProxyHandler({})).open(request, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            data = json.load(response)
            self.assertIn(response.status, status if isinstance(status, tuple) else (status,), data)
            self.assertEqual('no-store', response.headers['Cache-Control'])
            self.assertIsNotNone(UUID(response.headers['X-Request-Id']))
            if response.status >= 400:
                self.assertEqual(response.headers['X-Request-Id'], data['request_id'])
            validate('/api/v2/' + (route or path), request.get_method().lower(), response.status, data)
            return data


class SeededHTTP(Client):
    """Keep time-sensitive discovery tests independent of earlier tests' runtime."""

    @classmethod
    def setUpClass(cls):
        # Full discovery may outlast the seed's 300s evidence window. Start a
        # private ledger before the class opens any server or DB connection.
        # Standalone and mixed-ledger runs keep their supplied database.
        if os.getenv('IPATLAS_TEST_DOCKER') == 'yes':
            from tests.test_pools import sandbox
            cls.enterClassContext(sandbox())


@unittest.skipUnless(LIVE, 'requires isolated seeded v2 server')
class LiveRead(SeededHTTP):
    @classmethod
    def setUpClass(cls):
        from ops.http_test import serve
        super().setUpClass()
        cls.url = cls.enterClassContext(serve())

    def test_auth_scope_and_no_identity_injection(self):
        self.call('session', role=None, status=401, headers={'X-User': 'manager'})
        self.assertFalse(self.call('session')['write_enabled'])
        self.call('addresses', CORE, role='viewer', status=404)
        self.call('addresses', CORE, status=403, headers={'Origin': 'https://other.invalid'})
        self.call('addresses', {**CORE, 'limit': 501}, status=422)
        self.call('addresses', [*CORE.items(), ('vrf', 'lab')], status=422)
        self.call('addresses', {**CORE, 'as_of': '2020-01-01T00:00:00Z', 'vrf': 'lab'},
                  role='viewer', status=403)
        items = self.call('addresses', CORE, role='security')['items']
        self.assertEqual(['10.10.10.2'], [row['ip'] for row in items])
        self.assertNotIn('IDC', str(items))
        self.assertIsNone(items[0]['managing_department_code'])
        for ip in ('10.10.10.3', '10.10.11.7'):
            self.call('addresses', {'vrf': 'core', 'ip': ip}, role='security', status=404)
        self.assertEqual([], self.call('addresses', {**CORE, 'department_code': 'DEV'},
                                       role='security')['items'])
        self.assertEqual(128, len(self.call('addresses', {**CORE, 'vrf': 'lab'}, role='viewer')['items']))

    def test_live_map_and_filters(self):
        items = self.call('addresses', CORE)['items']
        self.assertEqual([f'10.10.10.{n}' for n in range(256)], [r['ip'] for r in items])
        self.assertEqual(('SEC', 'IDC', 'SEC'), tuple(items[2][k] for k in
                         ('department_code', 'managing_department_code', 'using_department_code')))
        self.assertEqual('ASSIGNED_QUIET', items[3]['reason'])
        self.assertEqual('UNALLOCATED_SEEN', items[4]['reason'])
        self.assertEqual('COVERAGE_GAP', items[112]['reason'])
        self.assertEqual('BIZ', items[128]['department_code'])
        self.assertEqual([items[4]], self.call('addresses', {**CORE, 'allocation': 'FREE',
                                                              'activity': 'SEEN'})['items'])
        self.assertEqual(64, len(self.call('addresses', {**CORE, 'vrf': 'lab',
                                                        'department_code': '-'})['items']))
        target = {'vrf': 'core', 'ip': '10.10.10.2'}
        self.assertEqual([items[2]], self.call('addresses', target)['items'])
        self.assertEqual('LAB', self.call('addresses', {**target, 'vrf': 'lab'})['items'][0]['department_code'])
        gap = self.call('addresses', {**target, 'as_of': '2000-01-01T00:00:00Z'}, status=409)
        self.assertEqual('HISTORY_INCOMPLETE', gap['code'])
        filtered = {**target, 'as_of': '2000-01-01T00:00:00Z', 'allocation': 'FREE'}
        self.assertEqual('HISTORY_INCOMPLETE', self.call('addresses', filtered, status=409)['code'])
        self.call('addresses', filtered, role='security', status=404)
        self.assertEqual([], self.call('addresses', {**CORE, 'as_of': '2000-01-01T00:00:00Z'})['items'])

    def test_pagination_changes_and_live_readback(self):
        import psycopg
        query = {**CORE, 'limit': 2}
        first = self.call('addresses', query)
        more = {**query, 'cursor': first['next_cursor']}
        second = self.call('addresses', more)
        self.assertEqual(first['as_of'], second['as_of'])
        self.assertEqual('10.10.10.2', second['items'][0]['ip'])
        self.call('addresses', more, role='soc', status=409)
        self.call('addresses', {**more, 'activity': 'SEEN'}, status=409)
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES ('lab','10.10.10.25/32','QA',now())""")
        try:
            resumed = self.call('addresses', more)
            self.assertEqual(second['items'], resumed['items'])
            self.assertEqual(first['as_of'], resumed['as_of'])
        finally:
            with psycopg.connect() as db:
                db.execute("DELETE FROM ipam.prefix WHERE vrf='lab' AND network='10.10.10.25/32'")
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES ('core','10.10.10.25/32','QA',%s)""", (first['as_of'],))
        try:
            self.call('addresses', more, status=409)
            self.assertEqual('QA', self.call('addresses', CORE)['items'][25]['managing_department_code'])
        finally:
            with psycopg.connect() as db:
                db.execute("DELETE FROM ipam.prefix WHERE vrf='core' AND network='10.10.10.25/32'")

    def test_scoped_rollups(self):
        for vrf, role, expected in [('core', 'security', 1), ('lab', 'viewer', 128), ('core', 'manager', 256)]:
            totals = []
            for group_by in ('total', 'block', 'using', 'managing', 'department'):
                result = self.call('rollups', {'vrf': vrf, 'group_by': group_by, 'cidr': '10.10.0.0/16'},
                                   role=role)
                self.assertNotIn('IDC', str(result) if role == 'security' else '')
                self.assertEqual(expected, result['total'])
                self.assertEqual(expected, sum(r['count'] for r in result['groups']))
                totals.append((result['as_of'], result['generation']))
            self.assertEqual(1, len(set(totals)))
        self.call('rollups', {'vrf': 'lab'}, role='security', status=404)
        self.assertEqual(0, self.call('rollups', {'vrf': 'core', 'department_code': 'DEV'},
                                      role='security')['total'])

    def test_partial_statistics_do_not_mix_late_events_into_an_old_generation(self):
        import psycopg
        query = {'vrf': 'lab', 'group_by': 'department'}
        before = self.call('rollups', query, role='viewer')
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES ('lab','10.10.10.200/32','DEV','2023-01-01Z')""")
        try:
            current = self.call('addresses', {'vrf': 'lab', 'ip': '10.10.10.200'}, role='viewer')
            self.assertEqual('DEV', current['items'][0]['department_code'])
            after = self.call('rollups', query, role='viewer')
            self.assertEqual(before['generation'], after['generation'])
            self.assertEqual(before['groups'], after['groups'])
        finally:
            with psycopg.connect() as db:
                db.execute("DELETE FROM ipam.prefix WHERE vrf='lab' AND network='10.10.10.200/32'")

    def test_timeline(self):
        end = datetime.now(UTC)
        args = {'vrf': 'core', 'ip': '10.10.10.2', 'from': (end - timedelta(days=45)).isoformat(),
                'to': end.isoformat()}
        rows = self.call('history', args)['items']
        self.assertEqual('SEEN', rows[-1]['item']['activity'])
        self.assertIsNone(rows[0]['item']['last_seen'])
        self.assertTrue(all(a['to'] == b['from'] for a, b in zip(rows, rows[1:])))
        self.call('history', args, role='viewer', status=403)
        self.call('history', {**args, 'ip': '10.10.10.3'}, role='security', status=404)
        self.call('history', {**args, 'to': args['from']}, status=422)
        self.call('history', {**args, 'from': '2000-01-01T00:00:00Z'}, status=422)
        gap = self.call('history', {**args, 'from': '2000-01-01T00:00:00Z', 'to': '2000-02-01T00:00:00Z'})
        self.assertEqual('HISTORY_INCOMPLETE', gap['items'][0]['code'])
