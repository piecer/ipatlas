"""An independent loopback fixture; no database or IPAtlas producer code."""
import json
import unittest
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Event, Thread
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

from benchmark.reconcile import reconcile

STAMP = '2026-12-01T00:00:00Z'
VRFS = ('core', 'lab', 'edge', 'dr')
DIMENSIONS = ('total', 'block', 'department', 'managing', 'using')


def sample(vrf, offset):
    block, host = divmod(offset, 256)
    sec = vrf == 'core' and offset in (2, 258)  # same department outside the grant
    return {'vrf': vrf, 'ip': f'10.10.{10 + block}.{host}',
            'allocation': 'ASSIGNED' if sec else 'FREE', 'activity': 'SEEN' if sec else 'UNKNOWN',
            'department_code': 'SEC' if sec else None, 'using_department_code': 'SEC' if sec else None,
            'using_department_name': 'Security' if sec else None,
            'managing_department_code': 'IDC' if sec else None,
            'managing_department_name': 'Operations' if sec else None}


class ReconcileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {('manager', v): [sample(v, n) for n in range(2341)] for v in VRFS}
        cls.rows['viewer', 'lab'] = [sample('lab', n) for n in range(128, 256)]
        cls.rows['security', 'core'] = [dict(sample('core', 2), managing_department_code=None,
                                             managing_department_name=None)]

    def setUp(self):
        self.requests = []
        self.status = 200
        self.oversize = False
        self.stall = None
        self.mutate = lambda role, query, body: None
        case = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                role = self.headers['Authorization'].removeprefix('Bearer demo-')
                query = dict(parse_qsl(url.query))
                case.requests.append((role, url.path, query))
                if case.stall is not None:
                    case.stall.wait(2)
                    return
                body = case.reply(role, query)
                case.mutate(role, query, body)
                data = json.dumps(body).encode()
                self.send_response(case.status)
                if case.status == 302:
                    self.send_header('Location', '/redirected')
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '1048577' if case.oversize else str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = HTTPServer(('127.0.0.1', 0), Handler)
        self.base = f'http://127.0.0.1:{server.server_port}'
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)

    def reply(self, role, query):
        vrf = query['vrf']
        rows = self.rows[role, vrf]
        if 'group_by' not in query:
            start = int(query.get('cursor', '0'))
            end = start + 500
            stamp = '2026-12-01T00:00:01Z' if role == 'viewer' else STAMP
            return {'vrf': vrf, 'as_of': stamp, 'items': [r.copy() for r in rows[start:end]],
                    'next_cursor': str(end) if end < len(rows) else None}
        dim = query['group_by']
        counts = Counter()
        for r in rows:
            key = {'total': None, 'block': r['ip'].rsplit('.', 1)[0] + '.0/24',
                   'department': r['department_code'], 'using': r['using_department_code'],
                   'managing': r['managing_department_code']}[dim]
            counts[key, r['allocation'], r['activity']] += 1
        groups = [{'key': k, 'allocation': a, 'activity': b, 'count': n} for (k, a, b), n in counts.items()]
        return {'vrf': vrf, 'generation': 7, 'as_of': STAMP, 'lag_seconds': 0, 'group_by': dim,
                'total': len(rows), 'groups': groups}

    def test_all_pages_and_scopes(self):
        report = json.loads(json.dumps(reconcile(self.base)))
        self.assertEqual({'addresses': 9364, 'vrfs': 4, 'generation': 7, 'pages': 22, 'rollups': 30,
                          'viewer': 128, 'security': 1, 'unassigned': 9362}, report)
        seen = Counter()
        for role, path, query in self.requests:
            self.assertEqual('10.10.0.0/16', query['cidr'])
            seen[role, query['vrf'], query.get('group_by')] += 1
            if path == '/api/v2/addresses':
                self.assertEqual('500', query['limit'])
                if role == 'viewer':
                    self.assertNotIn('as_of', query)
                else:
                    self.assertEqual(STAMP, query['as_of'])
            else:
                self.assertEqual('/api/v2/rollups', path)
                self.assertIn(query['group_by'], DIMENSIONS)
        for role, vrf in self.rows:
            self.assertEqual(5 if role == 'manager' else 1, seen[role, vrf, None])
            for dim in DIMENSIONS:
                self.assertEqual(1, seen[role, vrf, dim])

    def test_reject_nonlocal_or_ambiguous_base(self):
        for base in ('http://localhost:80', 'https://127.0.0.1:80', 'http://127.0.0.1:65536',
                     'http://127.0.0.1:0', self.base + '/path', self.base + '@localhost:80'):
            with self.subTest(base=base), self.assertRaises(ValueError):
                reconcile(base)
        self.assertFalse(self.requests)

    def test_no_redirect(self):
        self.status = 302
        with self.assertRaisesRegex(ValueError, '302'):
            reconcile(self.base)
        self.assertEqual(1, len(self.requests))

    def test_size_limit(self):
        self.oversize = True
        with self.assertRaisesRegex(ValueError, 'size'):
            reconcile(self.base)

    def test_deadline(self):
        with patch('benchmark.reconcile.TIMEOUT', 0), self.assertRaises(TimeoutError):
            reconcile(self.base)
        self.assertFalse(self.requests)

    def test_stalled_response(self):
        self.stall = Event()
        self.addCleanup(self.stall.set)
        with patch('benchmark.reconcile.TIMEOUT', 0.1), self.assertRaises(TimeoutError):
            reconcile(self.base)
        self.assertEqual(1, len(self.requests))

    def test_missing_partial_block_tail(self):
        # Even a rollup missing the very same address must not make this pass.
        self.rows = {**self.rows, ('manager', 'core'): self.rows['manager', 'core'][:-1]}
        with self.assertRaisesRegex(ValueError, 'inventory'):
            reconcile(self.base)

    def test_duplicate_across_pages(self):
        def duplicate(role, q, body):
            if q.get('cursor') == '500':
                body['items'][0] = sample(q['vrf'], 499)
        self.mutate = duplicate
        with self.assertRaisesRegex(ValueError, 'inventory'):
            reconcile(self.base)

    def test_repeated_cursor(self):
        def loop(role, q, body):
            if 'cursor' in q:
                body['next_cursor'] = q['cursor']
        self.mutate = loop
        with self.assertRaisesRegex(ValueError, 'cursor'):
            reconcile(self.base)
        self.assertEqual(2, sum(path.endswith('/addresses') for _, path, _ in self.requests))

    def test_wrong_page_snapshot_or_vrf(self):
        for field, bad in [('as_of', '2026-12-01T00:00:01Z'), ('vrf', 'lab'), ('item_vrf', 'lab')]:
            def drift(role, q, body, field=field, bad=bad):
                if q.get('cursor') == '500':
                    if field == 'item_vrf':
                        body['items'][0]['vrf'] = bad
                    else:
                        body[field] = bad
            self.mutate = drift
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'page'):
                reconcile(self.base)

    def test_mixed_snapshots(self):
        for field, bad in [('as_of', '2026-12-01T00:00:01Z'), ('generation', 8)]:
            def drift(role, q, body, field=field, bad=bad):
                if q['vrf'] == 'lab' and 'group_by' in q:
                    body[field] = bad
            self.mutate = drift
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'snapshot'):
                reconcile(self.base)

    def test_groups_with_unchanged_total(self):
        for field, bad in [('key', 'NET'), ('activity', 'QUIET'), ('allocation', 'BLOCKED'),
                           ('count', 2.0), ('duplicate', None), ('group_by', 'using')]:
            def corrupt(role, q, body, field=field, bad=bad):
                if q.get('group_by') == 'department':
                    if field == 'duplicate':
                        body['groups'].append(body['groups'][0])
                    elif field == 'group_by':
                        body[field] = bad
                    else:
                        key = 'SEC' if field == 'count' else None
                        bucket = next(g for g in body['groups'] if g['key'] == key)
                        bucket[field] = bad
            self.mutate = corrupt
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'department'):
                reconcile(self.base)

    def test_self_consistent_but_wrong_scope(self):
        for role, vrf, rows in [
                ('viewer', 'lab', self.rows['manager', 'lab'][:128]),
                ('security', 'core', [sample('core', 2)]),
                ('security', 'core', [dict(self.rows['security', 'core'][0],
                                           managing_department_name='Operations')]),
                ('security', 'core', [])]:
            with (self.subTest(role=role, count=len(rows)), patch.dict(self.rows, {(role, vrf): rows}),
                  self.assertRaisesRegex(ValueError, role)):
                reconcile(self.base)
