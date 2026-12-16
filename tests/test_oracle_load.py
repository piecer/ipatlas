import json
import subprocess
import sys
import threading
import unittest
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


MIX = {'single': 10, 'map': 6, 'block': 2, 'total': 1, 'department': 1}


class LocalServer(ThreadingHTTPServer):
    seen: list
    faults = False
    stall: threading.Event | None = None


class Demo(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        assert isinstance(self.server, LocalServer)
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        kind = query.get('group_by', ['single' if 'ip' in query else 'map'])[0]
        self.server.seen.append((kind, url.path, query, self.headers.get('Authorization')))
        if self.server.stall is not None:
            self.server.stall.wait(2)
            return
        body = {'vrf': 'core', 'as_of': '2024-02-01T00:00:00Z'}
        state = {'allocation': 'ASSIGNED', 'activity': 'SEEN'}
        if kind in ('single', 'map'):
            hosts = (2,) if kind == 'single' else (2, 3)
            items = [dict(state, ip=f'10.10.10.{h}', vrf='core') for h in hosts]
            if self.server.faults and kind == 'map':
                items[0]['vrf'] = 'lab'
            body.update(items=items, next_cursor=None)
        else:
            key = {'block': '10.10.10.0/24', 'total': None, 'department': 'SEC'}[kind]
            body.update(generation=1, lag_seconds=0, group_by=kind, total=2,
                        groups=[dict(state, count=2, key=key)])
        status = 200
        if self.server.faults:
            if kind == 'single' and sum(s[0] == 'single' for s in self.server.seen) == 1:
                status = 429
            elif kind == 'block':
                body['total'] = 3
            elif kind == 'total':
                status = 302
        payload = json.dumps(body).encode()
        self.send_response(status)
        if status == 302:
            self.send_header('Location', '/not-allowed')
        self.send_header('Content-Type', 'application/json')
        oversize = self.server.faults and kind == 'department'
        self.send_header('Content-Length', '1048577' if oversize else str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class ReadLoadTest(unittest.TestCase):
    def setUp(self):
        self.http = LocalServer(('127.0.0.1', 0), Demo)
        self.http.seen = []
        thread = threading.Thread(target=self.http.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.http.shutdown)

    def cli(self, *options):
        return subprocess.run([sys.executable, '-m', 'benchmark.read_load',
                               '--port', str(self.http.server_port), *options],
                              capture_output=True, text=True, timeout=10)

    def test_five_fixed_reads_and_warmup_exclusion(self):
        result = self.cli('--users', '3', '--batches', '2', '--warmup-batches', '1')
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report['users'], 3)
        self.assertEqual(report['warmup']['attempts'], 20)
        self.assertEqual(report['attempts'], 40)
        self.assertTrue(report['complete'])
        self.assertEqual(set(report['endpoints']), set(MIX))
        for kind, n in MIX.items():
            stats = report['endpoints'][kind]
            self.assertEqual(stats['successes'], n * 2)
            self.assertEqual(stats['error_rate'], 0)
            self.assertGreater(stats['p50_ms'], 0)
            self.assertLessEqual(stats['p50_ms'], stats['p95_ms'])
            self.assertLessEqual(stats['p95_ms'], stats['p99_ms'])
            self.assertAlmostEqual(stats['success_rps'], n * 2 / report['elapsed_seconds'])
        self.assertEqual(Counter(s[0] for s in self.http.seen), {k: n * 3 for k, n in MIX.items()})
        for kind, path, query, token in self.http.seen:
            self.assertEqual(token, 'Bearer demo-manager')
            if kind in ('single', 'map'):
                self.assertEqual(path, '/api/v2/addresses')
                extra = {'ip': ['10.10.10.2']} if kind == 'single' else {'cidr': ['10.10.10.0/24']}
            else:
                self.assertEqual(path, '/api/v2/rollups')
                extra = {'group_by': [kind]}
                if kind == 'block':
                    extra['cidr'] = ['10.10.0.0/16']
            self.assertEqual(query, dict(extra, vrf=['core']))

    def test_failures_are_counted_once_and_not_followed(self):
        self.http.faults = True
        result = self.cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(self.http.seen), 20)
        report = json.loads(result.stdout)
        self.assertEqual(report['errors'], 11)
        self.assertEqual(report['error_rate'], 11 / 20)
        self.assertEqual(report['success_rps'], 9 / report['elapsed_seconds'])
        stats = report['endpoints']
        self.assertEqual(stats['single']['error_types'], {'http_429': 1})
        self.assertEqual(stats['single']['error_rate'], 0.1)
        self.assertEqual(stats['total']['error_types'], {'http_302': 1})
        for kind in ('map', 'block', 'department'):
            self.assertEqual(stats[kind]['error_types'], {'invalid_response': MIX[kind]})
            self.assertIsNone(stats[kind]['p95_ms'])
            self.assertEqual(stats[kind]['success_rps'], 0)

    def test_nearest_rank_uses_only_successes(self):
        from benchmark.read_load import summarize

        stats = summarize(range(100, 0, -1), {'timeout': 1}, 2)
        self.assertEqual([stats[f'p{q}_ms'] for q in (50, 95, 99)], [50, 95, 99])
        self.assertEqual(stats['error_rate'], 1 / 101)
        self.assertEqual(stats['success_rps'], 50)
        self.assertIsNone(summarize([], {}, 1)['error_rate'])

    def test_request_and_phase_deadlines_mark_partial_report(self):
        self.http.stall = threading.Event()
        self.addCleanup(self.http.stall.set)
        result = self.cli('--timeout', '0.1', '--max-seconds', '0.35')
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report['complete'])
        self.assertEqual(report['planned'], 20)
        self.assertTrue(self.http.seen)
        self.assertTrue(1 < report['attempts'] < report['planned'])
        timeouts = sum(r['error_types'].get('timeout', 0) for r in report['endpoints'].values())
        self.assertEqual(timeouts, report['attempts'])

    def test_invalid_settings_do_not_send_traffic(self):
        for option, value in (('--host', 'localhost'), ('--port', '65536'), ('--port', '0'),
                              ('--users', '51'), ('--batches', '0'), ('--batches', '5001'),
                              ('--warmup-batches', '1001'), ('--timeout', 'nan'),
                              ('--max-seconds', 'inf')):
            with self.subTest(option=option, value=value):
                result = self.cli(option, value)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.http.seen)
