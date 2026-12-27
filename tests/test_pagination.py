"""Exercise a full sequential read, not a sample of independent page offsets."""
import io
import json
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime
from ipaddress import IPv4Network
from threading import Event
from unittest.mock import MagicMock, patch

from benchmark.generate import _rows_per_block

STAMP = '2024-01-01T00:00:00Z'


def responses(net, faults=None):
    pending = None
    index = 0

    def read(query):
        nonlocal pending, index
        if (query.get('cursor') != pending or query['as_of'] != STAMP or query['limit'] != 500
                or query['vrf'] != 'core' or query['cidr'] != str(net)):
            raise AssertionError('wrong continuation request')
        items = []
        for i in range(index, min(index + 500, net.num_addresses)):
            block, host = divmod(int(net[i]), 256)
            _, state, code = _rows_per_block(block % 64)[host].decode().strip().split(',')
            items.append({'vrf': 'core', 'ip': str(net[i]), 'allocation': state, 'department_code': code or 'IDC',
                          'managing_department_code': 'IDC', 'using_department_code': code if state == 'ASSIGNED' else None,
                          'activity': 'SEEN' if host % 64 == 2 else 'QUIET', 'covered': True})
        index += len(items)
        pending = f'{index:043}' if index < net.num_addresses else None
        body = {'vrf': 'core', 'items': items, 'as_of': STAMP, 'next_cursor': pending}
        if faults:
            faults(body, index)
        return (json.dumps(body) + '  \n').encode()
    return read


class Pagination(unittest.TestCase):
    def test_dense_walk_counts_wire_bytes_and_tail_in_order(self):
        from benchmark.pagination import walk

        net = IPv4Network('10.10.0.0/16')
        fetch = responses(net)
        sizes = []

        def read(query):
            data = fetch(query)
            sizes.append(len(data))
            return data

        result = walk(read, net, STAMP)
        self.assertEqual((132, 65536, sum(sizes)), (result['pages'], result['rows'], result['body_bytes']))
        self.assertEqual([1, 66, 132], [r['page'] for r in result['positions']])
        self.assertEqual([500, 500, 36], [r['rows'] for r in result['positions']])
        self.assertEqual(sizes, [r['body_bytes'] for r in result['samples']])
        self.assertEqual(132, result['latency']['successes'])
        self.assertLessEqual(result['latency']['p50_ms'], result['latency']['p95_ms'])
        self.assertNotIn('cursor', json.dumps(result))
        self.assertNotIn(f'{500:043}', json.dumps(result))

    def test_bad_response_stops_at_first_wrong_page(self):
        from benchmark.pagination import walk

        net = IPv4Network('10.10.0.0/22')
        for fault in ('clock', 'vrf', 'order', 'row_vrf', 'allocation', 'owner', 'coverage', 'activity',
                      'managing_department_code', 'using_department_code',
                      'short', 'early_end', 'repeat', 'extra', 'bad_cursor'):
            seen = []

            def corrupt(data, end, fault=fault, seen=seen):
                seen.append(end)
                if end != (1024 if fault == 'extra' else 1000):
                    return
                row = data['items'][0]
                if fault == 'short':
                    data['items'].pop()
                elif fault in ('clock', 'vrf'):
                    data['as_of' if fault == 'clock' else 'vrf'] = 'different'
                elif fault in ('repeat', 'early_end', 'extra', 'bad_cursor'):
                    data['next_cursor'] = {'repeat': f'{500:043}', 'early_end': None,
                                           'extra': f'{1024:043}', 'bad_cursor': []}[fault]
                else:
                    key = {'order': 'ip', 'row_vrf': 'vrf', 'owner': 'department_code', 'coverage': 'covered'}
                    row[key.get(fault, fault)] = 'wrong'

            with self.subTest(fault=fault):
                with self.assertRaises(ValueError):
                    walk(responses(net, corrupt), net, STAMP)
                self.assertEqual([500, 1000, 1024] if fault == 'extra' else [500, 1000], seen)

    def test_no_external_target_and_no_partial_success_on_failure(self):
        from benchmark.pagination import main

        with patch('ops.local.private_engine', side_effect=RuntimeError('private details')) as engine:
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as bad:
                main(['--port', '12345'])
            self.assertEqual(2, bad.exception.code)
            engine.assert_not_called()
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(1, main([]))
        self.assertNotIn('private details', output.getvalue())
        result = json.loads(output.getvalue())
        self.assertEqual((False, 'setup', 1), (result['complete'], result['stage'], result['errors']))
        self.assertNotIn('chain', result)

    def check_failures(self, expected, *, observer=None, http=False, shutdown=False):
        from benchmark import pagination

        finished = Event()

        class Worker(ThreadPoolExecutor):
            def submit(self, *args, **kwargs):
                job = super().submit(*args, **kwargs)
                job.add_done_callback(lambda _: finished.set())
                return job

        @contextmanager
        def serve():
            try:
                yield 'http://127.0.0.1:1'
            finally:
                if shutdown:
                    raise RuntimeError('private server detail')

        def observe(db, stop):
            if observer == 'run':
                raise TimeoutError('private observer detail')
            self.assertTrue(stop.wait(5))
            if observer == 'late':
                raise TimeoutError('private observer detail')
            return {}

        chain = responses(IPv4Network('10.10.0.0/20'))

        def get(port, deadline, role, route, query, *, raw):
            if query['cidr'] == str(pagination.MAP):
                return responses(pagination.MAP)(query)
            if http and 'cursor' in query:
                if observer == 'run':
                    self.assertTrue(finished.wait(5))
                raise ValueError('private request detail')
            return chain(query)

        db, monitor = MagicMock(), MagicMock()
        db.execute.return_value.fetchone.side_effect = [(datetime.fromisoformat(STAMP),), ('17',)]
        monitor.__enter__.return_value = monitor
        if observer == 'setup':
            monitor.execute.side_effect = OSError('private setup detail')
        if observer == 'shutdown':
            monitor.__exit__.side_effect = OSError('private shutdown detail')
        with (patch('ops.local.private_engine', nullcontext),
              patch('ops.local.private_postgres', return_value=nullcontext({})),
              patch('ops.recovery._private_container'), patch('ops.local.install'),
              patch('ops.capacity.populate'), patch('ops.http_test.serve', serve),
              patch('ops.capacity.connect', side_effect=[nullcontext(db), monitor]),
              patch.object(pagination, 'ThreadPoolExecutor', Worker),
              patch.object(pagination, '_observe', observe), patch.object(pagination, '_get', get),
              redirect_stdout(io.StringIO()) as output):
            self.assertEqual(1, pagination.main(['--smoke']))
        self.assertNotIn('private', output.getvalue())
        report = json.loads(output.getvalue())
        self.assertFalse(report['complete'])
        self.assertNotIn('chain', report)
        self.assertEqual(expected[0], (report['stage'], report['request'], report['failure']))
        self.assertEqual(len(expected), report['errors'])
        self.assertEqual([{'stage': s, 'request': r, 'failure': f} for s, r, f in expected], report['failures'])

    def test_observer_failure_is_not_a_page_failure(self):
        for phase, stage, failure in [('setup', 'observer_setup', 'OSError'),
                                      ('run', 'observer', 'TimeoutError'),
                                      ('shutdown', 'observer_shutdown', 'OSError')]:
            with self.subTest(phase=phase):
                self.check_failures([(stage, 0, failure)], observer=phase)

    def test_server_shutdown_is_not_a_page_failure(self):
        self.check_failures([('server_shutdown', 0, 'RuntimeError')], shutdown=True)

    def test_observer_and_http_failures_keep_occurrence_order(self):
        observer = ('observer', 0, 'TimeoutError')
        request = ('chain', 2, 'ValueError')
        for phase, expected in [('run', [observer, request]), ('late', [request, observer])]:
            with self.subTest(phase=phase):
                self.check_failures(expected, observer=phase, http=True)

    def test_server_shutdown_preserves_http_failure(self):
        self.check_failures([('chain', 2, 'ValueError'), ('server_shutdown', 0, 'RuntimeError')],
                            http=True, shutdown=True)

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'needs private Docker')
    def test_smoke_uses_only_private_http_and_explains_three_page_positions(self):
        run = subprocess.run([sys.executable, '-B', '-m', 'benchmark.pagination', '--smoke'],
                             env=dict(os.environ, PGHOSTADDR='invalid', PGSERVICE='invalid'),
                             check=True, timeout=150, capture_output=True)
        self.assertNotIn(b'cursor', run.stdout)
        report = json.loads(run.stdout)
        self.assertTrue(report['complete'])
        self.assertEqual(('synthetic', 16384, 0), (report['profile'], report['addresses'], report['errors']))
        self.assertEqual(20, report['map']['latency']['successes'])
        self.assertTrue(all(r['rows'] == 256 for r in report['map']['samples']))
        chain = report['chain']
        self.assertEqual((9, 4096), (chain['pages'], chain['rows']))
        self.assertEqual([1, 5, 9], [s['page'] for s in chain['positions']])
        self.assertEqual([256, 501, 501, 96], [p['sql_rows'] for p in report['plans']])
        self.assertEqual([0, 4096, 4096, 4096], [p['revision_rows'] for p in report['plans']])
        self.assertTrue(all(p['execution_ms'] > 0 and p['shared_hits'] > 0 for p in report['plans']))
        self.assertGreater(report['database']['polls'], 0)
        self.assertEqual(report['database']['active_samples'], sum(report['database']['events'].values()))
