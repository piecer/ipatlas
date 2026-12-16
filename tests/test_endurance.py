"""Controlled load tests. Never start a full release run here."""

import asyncio
import json
import threading
import unittest
from collections import Counter
from unittest.mock import patch

from benchmark import endurance, read_load


class MatrixTests(unittest.TestCase):
    def test_dense_http_checks_require_full_map_fresh_totals_and_complete_blocks(self):
        items = [{'vrf': 'core', 'ip': f'10.10.10.{i}', 'covered': True, 'activity': 'SEEN',
                  'allocation': 'ASSIGNED'} for i in range(256)]
        page = {'vrf': 'core', 'as_of': '2026-01-01T00:00:00Z', 'items': items, 'next_cursor': None}
        self.assertTrue(read_load.valid('map', page, dense_size=5000000))
        self.assertFalse(read_load.valid('map', {**page, 'items': items[:100]}, dense_size=5000000))
        items[2]['covered'] = False
        self.assertFalse(read_load.valid('map', page, dense_size=5000000))
        group = {'count': 5000000, 'key': None, 'allocation': 'ASSIGNED', 'activity': 'SEEN'}
        totals = {'as_of': page['as_of'], 'vrf': 'core', 'generation': 1, 'lag_seconds': 300,
                  'group_by': 'total', 'total': 5000000, 'groups': [group]}
        self.assertTrue(read_load.valid('total', totals, dense_size=5000000))
        self.assertFalse(read_load.valid('total', totals, dense_size=1000000))
        self.assertFalse(read_load.valid('total', {**totals, 'lag_seconds': 301}, dense_size=5000000))
        blocks = [{**group, 'key': '10.10.0.0/24', 'count': 256}, {**group, 'key': '10.10.1.0/24', 'count': 1}]
        result = {**totals, 'total': 257, 'group_by': 'block', 'groups': blocks}
        self.assertTrue(read_load.valid('block', result, dense_size=257))
        blocks[-1]['key'] = '10.10.2.0/24'
        self.assertFalse(read_load.valid('block', result, dense_size=257))

    def test_smoke_mix_concurrency_and_committed_overlap(self):
        active = high = completed = 0
        observed = []
        updates = []
        main = threading.get_ident()

        async def read(port, kind):
            nonlocal active, high, completed
            self.assertEqual(port, 12345)
            observed.append(kind)
            active += 1
            high = max(active, high)
            await asyncio.sleep(0.001)
            active -= 1
            completed += 1

        def commit(n):
            updates.append((n, active, threading.get_ident(), completed))
            return n

        with patch.object(read_load, 'request', read):
            result = asyncio.run(endurance.run_matrix(12345, peak=3, update=commit))
        json.dumps(result, allow_nan=False)
        self.assertTrue(result['complete'])
        self.assertEqual(result['errors'], 0)
        self.assertFalse(result['passed'])
        expected = [(u, m) for u in (1, 10, 50) for m in (0, 1, 2)]
        self.assertEqual([(c['users'], c['multiplier']) for c in result['cases']], expected)
        self.assertEqual(high, 50)
        self.assertTrue(all(a and tid != main for _, a, tid, _ in updates))
        offset = 0
        for case in result['cases']:
            self.assertEqual(case['warmup']['attempts'], 40)
            self.assertGreaterEqual(case['attempts'], 200)
            dose = case['updates']
            self.assertEqual(dose['target_per_second'], 3 * case['multiplier'])
            # Starting HTTP tasks is insufficient: bracket each write with actual
            # measured responses, excluding all 40 warm-up requests.
            start = offset + 40
            offset = start + case['attempts']
            during = sum(n for n, _, _, seen in updates if start < seen < offset)
            self.assertEqual(during, dose['committed'])
            self.assertEqual(dose['committed'], dose['planned'])
            self.assertGreaterEqual(dose['committed'], dose['target_per_second'])
            for phase in (case['warmup'], case):
                mix = Counter(read_load.BATCH)
                for kind, weight in mix.items():
                    stats = phase['endpoints'][kind]
                    self.assertEqual(stats.keys(), read_load.summarize([], {}, 1).keys())
                    n = weight * phase['attempts'] // len(read_load.BATCH)
                    self.assertEqual(stats['successes'], n)
                    self.assertEqual(stats['success_rps'], n / phase['elapsed_seconds'])
                    self.assertGreater(stats['p50_ms'], 0)
                    self.assertLessEqual(stats['p50_ms'], stats['p95_ms'])
                    self.assertLessEqual(stats['p95_ms'], stats['p99_ms'])
        self.assertEqual(len(observed), sum(40 + c['attempts'] for c in result['cases']))

    def test_invalid_options_before_traffic(self):
        with patch.object(read_load, 'request') as read:
            for key, values in {'port': (True, 0, 65536, '80'), 'peak': (False, 0, 101, 1.0),
                                'release': (1, 'yes'), 'update': (None,)}.items():
                for value in values:
                    options = dict(port=12345, peak=1, update=int, release=False)
                    options[key] = value
                    with self.subTest(options=options), self.assertRaises(ValueError):
                        asyncio.run(endurance.run_matrix(**options))
            read.assert_not_called()


class ReleaseTests(unittest.TestCase):
    def test_never_meter_sparse_smoke_responses_for_release(self):
        with patch.object(endurance, '_phase', side_effect=AssertionError('sent traffic')):
            for size in (None, 4096, 4999999):
                with self.subTest(size=size), self.assertRaises(ValueError):
                    asyncio.run(endurance.run_matrix(12345, peak=25, update=int, release=True, dense_size=size))

    def test_timed_phase_paces_writes_while_reading_and_stops_at_cap(self):
        calls = []
        loop = None

        async def read(port, kind):
            await asyncio.sleep(0.002)

        def update(n):
            calls.append((n, loop.time()))
            return n

        async def exercise():
            nonlocal loop
            loop = asyncio.get_running_loop()
            start = loop.time()
            phase = await endurance._phase(12345, 10, 4, update, seconds=2)
            self.assertEqual([n for n, _ in calls], [4, 4])
            for tick, (_, stamp) in enumerate(calls):
                self.assertGreaterEqual(stamp - start, tick)
                self.assertLess(stamp - start, tick + 1)
            self.assertGreaterEqual(phase['elapsed_seconds'], 2)
            self.assertEqual(phase['attempts'] % 20, 0)
            self.assertEqual(phase['updates']['committed'], 8)
            self.assertEqual(phase['updates']['committed_per_second'], 4)
            self.assertEqual(phase['updates']['window_seconds'], 2)
            self.assertTrue(phase['complete'])
            with patch.object(endurance, 'MAX_BATCHES', 1):
                short = await endurance._phase(12345, 1, 0, update, seconds=900)
            self.assertEqual(short['attempts'], 20)
            self.assertFalse(short['complete'])

        with patch.object(read_load, 'request', read):
            asyncio.run(asyncio.wait_for(exercise(), 6))

    def test_per_iteration_release_gate_rejects_incomplete_or_failed_evidence(self):
        # Supply controlled evidence, not a shortened run labelled as a real release.
        limits = dict(single=100, map=200, block=500, total=1000, department=1000)
        durations = []

        async def phase(port, users, rate, update, *, seconds, dense_size):
            self.assertEqual(dense_size, 5000000)
            durations.append(seconds)
            endpoints = {k: read_load.summarize([limits[k]] * (weight * 1000), {}, seconds)
                         for k, weight in Counter(read_load.BATCH).items()}
            return dict(elapsed_seconds=seconds, attempts=20000, errors=0, error_rate=0,
                        success_rps=20000 / seconds, complete=True, endpoints=endpoints,
                        updates=dict(target_per_second=rate, planned=seconds * rate,
                                     committed=seconds * rate, committed_per_second=rate,
                                     window_seconds=seconds,
                                     complete=True, failure=None))

        with patch.object(endurance, '_phase', phase):
            result = asyncio.run(endurance.run_matrix(12345, peak=100, update=int, release=True, dense_size=5000000))
        self.assertEqual(durations, [300, 900] * 27)
        self.assertTrue(result['complete'])
        self.assertTrue(result['passed'])
        self.assertEqual(result['errors'], 0)
        cases = result['cases']
        self.assertEqual({(c['users'], c['multiplier'], c['iteration']) for c in cases},
                         {(u, m, i) for u in (1, 10, 50) for m in range(3) for i in (1, 2, 3)})

        def gate(rows):
            return endurance.summarize(rows, peak=100, release=True)

        for rows in ([], cases[:-1], cases[:-1] + [cases[0]], cases + [cases[0]]):
            self.assertFalse(gate(rows)['complete'])
            self.assertFalse(gate(rows)['passed'])
        self.assertFalse(endurance.summarize(cases, peak=100, release=False)['passed'])
        c = cases[-1]
        dose = c['updates']
        self.assertEqual(dose['planned'], 900 * 200)
        warmup = c['warmup']
        stats = c['endpoints']['total']
        for evidence, alteration in (
            (c, dict(elapsed_seconds=899.999)), (warmup, dict(elapsed_seconds=299)),
            (c, dict(errors=1)), (warmup, dict(errors=1)), (c, dict(complete=False)),
            (warmup, dict(complete=False)), (dose, dict(committed=dose['planned'] - 1)),
            (dose, dict(target_per_second=1)), (dose, dict(planned=0, committed=0)),
            (dose, dict(committed_per_second=199.99)), (dose, dict(failure='timeout')),
            (dose, dict(complete=False)),
            (warmup['updates'], dict(committed=0)), (c, dict(endpoints={})),
            (stats, dict(successes=999)), (stats, dict(error_types={'timeout': 1})),
            (stats, dict(errors=1)), (stats, dict(p95_ms=None)), (stats, dict(p95_ms=-1)),
            (stats, dict(p95_ms=float('nan'))), (stats, dict(p99_ms=float('inf'))),
        ):
            with self.subTest(change=alteration), patch.dict(evidence, alteration):
                self.assertFalse(gate(cases)['passed'])
        # Consistent count and mix, but one successful sample short on the rarest reads.
        small = {k: read_load.summarize([limits[k]] * (weight * 999), {}, 900)
                 for k, weight in Counter(read_load.BATCH).items()}
        with patch.dict(c, attempts=19980, endpoints=small, success_rps=19980 / 900):
            self.assertFalse(gate(cases)['passed'])
        with patch.dict(stats, p50_ms=True, p95_ms=True, p99_ms=True):
            self.assertFalse(gate(cases)['passed'])
        for kind, limit in limits.items():
            with self.subTest(kind=kind), patch.dict(c['endpoints'][kind],
                                                    p95_ms=limit + 0.1, p99_ms=limit + 1):
                self.assertFalse(gate(cases)['passed'])


class FailureTests(unittest.TestCase):
    def test_loopback_protocol_and_body_failures(self):
        from tests.test_oracle_load import Demo, LocalServer

        with LocalServer(('127.0.0.1', 0), Demo) as http:
            http.seen = []
            http.faults = True
            thread = threading.Thread(target=http.serve_forever, args=(0.01,))
            thread.start()
            try:
                result = asyncio.run(endurance._phase(http.server_port, 1, 0, int, batches=1))
            finally:
                http.shutdown()
                thread.join(2)
        self.assertEqual(len(http.seen), 20)
        self.assertEqual(result['errors'], 11)
        self.assertEqual(result['error_rate'], 11 / 20)
        self.assertEqual(result['success_rps'], 9 / result['elapsed_seconds'])
        for kind, stats in result['endpoints'].items():
            if kind == 'single':
                self.assertEqual(stats['error_types'], {'http_429': 1})
            elif kind == 'total':
                self.assertEqual(stats['error_types'], {'http_302': 1})
            else:
                self.assertEqual(stats['error_types'], {'invalid_response': stats['attempts']})
                self.assertIsNone(stats['p95_ms'])

    def test_slow_request_and_update_failures(self):
        async def read(port, kind):
            await asyncio.sleep(0.001)

        def fail(n):
            raise RuntimeError('private callback details')

        with patch.object(read_load, 'request', read):
            for update, reason in ((lambda n: n - 1, 'wrong_count'),
                                   (lambda n: True, 'wrong_count'),
                                   (lambda n: n + 1, 'wrong_count'), (fail, 'update_error')):
                with self.subTest(reason=reason):
                    out = asyncio.run(endurance._phase(12345, 1, 1, update, batches=1))
                    self.assertFalse(out['complete'])
                    self.assertEqual(out['updates']['failure'], reason)
                    self.assertNotIn('private callback', json.dumps(out))
            with patch.object(endurance, 'REQUEST_TIMEOUT', 0.0001):
                out = asyncio.run(endurance._phase(12345, 1, 0, int, batches=1))
                self.assertEqual(out['errors'], 20)
                for stats in out['endpoints'].values():
                    self.assertEqual(stats['error_types'], {'timeout': stats['attempts']})

    def test_update_timeout_aborts_subsequent_cells_and_counts_warmup_errors(self):
        blocked = threading.Event()
        writes = []

        def update(n):
            writes.append(n)
            blocked.wait(5)
            return n

        async def read(port, kind):
            await asyncio.sleep(0.001)
            return 'http_503'

        async def exercise():
            try:
                with patch.object(read_load, 'request', read):
                    return await asyncio.wait_for(endurance.run_matrix(12345, peak=1,
                                                                     update=update), 3)
            finally:
                blocked.set()

        result = asyncio.run(exercise())
        self.assertFalse(result['complete'])
        self.assertFalse(result['passed'])
        self.assertEqual(result['cases'][-1]['updates']['failure'], 'timeout')
        self.assertEqual(writes, [1])
        self.assertEqual(result['errors'], 1 + sum(c['attempts'] + 40 for c in result['cases']))

    def test_bounded_histogram_nearest_ranks_do_not_hide_threshold_crossing(self):
        stats = endurance._Stats()
        for _ in range(1000):
            for value in (0.001,) * 94 + (0.100001,) * 5 + (0.5,):
                stats.observe(value, None)
        stats.observe(0.1, 'transport')
        self.assertEqual(len(stats.bins), 3)
        report = stats.report(100)
        self.assertEqual(report['successes'], 100000)
        self.assertEqual(report['errors'], 1)
        self.assertEqual(report['p50_ms'], 1)
        self.assertEqual(report['p95_ms'], 100.1)
        self.assertEqual(report['p99_ms'], 100.1)
