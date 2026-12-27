"""Guard the paired pool read measurements; real Chromium is run by the benchmark CLI."""
import unittest
from uuid import UUID


class PoolReads(unittest.TestCase):
    def test_samples_require_matching_results_and_count_actual_bytes(self):
        from benchmark.pool_reads import series

        samples = [(9.1, 403, 'a'), (1.2, 410, 'a'), (4.0, 405, 'a')]
        result = series(samples)
        self.assertEqual([403, 410, 405], result['body_bytes'])
        self.assertEqual([9.1, 1.2, 4.0], result['ui_ms'])
        self.assertEqual([4.0, 9.1, 9.1], result['ui_p50_p95_p99_ms'])
        for bad in ([], [*samples, (1.1, 403, 'b')], [(float('nan'), 403, 'a')], [(1.1, 0, 'a')]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                series(bad)

    def test_projection_checks_cursor_and_rejects_a_foreign_root(self):
        from benchmark.pool_reads import MATCH, ROOT, _projection

        common = {'vrf': 'core', 'scope': '10.10.0.0/16', 'as_of': '2024-02-01T00:00:00Z',
                  'policy_version': 1, 'departments': [{'name': '개발팀', 'code': 'DEV'}]}
        rows = [{'change_id': str(UUID(int=i)), 'status': 'EXPIRED'} for i in range(21, 1, -1)]
        page = dict(common, history=rows, next_before=str(UUID(int=2)))
        digest = _projection(page, 'older')
        self.assertEqual(digest, _projection(dict(page, as_of='2026-01-02T00:00:00Z'), 'older'))
        self.assertNotEqual(digest, _projection(dict(page, departments=[]), 'older'))
        for patch in ({'next_before': None}, {'history': rows[::-1]}, {'as_of': '2024-01-01T00:00:00Z'}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                _projection(page | patch, 'older')
        fit = {'cidr': MATCH, 'usable': 62, 'root': ROOT}
        _projection(dict(common, demand=62, recommendation=fit), 'suggest')
        with self.assertRaises(ValueError):
            _projection(dict(common, demand=62, recommendation=dict(fit, root='10.11.128.0/17')), 'suggest')
