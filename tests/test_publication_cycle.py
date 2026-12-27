"""Independent publication boundary, backlog and measurement checks."""
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from io import StringIO
from unittest.mock import patch


class PublicationCycle(unittest.TestCase):
    def test_measurement_rejects_missing_ticks_and_preserves_a_single_long_gap(self):
        from benchmark.publication_cycle import summarize

        rows = [{'generation': i + 15, 'publish_ms': i + 1, 'gap_ms': 300001 if i == 1 else 1020,
                 'http_ms': 7, 'lag_seconds': .1, 'body_bytes': 812, 'before': count,
                 'pending': max(count - 1024, 0)} for i, count in enumerate([1025, 1, 0] * 2)]
        report = summarize(rows, 2)
        self.assertEqual(1, report['over_300s'])
        self.assertEqual([1, 4, 4], report['by_backlog']['1025']['publish_ms'])
        self.assertEqual([1020, 300001, 300001], report['by_backlog']['1']['gap_ms'])
        self.assertEqual(0, summarize([dict(row, lag_seconds=0) for row in rows], 2)['by_backlog']['0']['lag_seconds'][0])
        for bad in [[], rows[:-1], rows[::-1], [dict(rows[0], pending=0), *rows[1:]],
                    [dict(rows[0], publish_ms=float('nan')), *rows[1:]], [dict(rows[0], lag_seconds=-1), *rows[1:]],
                    [*rows[:-1], dict(rows[-1], generation=19)]]:
            with self.assertRaises(ValueError):
                summarize(bad, 2)

    def test_no_external_database_and_no_partial_success(self):
        from benchmark import publication_cycle as cycle

        with patch.object(cycle, 'sandbox', side_effect=RuntimeError('private context')) as create:
            for option in ('--url', '--dsn', '--port', '--sm'):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    cycle.main([option])
                self.assertEqual(2, error.exception.code)
            create.assert_not_called()
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(1, cycle.main(['--smoke', '--reverse']))
            result = json.loads(out.getvalue())
            self.assertFalse(result['complete'])
            self.assertGreater(result['errors'], 0)
            self.assertEqual('bulk', result['mode'])
            self.assertNotIn('private context', out.getvalue())

    def test_distinct_inclusive_and_exclusive_edges_without_new_inputs(self):
        from benchmark.publication_cycle import CUT, expected

        tick = timedelta(microseconds=1)
        second = timedelta(seconds=1)
        for delta, allocation, activity in (
                (-second - tick, 'FREE', 'SEEN'), (-second, 'RESERVED', 'SEEN'),
                (-second + tick, 'RESERVED', 'SEEN'), (-tick, 'RESERVED', 'SEEN'),
                (timedelta(0), 'RESERVED', 'SEEN'), (tick, 'RESERVED', 'QUIET'),
                (second - tick, 'RESERVED', 'QUIET'), (second, 'FREE', 'QUIET'),
                (second + tick, 'FREE', 'QUIET')):
            with self.subTest(delta=delta):
                hosts = expected(CUT + delta, late=True)
                self.assertEqual(1280, len(hosts))
                self.assertEqual(('IDC', None, 'DEV' if allocation == 'RESERVED' else 'IDC', allocation, 'QUIET'),
                                 hosts[2])
                self.assertEqual(('IDC', None, 'IDC', 'FREE', activity), hosts[3])
                self.assertEqual(('IDC', 'DEV', 'DEV', 'ASSIGNED', 'QUIET'), hosts[1])
                self.assertEqual(hosts[1], hosts[1028])
                self.assertEqual('FREE', hosts[1029][3])
        self.assertEqual('FREE', expected(CUT, late=False)[1][3])

    def test_reject_swapped_bits_even_when_every_total_stays_the_same(self):
        from benchmark.publication_cycle import CUT, check_blocks, expected

        rows = {}
        hosts = expected(CUT, late=True)
        for slot, keys in enumerate(hosts):
            block, bit = divmod(slot, 256)
            rows.setdefault((f'10.10.{block}.0/24', *keys), set()).add(bit)

        def masks():
            return [(*key, len(bits), ''.join('1' if i in bits else '0' for i in range(256)))
                    for key, bits in rows.items()]

        check_blocks(masks(), hosts)
        seen = rows[('10.10.0.0/24', *hosts[3])]
        quiet = rows[('10.10.0.0/24', *hosts[0])]
        seen.remove(3)
        seen.add(0)
        quiet.remove(0)
        quiet.add(3)
        with self.assertRaises(ValueError):
            check_blocks(masks(), hosts)


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class Published(unittest.TestCase):
    def test_expired_scope_is_not_a_publication_error_or_a_lost_long_gap(self):
        import psycopg

        from benchmark import publication_cycle as cycle

        for bulk in (False, True):
            with self.subTest(bulk=bulk), cycle.sandbox() as port, psycopg.connect(autocommit=True) as db:
                cycle.boundaries(db, port, bulk)
                # Age the fixture between ticks, after generation 14 has been
                # verified. Keep the publisher, transaction and HTTP path real.
                def between_ticks(seconds, reader=db):
                    if reader.execute('SELECT generation FROM ipam.rollup_head').fetchone() == (14,):
                        reader.execute("UPDATE ipam.coverage_interval SET end_at=now()-interval '301 seconds'")

                def delayed(connection, path, publish=cycle._publish):
                    start, end, generation, at = publish(connection, path)
                    offset = 301 if generation >= 15 else 0
                    return start + offset, end + offset, generation, at

                with patch.object(cycle, '_publish', delayed), patch.object(cycle, 'sleep', between_ticks):
                    measured = cycle._measure(db, port, bulk, 1, {})
                self.assertEqual((1280,), db.execute("SELECT sum(count) FROM ipam.rollup WHERE activity='UNKNOWN'").fetchone())
                self.assertEqual(1, measured['over_300s'])
                self.assertGreater(measured['samples'][0]['gap_ms'], 300000)
                self.assertEqual([False] * 3, [s['covered'] for s in measured['samples']])
                self.assertEqual({'fresh', 'expired'}, set(measured['groups_sha256']))
                previous = 0
                for row in measured['samples']:
                    self.assertAlmostEqual(row['gap_ms'], row['end_ms'] - previous, places=5)
                    self.assertAlmostEqual(row['publish_ms'], row['end_ms'] - row['start_ms'], delta=.001)
                    previous = row['start_ms']

    def test_lower_id_commits_after_snapshot_and_clock_advances_on_an_empty_queue(self):
        import psycopg

        from benchmark import publication_cycle as cycle

        for bulk in (False, True):
            with self.subTest(bulk=bulk), cycle.sandbox() as port, psycopg.connect(autocommit=True) as db:
                result = cycle.boundaries(db, port, bulk)
                self.assertEqual([(1025, 1), (2, 0)] + [(0, 0)] * 9,
                                 [(row['before'], row['pending']) for row in result])
                self.assertEqual(list(range(1, 12)), [row['generation'] for row in result])
                self.assertEqual(['FREE', 'ASSIGNED'], [r['late'] for r in result[:2]])
                self.assertTrue(all(r['tail'] == 'ASSIGNED' for r in result))
                self.assertEqual(['FREE'] * 3 + ['RESERVED'] * 6 + ['FREE'] * 2,
                                 [r['reservation'] for r in result])
                self.assertEqual(['SEEN'] * 7 + ['QUIET'] * 4, [r['observation'] for r in result])
                self.assertEqual((1026, 1026), db.execute('SELECT count(*), count(published_at) FROM ipam.outbox').fetchone())
                self.assertEqual((1,), db.execute('SELECT count(*) FROM ipam.observation_event').fetchone())
                self.assertEqual((1280,), db.execute('SELECT sum(count) FROM ipam.rollup_region').fetchone())
                self.assertTrue(all(r['body_bytes'] > 0 for r in result))
                plans = cycle.plans(db, bulk)
                self.assertEqual([1024, 1, 0], [p['claim']['nodes'][0]['Actual Rows'] for p in plans])
                self.assertEqual((11,), db.execute('SELECT generation FROM ipam.rollup_head').fetchone())
                self.assertEqual((1026, 1026), db.execute('SELECT count(*),count(published_at) FROM ipam.outbox').fetchone())
                self.assertEqual((1026,), db.execute('SELECT count(*) FROM ipam.audit').fetchone())
                self.assertEqual((1,), db.execute('SELECT max(version) FROM ipam.address').fetchone())
                measured = cycle._measure(db, port, bulk, 1, {})
                self.assertEqual([15, 16, 17], [row['generation'] for row in measured['samples']])
                self.assertEqual([1025, 1, 0], [row['before'] for row in measured['samples']])
                self.assertTrue(all(row['gap_ms'] >= 1000 for row in measured['samples']))
                self.assertGreater(sum(measured['active_samples'].values()), 0)
                self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL').fetchone())
