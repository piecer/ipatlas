"""Acceptance boundaries for synthetic approval, ingest and publication contention."""
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch


class Outcomes(unittest.TestCase):
    def test_unobserved_wait_not_zero_and_no_success_without_overlap(self):
        from benchmark.mixed_writes import summarize

        submitted = {'code': 'PENDING', 'status': 202, 'ms': 3, 'bytes': 450}
        refused = {'code': 'RECENT_EVIDENCE', 'status': 409, 'ms': 9, 'bytes': 146}
        sample = {'submit': [submitted] * 2, 'approve': [refused, dict(refused, ms=11)],
                  'ingest_ms': 7, 'publish_ms': 10, 'round_ms': 14, 'overlap': False,
                  'events': {'no_wait_observed': 1}, 'polls': 3, 'wait_ms': []}
        report = summarize([sample], 'core', 'after')
        self.assertIsNone(report['p50_p95_p99_ms']['wait'])
        self.assertEqual([9, 11, 11], report['p50_p95_p99_ms']['approve'])
        self.assertEqual({'PENDING': 900, 'RECENT_EVIDENCE': 292}, report['body_bytes'])
        for bad in ([], [sample], [dict(sample, overlap=True)], [dict(sample, overlap=True, wait_ms=[1, 2, 3])]):
            with self.assertRaises(ValueError):
                summarize(bad, 'core', 'during')
        report = summarize([dict(sample, overlap=True, wait_ms=[5.4]), dict(sample, overlap=True)], 'core', 'during')
        self.assertEqual([5.4] * 3, report['p50_p95_p99_ms']['wait'])
        self.assertEqual(1, report['observed_waiters'])

    def test_cli_has_no_external_target_and_fails_closed(self):
        from benchmark import mixed_writes as mix

        with patch.object(mix, 'sandbox', side_effect=RuntimeError('private detail')) as create:
            for option in ['--url', '--dsn', '--port', '--sm']:
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    mix.main([option])
                self.assertEqual(2, error.exception.code)
            create.assert_not_called()
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(1, mix.main(['--smoke']))
            import json
            data = json.loads(output.getvalue())
            self.assertFalse(data['complete'])
            self.assertEqual(1, data['errors'])
            self.assertNotIn('private detail', output.getvalue())

    def test_unexpected_http_failure_keeps_status_but_not_untrusted_details(self):
        import json

        from benchmark import mixed_writes as mix

        for code, allowed in [('DATABASE_UNAVAILABLE', 'DATABASE_UNAVAILABLE'), ('private detail', 'OTHER')]:
            with (patch.object(mix, 'sandbox') as sandbox, patch.object(mix, 'HTTPConnection') as client,
                  redirect_stdout(StringIO()) as output):
                sandbox.return_value.__enter__.return_value = 1
                reply = client.return_value.getresponse.return_value.__enter__.return_value
                body = json.dumps({'code': code}).encode()
                reply.read.return_value = body
                reply.getheader.return_value = str(len(body))
                reply.status = 503
                self.assertEqual(1, mix.main(['--smoke']))
                failure = json.loads(output.getvalue())['failure']
                self.assertEqual((503, allowed, 'submit'), (failure['status'], failure['code'], failure['operation']))
                self.assertNotIn('private detail', output.getvalue())

    def test_same_ip_and_distinct_vrf_have_different_approval_outcomes(self):
        from benchmark.mixed_writes import check_decisions

        recent = (409, 'RECENT_EVIDENCE')
        conflict = (409, 'VERSION_CONFLICT')
        applied = (200, 'APPLIED')
        check_decisions('core', [recent, recent])
        check_decisions('lab', [conflict, applied])
        check_decisions('lab', [applied, conflict])
        for source, decisions in [('core', [applied, conflict]), ('core', [recent]),
                                  ('lab', [recent, recent]), ('lab', [applied, applied]),
                                  ('lab', [conflict, conflict]), ('lab', [(503, 'DATABASE_UNAVAILABLE'), applied]),
                                  ('lab', [(409, 'APPLIED'), conflict]), ('foreign', [applied, conflict])]:
            with self.subTest(source=source, decisions=decisions), self.assertRaises(ValueError):
                check_decisions(source, decisions)


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class MixedWrites(unittest.TestCase):
    def test_publication_while_actual_batch_is_held_then_independent_readback(self):
        import psycopg

        from benchmark import mixed_writes as mix

        with mix.sandbox() as port, psycopg.connect(autocommit=True) as reader:
            for host, source in enumerate(('core', 'lab'), 1):
                with self.subTest(source=source):
                    sample = mix.trial(port, host, source, 'held')
                    self.assertEqual(2, len(sample['wait_ms']))
                    self.assertGreater(min(sample['wait_ms']), 0)
                    self.assertTrue(sample['overlap'])
                    self.assertEqual(['FREE/QUIET', 'FREE/QUIET'], sample['first'])
                    expected = ['FREE/SEEN', 'FREE/QUIET'] if source == 'core' else ['ASSIGNED/QUIET', 'FREE/SEEN']
                    self.assertEqual(expected, sample['settled'])
                    self.assertEqual(2, len(sample['submit']))
                    self.assertTrue(all(r['bytes'] > 0 for r in sample['submit'] + sample['approve']))
                    self.assertEqual([202, 202], [r['status'] for r in sample['submit']])
                    decisions = sorted((r['status'], r['code']) for r in sample['approve'])
                    self.assertEqual([(409, 'RECENT_EVIDENCE')] * 2 if source == 'core' else
                                     [(200, 'APPLIED'), (409, 'VERSION_CONFLICT')], decisions)
            self.assertEqual((4, 1), reader.execute('SELECT count(*),count(audit_id) FROM ipam.change_request').fetchone())
            self.assertEqual((1, 1), reader.execute('SELECT count(*),count(published_at) FROM ipam.outbox').fetchone())
            self.assertEqual((1,), reader.execute('SELECT count(*) FROM ipam.audit').fetchone())
            self.assertEqual([(v, mix.BATCH) for v in ('core', 'lab')], reader.execute('''
                SELECT vrf,count(*) FROM ipam.observation_event JOIN ipam.address ON address_id=id
                WHERE source='MIX' GROUP BY vrf ORDER BY vrf''').fetchall())
            # EXPLAIN ANALYZE must not commit its diagnostic event or generation.
            with psycopg.connect(options=mix.OPTIONS) as db:
                plans = mix.plans(db)
            self.assertEqual({'lock_target', 'inventory', 'insert_event', 'publish'}, set(plans))
            for plan in plans.values():
                self.assertEqual(1, plan['nodes'][0]['Actual Rows'])
            self.assertEqual((4,), reader.execute('SELECT generation FROM ipam.rollup_head').fetchone())
            self.assertEqual((2 * mix.BATCH,), reader.execute(
                "SELECT count(*) FROM ipam.observation_event WHERE source='MIX'").fetchone())
            self.assertEqual((4,), reader.execute('SELECT count(*) FROM ipam.change_request').fetchone())
            self.assertEqual(1, mix.reconcile(reader, 1)['applied'])
            with reader.transaction(force_rollback=True):
                reader.execute('UPDATE ipam.outbox SET published_at=NULL')
                with self.assertRaisesRegex(ValueError, 'reconciliation'):
                    mix.reconcile(reader, 1)
