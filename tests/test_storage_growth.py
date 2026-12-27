"""Physical allocation is not a count of live CSV bytes or retained receipts."""
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from pathlib import Path
from unittest.mock import patch


class StorageGrowth(unittest.TestCase):
    def test_archived_full_runs_reconcile_to_cli_output(self):
        from benchmark import storage_growth as storage

        root = Path(__file__).resolve().parents[1]
        evidence = json.loads((root / 'docs/O2-Storage-Growth.json').read_text(encoding='utf-8'))
        self.assertEqual(evidence['benchmark_sha256'], sha256(Path(storage.__file__).read_bytes()).hexdigest())
        self.assertEqual(len(evidence['runs']), 2)
        for run in evidence['runs']:
            report = run['result']
            raw = (json.dumps(report, sort_keys=True, allow_nan=False) + '\n').encode()
            self.assertEqual(sha256(raw).hexdigest(), run['stdout_sha256'])
            self.assertTrue(report['complete'])
            self.assertEqual((report['profile'], report['errors'], report['waves']), ('synthetic', 0, 2))
            self.assertEqual(storage.reconcile(report), report['growth'])
            self.assertEqual(report['growth']['observation_event']['rows'], 8192)
            self.assertEqual(report['growth']['export_audit']['rows'], 576)
        first, second = evidence['runs']
        self.assertNotEqual(first['stdout_sha256'], second['stdout_sha256'])

    def test_growth_uses_allocated_bytes_not_payload_or_table_plus_total(self):
        from benchmark.storage_growth import growth

        old = {'rows': 1, 'table_bytes': 16384, 'index_bytes': 8192, 'total_bytes': 24576,
               'indexes': {'first': 8192}}
        same = {**old, 'rows': 2}
        self.assertEqual(growth(old, same), {'rows': 1, 'table_bytes': 0, 'index_bytes': 0, 'total_bytes': 0})
        smaller = {**same, 'table_bytes': 8192, 'total_bytes': 16384}
        self.assertEqual(growth(old, smaller)['total_bytes'], -8192)
        for invalid in ({**old, 'indexes': {}}, {**old, 'indexes': {'other': 8192}},
                        {**old, 'index_bytes': 0}, {**old, 'table_bytes': -1}, {**old, 'rows': True},
                        {**old, 'total_bytes': 32768}, {**old, 'indexes': {'first': None}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                growth(old, invalid)

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
    def test_live_counts_and_index_forks_include_empty_partial_indexes(self):
        import psycopg

        from benchmark import storage_growth as storage
        from tests.test_accounts import private_db

        with private_db(), psycopg.connect() as db:
            db.execute("INSERT INTO ipam.vrf VALUES ('core','10.10.0.0/16')")
            db.execute('''INSERT INTO ipam.audit(policy_vrf,version,actor,reason,before_data,after_data)
                          SELECT 'core',n,'synthetic','test','{}','{}' FROM generate_series(1,400) n''')
            db.commit()
            with db.transaction():
                db.execute('SET TRANSACTION READ ONLY')
                point = storage.sizes(db, 'audit')
                self.assertEqual(point['rows'], 400)
                (total,), = db.execute("SELECT pg_total_relation_size('ipam.audit')")
                self.assertEqual(point['total_bytes'], total)
                indexes = dict(db.execute('''SELECT c.relname, sum(pg_relation_size(c.oid,fork))
                    FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid,
                         unnest(ARRAY['main','fsm','vm','init']) fork
                    WHERE i.indrelid='ipam.audit'::regclass GROUP BY c.relname'''))
                self.assertIn('audit_by_address', indexes)
                self.assertEqual(point['indexes'], indexes)
                self.assertEqual(sum(indexes.values()), point['index_bytes'])
                with self.assertRaises(ValueError):
                    storage.sizes(db, 'login_user')

    def test_only_owned_cluster_and_no_partial_report(self):
        from benchmark import storage_growth as storage

        with patch.object(storage.local, 'private_engine', side_effect=RuntimeError('private-path')) as engine:
            for option in ('--dsn', '--database', '--rows', '--delete', '--sm'):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    storage.main([option])
                self.assertEqual(error.exception.code, 2)
            engine.assert_not_called()
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(storage.main(['--smoke']), 1)
            self.assertEqual(json.loads(out.getvalue()), {'complete': False, 'errors': 1, 'failure': 'RuntimeError'})

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
    def test_real_intake_approval_and_expiry_keep_distinct_evidence(self):
        from benchmark import storage_growth as storage

        with patch.dict(os.environ, {'PGHOSTADDR': 'invalid', 'IPAM_DISPOSABLE': 'no', 'PGPORT': 'invalid'}):
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(storage.main(['--smoke']), 0, out.getvalue())
            self.assertEqual((os.environ['PGHOSTADDR'], os.environ['IPAM_DISPOSABLE']), ('invalid', 'no'))
        result = json.loads(out.getvalue())
        self.assertTrue(result['complete'])
        self.assertEqual(result['errors'], 0)
        base, ready, due, retired = result['samples']
        self.assertEqual([s['phase'] for s in result['samples']], ['baseline', 'ready', 'due', 'expired'])
        self.assertEqual(ready['csv']['ready'], 2)
        self.assertEqual(ready['csv']['due'], 0)
        self.assertEqual(due['csv']['due'], 2)
        self.assertEqual(due['csv']['denied'], 2)
        self.assertEqual(retired['csv']['denied'], 2)
        self.assertEqual(due['csv']['deadlines_sha256'], retired['csv']['deadlines_sha256'])
        self.assertEqual(due['csv']['content_bytes'], ready['csv']['content_bytes'])
        self.assertGreater(due['csv']['content_bytes'], 0)
        self.assertEqual(retired['csv']['content_bytes'], 0)
        self.assertEqual(retired['csv']['expired'], 2)
        self.assertGreater(retired['csv']['expired_tuple_bytes'], 0)
        self.assertEqual(retired['csv']['replayed'], 2)
        self.assertEqual(due['csv']['retention_sha256'], retired['csv']['retention_sha256'])
        self.assertEqual(ready['csv']['retention_sha256'], due['csv']['retention_sha256'])
        expected = {'observation_event': 16, 'last_observation': 16, 'coverage_interval': 2,
                    'observation_quarantine': 2, 'import_quarantine': 2, 'change_request': 2,
                    'audit': 2, 'outbox': 2, 'observation_audit': 3, 'access_audit': 1,
                    'login_audit': 1, 'export_job': 2, 'export_audit': 6}
        self.assertEqual({name: delta['rows'] for name, delta in result['growth'].items()}, expected)
        for name in expected:
            self.assertEqual(result['growth'][name], storage.growth(base['tables'][name], retired['tables'][name]))
        self.assertNotIn('10.10.', out.getvalue())
        self.assertNotIn('"request_key"', out.getvalue())
        self.assertNotRegex(out.getvalue(), r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}')
        self.assertEqual(storage.reconcile(result), result['growth'])
        for section, field, value in (('csv', 'deadlines_sha256', '0' * 64), ('csv', 'retention_sha256', '1' * 64),
                                      ('csv', 'content_bytes', 1), ('csv', 'replayed', 0), ('csv', 'denied', 0),
                                      ('tables', 'audit', base['tables']['audit'])):
            bad = deepcopy(result)
            bad['samples'][-1][section][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                storage.reconcile(bad)
        for bad_samples in (result['samples'][:-1], [base, due, ready, retired]):
            with self.assertRaises(ValueError):
                storage.reconcile({**result, 'samples': bad_samples})
