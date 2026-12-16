"""Acceptance against the actual S2 profile created by ops.local pilot --check."""
import os
from datetime import timedelta
import unittest

from tests import test_pilot_http

PILOT = os.getenv('IPATLAS_PILOT_TEST') == 'yes' and os.getenv('IPAM_DISPOSABLE') == 'yes'


@unittest.skipUnless(PILOT, 'requires isolated pilot profile')
class PilotProfile(unittest.TestCase):
    def setUp(self):
        import psycopg
        self.db = psycopg.connect(autocommit=True)
        self.addCleanup(self.db.close)
        self.client = test_pilot_http.PilotHTTP()
        self.addCleanup(self.client.doCleanups)
        self.client.start('soc')
        self.auth = self.client.sign_in()

    def test_scoped_current_and_historical_organization(self):
        from urllib.parse import urlencode
        from api.inventory import utc
        db = self.db
        self.assertEqual([('core',)], db.execute('SELECT DISTINCT vrf FROM ipam.address').fetchall())
        self.assertEqual([('PILOT-IPFIX',)], db.execute('SELECT DISTINCT source FROM ipam.observation_event').fetchall())
        self.assertEqual((0,), db.execute('SELECT count(*) FROM ipam.change_request').fetchone())
        report = self.client.call('pilot/status', authorization=self.auth)
        self.assertEqual((256, 16), (report['visible'], report['uncovered']))
        self.assertEqual({'ONLY_LEDGER': 1, 'ALLOCATION': 1, 'DEPARTMENT': 1}, report['comparison']['differences'])
        self.assertEqual({'DUPLICATE_KEY': 2, 'OUT_OF_SCOPE': 1}, report['comparison']['quarantine'])
        self.assertIn(dict(code='SEC', name='정보보안팀', parent_code='NET'), report['departments'])
        self.assertEqual({'SEC', 'IDC', 'DEV', 'BIZ', 'NET'}, {d['code'] for d in report['departments']})
        comparison = report['comparison']
        self.assertEqual(comparison['source_rows'], comparison['matched'] + comparison['rejected'] +
                         sum(item['reason'] != 'ONLY_LEDGER' for item in comparison['issues']))
        self.assertEqual(comparison['ledger_rows'], comparison['matched'] +
                         sum(item['reason'] != 'ONLY_SOURCE' for item in comparison['issues']))
        pivot, = db.execute("SELECT valid_from FROM ipam.department_history WHERE code='SEC' AND valid_to IS NULL").fetchone()
        for delta, name in [(-1, '보안팀'), (0, '정보보안팀')]:
            params = {'vrf': 'core', 'ip': '10.10.10.2', 'as_of': utc(pivot + timedelta(microseconds=delta))}
            item, = self.client.call('addresses?' + urlencode(params), authorization=self.auth)['items']
            self.assertEqual(name, item['department'])
        self.assertEqual(256, self.client.call('rollups?vrf=core', authorization=self.auth)['total'])
        self.assertEqual(1, self.client.call('rollups?vrf=core&department_code=SEC', authorization=self.auth)['total'])

    def test_real_outage_and_delayed_replay(self):
        from api.inventory import utc
        from ops.pilot import _interval, _produce, consume, outage, pulse, recover, sync
        from pathlib import Path
        from urllib.parse import urlencode
        path = Path(os.environ['IPATLAS_PILOT_FEED'])

        def lookup(host):
            route = f'addresses?vrf=core&ip=10.10.10.{host}'
            return self.client.call(route, authorization=self.auth)['items'][0]

        self.assertEqual('QUIET', lookup(8)['activity'])
        # A late report about a prior ten-minute outage. No wall-clock sleep.
        received, = self.db.execute('SELECT clock_timestamp()').fetchall()[0]
        ended = received - timedelta(minutes=20)
        kind, report = _interval(ended - timedelta(minutes=10), ended, outage=True)
        report['completed_at'] = received.isoformat()
        _produce(path, [(kind, report)])
        first = sync(path)
        self.assertEqual('UNKNOWN', lookup(8)['activity'])
        self.assertFalse(lookup(2)['covered'])
        self.assertEqual('SEEN', lookup(2)['activity'])
        self.assertEqual(256, self.client.call('pilot/status', authorization=self.auth)['uncovered'])
        replay = pulse(path)
        self.assertEqual((first['checkpoint'], 0), (replay['checkpoint'], replay['accepted']))
        self.assertEqual('UNKNOWN', lookup(8)['activity'])
        recover(path)
        result = sync(path)
        self.assertGreater(result['checkpoint'], first['checkpoint'])
        self.assertGreaterEqual(result['duplicate'], 1)
        self.assertEqual(0, result['quarantined'])
        restored = lookup(8)
        self.assertEqual(('SEEN', True, 'PILOT-IPFIX'),
                         (restored['activity'], restored['covered'], restored['source']))
        self.assertEqual('UNKNOWN', lookup(112)['activity'])
        self.assertEqual(16, self.client.call('pilot/status', authorization=self.auth)['uncovered'])
        self.assertEqual(0, sync(path)['accepted'])
        self.assertEqual(1, pulse(path)['accepted'])
        self.assertTrue(lookup(8)['covered'])
        with self.subTest('replay is anchored to the reported outage, not to today'):
            query = urlencode({'vrf': 'core', 'ip': '10.10.10.8', 'as_of': utc(ended)})
            item, = self.client.call('addresses?' + query, authorization=self.auth)['items']
            self.assertEqual(('SEEN', utc(ended - timedelta(minutes=2))), (item['activity'], item['last_seen']))
        with self.subTest('a new incident must have independent idempotency keys'):
            outage(path)
            sync(path)
            self.assertFalse(lookup(8)['covered'])
            recover(path)
            second = sync(path)
            self.assertEqual((3, 1, 0), (second['accepted'], second['duplicate'], second['quarantined']))
            self.assertTrue(lookup(8)['covered'])
            self.assertEqual((False,), self.db.execute('SELECT tainted FROM ipam.feed_checkpoint').fetchone())
            recover(path)
            self.assertEqual(second['checkpoint'], sync(path)['checkpoint'])
        with self.subTest('do not skip a pending incident when outages are batched'):
            outage(path)
            outage(path)
            sync(path)
            recover(path)
            multiple = sync(path)
            self.assertEqual((5, 2, 0), (multiple['accepted'], multiple['duplicate'], multiple['quarantined']))
            self.assertTrue(lookup(8)['covered'])
            self.assertEqual((8,), self.db.execute("""SELECT count(*) FROM ipam.observation_event e
                JOIN ipam.address a ON e.address_id=a.id WHERE a.ip='10.10.10.8'""").fetchone())
        with self.subTest('an outage arriving after the poll supersedes a pending heartbeat'):
            from unittest.mock import patch

            def interrupted_poll(db, source):
                result = consume(db, source)
                if result['checkpoint'] == multiple['checkpoint']:
                    outage(source)
                return result

            with patch('ops.pilot.consume', interrupted_poll):
                pulse(path)
            pending = sync(path)
            self.assertEqual(multiple['checkpoint'] + 1, pending['checkpoint'])
            self.assertFalse(lookup(8)['covered'])
            recover(path)
            self.assertEqual(3, sync(path)['accepted'])
            self.assertTrue(lookup(8)['covered'])

    def test_pilot_db_never_reopens_as_a_writable_demo(self):
        import asyncio
        from api.live import create_app

        async def start():
            app = create_app(writes=True)
            async with app.router.lifespan_context(app):
                self.fail('pilot database accepted an ordinary writer')

        with self.assertRaisesRegex(RuntimeError, 'requires pilot mode'):
            asyncio.run(start())
