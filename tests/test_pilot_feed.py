"""Only synthetic snapshots and a caller-rolled-back disposable PostgreSQL fixture."""

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import timedelta
from pathlib import Path

from tests.vrf_fixture import insert_vrf


@unittest.skipUnless(os.getenv("IPAM_DISPOSABLE") == "yes", "needs disposable PostgreSQL")
class PilotFeedTests(unittest.TestCase):
    def setUp(self):
        import psycopg
        from connectors.pilot_feed import SOURCE_DDL, consume

        self.db = psycopg.connect()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)
        self.db.execute("SET LOCAL TIME ZONE 'UTC'")
        if not self.db.execute("SELECT 1 FROM ipam.vrf WHERE vrf='core'").fetchone():
            insert_vrf(self.db, 'core', '10.10.0.0/16')
        self.db.execute("""INSERT INTO ipam.address(vrf,ip) SELECT 'core','10.10.10.8'
                           WHERE NOT EXISTS (SELECT FROM ipam.address
                                             WHERE vrf='core' AND ip='10.10.10.8')""")
        self.db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                           VALUES ('pilot:core','PILOT-IPFIX','core','10.10.10.0/24')""")
        # Anchor inside any original demo coverage even on slow seeded test runs.
        self.at = self.one("""SELECT least(clock_timestamp(), min(end_at)) - interval '1 minute'
                              FROM ipam.coverage_interval WHERE scope_id IN ('coreIPFIX','coreARP')
                              AND quality='COMPLETE'""")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name, 'snapshot #1?.sqlite')
        self.write(SOURCE_DDL)
        self.consume = lambda: consume(self.db, self.path)

    def one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()[0]

    def write(self, sql, *args):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(sql, args)

    def append(self, seq, kind, payload):
        raw = json.dumps(payload) if isinstance(payload, dict) else payload
        self.write('INSERT INTO feed VALUES (?,?,?)', seq, kind, raw)

    def event(self, key, **changes):
        return dict({'source': 'PILOT-IPFIX', 'event_id': key, 'vrf': 'core',
                     'ip': '10.10.10.8', 'observed_at': self.at.isoformat()}, **changes)

    def coverage(self, quality='COMPLETE', reason='OK', delay=0):
        return {'start_at': (self.at - timedelta(days=31)).isoformat(),
                'end_at': self.at.isoformat(),
                'completed_at': (self.at + timedelta(seconds=delay)).isoformat(),
                'quality': quality, 'reason': reason}

    def covered(self):
        return self.one("""SELECT covered FROM ipam.evidence_at(
                            (SELECT id FROM ipam.address WHERE vrf='core' AND ip='10.10.10.8'), %s)""",
                        self.at)

    def test_outage_requires_explicit_later_replay(self):
        self.append(1, 'coverage', self.coverage('OUTAGE', 'DISCONNECTED'))
        self.append(2, 'events', self.event('current'))
        self.assertEqual(self.consume()['accepted'], 2)
        self.assertFalse(self.covered())
        self.append(3, 'events', self.event('late', observed_at=(self.at - timedelta(days=1)).isoformat()))
        self.append(4, 'coverage', self.coverage())  # Tie: outage still wins.
        self.assertEqual(self.consume()['accepted'], 2)
        self.assertFalse(self.covered())
        self.assertEqual(self.one("SELECT seen_at FROM ipam.last_observation "
                                  "WHERE source='PILOT-IPFIX'"), self.at)
        self.append(5, 'coverage', self.coverage(delay=1))
        self.assertEqual(self.consume(), dict(checkpoint=5, accepted=1, duplicate=0, quarantined=0))
        self.assertTrue(self.covered())

    def test_bad_event_fences_completions_in_both_directions_and_later_polls(self):
        self.append(1, 'coverage', self.coverage())
        self.append(2, 'events', self.event('valid'))
        self.append(3, 'events', self.event('wrong', vrf='other'))
        self.append(4, 'events', '{')
        self.append(5, 'coverage', self.coverage(delay=1))
        self.assertEqual(self.consume(), dict(checkpoint=5, accepted=1, duplicate=0, quarantined=4))
        self.assertEqual(self.consume(), dict(checkpoint=5, accepted=0, duplicate=0, quarantined=0))
        self.append(6, 'coverage', self.coverage(delay=2))
        self.append(7, 'events', self.event('still-positive'))
        self.assertEqual(self.consume(), dict(checkpoint=7, accepted=1, duplicate=0, quarantined=1))
        self.assertEqual(self.one("SELECT count(*) FROM ipam.coverage_interval "
                                  "WHERE scope_id='pilot:core' AND quality='COMPLETE'"), 0)
        self.assertEqual(self.one("SELECT count(*) FROM ipam.observation_quarantine "
                                  "WHERE scope_id='pilot:core'"), 5)
        self.assertFalse(self.covered())

    def test_malformed_completion_blocks_otherwise_good_completion(self):
        self.append(1, 'coverage', self.coverage())
        self.append(2, 'coverage', self.coverage(delay=-1))
        self.assertEqual(self.consume(), dict(checkpoint=2, accepted=0, duplicate=0, quarantined=2))
        self.assertEqual(self.one("SELECT count(*) FROM ipam.coverage_interval "
                                  "WHERE scope_id='pilot:core' AND quality='COMPLETE'"), 0)

    def test_interrupted_checkpoint_rolls_back_the_whole_suffix(self):
        from psycopg.errors import CheckViolation

        self.append(1, 'events', self.event('before'))
        self.consume()
        self.append(2, 'events', self.event('during'))
        self.append(3, 'coverage', self.coverage())
        self.db.execute('ALTER TABLE ipam.feed_checkpoint ADD CONSTRAINT stop_poll CHECK (last_seq=1)')
        with self.assertRaises(CheckViolation) as fault:
            self.consume()
        self.assertEqual(fault.exception.diag.constraint_name, 'stop_poll')
        self.assertEqual(self.one('SELECT last_seq FROM ipam.feed_checkpoint'), 1)
        self.assertEqual(self.one("SELECT count(*) FROM ipam.observation_event "
                                  "WHERE scope_id='pilot:core'"), 1)
        self.assertFalse(self.covered())
        self.db.execute('ALTER TABLE ipam.feed_checkpoint DROP CONSTRAINT stop_poll')
        self.assertEqual(self.consume(), dict(checkpoint=3, accepted=2, duplicate=0, quarantined=0))
        self.assertTrue(self.covered())

    def test_scope_is_operator_bound(self):
        self.append(1, 'coverage', self.coverage())
        self.db.execute("DELETE FROM ipam.observation_scope WHERE scope_id='pilot:core'")
        with self.assertRaisesRegex(ValueError, 'INVALID_PILOT_SCOPE'):
            self.consume()
        self.db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                           VALUES ('pilot:core','PILOT-IPFIX','core','10.10.0.0/16')""")
        with self.assertRaisesRegex(ValueError, 'INVALID_PILOT_SCOPE'):
            self.consume()
        self.assertEqual(self.one('SELECT count(*) FROM ipam.feed_checkpoint'), 0)

    def test_prefix_rewrite_truncation_and_gap_block_new_rows(self):
        for n in (1, 2):
            self.append(n, 'events', self.event(str(n)))
        self.consume()
        self.append(4, 'events', self.event('4'))
        with self.assertRaisesRegex(ValueError, 'SEQUENCE'):
            self.consume()
        self.append(3, 'events', self.event('3'))
        self.write("UPDATE feed SET payload=payload || ' ' WHERE seq=1")
        with self.assertRaisesRegex(ValueError, 'PREFIX'):
            self.consume()
        self.write("UPDATE feed SET payload=rtrim(payload),kind='coverage' WHERE seq=1")
        with self.assertRaisesRegex(ValueError, 'PREFIX'):
            self.consume()
        self.write("UPDATE feed SET kind='events' WHERE seq=1")
        self.write('DELETE FROM feed WHERE seq>1')
        with self.assertRaisesRegex(ValueError, 'PREFIX'):
            self.consume()
        self.assertEqual(self.one('SELECT last_seq FROM ipam.feed_checkpoint'), 2)
        self.assertEqual(self.one("SELECT count(*) FROM ipam.observation_event "
                                  "WHERE scope_id='pilot:core'"), 2)
        for n in (2, 3, 4):
            self.append(n, 'events', self.event(str(n)))
        self.assertEqual(self.consume(), dict(checkpoint=4, accepted=2, duplicate=0, quarantined=0))

    def test_reject_non_snapshot_and_oversize_before_admission(self):
        from connectors.ingest import MAX_BYTES, MAX_LINE, MAX_LINES

        self.append(1, 'events', self.event('first'))
        for kind, payload in [('other', '{}'), ('events', b'{}'), ('events', 'x' * (MAX_LINE + 1))]:
            with self.subTest(kind=kind, payload_type=type(payload)):
                self.append(2, kind, payload)
                with self.assertRaisesRegex(ValueError, 'SNAPSHOT'):
                    self.consume()
            self.write('DELETE FROM feed WHERE seq=2')
        self.write('''WITH RECURSIVE indices(n) AS
                      (VALUES (2) UNION ALL SELECT n+1 FROM indices WHERE n<=?)
                      INSERT INTO feed SELECT n,'events','{}' FROM indices''', MAX_LINES)
        with self.assertRaisesRegex(ValueError, 'SNAPSHOT'):
            self.consume()
        self.write('DROP TABLE feed')
        self.write("CREATE VIEW feed AS SELECT 1 AS seq,'events' AS kind,'{}' AS payload")
        with self.assertRaisesRegex(ValueError, 'SNAPSHOT'):
            self.consume()
        with self.path.open('ab') as stream:
            stream.truncate(MAX_BYTES + 1)
        with self.assertRaisesRegex(ValueError, 'SNAPSHOT'):
            self.consume()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.consume()
        self.assertFalse(self.path.exists())
        self.assertEqual(self.one('SELECT count(*) FROM ipam.feed_checkpoint'), 0)
        self.assertEqual(self.one("SELECT count(*) FROM ipam.observation_event "
                                  "WHERE scope_id='pilot:core'"), 0)

    def test_rollback_resume_and_redelivery(self):
        self.append(1, 'events', self.event('first'))
        original = self.path.read_bytes()
        first = dict(checkpoint=1, accepted=1, duplicate=0, quarantined=0)
        with self.db.transaction(force_rollback=True):
            self.assertEqual(self.consume(), first)
        self.assertEqual(self.one("SELECT count(*) FROM ipam.feed_checkpoint"), 0)
        self.assertEqual(self.consume(), first)
        self.assertEqual(self.consume(), dict(first, accepted=0))
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.one("SELECT count(*) FROM ipam.coverage_interval "
                                  "WHERE scope_id='pilot:core'"), 0)
        self.append(2, 'events', self.event('first'))
        self.assertEqual(self.consume(), dict(first, checkpoint=2, accepted=0, duplicate=1))
        self.assertEqual(self.one("SELECT count(*) FROM ipam.observation_event "
                                  "WHERE scope_id='pilot:core'"), 1)
