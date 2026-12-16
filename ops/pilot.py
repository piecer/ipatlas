"""Generate a private, local S2 source and consume it using a separate read-only adapter."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import sqlite3

import psycopg

from connectors.ingest import MAX_LINES
from connectors.pilot_feed import SOURCE_DDL, consume
from importers.directory import sync_directory
from ops.seed import seed
from projections.worker import refresh

DIRECTORY = Path(__file__).resolve().parents[1] / 'importers' / 'pilot-org.csv'


def _now(db):
    return db.execute('SELECT clock_timestamp()').fetchone()[0]


def _check(db, *, profile=True):
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise RuntimeError('Disposable pilot required')
    if profile and db.execute('SELECT synthetic FROM ipam_demo.read_pilot').fetchall() != [(True,)]:
        raise RuntimeError('Read pilot marker missing')


def _event(at, host, key):
    return ('events', dict(vrf='core', source='PILOT-IPFIX', ip=f'10.10.10.{host}',
                           observed_at=at.isoformat(), event_id=key))


def _interval(start, end, *, outage=False):
    return ('coverage', dict(start_at=start.isoformat(), end_at=end.isoformat(), completed_at=end.isoformat(),
                             quality='OUTAGE' if outage else 'COMPLETE', reason='SOURCE_DOWN' if outage else 'OK'))


def _append(source, rows, *, expected_seq=None):
    size, = source.execute('SELECT coalesce(max(seq),0) FROM feed').fetchone()
    if expected_seq is not None and expected_seq != size:
        return  # An incident or replay arrived during the heartbeat check.
    if size + len(rows) > MAX_LINES:
        raise ValueError('Pilot snapshot limit')
    source.executemany('INSERT INTO feed(kind,payload) VALUES (?,?)',
                       [(kind, json.dumps(payload, separators=(',', ':'))) for kind, payload in rows])


def _writer(path):
    return closing(sqlite3.connect(Path(path).resolve(strict=True).as_uri() + '?mode=rw', uri=True))


def _produce(path, rows, *, expected_seq=None):
    # Only this synthetic producer writes the private fixture. The connector never opens it for writing.
    with _writer(path) as source, source:
        source.execute('BEGIN IMMEDIATE')
        _append(source, rows, expected_seq=expected_seq)


def setup(path):
    with psycopg.connect() as db:
        _check(db, profile=False)
        seed(db, pilot=True)
        at = _now(db)
        effective = at - timedelta(days=7)
        with DIRECTORY.open('rb') as stream:
            directory = sync_directory(db, stream, effective)
        with DIRECTORY.open('rb') as stream:
            retry = sync_directory(db, stream, effective)
        if retry['unchanged'] != directory['rows']:
            raise RuntimeError('Directory replay diverged')
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as source:
            source.execute(SOURCE_DDL)
        _produce(path, [_event(at - timedelta(hours=1), 2, 'base:2'),
                        _event(at - timedelta(days=3), 4, 'base:4'),
                        _interval(at - timedelta(days=45), at)])
        result = _sync(db, path)
        return dict(directory=directory, source=result)


def outage(path):
    with psycopg.connect() as db:
        _check(db)
        at = _now(db)
        _produce(path, [_interval(at - timedelta(minutes=10), at, outage=True)])


def recover(path):
    # The synthetic producer owns this file. Replay every outstanding incident
    # before publishing one completion. A retry sees that completion and stops.
    with psycopg.connect() as db, _writer(path) as source, source:
        _check(db)
        source.execute('BEGIN IMMEDIATE')
        at = _now(db)
        replay = []
        earliest = at
        for seq, payload in source.execute("SELECT seq,payload FROM feed WHERE kind='coverage' ORDER BY seq DESC"):
            item = json.loads(payload)
            if item['quality'] == 'COMPLETE':
                break
            start = datetime.fromisoformat(item['start_at'])
            end = datetime.fromisoformat(item['end_at'])
            if (item['quality'] != 'OUTAGE' or item['reason'] != 'SOURCE_DOWN'
                    or end - start != timedelta(minutes=10) or not end <= datetime.fromisoformat(item['completed_at']) < at):
                raise ValueError('Invalid synthetic outage')
            earliest = min(earliest, start)
            event = _event(end - timedelta(minutes=2), 8, f'replay:8:{seq}')
            replay.extend([event, event, _event(end - timedelta(minutes=7), 8, f'late:8:{seq}')])
        if replay:
            _append(source, [*replay, _interval(earliest, at)])


def _sync(db, path, *, heartbeat=False):
    _check(db)
    counts = consume(db, path)
    if heartbeat and not (counts['accepted'] or counts['duplicate'] or counts['quarantined']):
        # Drain pending source rows first. Do not extend coverage across a fault,
        # even when the last successful completion is less than 300 seconds old.
        # The witness belongs to the main scope only, not the separate /28 gap.
        at = _now(db)
        covered, = db.execute("""SELECT e.covered FROM ipam.address a,
                                 LATERAL ipam.evidence_at(a.id, %s) e
                                 WHERE a.vrf='core' AND a.ip='10.10.10.8'""", (at,)).fetchone()
        if covered:
            last, = db.execute("""SELECT max(end_at) FROM ipam.coverage_interval
                                  WHERE scope_id='pilot:core' AND quality='COMPLETE'""").fetchone()
            if last and last < at <= last + timedelta(seconds=300):
                _produce(path, [_interval(last, at)], expected_seq=counts['checkpoint'])
                counts = consume(db, path)
    generation = refresh(db, _now(db))
    return dict(**counts, generation=generation)


def sync(path):
    with psycopg.connect() as db:
        return _sync(db, path)


def pulse(path):
    with psycopg.connect() as db:
        return _sync(db, path, heartbeat=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('init', 'demo', 'outage', 'pulse', 'sync'))
    args = parser.parse_args()
    if os.getenv('IPAM_DISPOSABLE') != 'yes' or not os.getenv('IPATLAS_PILOT_FEED'):
        parser.error('Use python -m ops.local pilot')
    path = Path(os.environ['IPATLAS_PILOT_FEED'])
    if args.mode in ('init', 'demo', 'outage'):
        result = setup(path)
        if args.mode != 'init':
            outage(path)
            result['outage'] = sync(path)
            if args.mode == 'demo':
                recover(path)
                result['replayed'] = sync(path)
    else:
        result = pulse(path) if args.mode == 'pulse' else sync(path)
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
