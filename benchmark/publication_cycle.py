"""Measure committed full-rebuild ticks separately from historical clock-edge probes."""
import argparse
import json
import os
import signal
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from http.client import HTTPException
from math import ceil, isfinite
from time import monotonic, sleep
from urllib.parse import urlsplit

import psycopg

from api.inventory import utc
from auth.policy import seed_access
from benchmark.pagination import _nodes
from benchmark.reconcile import _get
from ops import local
from ops.http_test import serve
from ops.recovery import _private_container
from projections.worker import refresh

CUT = datetime(2024, 2, 1, tzinfo=UTC)
SECOND = timedelta(seconds=1)
SIZE = 1280
OPTIONS = '-c jit=off -c lock_timeout=5000 -c statement_timeout=30000 -c timezone=UTC'


def expected(at, *, late, covered=True):
    """Fixture oracle in IP order, independent of either SQL publisher."""
    activity = 'QUIET' if covered else 'UNKNOWN'
    hosts = [('IDC', None, 'IDC', 'FREE', activity)] * SIZE
    assigned = ('IDC', 'DEV', 'DEV', 'ASSIGNED', activity)
    hosts[4:1029] = [assigned] * 1025
    if late:
        hosts[1] = assigned
    if CUT - SECOND <= at < CUT + SECOND:
        hosts[2] = ('IDC', None, 'DEV', 'RESERVED', activity)
    if CUT - timedelta(hours=720) <= at <= CUT:
        hosts[3] = ('IDC', None, 'IDC', 'FREE', 'SEEN')
    return hosts


def check_blocks(rows, hosts):
    blocks = {f'10.10.{i}.0/24': 256 * i for i in range(SIZE // 256)}
    found = [None] * SIZE
    for block, *fields, count, bits in rows:
        if block not in blocks or len(bits) != 256 or bits.count('1') != count or not count:
            raise ValueError('invalid group')
        for index, bit in enumerate(bits, blocks[block]):
            if bit == '1':
                if found[index] is not None:
                    raise ValueError('overlapping groups')
                found[index] = tuple(fields)
    if found != hosts:
        raise ValueError('wrong publication membership')


@contextmanager
def sandbox():
    with local.private_engine(), local.private_postgres() as config:
        _private_container(config)
        local.install(config)
        os.environ.update(config)
        with psycopg.connect(options=OPTIONS) as db:
            db.execute('''CREATE SCHEMA ipam_demo;
                CREATE TABLE ipam_demo.v2_marker (synthetic boolean PRIMARY KEY CHECK (synthetic));
                INSERT INTO ipam_demo.v2_marker VALUES (true);
                INSERT INTO ipam.vrf VALUES ('core','10.10.0.0/16');
                INSERT INTO ipam.department VALUES ('IDC','운영'), ('DEV','개발'), ('SEC','보안');
                INSERT INTO ipam.department_history(code,name,valid_from)
                    SELECT code,name,'2020-01-01Z' FROM ipam.department;
                INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('core',1,'2020-01-01Z');
                INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                    VALUES ('core','10.10.0.0/16','IDC','2020-01-01Z');
                INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                    VALUES ('tick','TICK','core','10.10.0.0/16',300);
                INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES ('tick','2020-01-01Z',now(),now(),'COMPLETE','OK')''')
            seed_access(db, vrfs=('core',))
            db.execute('''WITH added AS (INSERT INTO ipam.address(vrf,ip)
                    SELECT 'core',inet '10.10.0.0'+i FROM generate_series(0,%s::int) i RETURNING id)
                INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2020-01-01Z' FROM added''',
                       (SIZE - 1,))
            db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,valid_from,valid_to)
                SELECT id,'RESERVED','DEV',%s,%s FROM ipam.address WHERE ip='10.10.0.2' ''',
                       (CUT - SECOND, CUT + SECOND))
            db.execute('''INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                SELECT id,'TICK','old',%s,'tick' FROM ipam.address WHERE ip='10.10.0.3' ''',
                       (CUT - timedelta(hours=720),))
            db.execute('ANALYZE ipam.address; ANALYZE ipam.address_lifecycle')
        with serve() as base:
            yield urlsplit(base).port


def _enqueue(db, start, end, *, assign=False):
    # The synthetic change queue models version traffic, not approval throughput.
    if assign:
        db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
            SELECT id,'ASSIGNED','DEV','2023-01-01Z' FROM ipam.address
            WHERE ip BETWEEN inet '10.10.0.0'+%s AND inet '10.10.0.0'+%s''', (start, end))
    rows = db.execute('''WITH bumped AS (UPDATE ipam.address SET version=version+1
            WHERE ip BETWEEN inet '10.10.0.0'+%s AND inet '10.10.0.0'+%s RETURNING id,ip,version),
        changes AS (INSERT INTO ipam.audit(address_id,version,actor,reason,changed_at,before_data,after_data)
            SELECT id,version,'fixture','cycle',coalesce(%s::timestamptz,statement_timestamp()),'{}','{}'
            FROM bumped ORDER BY ip RETURNING id)
        INSERT INTO ipam.outbox(audit_id) SELECT id FROM changes RETURNING audit_id''',
                      (start, end, CUT - timedelta(days=1) if assign else None)).fetchall()
    if len(rows) != end - start + 1:
        raise ValueError('incomplete change queue')
    return sorted(key for key, in rows)


def _pending(db):
    return [key for key, in db.execute('SELECT audit_id FROM ipam.outbox WHERE published_at IS NULL ORDER BY audit_id')]


def _verify(db, generation, at, hosts, pending):
    if db.execute('SELECT generation,as_of FROM ipam.rollup_head').fetchall() != [(generation, at)]:
        raise ValueError('wrong committed head')
    if _pending(db) != pending:
        raise ValueError('wrong outbox acknowledgement')
    blocks = db.execute('''SELECT block::text, managing_department_code, using_department_code,
            department_code, allocation, activity, count, members::text FROM ipam.rollup
            WHERE generation=%s AND vrf='core' ORDER BY 1,2,3,4,5,6''', (generation,)).fetchall()
    check_blocks(blocks, hosts)
    regions = db.execute('''SELECT managing_department_code, using_department_code, department_code,
            allocation, activity, count FROM ipam.rollup_region
            WHERE generation=%s AND vrf='core' AND region='10.10.0.0/16' ORDER BY 1,2,3,4,5''', (generation,)).fetchall()
    if len(regions) != len(set(hosts)) or {tuple(keys): count for *keys, count in regions} != Counter(hosts):
        raise ValueError('wrong regional totals')
    return sha256(json.dumps([blocks, regions]).encode()).hexdigest()


def _read(port, generation, at, hosts):
    start = monotonic()
    raw = _get(port, start + 10, 'manager', 'rollups', {'vrf': 'core', 'group_by': 'block'}, raw=True)
    ms = round((monotonic() - start) * 1000, 3)
    page = json.loads(raw)
    lag = page.pop('lag_seconds')
    counts = Counter((f'10.10.{i // 256}.0/24', *row[-2:]) for i, row in enumerate(hosts))
    groups = [{'key': k, 'allocation': a, 'activity': b, 'count': n} for (k, a, b), n in sorted(counts.items())]
    if (type(lag) not in (int, float) or not isfinite(lag) or lag < 0 or page != {
            'generation': generation, 'as_of': utc(at), 'vrf': 'core', 'group_by': 'block',
            'total': SIZE, 'groups': groups}):
        raise ValueError('unexpected HTTP rollup')
    return {'body_bytes': len(raw), 'http_ms': ms, 'lag_seconds': lag}


def boundaries(db, port, bulk):
    """Hold the smaller audit ID and its actual allocation in a different transaction."""
    rows = []

    def publish(at, before, pending, late):
        if _pending(db) != before:
            raise ValueError('unexpected initial queue')
        with db.transaction():
            generation = refresh(db, at, bulk=bulk)
        if generation != len(rows) + 1:
            raise ValueError('generation skipped')
        hosts = expected(at, late=late)
        digest = _verify(db, generation, at, hosts, pending)
        response = _read(port, generation, at, hosts)
        rows.append({'generation': generation, 'as_of': utc(at), 'before': len(before), 'pending': len(pending),
                     'body_bytes': response['body_bytes'], 'late': hosts[1][3], 'tail': hosts[1028][3],
                     'reservation': hosts[2][3], 'observation': hosts[3][4], 'groups_sha256': digest})

    at = CUT - 2 * SECOND
    with psycopg.connect(options=OPTIONS) as delayed:
        low, = _enqueue(delayed, 1, 1, assign=True)
        with db.transaction():
            high = _enqueue(db, 4, 1028, assign=True)
        if not low < high[0]:
            raise ValueError('wrong ID order')
        publish(at, high, high[1024:], False)
    publish(at, [low, high[-1]], [], True)
    for edge in (CUT - SECOND, CUT, CUT + SECOND):
        for delta in (-1, 0, 1):
            publish(edge + timedelta(microseconds=delta), [], [], True)
    return rows


def _explain(db, sql, at):
    (doc,), = db.execute('EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) ' + sql, (at,), prepare=False)
    explain, = doc
    plan = explain['Plan']
    fields = ('Node Type', 'Relation Name', 'Index Name', 'Actual Rows', 'Actual Loops', 'Rows Removed by Filter')
    return {'execution_ms': explain['Execution Time'], 'hits': plan['Shared Hit Blocks'],
            'reads': plan['Shared Read Blocks'], 'nodes': [{k: n[k] for k in fields if k in n} for n in _nodes(plan)]}


def plans(db, bulk):
    """Replay the publisher and its bounded claim separately, outside the measured run."""
    call = 'SELECT ipam.refresh_rollup_bulk(%s)' if bulk else 'SELECT ipam.refresh_rollup(%s)'
    claim = '''SELECT o.audit_id FROM ipam.outbox o JOIN ipam.audit a ON a.id=o.audit_id
        WHERE o.published_at IS NULL AND a.changed_at <= %s
        ORDER BY o.audit_id LIMIT 1024 FOR UPDATE OF o SKIP LOCKED'''
    records = []
    with db.transaction(force_rollback=True):
        keys = _enqueue(db, 4, 1028)
        for start in (0, 1024, 1025):
            if _pending(db) != keys[start:]:
                raise ValueError('plan fixture mismatch')
            at, = db.execute('SELECT statement_timestamp()').fetchone()
            with db.transaction(force_rollback=True):
                selection = _explain(db, claim, at)
            if selection['nodes'][0]['Actual Rows'] != min(1024, len(keys) - start):
                raise ValueError('wrong claim plan size')
            records.append({'before': len(keys) - start, 'claim': selection, 'publisher': _explain(db, call, at)})
    return records


def _percentiles(values):
    rows = sorted(values)
    return [rows[ceil(p * len(rows) / 100) - 1] for p in (50, 95, 99)]


def summarize(rows, repeats):
    metrics = ('publish_ms', 'gap_ms', 'http_ms', 'lag_seconds', 'body_bytes')
    if not rows or [s['before'] for s in rows] != [1025, 1, 0] * repeats:
        raise ValueError('incomplete cycles')
    for generation, row in enumerate(rows, 15):  # 11 historical generations and one warmup triple
        if (row['generation'] != generation or row['pending'] != max(0, row['before'] - 1024)
                or any(not isfinite(row[k]) or row[k] < 0 or (row[k] == 0 and k != 'lag_seconds') for k in metrics)):
            raise ValueError('invalid tick')
    by_backlog = {str(n): {k: _percentiles(r[k] for r in rows if r['before'] == n) for k in metrics}
                  for n in (1025, 1, 0)}
    return {'by_backlog': by_backlog, 'over_300s': sum(s['gap_ms'] > 300000 for s in rows),
            'max_gap_ms': max(s['gap_ms'] for s in rows), 'body_bytes': sum(s['body_bytes'] for s in rows)}


def _publish(db, bulk):
    start = monotonic()
    with db.transaction():
        at, = db.execute('SELECT statement_timestamp()').fetchone()
        generation = refresh(db, at, bulk=bulk)
    return start, monotonic(), generation, at


def _measure(db, port, bulk, repeats, progress):
    rows, events = [], Counter()
    pid = db.info.backend_pid
    references = {}
    origin = None
    polls = 0
    previous_start = previous_end = None
    with psycopg.connect(options=OPTIONS, autocommit=True) as monitor, ThreadPoolExecutor(max_workers=1) as worker:
        for cycle in range(repeats + 1):
            progress.update(stage='enqueue', cycle=cycle)
            with db.transaction():
                keys = _enqueue(db, 4, 1028)
            for tick, start in enumerate((0, 1024, 1025)):
                before = keys[start:]
                progress.update(stage='publication', backlog=len(before))
                if _pending(db) != before:
                    raise ValueError('unexpected queue before tick')
                # Fill the interval with the readback and next synthetic batch;
                # never catch up by starting less than 1s after the last commit.
                if previous_end is not None:
                    sleep(max(0, previous_end + 1 - monotonic()))
                job = worker.submit(_publish, db, bulk)
                while not job.done():
                    status = monitor.execute('''SELECT wait_event_type,wait_event FROM pg_stat_activity
                        WHERE pid=%s AND state='active' ''', (pid,)).fetchone()
                    if cycle:
                        polls += 1
                        if status:
                            events[':'.join(status) if status[0] else 'no_wait_observed'] += 1
                    wait([job], timeout=.002)
                began, ended, generation, at = job.result()
                progress.update(stage='readback')
                if cycle:
                    if origin is None:
                        origin = previous_start
                    gap = (ended - previous_start) * 1000
                    # Preserve completed timing even if the subsequent SQL or HTTP check fails.
                    progress['max_gap_ms'] = max(progress.get('max_gap_ms', 0), gap)
                    progress['over_300s'] = progress.get('over_300s', 0) + int(gap > 300000)
                if generation != 12 + cycle * 3 + tick:
                    raise ValueError('nonconsecutive generation')
                # One complete interval, no faults. Its freshness is a DB-time
                # property, independent of the monotonic publication deadline.
                (through,), = db.execute("SELECT end_at FROM ipam.coverage_interval WHERE scope_id='tick'")
                covered = at <= through + timedelta(seconds=300)
                hosts = expected(at, late=True, covered=covered)
                pending = before[1024:]
                digest = _verify(db, generation, at, hosts, pending)
                key = 'fresh' if covered else 'expired'
                if references.setdefault(key, digest) != digest:
                    raise ValueError('version-only update changed membership')
                response = _read(port, generation, at, hosts)
                if cycle:
                    rows.append({'before': len(before), 'pending': len(pending), 'generation': generation,
                                 'start_ms': (began - origin) * 1000, 'end_ms': (ended - origin) * 1000,
                                 'covered': covered, 'coverage_end': utc(through),
                                 'as_of': utc(at), 'publish_ms': round((ended - began) * 1000, 3),
                                 'gap_ms': gap, **response})
                previous_start, previous_end = began, ended
    if not events or not polls:
        raise ValueError('no active publisher samples')
    return {'samples': rows, 'groups_sha256': references, 'polls': polls, 'active_samples': dict(events),
            **summarize(rows, repeats)}


def _run(bulk, repeats, progress):
    progress.update(stage='setup')
    with sandbox() as port, psycopg.connect(options=OPTIONS, autocommit=True) as db:
        progress.update(stage='boundaries')
        edges = boundaries(db, port, bulk)
        measured = _measure(db, port, bulk, repeats, progress)
        progress.update(stage='plans')
        profile = plans(db, bulk)
        progress.update(stage='final')
        final, = db.execute('''SELECT generation,(SELECT count(*) FROM ipam.audit),
            (SELECT count(*) FROM ipam.outbox), (SELECT count(published_at) FROM ipam.outbox),
            (SELECT count(*) FROM ipam.observation_event) FROM ipam.rollup_head''')
        total = 1026 + (repeats + 1) * 1025
        if final != (11 + (repeats + 1) * 3, total, total, total, 1):
            raise ValueError('wrong final ledger totals')
        progress.update(stage='shutdown')
        return {'mode': progress['mode'], 'postgres': db.info.server_version, 'boundaries': edges,
                'measured': measured, 'plans': profile, 'final_generation': final[0], 'acknowledged': total}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--smoke', action='store_true', help='two measured triples per publisher instead of 30')
    parser.add_argument('--reverse', action='store_true', help='run the bulk publisher first')
    args = parser.parse_args(argv)
    repeats = 2 if args.smoke else 30
    result = {'profile': 'synthetic', 'addresses': SIZE, 'repeats': repeats, 'interval_seconds': 1, 'runs': []}
    try:
        for bulk in (args.reverse, not args.reverse):
            progress = {'mode': 'bulk' if bulk else 'regular'}
            result['runs'].append(_run(bulk, repeats, progress))
        progress = {'stage': 'parity'}
        left, right = result['runs']
        first, second = (r['measured']['groups_sha256'] for r in (left, right))
        if ([s['groups_sha256'] for s in left['boundaries']] != [s['groups_sha256'] for s in right['boundaries']]
                or any(first[key] != second[key] for key in first.keys() & second.keys())):
            raise ValueError('publisher disagreement')
    except (RuntimeError, ValueError, TypeError, KeyError, HTTPException, OSError, psycopg.Error,
            subprocess.SubprocessError) as exc:
        print(json.dumps({**progress, 'failure': type(exc).__name__, 'complete': False, 'errors': 1}))
        return 1
    print(json.dumps(dict(result, complete=True, errors=0), allow_nan=False))
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
