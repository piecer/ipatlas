"""Measure the real address cursor chain on a private, fixed-time synthetic ledger."""
import argparse
import json
import os
import re
import signal
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPException
from ipaddress import IPv4Network
from threading import Event, Lock
from time import monotonic
from urllib.parse import urlsplit

from benchmark.generate import _rows_per_block
from benchmark.read_load import summarize
from benchmark.reconcile import _get, _remaining
from ops import capacity, local

MAP = IPv4Network('10.10.10.0/24')
LIMIT = 500
INTERVAL = 0.025
_FAILURE_LOCK = Lock()


def _report(samples, elapsed):
    count = len(samples)
    times = [sample['ms'] for sample in samples]
    return {'pages': count, 'rows': sum(s['rows'] for s in samples),
            'body_bytes': sum(s['body_bytes'] for s in samples), 'elapsed_seconds': elapsed,
            'latency': summarize(times, {}, elapsed), 'samples': samples,
            'positions': [samples[i] for i in sorted({0, (count - 1) // 2, count - 1})]}


def _verify(items, net, start):
    if not isinstance(items, list) or len(items) != min(LIMIT, net.num_addresses - start):
        raise ValueError('wrong page length')
    for index, row in enumerate(items, start):
        ip = net[index]
        block, host = ip.packed[2:]
        _, state, code = _rows_per_block(block % 64)[host].decode('ascii').strip().split(',')
        if (not isinstance(row, dict) or row['ip'] != str(ip) or row['vrf'] != 'core'
                or row['allocation'] != state or row['covered'] is not True
                or row['activity'] != ('SEEN' if host % 64 == 2 else 'QUIET')
                or row['managing_department_code'] != 'IDC' or row['department_code'] != (code or 'IDC')
                or row['using_department_code'] != (code if state == 'ASSIGNED' else None)):
            raise ValueError('inventory mismatch')


def walk(read, net, stamp):
    """Follow only the preceding HTTP response, checking the ordered dense inventory."""
    query = {'vrf': 'core', 'cidr': str(net), 'limit': LIMIT, 'as_of': stamp}
    samples, seen = [], set()
    started = monotonic()
    for page, start in enumerate(range(0, net.num_addresses, LIMIT), 1):
        before = monotonic()
        raw = read(query)
        data = json.loads(raw)
        if (not isinstance(data, dict) or set(data) != {'as_of', 'vrf', 'items', 'next_cursor'}
                or data['as_of'] != stamp or data['vrf'] != 'core'):
            raise ValueError('wrong snapshot')
        _verify(data['items'], net, start)
        token = data['next_cursor']
        if start + LIMIT < net.num_addresses:
            if not isinstance(token, str) or not re.fullmatch('[a-zA-Z0-9_-]{43}', token) or token in seen:
                raise ValueError('invalid continuation')
            seen.add(token)
            query['cursor'] = token
        elif token is not None:
            raise ValueError('unexpected continuation')
        samples.append({'page': page, 'rows': len(data['items']), 'body_bytes': len(raw),
                        'ms': round((monotonic() - before) * 1000, 3)})
    return _report(samples, monotonic() - started)


def _observe(db, stop):
    # The single HTTP server is the only other active client in this cluster.
    events = Counter()
    polls = 0
    while not stop.is_set():
        rows = db.execute('''SELECT wait_event_type, wait_event FROM pg_stat_activity
            WHERE pid <> pg_backend_pid() AND backend_type='client backend'
              AND datname=current_database() AND state='active' ''')
        for kind, event in rows:
            events[f'{kind}:{event}' if kind else 'no_wait_observed'] += 1
        polls += 1
        stop.wait(INTERVAL)
    return {'polls': polls, 'interval_ms': INTERVAL * 1000, 'active_samples': events.total(), 'events': events}


def _nodes(plan):
    yield plan
    for child in plan.get('Plans', ()):
        yield from _nodes(child)


def _explain(db, actor, instant, net, page):
    """Replay the same inputs outside HTTP timings. Do not log query text or literals."""
    from api.inventory import ADDRESS_SQL, PAGE_SQL, parameters, scope

    offset = (page - 1) * LIMIT
    paged = net.num_addresses > LIMIT
    statement = PAGE_SQL if paged else ADDRESS_SQL + ' ORDER BY r.ip LIMIT %(limit)s'
    params = parameters(scope(actor, 'core', net, 'history'))
    params.update(vrf='core', instant=instant, include_gap=False, after=str(net[offset - 1]) if offset else None,
                  code=None, allocation=None, activity=None, limit=LIMIT + 1)
    result = db.execute('EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) ' + statement,
                        params, prepare=False).fetchone()[0][0]
    plan = result['Plan']
    if plan['Actual Rows'] != min(LIMIT + 1, net.num_addresses - offset):
        raise ValueError('unexpected plan cardinality')
    revisions = [p for p in _nodes(plan) if p.get('Subplan Name') == 'CTE revision']
    rows = sum(p['Actual Rows'] * p['Actual Loops'] for rev in revisions
               for p in _nodes(rev) if p.get('CTE Name') == 'hits')
    if len(revisions) != int(paged) or rows != (net.num_addresses if paged else 0):
        raise ValueError('unexpected revision work')
    return {'cidr': str(net), 'page': page, 'sql_rows': plan['Actual Rows'], 'revision_rows': rows,
            'execution_ms': result['Execution Time'], 'planning_ms': result['Planning Time'],
            'shared_hits': plan['Shared Hit Blocks'], 'shared_reads': plan['Shared Read Blocks'],
            'temp_reads': plan['Temp Read Blocks'], 'temp_writes': plan['Temp Written Blocks'],
            'nodes': [{k: p[k] for k in ('Node Type', 'Subplan Name', 'Relation Name', 'CTE Name',
                                         'Actual Rows', 'Actual Loops') if k in p} for p in _nodes(plan)]}


class _Recorded(Exception):
    """Propagate failure through cleanup without counting it again."""


def _record(progress, error, *, stage=None):
    # Serialize only failure snapshots, never the measured reads or polls.
    with _FAILURE_LOCK:
        progress.setdefault('failures', []).append({
            'stage': stage or progress['stage'], 'request': 0 if stage else progress['request'],
            'failure': type(error).__name__,
        })


@contextmanager
def _before_cleanup(progress, cleanup, *, setup=None):
    if setup:
        progress.update(stage=setup, request=0)
    try:
        yield
    except _Recorded:
        raise
    except Exception as error:
        _record(progress, error)
        raise _Recorded from error
    finally:
        progress.update(stage=cleanup, request=0)


def _campaign(config, net, progress):
    from api.inventory import utc
    from auth.policy import resolve
    from ops.http_test import serve

    with capacity.connect(config) as db:
        instant, = db.execute('SELECT loaded_at FROM ipam_demo.capacity WHERE size=%s', (net.num_addresses,)).fetchone()
        version, = db.execute('SHOW server_version').fetchone()
    stamp = utc(instant)
    with (serve() as base, _before_cleanup(progress, 'server_shutdown', setup='observer_setup'),
          capacity.connect(config) as monitor, _before_cleanup(progress, 'observer_shutdown'),
          ThreadPoolExecutor(max_workers=1) as worker, _before_cleanup(progress, 'observer_shutdown')):
        port = urlsplit(base).port
        deadline = monotonic() + 720

        def read(query):
            progress['request'] += 1
            return _get(port, deadline, 'manager', 'addresses', query, raw=True)

        progress.update(stage='warmup', request=0)
        walk(read, MAP, stamp)
        progress.update(stage='observer_setup', request=0)
        monitor.autocommit = True
        monitor.execute('SET statement_timeout=2000')
        stop = Event()

        def observe():
            # Record here, not at result(): the HTTP thread can fail independently.
            try:
                return _observe(monitor, stop)
            except Exception as error:
                _record(progress, error, stage='observer')
                raise _Recorded from error

        watched = worker.submit(observe)
        try:
            progress.update(stage='map', request=0)
            start = monotonic()
            maps = []
            for i in range(1, 21):
                sample, = walk(read, MAP, stamp)['samples']
                maps.append({**sample, 'page': i})
            control = _report(maps, monotonic() - start)
            progress.update(stage='chain', request=0)
            chain = walk(read, net, stamp)
            _remaining(deadline)
        except Exception as error:
            _record(progress, error)
            raise _Recorded from error
        finally:
            progress.update(stage='observer_shutdown', request=0)
            stop.set()
        database = watched.result()

    progress.update(stage='plans', request=0)
    with capacity.connect(config) as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        db.execute('SET LOCAL jit=off')
        db.execute('SET LOCAL statement_timeout=30000')
        actor = resolve(db, 'manager')
        plans = [_explain(db, actor, instant, MAP, 1)]
        for sample in chain['positions']:
            progress['request'] = sample['page']
            plans.append(_explain(db, actor, instant, net, sample['page']))
    return {'as_of': stamp, 'server_version': version, 'map': control, 'chain': chain, 'database': database,
            'plans': plans, 'limit': LIMIT, 'warmup_maps': 1}


def main(argv=None):
    import psycopg

    from ops.recovery import _private_container

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--smoke', action='store_true', help='walk /20 instead of /16')
    args = parser.parse_args(argv)
    net = IPv4Network('10.10.0.0/20' if args.smoke else '10.10.0.0/16')
    profile = {'profile': 'synthetic', 'cidr': str(net), 'addresses': net.num_addresses * len(capacity.VRFS)}
    progress = {'stage': 'setup', 'request': 0, 'failures': []}
    try:
        with (local.private_engine(), _before_cleanup(progress, 'cleanup'),
              local.private_postgres() as config, _before_cleanup(progress, 'cleanup')):
            _private_container(config)
            local.install(config)
            os.environ.update(config)
            capacity.populate(config, profile['addresses'])
            report = _campaign(config, net, progress)
    except _Recorded:
        pass
    except (ValueError, KeyError, TypeError, RuntimeError, HTTPException, OSError, psycopg.Error,
            subprocess.SubprocessError) as error:
        _record(progress, error)
    if failures := progress['failures']:
        print(json.dumps({**profile, **failures[0], 'complete': False,
                          'errors': len(failures), 'failures': failures}))
        return 1
    print(json.dumps({**profile, **report, 'complete': True, 'errors': 0}, allow_nan=False, sort_keys=True))
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
