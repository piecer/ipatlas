"""Measure overlapping approvals, observation intake and rollup on isolated synthetic data."""
import argparse
import json
import os
import signal
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing, contextmanager
from datetime import timedelta
from http.client import HTTPConnection, HTTPException
from math import ceil, isfinite
from threading import Event
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import uuid4

import psycopg

from benchmark.pagination import _nodes
from connectors.ingest import ingest_batch
from ops import local
from ops.http_test import serve
from ops.recovery import _private_container
from ops.seed import seed
from projections.worker import refresh
from workflow import ChangeError

BLOCK = '10.10.42.0/24'
BATCH = 256
OPTIONS = '-c jit=off -c statement_timeout=10000 -c lock_timeout=5000'


@contextmanager
def sandbox():
    with local.private_engine(), local.private_postgres() as config:
        _private_container(config)
        local.install(config)
        os.environ.update(config)
        with psycopg.connect() as db:
            seed(db)
            for vrf in ('core', 'lab'):
                db.execute('''INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                              VALUES (%s,%s,'IDC',now()-interval '60 days')''', (vrf, BLOCK))
                db.execute('''WITH added AS (INSERT INTO ipam.address(vrf,ip)
                              SELECT %s,inet '10.10.42.0'+i FROM generate_series(1,64) i RETURNING id)
                              INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                              SELECT id,now()-interval '60 days' FROM added''', (vrf,))
                db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                              VALUES (%s,'MIX',%s,%s,300)''', ('mix-' + vrf, vrf, BLOCK))
                db.execute('''INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                              VALUES (%s,now()-interval '60 days',now(),now(),'COMPLETE','OK')''', ('mix-' + vrf,))
            db.execute('ANALYZE ipam.address')
        with serve(writes=True) as url:
            yield urlsplit(url).port


def check_decisions(source, decisions):
    expected = {'core': [(409, 'RECENT_EVIDENCE')] * 2,
                'lab': [(200, 'APPLIED'), (409, 'VERSION_CONFLICT')]}
    if source not in expected or sorted(decisions) != expected[source]:
        raise ValueError('unexpected approval outcomes')


def _payload(host):
    return {'action': 'ASSIGN', 'ip': f'10.10.42.{host}', 'vrf': 'core', 'department_code': 'DEV',
            'purpose': '합성 할당', 'reason': '동시성 시험', 'ticket': f'M3-{host:02}',
            'address_version': 0, 'policy_version': 1}


def _batch(host, source, at):
    return b''.join((json.dumps({'source': 'MIX', 'vrf': source, 'ip': f'10.10.42.{host}',
                                'event_id': f'{host:02}-{i:03}', 'scope_id': 'mix-' + source,
                                'observed_at': (at - timedelta(microseconds=BATCH-i)).isoformat()}) + '\n').encode()
                    for i in range(BATCH))


class UnexpectedHTTP(ValueError):
    def __init__(self, operation, status, code):
        super().__init__('unexpected HTTP result')
        known = ('BUSY', 'DATABASE_UNAVAILABLE', 'UNAVAILABLE', 'INVALID_INPUT', 'FORBIDDEN', 'NOT_FOUND',
                 'VERSION_CONFLICT', 'RECENT_EVIDENCE', 'COVERAGE_GAP', 'DIFF_MISMATCH', 'APPROVAL_EXPIRED')
        self.details = {'operation': operation, 'status': status, 'code': code if code in known else 'OTHER'}


def _post(port, role, payload, pending=None):
    path = '/api/v2/changes'
    headers = {'Authorization': 'Bearer demo-' + role, 'Content-Type': 'application/json'}
    if pending is None:
        headers['Idempotency-Key'] = str(uuid4())
    else:
        path += '/' + pending['change_id'] + '/approve'
    with closing(HTTPConnection('127.0.0.1', port, timeout=10)) as client:
        client.request('POST', path, json.dumps(payload).encode(), headers)
        with client.getresponse() as response:
            raw = response.read(65537)
            if not 0 < len(raw) <= 65536 or len(raw) != int(response.getheader('Content-Length', '0')):
                raise ValueError('invalid response length')
            data = json.loads(raw)
            outcome = data.get('status' if response.status < 400 else 'code')
            if pending is None:
                if (response.status != 202 or outcome != 'PENDING' or data['payload'] != payload
                        or data['requester'] != role or data['audit_id'] is not None):
                    raise UnexpectedHTTP('submit', response.status, outcome)
            elif response.status == 200:
                if (outcome != 'APPLIED' or not data['audit_id'] or any(data[k] != pending[k] for k in
                        ('change_id', 'payload', 'diff_hash', 'requester', 'affected_count'))):
                    raise ValueError('wrong approval receipt')
            elif (response.status != 409 or outcome not in ('RECENT_EVIDENCE', 'VERSION_CONFLICT')
                  or data['request_id'] != response.getheader('X-Request-Id')):
                raise UnexpectedHTTP('approve', response.status, outcome)
            return {'status': response.status, 'code': outcome, 'bytes': len(raw)}, data


def _publish(db):
    with db.transaction():
        at, = db.execute('SELECT statement_timestamp()').fetchone()
        return refresh(db, at, bulk=True)


def _members(db, host, generation):
    rows = db.execute('''SELECT vrf,allocation||'/'||activity FROM ipam.rollup JOIN ipam.rollup_head USING(generation)
                         WHERE generation=%s AND block=%s AND get_bit(members,%s)=1 ORDER BY vrf''',
                      (generation, BLOCK, host)).fetchall()
    if [v for v, _ in rows] != ['core', 'lab']:
        raise ValueError('missing or duplicate membership')
    return [state for _, state in rows]


def _verify(db, host, source, winner, generation):
    """Use a separate connection after all transactions have completed."""
    ip = _payload(host)['ip']
    applied = int(source == 'lab')
    if bool(winner) != bool(applied):
        raise ValueError('wrong winning receipt')
    addresses = db.execute('''SELECT vrf,version,l.state,l.department_code FROM ipam.address a
        LEFT JOIN ipam.allocation l ON l.address_id=a.id WHERE a.ip=%s ORDER BY vrf''', (ip,)).fetchall()
    if addresses != [('core', applied, 'ASSIGNED' if applied else None, 'DEV' if applied else None),
                     ('lab', 0, None, None)]:
        raise ValueError('partial or foreign allocation')
    events = db.execute('''SELECT vrf,scope_id,event_id FROM ipam.observation_event e JOIN ipam.address a
                           ON a.id=e.address_id WHERE a.ip=%s AND source='MIX' ORDER BY event_id''', (ip,)).fetchall()
    if events != [(source, 'mix-' + source, f'{host:02}-{i:03}') for i in range(BATCH)]:
        raise ValueError('incorrect committed batch')
    first = _members(db, host, generation)
    quiet = ['FREE/QUIET', 'FREE/QUIET']
    expected = ['ASSIGNED/QUIET', 'FREE/SEEN'] if applied else ['FREE/SEEN', 'FREE/QUIET']
    if first not in (quiet, expected, ['FREE/QUIET', 'FREE/SEEN'] if applied else quiet):
        raise ValueError('impossible intermediate generation')
    # A concurrent publication may precede intake or approval. It must never
    # acknowledge a change absent from the published snapshot.
    if applied and first != expected and db.execute('''SELECT published_at FROM ipam.outbox
            WHERE audit_id=%s''', (winner['audit_id'],)).fetchone() != (None,):
        raise ValueError('premature acknowledgement')
    settled = _members(db, host, _publish(db))
    if settled != expected:
        raise ValueError('rollup did not converge')
    rows = db.execute('''SELECT a.vrf,u.id,u.actor,c.change_id::text,o.event->>'trace_id',o.published_at IS NOT NULL
        FROM ipam.audit u JOIN ipam.address a ON a.id=u.address_id
        LEFT JOIN ipam.change_request c ON c.audit_id=u.id LEFT JOIN ipam.outbox o ON o.audit_id=u.id
        WHERE a.ip=%s''', (ip,)).fetchall()
    if rows != ([('core', winner['audit_id'], 'approver', winner['change_id'], winner['change_id'], True)]
                if applied else []):
        raise ValueError('audit or outbox mismatch')
    return first, settled


def reconcile(db, pairs):
    """Include warmups, never count diagnostic EXPLAIN writes or pending losers as applied."""
    totals, = db.execute('''SELECT count(*),count(c.audit_id),
        (SELECT count(*) FROM ipam.audit), (SELECT count(*) FROM ipam.outbox),
        (SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL),
        (SELECT count(*) FROM ipam.observation_event WHERE source='MIX'),
        (SELECT count(*) FROM ipam.observation_quarantine),
        (SELECT generation FROM ipam.rollup_head) FROM ipam.change_request c''').fetchall()
    if totals != (pairs * 4, pairs, pairs, pairs, 0, pairs * 2 * BATCH, 0, pairs * 4):
        raise ValueError('final reconciliation failed')
    return dict(zip(('submitted', 'applied', 'audits', 'outbox', 'unpublished', 'events', 'quarantine',
                     'generation'), totals, strict=True))


def _timed(fn, *args):
    start = monotonic()
    result = fn(*args)
    return start, monotonic(), result


def _ms(start, end):
    return round(1000 * (end - start), 3)


def _observe(db, writer, pending, release):
    """Sample only this private cluster. Do not guess zero for a missed lock wait."""
    waits, events, polls = {}, Counter(), 0
    deadline = monotonic() + 15
    while True:
        rows = db.execute('''SELECT a.pid,a.wait_event_type,a.wait_event,
                    CASE WHEN l.pid IS NOT NULL AND %s=ANY(pg_blocking_pids(a.pid))
                         THEN extract(epoch FROM clock_timestamp()-l.waitstart)*1000 END
            FROM pg_stat_activity a LEFT JOIN pg_locks l ON l.pid=a.pid AND NOT l.granted
                AND l.relation='ipam.observation_event'::regclass AND l.mode='ShareLock'
            WHERE a.datname=current_database() AND a.pid<>pg_backend_pid()
              AND a.backend_type='client backend' AND a.state='active' ''', (writer,))
        polls += 1
        for pid, kind, event, elapsed in rows:
            events[f'{kind}:{event}' if kind else 'no_wait_observed'] += 1
            if elapsed is not None:
                waits[pid] = max(waits.get(pid, 0), round(float(elapsed), 3))
        if len(waits) == 2:
            release.set()
        if monotonic() > deadline:
            raise TimeoutError('mixed write deadline')
        if not wait(pending, timeout=.002).not_done:
            return {'polls': polls, 'events': dict(events), 'wait_ms': sorted(waits.values())}


def trial(port, host, source, mode):
    if mode not in ('held', 'during', 'after') or source not in ('core', 'lab') or not 1 <= host <= 62:
        raise ValueError('invalid trial')
    sent, pending = [], []
    for _ in range(2):
        start, end, (record, change) = _timed(_post, port, 'manager', _payload(host))
        sent.append(dict(record, ms=_ms(start, end)))
        pending.append(change)
    if pending[0]['change_id'] == pending[1]['change_id']:
        raise ValueError('duplicate request')

    with (psycopg.connect(options=OPTIONS, autocommit=True) as reader,
          psycopg.connect(options=OPTIONS) as writer, psycopg.connect(options=OPTIONS) as publisher,
          ThreadPoolExecutor(max_workers=4) as pool):
        (now,), = reader.execute('SELECT clock_timestamp()').fetchall()
        raw = _batch(host, source, now)
        pid = writer.info.backend_pid
        release = Event()

        def ingest():
            with writer.transaction():
                result = ingest_batch(writer, raw, scope_id='mix-' + source)
                # Only the deterministic regression holds the commit. Timed runs
                # never wait for the HTTP clients or publisher inside this writer.
                if mode == 'held' and not release.wait(2):
                    raise TimeoutError('missing approval waiters')
                return result

        batch = pool.submit(_timed, ingest)

        def run(fn, *args):
            if mode == 'after':
                batch.result()
            return _timed(fn, *args)

        try:
            deadline = monotonic() + 2
            while not reader.execute('''SELECT 1 FROM pg_locks WHERE pid=%s AND granted
                    AND relation='ipam.observation_event'::regclass AND mode='RowExclusiveLock' ''',
                                     (pid,)).fetchone():
                if batch.done():
                    batch.result()
                    raise RuntimeError('missed ingestion lock')
                if monotonic() > deadline:
                    raise TimeoutError('ingestion lock not observed')
                sleep(.001)
            approvals = [pool.submit(run, _post, port, 'approver', {'diff_hash': c['diff_hash']}, c)
                         for c in pending]
            publication = pool.submit(run, _publish, publisher)
            if mode == 'held':
                publication.result()
            observed = _observe(reader, pid, [batch, publication, *approvals], release)
        finally:
            release.set()
        begin, commit, counts = batch.result()
        pub_start, pub_end, generation = publication.result()
        replies = [f.result() for f in approvals]
        if counts != {'accepted': BATCH, 'duplicate': 0, 'quarantined': 0}:
            raise ValueError('failed intake')
        approved = [dict(r, ms=_ms(start, end)) for start, end, (r, _) in replies]
        check_decisions(source, [(r['status'], r['code']) for r in approved])
        winner = next((body for _, _, (r, body) in replies if r['status'] == 200), None)
        first, settled = _verify(reader, host, source, winner, generation)
        if mode == 'after' and first[0 if source == 'core' else 1] != 'FREE/SEEN':
            raise ValueError('missed committed intake')
        starts, ends, _ = zip(*replies, strict=True)
        overlap = max(pub_start, *starts) < min(commit, pub_end, *ends)
        return {**observed, 'host': host, 'submit': sent, 'approve': approved, 'overlap': overlap,
                'publish_start_ms': _ms(begin, pub_start), 'approve_start_ms': [_ms(begin, t) for t in starts],
                'ingest_ms': _ms(begin, commit), 'publish_ms': _ms(pub_start, pub_end),
                'round_ms': _ms(begin, max(commit, pub_end, *ends)), 'first': first, 'settled': settled}


def plans(db):
    """Collect native statements outside the latency window. Replay only in a rollback."""
    import workflow
    from auth.policy import resolve

    selected = {'lock_target': 'FOR NO KEY UPDATE', 'inventory': 'FROM ipam.inventory_at(',
                'insert_event': 'INSERT INTO ipam.observation_event', 'publish': 'SELECT ipam.refresh_rollup_bulk('}
    captured = {}

    class Capture(psycopg.Cursor):
        def execute(self, query, params=None, **kwargs):
            result = super().execute(query, params, **kwargs)
            for name, text in selected.items():
                if text in query:
                    captured.setdefault(name, (query, params))
            return result

    with db.transaction(force_rollback=True):
        change = workflow.submit(db, resolve(db, 'manager'), _payload(63), str(uuid4()))
        reviewer = resolve(db, 'approver')
        (now,), = db.execute('SELECT clock_timestamp()').fetchall()
        previous = db.cursor_factory
        try:
            db.cursor_factory = Capture
            with db.transaction(force_rollback=True):
                workflow.approve(db, reviewer, change['change_id'], change['diff_hash'])
                ingest_batch(db, _batch(63, 'lab', now), scope_id='mix-lab')
                _publish(db)
        finally:
            db.cursor_factory = previous
        if captured.keys() != selected.keys():
            raise ValueError('missing representative plan')
        result = {}
        for key, (query, params) in captured.items():
            (document,), = db.execute('EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) ' + query,
                                      params, prepare=False).fetchall()
            explain, = document
            plan = explain['Plan']
            if plan['Actual Rows'] != 1:
                raise ValueError('unexpected plan rows')
            result[key] = {'execution_ms': explain['Execution Time'], 'hits': plan['Shared Hit Blocks'],
                           'reads': plan['Shared Read Blocks'], 'nodes': [
                               {k: node[k] for k in ('Node Type', 'Relation Name', 'Index Name', 'Actual Rows',
                                'Actual Loops', 'Rows Removed by Filter') if k in node} for node in _nodes(plan)]}
        return result


def _percentiles(values):
    rows = sorted(values)
    if any(not isfinite(v) or v <= 0 for v in rows):
        raise ValueError('invalid latency')
    return [rows[ceil(len(rows) * p / 100) - 1] for p in (50, 95, 99)] if rows else None


def summarize(samples, source, mode):
    times = {k: [] for k in ('submit', 'approve', 'ingest', 'publish', 'round', 'wait')}
    sizes, outcomes, events = Counter(), Counter(), Counter()
    for s in samples:
        check_decisions(source, [(r['status'], r['code']) for r in s['approve']])
        if (len(s['submit']) != 2 or any((r['status'], r['code']) != (202, 'PENDING') for r in s['submit'])
                or len(s['wait_ms']) > 2 or s['polls'] < 1 or s['overlap'] != (mode == 'during')):
            raise ValueError('incomplete trial')
        for key in ('submit', 'approve'):
            for r in s[key]:
                if r['bytes'] <= 0:
                    raise ValueError('missing response bytes')
                times[key].append(r['ms'])
                times.setdefault(r['code'], []).append(r['ms'])
                outcomes[r['code']] += 1
                sizes[r['code']] += r['bytes']
        events.update(s['events'])
        times['wait'].extend(s['wait_ms'])
        for key in ('ingest', 'publish', 'round'):
            times[key].append(s[key + '_ms'])
    if not samples or not events or bool(times['wait']) != (mode == 'during'):
        raise ValueError('missing or contradictory contention evidence')
    return {'source_vrf': source, 'mode': mode, 'outcomes': dict(outcomes), 'body_bytes': dict(sizes),
            'observed_waiters': len(times['wait']), 'active_samples': dict(events),
            'p50_p95_p99_ms': {k: _percentiles(v) for k, v in times.items()}, 'samples': samples}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--smoke', action='store_true', help='two trials per case instead of 30')
    parser.add_argument('--reverse', action='store_true', help='run during intake first')
    args = parser.parse_args(argv)
    repeats = 2 if args.smoke else 30
    result = {'profile': 'synthetic', 'batch_rows': BATCH, 'repeats': repeats, 'runs': []}
    try:
        for mode in (('during', 'after') if args.reverse else ('after', 'during')):
            stage = {'mode': mode, 'step': 'setup'}
            with sandbox() as port:
                samples = {'core': [], 'lab': []}
                for i in range(repeats + 1):
                    for j, source in enumerate(samples):
                        host = 2 * i + j + 1
                        stage = {'mode': mode, 'step': 'warmup' if not i else 'measure', 'host': host}
                        row = trial(port, host, source, mode)
                        if i:
                            samples[source].append(row)
                stage = {'mode': mode, 'step': 'verify'}
                cases = [summarize(items, source, mode) for source, items in samples.items()]
                with psycopg.connect(options=OPTIONS) as db:
                    result['postgres'] = db.info.server_version
                    result['runs'].append({'mode': mode, 'cases': cases, 'plans': plans(db),
                                           'including_warmup': reconcile(db, repeats + 1)})
                stage = {'mode': mode, 'step': 'shutdown'}
    except (ChangeError, HTTPException, OSError, RuntimeError, ValueError, KeyError, TypeError,
            AttributeError, psycopg.Error, subprocess.SubprocessError) as exc:
        # Fail fast; never publish SQL, payloads or driver exception messages.
        failure = {**stage, 'type': type(exc).__name__}
        if isinstance(exc, psycopg.Error):
            failure['sqlstate'] = exc.sqlstate
        if isinstance(exc, UnexpectedHTTP):
            failure.update(exc.details)
        print(json.dumps(dict(result, complete=False, errors=1, failure=failure)))
        return 1
    print(json.dumps(dict(result, complete=True, errors=0)))
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
