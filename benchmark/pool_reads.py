"""Measure pool history navigation and recommendations on disposable PostgreSQL and Chromium."""
import argparse
import json
import os
import signal
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
from math import ceil, isfinite
from threading import Event
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from benchmark.pagination import _nodes, _observe
from ops import local

ROOT = '10.10.128.0/17'
MATCH = '10.10.128.0/26'
ACTIONS = ('older', 'first', 'suggest')


def _percentiles(values):
    ordered = sorted(values)
    return [ordered[ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)]


def series(samples):
    if not samples or any(not isfinite(ms) or ms <= 0 or size <= 0 or digest != samples[0][2]
                          for ms, size, digest in samples):
        raise ValueError('missing, invalid or inconsistent sample')
    latency, sizes, _ = map(list, zip(*samples, strict=True))
    return {'ui_ms': latency, 'body_bytes': sizes, 'ui_p50_p95_p99_ms': _percentiles(latency),
            'projection_sha256': samples[0][2]}


def _fixture(db, leaves):
    from ops.seed import seed

    seed(db)
    db.execute("INSERT INTO ipam.pool VALUES ('core',%s,'서비스망')", (ROOT,))
    db.execute('''INSERT INTO ipam.pool_leaf(vrf,root,cidr,state)
                  SELECT vrf,cidr,network(set_masklen(cidr::inet + i * %s,%s)),'FREE'
                  FROM ipam.pool CROSS JOIN generate_series(0,%s) i''',
               (32768 // leaves, 17 + leaves.bit_length() - 1, leaves - 1))
    # Stable IDs and one tied request instant. Never submit or approve these synthetic receipts.
    db.execute('''INSERT INTO ipam.change_request(change_id, requester, request_key, payload,
                  original_departments, diff_hash, affected_count, requested_at, expires_at)
                  SELECT lpad(to_hex(i),32,'0')::uuid, 'manager', gen_random_uuid(),
                         jsonb_build_object('action','POOL_HOLD','cidr',%s::text,'vrf','core',
                             'policy_version',1,'reason','합성 대역 이력','ticket','NET-' || i),
                         '{}',repeat('0',64),0,'2024-01-01Z','2024-01-01 00:15Z'
                  FROM generate_series(1,41) i''', (MATCH,))
    db.execute('ANALYZE ipam.pool_leaf')
    db.execute('ANALYZE ipam.change_request')


def _projection(data, action):
    if (data['vrf'], data['scope'], data['policy_version']) != ('core', '10.10.0.0/16', 1):
        raise ValueError('wrong policy')
    if not data['as_of'].endswith('Z') or datetime.fromisoformat(data['as_of']) < datetime(2024, 1, 1, 0, 15, tzinfo=UTC):
        raise ValueError('bad snapshot time')
    common = ('vrf', 'scope', 'policy_version', 'departments')
    if action == 'suggest':
        if data['demand'] != 62 or data['recommendation'] != {'cidr': MATCH, 'root': ROOT, 'usable': 62}:
            raise ValueError('wrong recommendation')
        keys = (*common, 'demand', 'recommendation')
    else:
        top = 21 if action == 'older' else 41
        expected = [str(UUID(int=i)) for i in range(top, top - 20, -1)]
        if ([r['change_id'] for r in data['history']] != expected or data['next_before'] != expected[-1]
                or any(r['status'] != 'EXPIRED' for r in data['history'])):
            raise ValueError('wrong history or continuation')
        keys = (*common, 'history', 'next_before')
    return sha256(json.dumps({k: data[k] for k in keys}, sort_keys=True).encode()).hexdigest()


# Start at the native click, stop when the expected new DOM is ready, not at a Playwright poll.
_WATCH = '''action => {
    const target = document.getElementById('pool-' + action);
    const result = document.getElementById(action === 'suggest' ? 'pool-result' : 'pool-history');
    window.poolElapsed = null;
    target.addEventListener('click', () => {
        const start = performance.now();
        const observer = new MutationObserver(() => {
            if (action === 'suggest' ? !result.querySelector('#pool-adopt') : !result.querySelector('button')) return;
            window.poolElapsed = performance.now() - start;
            observer.disconnect();
        });
        observer.observe(result, {childList: true});
    }, {capture: true, once: true});
}'''


def _click(page, action):
    page.evaluate(_WATCH, action)
    with page.expect_response('**/api/v2/pools?*') as reply:
        page.locator('#pool-' + action).click()
    response = reply.value
    if response.status != 200 or response.request.method != 'GET':
        raise ValueError('unexpected HTTP result')
    raw = response.body()
    if len(raw) != int(response.headers['content-length']):
        raise ValueError('wrong body size')
    data = json.loads(raw)
    digest = _projection(data, action)
    page.wait_for_function('window.poolElapsed !== null')
    if action == 'suggest':
        if page.locator('#pool-result strong').inner_text() != MATCH:
            raise ValueError('wrong displayed recommendation')
    elif page.locator('#pool-history button').evaluate_all('rows => rows.map(r => r.dataset.poolChange)') != [
            entry['change_id'] for entry in data['history']]:
        raise ValueError('wrong displayed history')
    query = dict(parse_qsl(urlsplit(response.url).query, strict_parsing=True))
    return (round(page.evaluate('window.poolElapsed'), 3), len(raw), digest), query


def _sql(action, query, digest, repeats):
    """Replay actual report SELECTs separately; never issue EXPLAIN on the serving connection."""
    import psycopg

    from api.pools import report
    from auth.policy import resolve

    statements = []

    class Capture(psycopg.Cursor):
        def execute(self, query, params=None, **kwargs):
            result = super().execute(query, params, **kwargs)
            statements.append((query, params, result.rowcount))
            return result

    with psycopg.connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        db.execute('SET LOCAL jit=off')
        db.execute('SET LOCAL statement_timeout=5000')
        actor = resolve(db, 'manager')
        db.cursor_factory = Capture
        data = report(db, actor, query)
        db.cursor_factory = psycopg.Cursor
        if _projection(data, action) != digest or not statements:
            raise ValueError('SQL and browser results disagree')
        plans, elapsed = [], []
        for trial in range(repeats):
            total = 0
            for sql, params, rows in statements:
                (document,), = db.execute('EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) ' + sql,
                                          params, prepare=False).fetchall()
                explain, = document
                plan = explain['Plan']
                if plan['Actual Rows'] != rows:
                    raise ValueError('SQL cardinality mismatch')
                total += explain['Execution Time']
                if not trial:
                    nodes = [{k: node[k] for k in ('Node Type', 'Relation Name', 'Index Name', 'Actual Loops',
                              'Actual Rows', 'Rows Removed by Filter', 'Rows Removed by Join Filter',
                              'Rows Removed by Index Recheck') if k in node} for node in _nodes(plan)]
                    plans.append({'returned': rows, 'execution_ms': explain['Execution Time'],
                                  'shared_hits': plan['Shared Hit Blocks'], 'shared_reads': plan['Shared Read Blocks'],
                                  'nodes': nodes})
            elapsed.append(round(total, 3))
    visits = sum(n['Actual Loops'] * (n['Actual Rows'] + n.get('Rows Removed by Filter', 0)
                 + n.get('Rows Removed by Index Recheck', 0))
                 for p in plans for n in p['nodes'] if 'Relation Name' in n)
    return {'sql_ms': elapsed, 'sql_p50_p95_p99_ms': _percentiles(elapsed), 'relation_visits': visits,
            'returned_rows': sum(p['returned'] for p in plans), 'plans': plans}


def _measure(browser, base, leaves, repeats):
    import psycopg

    with browser.new_context(viewport={'width': 1366, 'height': 900}) as context:
        page = context.new_page()
        page.set_default_timeout(10000)
        errors = []
        page.on('pageerror', errors.append)
        with page.expect_response('**/api/v2/pools?vrf=core') as mounted:
            page.goto(base + '/?view=pools&vrf=core')
        ledger = mounted.value.json()
        if sum(len(p['leaves']) for p in ledger['pools']) != leaves:
            raise ValueError('wrong fixture size')
        page.locator('#pool-demand').fill('62')
        samples = {k: [] for k in ACTIONS}
        queries = {}
        for action in ACTIONS:
            _, queries[action] = _click(page, action)
        with psycopg.connect(autocommit=True) as db, ThreadPoolExecutor(max_workers=1) as worker:
            db.execute('SET statement_timeout=2000')
            stop = Event()
            monitor = worker.submit(_observe, db, stop)
            try:
                for _ in range(repeats):
                    for action in ACTIONS:
                        sample, query = _click(page, action)
                        if query != queries[action] or errors:
                            raise ValueError('unstable browser run')
                        samples[action].append(sample)
            finally:
                stop.set()
            waits = monitor.result()
    result = {'leaves': leaves, 'database': waits}
    for action, items in samples.items():
        result[action] = series(items)
        result[action].update(_sql(action, queries[action], items[0][2], repeats))
    return result


def main(argv=None):
    import psycopg
    from playwright.sync_api import Error, sync_playwright

    from ops.http_test import serve
    from ops.recovery import _private_container

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--smoke', action='store_true', help='two cycles per partition instead of 30')
    args = parser.parse_args(argv)
    repeats = 2 if args.smoke else 30
    result = {'profile': 'synthetic', 'cycles': repeats, 'cases': []}
    try:
        with local.private_engine(), sync_playwright() as pw, pw.chromium.launch() as browser:
            result['chromium'] = browser.version
            for leaves in (1, 256, 512):
                with local.private_postgres() as config:
                    _private_container(config)
                    local.install(config)
                    os.environ.update(config)
                    with psycopg.connect() as db:
                        result['postgres'] = db.info.server_version
                        _fixture(db, leaves)
                    with serve() as base:
                        case = _measure(browser, base, leaves, repeats)
                    result['cases'].append(case)
    except (Error, ValueError, RuntimeError, OSError, KeyError, TypeError, psycopg.Error, subprocess.SubprocessError) as exc:
        print(json.dumps(dict(result, complete=False, errors=1, failure=type(exc).__name__)))
        return 1
    print(json.dumps(dict(result, complete=True, errors=0)))
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
