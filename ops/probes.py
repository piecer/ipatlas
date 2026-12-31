"""One bounded monitoring cycle. Invoke from a timer, never from a web request."""
import argparse
import fcntl
import http.client
import json
import os
import re
import signal
import ssl
import sys
import tempfile
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path
from time import monotonic

import psycopg

from api.inventory import utc
from api.probes import (MAX_SNAPSHOT, READY, Plan, capture, decode, ledger, observation,
                        require, snapshot, validate_snapshot)
from ops.accounts import _profile


class CycleExpired(Exception):
    pass


@contextmanager
def deadline(seconds, error):
    """The dedicated CLI owns SIGALRM. Nested reads must not extend the run."""
    def expire(*_):
        raise error()

    prior, _ = signal.getitimer(signal.ITIMER_REAL)
    if 0 < prior <= seconds:
        yield
        return
    start = monotonic()
    old = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
        if monotonic() - start >= seconds:
            raise error()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
        if prior:
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, prior - (monotonic() - start)))


def exchange(site, token, targets=None):
    """Fixed IP, verified IP SAN for HTTPS; no proxy, cookies, redirect or retries."""
    post = targets is not None
    seconds, limit = (6, 65536) if post else (2, 1024)
    with deadline(seconds, TimeoutError):
        headers = {'Accept': 'application/json', 'Connection': 'close'}
        if token is None:
            require(site.host.startswith('127.'))
            client = http.client.HTTPConnection(site.host, site.port, timeout=seconds)
        else:
            headers['Authorization'] = 'Bearer ' + token
            client = http.client.HTTPSConnection(site.host, site.port, timeout=seconds,
                                                 context=ssl.create_default_context())
        with closing(client):
            if post:
                body = dict(timeout_ms=1500, targets=[dict(kind='tcp', address=t) for t in targets])
                headers['Content-Type'] = 'application/json'
                client.request('POST', '/api/v1/reports', json.dumps(body).encode(), headers)
            else:
                client.request('GET', '/readyz', headers=headers)
            with client.getresponse() as reply:
                if reply.status in (401, 403):
                    return reply.status, None
                require(reply.status == 200 or (not post and reply.status == 503))
                require(reply.headers.get_content_type() == 'application/json')
                require(not reply.headers.get_all('Content-Encoding'))
                lengths = reply.headers.get_all('Content-Length', [])
                transfer = reply.headers.get_all('Transfer-Encoding', [])
                require(not transfer or (transfer == ['chunked'] and not lengths))
                if lengths:
                    require(len(lengths) == 1 and re.fullmatch('[0-9]{1,6}', lengths[0])
                            and int(lengths[0]) <= limit)
                raw = reply.read(limit + 1)
                require(len(raw) <= limit and (not lengths or int(lengths[0]) == len(raw)))
                return reply.status, decode(raw)


def parse_report(data, targets):
    """Consume only the TCP projection. Do not persist analysis or error messages."""
    require(isinstance(data, dict) and isinstance(data.get('results'), list))
    require(0 < len(targets) == len(data['results']) <= 8)
    results = []
    passed = 0
    for target, row in zip(targets, data['results'], strict=True):
        require(isinstance(row, dict) and row.get('kind') == 'tcp' and row.get('address') == target)
        ms = row.get('latency_ms')
        require(type(ms) is int and 0 <= ms <= 60000)
        if row.get('status') == 'healthy':
            details = row.get('details')
            require('error_code' not in row and isinstance(details, dict) and details.get('remote_address') == target)
            results.append(('connected', ms))
            passed += 1
        else:
            require(row.get('status') == 'unreachable')
            code = row.get('error_code')
            if code in ('connection_failed', 'timeout'):
                results.append((code, ms))
            else:
                require(code in ('cancelled', 'network_policy_blocked', 'checker_capacity_unavailable', 'checker_panic'))
                results.append(('unavailable', None))
    total = len(results)
    summary = data.get('summary')
    require(summary == dict(total=total, passed=passed, failed=total-passed)
            and all(type(v) is int for v in summary.values()))
    require(data.get('status') == ('healthy' if passed == total else 'degraded' if passed else 'unreachable'))
    return results


def readiness(site, token):
    status, body = exchange(site, token)
    if status in (401, 403):
        return 'denied'
    if status == 200 and body == {'status': 'ready'}:
        return 'ready'
    if status == 503:
        if body == {'status': 'not_ready', 'reason': 'traceroute_unavailable'}:
            return 'limited'
        if body in ({'status': 'not_ready', 'reason': s} for s in ('starting', 'draining')):
            return 'not_ready'
    return 'invalid'


def observe(site, bindings, token):
    targets = [s.endpoint for s in bindings]
    state = None
    results = None
    try:
        state = readiness(site, token)
        failure = state
        if state in READY and targets:
            status, body = exchange(site, token, targets)
            if status == 200:
                results = parse_report(body, targets)
            else:
                failure = 'denied' if status in (401, 403) else 'unavailable'
    except (OSError, http.client.HTTPException):
        failure = 'offline'
    except ValueError:
        failure = 'invalid'
    checks = {}
    for index, (service, binding) in enumerate(bindings.items()):
        reason, ms = results[index] if results is not None else (failure, None)
        checks[service.endpoint] = dict(binding=binding, reason=reason, latency_ms=ms)
    return dict(state=state or failure, checks=checks)


def publish(plan, data):
    validate_snapshot(data, plan)
    raw = json.dumps(data, separators=(',', ':'), allow_nan=False).encode()
    require(len(raw) <= MAX_SNAPSHOT)
    with tempfile.NamedTemporaryFile(dir=plan.folder, prefix='.cycle-', delete=False) as out:
        path = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
            require(Plan.load(plan.folder, local=plan.local).digest == plan.digest)
            os.replace(path, plan.folder / 'latest.json')
        finally:
            path.unlink(missing_ok=True)


def credentials(plan):
    tokens = {}
    if not plan.local:
        for site in plan.sites:
            token = os.environ.get('IPATLAS_PROBE_' + site.id.upper(), '')
            require(re.fullmatch('[A-Za-z0-9._~+/-]{16,512}={0,2}', token))
            tokens[site.id] = token
    return tokens


def connect():
    return psycopg.connect(connect_timeout=3, autocommit=True,
                           options='-c default_transaction_read_only=on -c statement_timeout=3000 '
                                   '-c lock_timeout=1500 -c timezone=UTC -c jit=off')


@contextmanager
def inventory(db, local):
    with db.transaction():
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        db.execute('SET LOCAL row_security = off')
        _profile(db, local)
        (now,), = db.execute('SELECT clock_timestamp()').fetchall()
        yield now


def inspect_plan(plan, *, check):
    """Neither mode sends requests, acquires the writer lock nor publishes a file."""
    if check:
        credentials(plan)
    raw = None if check else capture(plan)  # Pin before the DB transaction, like the portal.
    with connect() as db, inventory(db, plan.local) as now:
        scopes = {vrf: ledger(db, plan, vrf, now) for vrf in sorted({s.vrf for s in plan.sites})}
    require(Plan.load(plan.folder, local=plan.local).digest == plan.digest)
    configured = sum(site.vrf == service.vrf for site in plan.sites for service in plan.services)
    eligible = sum(len(scopes[site.vrf]) for site in plan.sites)
    summary = f'sites={len(plan.sites)} configured={configured} eligible={eligible}'
    if check:
        print('Preflight:', summary)
        return 0 if eligible == configured else 3
    status, _, remaining, latest = snapshot(plan, now, raw)
    counts = Counter(observation(latest, status, site, service, binding)['outcome']
                     for site in plan.sites for service, binding in scopes[site.vrf].items())
    states = Counter(item['state'] for item in latest.values())
    print(f'Status: {summary} snapshot={status} remaining_ms={remaining} '
          f'ready={states["ready"]} limited={states["limited"]} '
          f'ok={counts["ok"]} failed={counts["failed"]} unknown={counts["unknown"]}')
    if status != 'fresh' or eligible != configured or counts['unknown']:
        return 3
    return 4 if counts['failed'] else 0


def collect(folder, *, local=False):
    plan = Plan.load(folder, local=local)
    # Lock the directory inode: neither a stale PID nor replacing latest.json releases the lock.
    fd = os.open(plan.folder, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        tokens = credentials(plan)
        observations = {}
        with connect() as db:
            (started,), = db.execute('SELECT clock_timestamp()').fetchall()
            for site in plan.sites:
                with inventory(db, local) as now:
                    bindings = ledger(db, plan, site.vrf, now)
                require(Plan.load(plan.folder, local=local).digest == plan.digest)
                observations[site.id] = observe(site, bindings, tokens.get(site.id))
        publish(plan, dict(plan=plan.digest, collected_at=utc(started), sites=observations))
        return observations
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--probe-dir', type=Path, required=True)
    parser.add_argument('--local-accounts', action='store_true', help='Disposable loopback account database only')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='Check setup and ledger eligibility without contacting probes')
    mode.add_argument('--status', action='store_true', help='Read saved coverage and results without contacting probes')
    args = parser.parse_args()
    try:
        with deadline(80, CycleExpired):
            if args.check or args.status:
                return inspect_plan(Plan.load(args.probe_dir, local=args.local_accounts), check=args.check)
            observations = collect(args.probe_dir, local=args.local_accounts)
    except (ValueError, OSError, psycopg.Error, RuntimeError, CycleExpired):
        print('Probe cycle failed: check configuration, writer lock, deadline and database.', file=sys.stderr)
        return 1
    checks = [c for site in observations.values() for c in site['checks'].values()]
    unknown = sum(c['latency_ms'] is None for c in checks)
    print(f'Published: sites={len(observations)} pairs={len(checks)} unknown={unknown}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
