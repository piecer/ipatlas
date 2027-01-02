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
from ipaddress import IPv4Address
from pathlib import Path
from time import monotonic

import psycopg

from api.inventory import utc
from api.probe_settings import LOCK_DOMAIN, TOKEN, entries, managed_plan
from api.probes import (MAX_SNAPSHOT, READY, Managed, Plan, capture, decode, ledger, load_policy,
                        observation, require, snapshot, validate_snapshot)
from auth import IDENTIFIER, management_scope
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


def source_check(row, network):
    """Compare a validated TCP success, never the gateway, destination or a failed attempt."""
    if row['status'] != 'healthy' or 'local_address' not in row['details']:
        return 'unknown'
    value = row['details']['local_address']
    require(isinstance(value, str))
    match = re.fullmatch(r'([0-9.]{7,15}):([1-9][0-9]{0,4})', value)
    if not match or int(match[2]) > 65535:
        raise ValueError('Invalid local socket')
    ip = IPv4Address(match[1])
    require(not (ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.packed[0] == 0))
    return 'match' if ip in network else 'mismatch'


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
    sources = ['unknown'] * len(targets)
    try:
        state = readiness(site, token)
        failure = state
        if state in READY and targets:
            status, body = exchange(site, token, targets)
            if status == 200:
                parsed = parse_report(body, targets)
                if site.local_cidr is not None:
                    sources = [source_check(row, site.local_cidr) for row in body['results']]
                results = parsed  # A malformed socket invalidates the entire report.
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
        if site.local_cidr is not None:
            checks[service.endpoint]['source_check'] = sources[index]
    return dict(state=state or failure, checks=checks)


def publish(plan, data, *, policy=None):
    validate_snapshot(data, plan)
    raw = json.dumps(data, separators=(',', ':'), allow_nan=False).encode()
    require(len(raw) <= MAX_SNAPSHOT)
    with tempfile.NamedTemporaryFile(dir=plan.folder, prefix='.cycle-', delete=False) as out:
        path = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
            require(load_policy(plan.folder, local=plan.local).digest == (policy or plan).digest)
            os.replace(path, plan.publication)
        finally:
            path.unlink(missing_ok=True)


def credentials(plan):
    tokens = {}
    if not plan.local:
        for site in plan.sites:
            token = os.environ.get('IPATLAS_PROBE_' + site.id.upper(), '')
            require(TOKEN.fullmatch(token))
            tokens[site.id] = token
    return tokens


def open_token(policy, site, sealed):
    """Only this worker has the private key. Never fall back to a legacy site's environment."""
    if policy.local:
        require(sealed is None)
        return None
    from nacl.exceptions import CryptoError
    from nacl.public import PrivateKey, SealedBox
    raw = os.environ.get('IPATLAS_COLLECTOR_PRIVATE_KEY', '')
    require(re.fullmatch('[0-9a-f]{64}', raw) and isinstance(sealed, bytes))
    private = PrivateKey(bytes.fromhex(raw))
    require(bytes(private.public_key) == policy.public_key)
    try:
        parts = decode(SealedBox(private).decrypt(sealed))
    except CryptoError:
        raise ValueError('Invalid sealed probe credential') from None
    require(isinstance(parts, list) and len(parts) == 4)
    require(parts[:3] == [site.vrf, site.id, f'https://{site.host}:{site.port}'])
    require(isinstance(parts[3], str) and TOKEN.fullmatch(parts[3]))
    return parts[3]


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


def review_locations(plan, outside, samples):
    """Operator-only inventory, including sites without any eligible service."""
    complete = True
    for site in plan.sites:
        sources = Counter(c.get('source_check', 'unknown') for c in samples[site.id])
        if site.local_cidr is None:
            verdict = 'unregistered'
        elif site.id in outside:
            verdict = 'outside'
        elif sources['mismatch']:
            verdict = 'mismatch'
        elif not sources['match']:
            verdict = 'unknown'
        else:
            verdict = 'partial' if sources['unknown'] else 'match'
        if verdict != 'match':
            complete = False
        print(f'site={site.id} vrf={site.vrf} local_cidr={site.local_cidr or "-"} review={verdict} '
              f'match={sources["match"]} mismatch={sources["mismatch"]} unknown={sources["unknown"]}')
    return 0 if complete else 3


def _inspect(db, plan, now, raw, *, check, review):
    scopes = {vrf: ledger(db, plan, vrf, now) for vrf in sorted({s.vrf for s in plan.sites})}
    management = {vrf: management_scope(db, vrf) for vrf in scopes}
    outside = {s.id for s in plan.sites if not s.in_scope(management[s.vrf])}
    configured = sum(site.vrf == service.vrf for site in plan.sites for service in plan.services)
    eligible = sum(len(scopes[site.vrf]) for site in plan.sites if site.id not in outside)
    summary = f'sites={len(plan.sites)} configured={configured} eligible={eligible}'
    if any(s.local_cidr is not None for s in plan.sites):
        summary += f' outside={len(outside)}'
    if check:
        print('Preflight:', summary)
        return 0 if eligible == configured else 3
    status, _, remaining, latest = snapshot(plan, now, raw)
    samples = {}
    for site in plan.sites:
        services = {} if site.id in outside else scopes[site.vrf]
        samples[site.id] = [observation(latest, status, site, service, binding,
                                        show_source=site.local_cidr is not None)
                            for service, binding in services.items()]
    if review:
        print(f'Review: {summary} snapshot={status} remaining_ms={remaining}')
        return review_locations(plan, outside, samples)
    counts = Counter(c['outcome'] for cells in samples.values() for c in cells)
    states = Counter(item['state'] for key, item in latest.items() if key not in outside)
    if any(s.local_cidr is not None for s in plan.sites):
        sources = Counter(c['source_check'] for cells in samples.values() for c in cells if 'source_check' in c)
        summary += (f' source_match={sources["match"]} source_mismatch={sources["mismatch"]}'
                    f' source_unknown={sources["unknown"]}')
    print(f'Status: {summary} snapshot={status} remaining_ms={remaining} '
          f'ready={states["ready"]} limited={states["limited"]} '
          f'ok={counts["ok"]} failed={counts["failed"]} unknown={counts["unknown"]}')
    if status != 'fresh' or eligible != configured or counts['unknown']:
        return 3
    return 4 if counts['failed'] else 0


def inspect_plan(plan, *, check, review=False):
    """Pin each file before its read-only inventory. Never contact a probe or publish."""
    if not isinstance(plan, Managed):
        if check:
            credentials(plan)
        raw = None if check else capture(plan)
        with connect() as db, inventory(db, plan.local) as now:
            result = _inspect(db, plan, now, raw, check=check, review=review)
        require(Plan.load(plan.folder, local=plan.local).digest == plan.digest)
        return result
    results = []
    vrfs = sorted({g.vrf for g in plan.gateways})
    snapshots = {v: None if check else capture(plan, v) for v in vrfs}
    with connect() as db, inventory(db, plan.local) as now:
        # A whole VRF may have been removed from the policy while its sites
        # are still enabled. Report the gap without reading files or keys for it.
        omitted = db.execute('''SELECT vrf,count(*) FROM ipam.probe
                                WHERE enabled AND kind='revealnetwork' AND vrf <> ALL(%s::text[])
                                GROUP BY vrf ORDER BY vrf LIMIT 129''', (vrfs,)).fetchall()
        require(len(omitted) <= 128)
        for vrf, count in omitted:
            require(IDENTIFIER.fullmatch(vrf))
            print(f'vrf={vrf} active={count} authorized=0')
            results.append(3)
        for vrf in vrfs:
            rows = entries(db, vrf)
            scoped = managed_plan(plan, vrf, rows)
            active = {r.id: r for r in rows if r.enabled and r.kind == 'revealnetwork'}
            print(f'vrf={vrf} active={len(active)} authorized={len(scoped.sites)}')
            if len(active) != len(scoped.sites) or not active:
                results.append(3)
            if scoped.sites:
                if check:
                    for site in scoped.sites:
                        open_token(plan, site, active[site.id].sealed)
                results.append(_inspect(db, scoped, now, snapshots[vrf], check=check, review=review))
    require(load_policy(plan.folder, local=plan.local).digest == plan.digest)
    return 3 if 3 in results else max(results)


@contextmanager
def _pinned(db, policy, plan):
    # Acquire before starting REPEATABLE READ: a lock wait cannot preserve a superseded configuration.
    vrf = plan.managed_vrf
    key = (LOCK_DOMAIN, vrf)
    db.execute('SELECT pg_advisory_lock_shared(%s,hashtext(%s))', key)
    try:
        with inventory(db, policy.local) as now:
            rows = entries(db, vrf)
            current = managed_plan(policy, vrf, rows)
            require(load_policy(policy.folder, local=policy.local).digest == policy.digest)
            if current == plan:
                scope = management_scope(db, vrf)
                bindings = ledger(db, plan, vrf, now)
        # Keep only the per-VRF session fence during I/O, not a database transaction.
        yield (scope, bindings, rows) if current == plan else None
    finally:
        db.execute('SELECT pg_advisory_unlock_shared(%s,hashtext(%s))', key)


def _collect_managed(db, policy):
    completed = {}
    for vrf in sorted({g.vrf for g in policy.gateways}):
        with inventory(db, policy.local) as started:
            plan = managed_plan(policy, vrf, entries(db, vrf))
        if not plan.sites:
            continue
        samples = {}
        for site in plan.sites:
            with _pinned(db, policy, plan) as pinned:
                if pinned is None:
                    break  # A concurrent operator changed this VRF. Do not publish old observations.
                scope, bindings, rows = pinned
                if not site.in_scope(scope):
                    samples[site.id] = {'state': 'scope_error', 'checks': {}}
                    continue
                try:
                    token = open_token(policy, site, next(r.sealed for r in rows if r.id == site.id))
                except ValueError:
                    samples[site.id] = {'state': 'denied', 'checks': {}}
                    continue
                samples[site.id] = observe(site, bindings, token)
        else:
            with _pinned(db, policy, plan) as pinned:
                if pinned is not None:
                    publish(plan, {'plan': plan.digest, 'collected_at': utc(started), 'sites': samples}, policy=policy)
                    completed.update({(vrf, key): value for key, value in samples.items()})
    return completed


def collect(folder, *, local=False):
    plan = load_policy(folder, local=local)
    # Lock the directory inode: neither a stale PID nor replacing latest.json releases the lock.
    fd = os.open(plan.folder, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if isinstance(plan, Managed):
            with connect() as db:
                return _collect_managed(db, plan)
        tokens = credentials(plan)
        observations = {}
        with connect() as db:
            (started,), = db.execute('SELECT clock_timestamp()').fetchall()
            for site in plan.sites:
                with inventory(db, local) as now:
                    if site.local_cidr is not None and not site.in_scope(management_scope(db, site.vrf)):
                        observations[site.id] = {'state': 'scope_error', 'checks': {}}
                        continue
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
    mode.add_argument('--review', action='store_true', help='Review registered VRFs, local networks and saved TCP source checks')
    args = parser.parse_args()
    try:
        with deadline(80, CycleExpired):
            if args.check or args.status or args.review:
                plan = load_policy(args.probe_dir, local=args.local_accounts)
                return inspect_plan(plan, check=args.check, review=args.review)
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
