"""Read-only projection of CheckNetwork snapshots. No outbound I/O or evidence writes."""
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

from auth import IDENTIFIER
from .inputs import Problem, check_keys, host
from .inventory import utc

MAX_SNAPSHOT = 65536
FRESH = timedelta(seconds=210)
READY = ('ready', 'limited')
UNREADY = ('not_ready', 'offline', 'denied', 'invalid')
MEASURED = {'connected': 'ok', 'connection_failed': 'failed', 'timeout': 'failed'}


def require(condition):
    if not condition:
        raise ValueError('Invalid probe data')


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs))
        return result

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=lambda _: require(False))
    except RecursionError as exc:
        raise ValueError('Probe nesting limit') from exc


def bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        raw = stream.read(limit + 1)
        require(len(raw) == info.st_size)
        return raw


def exact(obj, *keys):
    require(isinstance(obj, dict) and obj.keys() == set(keys))


def address(text, local):
    require(isinstance(text, str))
    ip = IPv4Address(text)
    if local:
        require(ip.is_loopback)
    else:
        require(not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.packed[0] == 0))
    return str(ip)


@dataclass(frozen=True)
class Site:
    id: str
    name: str
    vrf: str
    host: str
    port: int


@dataclass(frozen=True)
class Service:
    vrf: str
    ip: str
    port: int

    @property
    def endpoint(self):
        return f'{self.ip}:{self.port}'


@dataclass(frozen=True)
class Plan:
    folder: Path
    local: bool
    digest: str
    sites: tuple[Site, ...]
    services: tuple[Service, ...]

    @classmethod
    def load(cls, folder, *, local):
        folder = Path(folder).resolve(strict=True)
        raw = bounded(folder / 'config.json', 16384)
        obj = decode(raw)
        exact(obj, 'version', 'generation', 'sites', 'services')
        require(type(obj['version']) is int and obj['version'] == 1)
        require(isinstance(obj['generation'], str) and re.fullmatch('[a-zA-Z0-9_-]{1,64}', obj['generation']))
        for items in (obj['sites'], obj['services']):
            require(isinstance(items, list) and 1 <= len(items) <= 8)
            for item in items:
                require(isinstance(item, dict) and isinstance(item.get('vrf'), str) and IDENTIFIER.fullmatch(item['vrf']))
        sites = []
        for item in obj['sites']:
            exact(item, 'id', 'vrf', 'origin', 'name')
            name = item['name']
            require(isinstance(name, str) and name.isprintable() and name.strip() == name and 1 <= len(name) <= 40)
            require(isinstance(item['id'], str) and re.fullmatch('[a-z][a-z0-9_]{0,31}', item['id']))
            scheme = 'http' if local else 'https'
            require(isinstance(item['origin'], str))
            match = re.fullmatch(scheme + r'://([0-9.]+):([1-9][0-9]{0,4})', item['origin'])
            if not match or int(match[2]) > 65535:
                raise ValueError('Invalid probe origin')
            sites.append(Site(item['id'], name, item['vrf'], address(match[1], local), int(match[2])))
        services = []
        for item in obj['services']:
            exact(item, 'vrf', 'ip', 'port')
            require(type(item['port']) is int and 1 <= item['port'] <= 65535)
            services.append(Service(item['vrf'], address(item['ip'], local), item['port']))
        require(len({s.id for s in sites}) == len({(s.host, s.port) for s in sites}) == len(sites))
        require(len(set(services)) == len(services) and {s.vrf for s in services} == {s.vrf for s in sites})
        digest = hashlib.sha256((b'local:' if local else b'account:') + raw).hexdigest()
        return cls(folder, local, digest, tuple(sites), tuple(services))


def ledger(db, plan, vrf, now, actor=None, ip=None):
    """Pin each point to its assignment, not merely the current IP string."""
    services = [s for s in plan.services if s.vrf == vrf and (ip is None or s.ip == ip)]
    if not services:
        return {}
    rows = db.execute('''
        SELECT host(r.ip), r.department_code, r.id, r.address_version, r.policy_version, r.valid_from
        FROM ipam.vrf v CROSS JOIN unnest(%s::cidr[]) AS p(net)
        CROSS JOIN LATERAL ipam.ledger_at(v.vrf, p.net, %s) r
        WHERE v.vrf=%s AND v.deleted_at IS NULL AND v.management_cidr >>= p.net
          AND r.history_complete AND r.allocation='ASSIGNED'
    ''', (sorted({s.ip + '/32' for s in services}), now, vrf))
    bindings = {}
    for point, department, key, version, policy, start in rows:
        if actor is not None and not actor.allows('read', vrf, point, department):
            continue
        require(point not in bindings)
        identity = [vrf, point, key, version, policy, utc(start), department]
        bindings[point] = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    return {s: bindings[s.ip] for s in services if s.ip in bindings}


def validate_snapshot(data, plan):
    exact(data, 'plan', 'collected_at', 'sites')
    require(data['plan'] == plan.digest and isinstance(data['collected_at'], str))
    start = datetime.fromisoformat(data['collected_at'])
    require(start.tzinfo is not None and utc(start) == data['collected_at'])
    exact(data['sites'], *(s.id for s in plan.sites))
    for site in plan.sites:
        item = data['sites'][site.id]
        exact(item, 'state', 'checks')
        state, checks = item['state'], item['checks']
        require(state in READY + UNREADY)
        allowed = {s.endpoint for s in plan.services if s.vrf == site.vrf}
        require(isinstance(checks, dict) and checks.keys() <= allowed)
        for cell in checks.values():
            exact(cell, 'binding', 'reason', 'latency_ms')
            require(isinstance(cell['binding'], str) and re.fullmatch('[0-9a-f]{64}', cell['binding']))
            reason, ms = cell['reason'], cell['latency_ms']
            require(isinstance(reason, str))
            if state in UNREADY:
                require(reason == state and ms is None)
            elif reason in MEASURED:
                require(type(ms) is int and 0 <= ms <= 60000)
            else:
                require(reason in ('denied', 'offline', 'invalid', 'unavailable') and ms is None)
    return start


def capture(plan):
    """Pin the complete publication before the reader acquires its ledger snapshot."""
    try:
        if Plan.load(plan.folder, local=plan.local).digest != plan.digest:
            return b''
        try:
            return bounded(plan.folder / 'latest.json', MAX_SNAPSHOT)
        except FileNotFoundError:
            return None
    except (ValueError, OSError):
        return b''


def snapshot(plan, now, raw):
    if raw is None:
        return 'missing', None, 0, {}
    try:
        data = decode(raw)
        start = validate_snapshot(data, plan)
        require(now >= start)
    except (ValueError, OverflowError):
        return 'invalid', None, 0, {}
    left = FRESH - (now - start)
    if left <= timedelta(0):
        return 'expired', utc(start), 0, {}
    remaining = (left + timedelta(microseconds=999)) // timedelta(milliseconds=1)
    return 'fresh', utc(start), remaining, data['sites']


def observation(latest, status, site, service, binding):
    """Use the same assignment and expiry rules in the portal and operator status."""
    cell = latest[site.id]['checks'].get(service.endpoint) if latest else None
    reason = {'expired': 'expired', 'invalid': 'invalid'}.get(status, 'no_sample')
    latency = None
    if cell and cell['binding'] == binding:
        reason, latency = cell['reason'], cell['latency_ms']
    return dict(site=site.id, outcome=MEASURED.get(reason, 'unknown'), latency_ms=latency, reason=reason)


def report(db, actor, params, plan, raw):
    check_keys(params, ('vrf',), ('ip',))
    vrf = params['vrf']
    if not actor.matching(vrf, 'read'):
        raise Problem(404, 'NOT_FOUND')
    ip = str(host(params['ip'])) if 'ip' in params else None
    now, = db.execute('SELECT clock_timestamp()').fetchone()
    visible = ledger(db, plan, vrf, now, actor, ip)
    result: dict = dict(as_of=utc(now), vrf=vrf, snapshot='empty', collected_at=None, remaining_ms=0,
                        sites=[], services=[])
    if not visible:
        return result
    status, start, remaining, latest = snapshot(plan, now, raw)
    result.update(snapshot=status, collected_at=start, remaining_ms=remaining)
    sites = [s for s in plan.sites if s.vrf == vrf]
    for site in sites:
        state = latest[site.id]['state'] if latest else 'unknown'
        result['sites'].append(dict(id=site.id, name=site.name, state=state))
    for service, binding in visible.items():
        observations = [observation(latest, status, site, service, binding) for site in sites]
        result['services'].append(dict(ip=service.ip, port=service.port, observations=observations))
    return result
