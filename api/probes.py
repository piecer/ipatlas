"""Read-only projection of CheckNetwork snapshots. No outbound I/O or evidence writes."""
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from auth import IDENTIFIER
from .inputs import Problem, check_keys, host
from .inventory import utc

MAX_SNAPSHOT = 65536
FRESH = timedelta(seconds=210)
READY = ('ready', 'limited')
UNREADY = ('not_ready', 'offline', 'denied', 'invalid')
MEASURED = {'connected': 'ok', 'connection_failed': 'failed', 'timeout': 'failed'}
LOOPBACK = IPv4Network('127.0.0.0/8')
NON_SITE = (LOOPBACK, IPv4Network('0.0.0.0/8'), IPv4Network('169.254.0.0/16'),
            IPv4Network('224.0.0.0/4'), IPv4Network('240.0.0.0/4'))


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


def installation_network(text, local):
    require(isinstance(text, str))
    net = IPv4Network(text)
    require(str(net) == text)
    require(net.subnet_of(LOOPBACK) if local else not any(net.overlaps(block) for block in NON_SITE))
    return net


def endpoint(origin, local):
    scheme = 'http' if local else 'https'
    require(isinstance(origin, str))
    match = re.fullmatch(scheme + r'://([0-9.]+):([1-9][0-9]{0,4})', origin)
    if not match or int(match[2]) > 65535:
        raise ValueError('Invalid probe origin')
    return address(match[1], local), int(match[2])


@dataclass(frozen=True)
class Site:
    id: str
    name: str
    vrf: str
    host: str
    port: int
    local_cidr: IPv4Network | None = None

    def in_scope(self, management):
        return self.local_cidr is None or (management is not None and self.local_cidr.subnet_of(management))


@dataclass(frozen=True)
class Service:
    vrf: str
    ip: str
    port: int

    @property
    def endpoint(self):
        return f'{self.ip}:{self.port}'


@dataclass(frozen=True)
class Gateway:
    vrf: str
    cidr: IPv4Network
    port: int
    limit: int


@dataclass(frozen=True)
class Managed:
    """Deployment-owned egress ceiling. Browser writes cannot change it."""
    folder: Path
    local: bool
    digest: str
    services: tuple[Service, ...]
    gateways: tuple[Gateway, ...]
    public_key: bytes | None

    def gateway(self, vrf, origin):
        host, port = endpoint(origin, self.local)
        for rule in self.gateways:
            if rule.vrf == vrf and rule.port == port and IPv4Address(host) in rule.cidr:
                return rule
        raise ValueError('Gateway not authorized')


def _services(items, local):
    require(isinstance(items, list) and 1 <= len(items) <= 8)
    services = []
    for item in items:
        exact(item, 'vrf', 'ip', 'port')
        require(isinstance(item['vrf'], str) and IDENTIFIER.fullmatch(item['vrf']))
        require(type(item['port']) is int and 1 <= item['port'] <= 65535)
        services.append(Service(item['vrf'], address(item['ip'], local), item['port']))
    require(len(set(services)) == len(services))
    return tuple(services)


def load_policy(folder, *, local):
    folder = Path(folder).resolve(strict=True)
    raw = bounded(folder / 'config.json', 16384)
    obj = decode(raw)
    require(isinstance(obj, dict) and type(obj.get('version')) is int)
    require(isinstance(obj.get('generation'), str) and re.fullmatch('[a-zA-Z0-9_-]{1,64}', obj['generation']))
    digest = hashlib.sha256((b'local:' if local else b'account:') + raw).hexdigest()
    if obj['version'] == 1:
        return Plan.from_file(folder, local, digest, obj)
    exact(obj, 'version', 'generation', 'gateways', 'services', 'public_key')
    require(obj['version'] == 2)
    key = obj['public_key']
    if local:
        require(key is None)
    else:
        require(isinstance(key, str) and re.fullmatch('[0-9a-f]{64}', key))
        key = bytes.fromhex(key)
        from nacl.public import PublicKey, SealedBox
        # Reject an unusable deployment key before accepting any credential.
        try:
            SealedBox(PublicKey(key)).encrypt(b'probe-key-check')
        except RuntimeError as exc:
            raise ValueError('Invalid public key') from exc
    services = _services(obj['services'], local)
    require(isinstance(obj['gateways'], list) and 1 <= len(obj['gateways']) <= 8)
    rules = []
    for item in obj['gateways']:
        exact(item, 'vrf', 'cidr', 'port', 'limit')
        require(isinstance(item['vrf'], str) and IDENTIFIER.fullmatch(item['vrf']))
        require(type(item['port']) is int and 1 <= item['port'] <= 65535)
        net = installation_network(item['cidr'], local)
        require(net.prefixlen >= 24 and type(item['limit']) is int and 1 <= item['limit'] <= net.num_addresses)
        require(not any(r.port == item['port'] and r.cidr.overlaps(net) for r in rules))
        rules.append(Gateway(item['vrf'], net, item['port'], item['limit']))
    require(sum(r.limit for r in rules) <= 8 and {r.vrf for r in rules} == {s.vrf for s in services})
    return Managed(folder, local, digest, services, tuple(rules), key)


@dataclass(frozen=True)
class Plan:
    folder: Path
    local: bool
    digest: str
    sites: tuple[Site, ...]
    services: tuple[Service, ...]
    managed_vrf: str | None = None

    @property
    def publication(self):
        return self.folder / (f'latest-{self.managed_vrf}.json' if self.managed_vrf else 'latest.json')

    @classmethod
    def load(cls, folder, *, local):
        plan = load_policy(folder, local=local)
        require(isinstance(plan, cls))
        return plan

    @classmethod
    def from_file(cls, folder, local, digest, obj):
        exact(obj, 'version', 'generation', 'sites', 'services')
        services = _services(obj['services'], local)
        require(isinstance(obj['sites'], list) and 1 <= len(obj['sites']) <= 8)
        sites = []
        for item in obj['sites']:
            require(isinstance(item, dict) and isinstance(item.get('vrf'), str) and IDENTIFIER.fullmatch(item['vrf']))
            network = installation_network(item.pop('local_cidr'), local) if 'local_cidr' in item else None
            exact(item, 'id', 'vrf', 'origin', 'name')
            name = item['name']
            require(isinstance(name, str) and name.isprintable() and name.strip() == name and 1 <= len(name) <= 40)
            require(isinstance(item['id'], str) and re.fullmatch('[a-z][a-z0-9_]{0,31}', item['id']))
            sites.append(Site(item['id'], name, item['vrf'], *endpoint(item['origin'], local), network))
        require(len({s.id for s in sites}) == len({(s.host, s.port) for s in sites}) == len(sites))
        require({s.vrf for s in services} == {s.vrf for s in sites})
        return cls(folder, local, digest, tuple(sites), services)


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
        if state == 'scope_error':
            require(site.local_cidr is not None and checks == {})
            continue
        require(state in READY + UNREADY)
        allowed = {s.endpoint for s in plan.services if s.vrf == site.vrf}
        require(isinstance(checks, dict) and checks.keys() <= allowed)
        for cell in checks.values():
            if site.local_cidr is None:
                exact(cell, 'binding', 'reason', 'latency_ms')
            else:
                exact(cell, 'binding', 'reason', 'latency_ms', 'source_check')
                require(cell['source_check'] == 'unknown' or
                        (cell['reason'] == 'connected' and cell['source_check'] in ('match', 'mismatch')))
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


def capture(plan, vrf=None):
    """Pin the complete publication before the reader acquires its ledger snapshot."""
    try:
        if load_policy(plan.folder, local=plan.local).digest != plan.digest:
            return b''
        if isinstance(plan, Managed):
            if not isinstance(vrf, str) or vrf not in {r.vrf for r in plan.gateways}:
                return None
            path = plan.folder / f'latest-{vrf}.json'
        else:
            path = plan.publication
        try:
            return bounded(path, MAX_SNAPSHOT)
        except FileNotFoundError:
            return None
    except (ValueError, OSError):
        return b''


def snapshot(plan, now, raw):
    if raw is None:
        return 'missing', None, 0, {}
    try:
        data = decode(raw)
        # An earlier version is not a result for the current set of probes.
        if (plan.managed_vrf and isinstance(data, dict) and isinstance(data.get('plan'), str)
                and re.fullmatch('[0-9a-f]{64}', data['plan']) and data['plan'] != plan.digest):
            return 'missing', None, 0, {}
        start = validate_snapshot(data, plan)
        require(now >= start)
    except (ValueError, OverflowError):
        return 'invalid', None, 0, {}
    left = FRESH - (now - start)
    if left <= timedelta(0):
        return 'expired', utc(start), 0, {}
    remaining = (left + timedelta(microseconds=999)) // timedelta(milliseconds=1)
    return 'fresh', utc(start), remaining, data['sites']


def observation(latest, status, site, service, binding, *, show_source=False):
    """Use the same assignment and expiry rules in the portal and operator status."""
    cell = latest[site.id]['checks'].get(service.endpoint) if site.id in latest else None
    reason = {'expired': 'expired', 'invalid': 'invalid'}.get(status, 'no_sample')
    latency = None
    source = 'unknown'
    if cell and cell['binding'] == binding:
        reason, latency = cell['reason'], cell['latency_ms']
        source = cell.get('source_check', 'unknown')
    item = {'site': site.id, 'outcome': MEASURED.get(reason, 'unknown'), 'latency_ms': latency, 'reason': reason}
    if show_source:
        item['source_check'] = source
    return item


def report(db, actor, params, plan, raw):
    check_keys(params, ('vrf',), ('ip',))
    vrf = params['vrf']
    grants = actor.matching(vrf, 'read')
    if not grants:
        raise Problem(404, 'NOT_FOUND')
    if isinstance(plan, Managed):
        from .probe_settings import entries, managed_plan
        db.execute('SET LOCAL row_security = off')
        plan = managed_plan(plan, vrf, entries(db, vrf))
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
    # Reading one target does not authorize the installation network, nor can
    # the source checks of other departments be used for a site-wide verdict.
    management = actor.management_scope(vrf)
    networks = [IPv4Network(g.cidr) for g in grants if g.department_code is None]
    locations = set()
    for site in sites:
        current = site.in_scope(management)
        if not current or (latest.get(site.id, {}).get('state') == 'scope_error'):
            latest.pop(site.id, None)
        state = latest[site.id]['state'] if site.id in latest else 'unknown'
        item = {'id': site.id, 'name': site.name, 'state': state}
        net = site.local_cidr
        if current and status != 'invalid' and net is not None and any(net.subnet_of(n) for n in networks):
            item['local_cidr'] = str(net)
            locations.add(site.id)
        result['sites'].append(item)
    for service, binding in visible.items():
        observations = [observation(latest, status, site, service, binding, show_source=site.id in locations)
                        for site in sites]
        result['services'].append(dict(ip=service.ip, port=service.port, observations=observations))
    return result
