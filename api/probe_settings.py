"""Account-only VRF probe registry. No outbound transport or decryption in the portal."""
import json
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
from uuid import uuid4

from psycopg.errors import LockNotAvailable
from psycopg.types.json import Jsonb

from auth import IDENTIFIER

from . import probes
from .inputs import Problem, check_keys, network
from .inventory import utc

MAX_ITEMS = 32
SOURCE_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}')
LOCATION = 'revealnetwork'
PASSIVE = ('arp', 'lease')
TOKEN = re.compile('[A-Za-z0-9._~+/-]{16,512}={0,2}')
LOCK_DOMAIN = 0x49505052


def permitted(actor, vrf):
    scope = actor.management_scope(vrf)
    return scope is not None and any(
        g.department_code is None and g.cidr == str(scope) and 'read' in g.actions
        for g in actor.matching(vrf, 'manage_probes'))


def _scope(db, actor, vrf, solo):
    if not isinstance(vrf, str) or not IDENTIFIER.fullmatch(vrf):
        raise Problem()
    scope = actor.management_scope(vrf)
    if scope is None or not (solo or permitted(actor, vrf)):
        raise Problem(404, 'NOT_FOUND')
    db.execute('SET LOCAL row_security = off')
    return scope


def _check(value):
    if not value:
        raise Problem()


def _text(value, maximum):
    _check(isinstance(value, str) and 0 < len(value) <= maximum and value.isprintable() and value.strip() == value)


@dataclass(frozen=True)
class Entry:
    id: str
    name: str
    kind: str
    local_cidr: IPv4Network
    enabled: bool
    origin: str | None
    scope_id: str | None
    version: str
    sealed: bytes | None = field(repr=False)

    def public(self):
        return {'id': self.id, 'name': self.name, 'kind': self.kind, 'local_cidr': str(self.local_cidr),
                'enabled': self.enabled, 'origin': self.origin, 'scope_id': self.scope_id, 'version': self.version,
                'has_token': self.sealed is not None}


def entries(db, vrf):
    records = db.execute('''SELECT id,name,kind,local_cidr,enabled,origin,scope_id,version::text,sealed
                            FROM ipam.probe WHERE vrf=%s ORDER BY id LIMIT %s''', (vrf, MAX_ITEMS + 1))
    result = [Entry(*row) for row in records]
    if len(result) > MAX_ITEMS:
        raise Problem(503, 'POLICY_LIMIT')
    return result


def _scopes(db, vrf, scope, after):
    _check(after is None or SOURCE_ID.fullmatch(after))
    rows = db.execute('''SELECT scope_id,lower(evidence_type),network::text FROM ipam.observation_scope
                         WHERE vrf=%s AND network <<= %s AND evidence_type IN ('ARP','LEASE')
                           AND scope_id > %s AND scope_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
                         ORDER BY scope_id LIMIT 257''', (vrf, scope, after or '')).fetchall()
    page = [{'id': key, 'kind': kind, 'network': cidr} for key, kind, cidr in rows[:256]]
    return page, page[-1]['id'] if len(rows) > len(page) else None


def _sources(db, vrf, scope, ids):
    # Access to saved links and individual writes must never depend on the picker page.
    if not ids:
        return set()
    return set(db.execute('''SELECT scope_id,lower(evidence_type),network FROM ipam.observation_scope
                             WHERE vrf=%s AND network <<= %s AND scope_id=ANY(%s::text[])
                               AND evidence_type IN ('ARP','LEASE')''', (vrf, scope, ids)))


def _gateway(policy, vrf, origin):
    if policy is not None:
        try:
            return policy.gateway(vrf, origin)
        except ValueError:
            pass
    return None


def managed_plan(policy, vrf, records):
    """One immutable publication per VRF. A disabled/foreign gateway is never dialled."""
    probes.require(IDENTIFIER.fullmatch(vrf))
    sites, versions = [], []
    active = [(row, _gateway(policy, vrf, row.origin)) for row in records if row.kind == LOCATION and row.enabled]
    counts = Counter(rule for _, rule in active)
    for row, rule in active:
        # Do not pick an arbitrary winner when the deployment lowers a quota.
        if rule is None or counts[rule] > rule.limit:
            continue
        host, port = probes.endpoint(row.origin, policy.local)
        net = probes.installation_network(str(row.local_cidr), policy.local)
        sites.append(probes.Site(row.id, row.name, vrf, host, port, net))
        versions.append([row.id, row.version, row.origin, row.name, str(net)])
    digest = sha256(json.dumps([policy.digest, vrf, versions]).encode()).hexdigest()
    services = tuple(s for s in policy.services if s.vrf == vrf) if sites else ()
    return probes.Plan(policy.folder, policy.local, digest, tuple(sites), services, vrf)


def _seal(policy, vrf, data, old):
    if policy.local:
        _check('token' not in data)
        return None
    if 'token' not in data:
        _check(old and old.sealed and data['origin'] == old.origin)
        return old.sealed
    from nacl.public import PublicKey, SealedBox
    token = data['token']
    _check(isinstance(token, str) and TOKEN.fullmatch(token))
    # Never transplant a saved credential to a different gateway or tenant.
    _check(all(token not in data[k] for k in ('reason', 'name', 'id', 'origin')))
    payload = json.dumps([vrf, data['id'], data['origin'], token]).encode()
    return SealedBox(PublicKey(policy.public_key)).encrypt(payload)


def _build(db, data, policy, scope, records, old):
    vrf, kind = data['vrf'], data['kind']
    _check(kind in (*PASSIVE, LOCATION) and (not old or kind == old.kind))
    _text(data['name'], 40)
    _check(type(data['enabled']) is bool)
    net = network(data['local_cidr'])
    _check(net.subnet_of(scope))
    # A tightened deployment policy must not prevent an operator stopping a site.
    if (old and old.enabled and not data['enabled'] and 'token' not in data
            and (old.name, old.local_cidr, old.origin, old.scope_id) ==
                (data['name'], net, data.get('origin'), data.get('scope_id'))):
        return replace(old, enabled=False, version=str(uuid4()))
    others = [p for p in records if p.id != data['id']]
    sealed = None
    if kind == LOCATION:
        rule = _gateway(policy, vrf, data['origin'])
        _check(rule is not None)
        try:
            probes.installation_network(str(net), policy.local)
        except ValueError as exc:
            raise Problem() from exc
        if any(p.origin == data['origin'] for p in others):
            raise Problem(409, 'ALREADY_EXISTS')
        if data['enabled'] and sum(_gateway(policy, vrf, p.origin) == rule for p in others
                                   if p.enabled and p.origin) >= rule.limit:
            raise Problem(409, 'POLICY_LIMIT')
        sealed = _seal(policy, vrf, data, old)
    else:
        source = data['scope_id']
        _check(isinstance(source, str) and SOURCE_ID.fullmatch(source))
        _check((source, kind, net) in _sources(db, vrf, scope, [source]))
        if any(p.scope_id == data['scope_id'] for p in others):
            raise Problem(409, 'ALREADY_EXISTS')
    return Entry(data['id'], data['name'], kind, net, data['enabled'], data.get('origin'), data.get('scope_id'),
                 str(uuid4()), sealed)


def _save(db, vrf, key, old, new):
    if new is None:
        result = db.execute('DELETE FROM ipam.probe WHERE vrf=%s AND id=%s AND version=%s', (vrf, key, old.version))
    else:
        values = (new.name, new.local_cidr, new.enabled, new.origin, new.scope_id, new.version, new.sealed, vrf, key)
        if old:
            result = db.execute('''UPDATE ipam.probe SET name=%s,local_cidr=%s,enabled=%s,origin=%s,scope_id=%s,
                                    version=%s,sealed=%s WHERE vrf=%s AND id=%s AND version=%s''', (*values, old.version))
        else:
            result = db.execute('''INSERT INTO ipam.probe(name,local_cidr,enabled,origin,scope_id,version,sealed,vrf,id,kind)
                                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''', (*values, new.kind))
    if result.rowcount != 1:
        raise Problem(503, 'WRITE_FAILED')


def update(db, actor, data, request_id, policy, *, solo=False):
    vrf, key, op = data.get('vrf'), data.get('id'), data.get('op')
    scope = _scope(db, actor, vrf, solo)
    _check(isinstance(key, str) and re.fullmatch('[a-z][a-z0-9_]{0,31}', key))
    _check(op in ('create', 'update', 'delete'))
    fields = {'vrf', 'id', 'op', 'reason'}
    if op != 'create':
        fields.add('version')
    if op != 'delete':
        fields.update(('name', 'kind', 'local_cidr', 'enabled'))
        if data.get('kind') == LOCATION:
            fields.add('origin')
            if 'token' in data:
                fields.add('token')
        else:
            fields.add('scope_id')
    _check(data.keys() == fields)
    _text(data['reason'], 200)
    # The caller holds the shared ACL lock. Serialize even competing initial inserts.
    try:
        db.execute('SELECT pg_advisory_xact_lock(%s,hashtext(%s))', (LOCK_DOMAIN, vrf))
    except LockNotAvailable as exc:
        raise Problem(429, 'BUSY') from exc
    records = entries(db, vrf)
    old = next((r for r in records if r.id == key), None)
    if op == 'create':
        if old:
            raise Problem(409, 'ALREADY_EXISTS')
        if len(records) >= MAX_ITEMS:
            raise Problem(409, 'POLICY_LIMIT')
    else:
        if not old:
            raise Problem(404, 'NOT_FOUND')
        if old.version != data['version']:
            raise Problem(409, 'VERSION_CONFLICT')
    new = None if op == 'delete' else _build(db, data, policy, scope, records, old)
    before = old.public() if old else None
    after = new.public() if new else None
    if before and after and 'token' not in data and before == dict(after, version=before['version']):
        raise Problem(409, 'NO_CHANGE')
    change = after if after is not None else before
    if change is None:
        raise Problem(503, 'WRITE_FAILED')
    _save(db, vrf, key, old, new)
    audit = (str(request_id), vrf, key, change['kind'], actor.subject, op, data['reason'], 'token' in data)
    receipt = db.execute('''INSERT INTO ipam.probe_audit
        (request_id,vrf,id,kind,actor,op,reason,token_changed,before_data,after_data)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        RETURNING request_id::text,vrf,id,kind,actor,op,reason,token_changed,before_data,after_data''',
        (*audit, Jsonb(before) if before else None, Jsonb(after) if after else None)).fetchone()
    if receipt != (*audit, before, after):
        raise Problem(503, 'AUDIT_UNAVAILABLE')
    if next((r for r in entries(db, vrf) if r.id == key), None) != new:
        raise Problem(503, 'WRITE_FAILED')


def _state(db, row, scope, status, start, latest, authorized):
    if not row.enabled:
        return 'disabled', None
    if not row.local_cidr.subnet_of(scope):
        return 'outside', None
    if row.kind in PASSIVE:
        if not authorized:
            return 'unavailable', None
        found = db.execute('''SELECT received_at FROM ipam.observation_event
                              WHERE scope_id=%s ORDER BY received_at DESC LIMIT 1''', (row.scope_id,)).fetchone()
        return ('received', utc(found[0])) if found else ('pending', None)
    if not authorized:
        return 'unavailable', None
    if status != 'fresh':
        return ('pending' if status == 'missing' else status), start
    site = latest[row.id]
    if site['state'] == 'scope_error':
        return 'outside', start
    for problem in ('denied', 'offline', 'invalid', 'unavailable'):
        if any(c['reason'] == problem for c in site['checks'].values()):
            return problem, start
    return site['state'], start


def catalog(db, actor, params, policy, raw, *, local, writes, solo=False):
    check_keys(params, ('vrf',), ('scope_after',))
    vrf = params['vrf']
    scope = _scope(db, actor, vrf, solo)
    records = entries(db, vrf)
    scopes, next_scope = _scopes(db, vrf, scope, params.get('scope_after'))
    links = _sources(db, vrf, scope, [r.scope_id for r in records if r.scope_id])
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    status, stamp, latest = 'missing', None, {}
    admitted = set()
    if policy:
        plan = managed_plan(policy, vrf, records)
        admitted = {site.id for site in plan.sites}
        status, stamp, _, latest = probes.snapshot(plan, at, raw)
    items = []
    for row in records:
        authorized = row.id in admitted if row.kind == LOCATION else (row.scope_id, row.kind, row.local_cidr) in links
        state, last = _state(db, row, scope, status, stamp, latest, authorized)
        items.append(dict(row.public(), state=state, last_at=last))
    nets = db.execute('''SELECT cidr FROM (SELECT cidr FROM ipam.pool WHERE vrf=%s
                          UNION SELECT cidr FROM ipam.pool_leaf WHERE vrf=%s) AS nets
                          WHERE cidr <<= %s ORDER BY cidr LIMIT 255''', (vrf, vrf, scope))
    networks = list(dict.fromkeys([str(scope), *(str(n) for n, in nets)]))
    history = [{'at': utc(t), 'actor': user, 'id': key, 'kind': kind, 'op': op, 'reason': reason, 'token_changed': changed}
               for t, user, key, kind, op, reason, changed in db.execute('''SELECT at,actor,id,kind,op,reason,token_changed
                   FROM ipam.probe_audit WHERE vrf=%s ORDER BY at DESC,request_id DESC LIMIT 20''', (vrf,))]
    gateways = [{'cidr': str(r.cidr), 'port': r.port} for r in policy.gateways if r.vrf == vrf] if policy else []
    services = [{'ip': s.ip, 'port': s.port} for s in policy.services
                if s.vrf == vrf and IPv4Address(s.ip) in scope] if policy else []
    return {'as_of': utc(at), 'vrf': vrf, 'management_cidr': str(scope), 'write_enabled': writes, 'local': local,
            'gateways': gateways, 'services': services, 'networks': networks, 'scopes': scopes, 'next_scope': next_scope,
            'items': items, 'history': history}
