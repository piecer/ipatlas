"""Sparse administrator-owned IPv4 pools. Use only through the change workflow."""
from dataclasses import dataclass
from ipaddress import IPv4Network

from auth import management_scope

from ._plan import ChangeError, require

FIELDS = {
    'POOL_REGISTER': {'name'}, 'POOL_SPLIT': set(), 'POOL_MERGE': set(),
    'POOL_HOLD': set(), 'POOL_UNHOLD': set(), 'POOL_ALLOCATE': {'department_code'},
    'POOL_TRANSFER': {'from_department', 'department_code'},
    'POOL_RECLAIM': {'from_department'}, 'POOL_MOVE': {'from_department', 'destination'},
}
LIMIT = 512


def permitted(actor, vrf, action, *targets):
    scope = actor.management_scope(vrf)
    if scope is None or scope.prefixlen != 16 or action not in actor.actions:
        return False
    # A collection of narrower or department-specific grants is not a pool grant.
    cidr = str(scope)
    return (all(net.subnet_of(scope) for net in targets)
            and any(g.cidr == cidr and g.department_code is None for g in actor.matching(vrf, action)))


def validate(body):
    op = body['action']
    require(op in FIELDS and body.keys() == FIELDS[op] | {'action', 'vrf', 'cidr', 'policy_version', 'reason', 'ticket'})
    version = body['policy_version']
    require(type(version) is int and 0 <= version < 2**53 - 1)
    for field in body.keys() - {'policy_version'}:
        value = body[field]
        limit = {'name': 60, 'ticket': 100, 'reason': 500}.get(field, 128)
        require(isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() and value == value.strip())
    try:
        net = IPv4Network(body['cidr'])
        require(str(net) == body['cidr'] and 16 <= net.prefixlen <= (24 if op == 'POOL_REGISTER' else 32))
        if 'destination' in body:
            dest = IPv4Network(body['destination'])
            require(str(dest) == body['destination'] and dest.prefixlen == net.prefixlen and dest != net)
    except ValueError:
        raise ChangeError(422, 'INVALID_INPUT') from None
    return net


def legacy(db, vrf, at):
    """Protect a whole /24 even for a partial import or a scheduled delegation."""
    scope = management_scope(db, vrf)
    if scope is None:
        raise ChangeError(404, 'NOT_FOUND')
    return {r[0] for r in db.execute('''
        SELECT DISTINCT network(set_masklen(ip,24)) FROM ipam.address
        WHERE vrf=%s AND pool_root IS NULL AND ip <<= %s::cidr
        UNION
        SELECT b FROM (SELECT network(set_masklen(%s::inet + (i * 256),24)) AS b
                       FROM generate_series(0,255) i) blocks
        WHERE EXISTS (SELECT FROM ipam.prefix p WHERE p.vrf=%s AND masklen(p.network)>=16
          AND p.network && b AND (p.valid_to IS NULL OR p.valid_to>%s)
          AND NOT EXISTS (SELECT FROM ipam.pool_leaf l WHERE l.vrf=p.vrf AND l.cidr=p.network
                          AND l.state='DELEGATED' AND l.department_code=p.department_code))
    ''', (vrf, scope, scope.network_address, vrf, at))}


def check_owner(db, body, block):
    row = db.execute('''SELECT state,department_code FROM ipam.pool_leaf
                        WHERE vrf=%s AND cidr && %s AND state<>'LEGACY' LIMIT 1''',
                     (body['vrf'], block)).fetchone()
    if row:
        require(body['action'] != 'DELEGATE' and row == ('DELEGATED', body['department_code']), 409, 'POOL_OWNER')


def _idle(db, vrf, root, net, at, enrolled):
    # A never-issued empty subnet is a capacity decision, not a claim of
    # observed inactivity. Previously used hosts need positive quiet coverage.
    params = {'vrf': vrf, 'root': root, 'lo': net.network_address, 'hi': net.broadcast_address, 'at': at}
    active, conflict = db.execute('''
        WITH hosts AS MATERIALIZED (
            SELECT id,pool_root FROM ipam.address WHERE vrf=%(vrf)s AND ip BETWEEN %(lo)s AND %(hi)s
        ), usage AS MATERIALIZED (
            SELECT l.address_id,l.valid_to FROM ipam.allocation l JOIN hosts h ON h.id=l.address_id
            WHERE NOT l.pool_boundary
        )
        SELECT (SELECT count(*) FROM ipam.address_lifecycle c JOIN hosts h ON h.id=c.address_id
                WHERE c.valid_from<%(at)s AND c.valid_to IS NULL),
          EXISTS(SELECT FROM hosts WHERE pool_root IS DISTINCT FROM %(root)s::cidr)
          OR EXISTS(SELECT FROM ipam.address_lifecycle c JOIN hosts h ON h.id=c.address_id
                    WHERE c.valid_from >= %(at)s OR c.valid_to > %(at)s)
          OR EXISTS(SELECT FROM usage WHERE valid_to IS NULL OR valid_to>%(at)s)
          OR EXISTS(SELECT FROM ipam.release_blocker b JOIN hosts h ON h.id=b.address_id)
          OR EXISTS(SELECT FROM ipam.last_observation o JOIN hosts h ON h.id=o.address_id
                    WHERE o.seen_at >= %(at)s - interval '720 hours')
          OR EXISTS(SELECT FROM ipam.observation_event o JOIN hosts h ON h.id=o.address_id
                    WHERE o.observed_at >= %(at)s - interval '720 hours')
          OR EXISTS(SELECT FROM ipam.observation_legacy o JOIN hosts h ON h.id=o.address_id
                    WHERE o.seen_at >= %(at)s - interval '720 hours')
          OR EXISTS(SELECT FROM (SELECT DISTINCT address_id FROM usage) u
                    CROSS JOIN LATERAL ipam.evidence_at(u.address_id,%(at)s) e
                    WHERE e.covered IS NOT TRUE OR e.activity IS DISTINCT FROM 'QUIET')
    ''', params).fetchone()
    require(not conflict and active == (net.num_addresses if enrolled else 0), 409, 'POOL_IN_USE')


def _changes(rows, other):
    unchanged = set(other)
    return [[str(net), state, dept] for net, state, dept in rows if (net, state, dept) not in unchanged]


@dataclass
class Transition:
    root: IPv4Network
    before: list
    after: list

    def evidence(self):
        return {'root': str(self.root), 'removed': _changes(self.before, self.after),
                'added': _changes(self.after, self.before)}


def prepare(db, body, net, at):
    from . import space

    vrf, op = body['vrf'], body['action']
    require(db.execute('''SELECT FROM ipam.policy_history WHERE vrf=%s AND version=%s
                          AND valid_from<%s AND valid_to IS NULL''',
                       (vrf, body['policy_version'], at)).fetchone() is not None, 409, 'VERSION_CONFLICT')
    roots = db.execute('SELECT cidr FROM ipam.pool WHERE vrf=%s AND cidr && %s', (vrf, net)).fetchall()
    if op == 'POOL_REGISTER':
        require(not roots, 409, 'POOL_OVERLAP')
        root, before = net, []
        after = space.partition(net, [b for b in legacy(db, vrf, at) if b.subnet_of(net)])
    else:
        require(len(roots) == 1 and net.subnet_of(roots[0][0]), 409, 'POOL_CONFLICT')
        root = roots[0][0]
        before = db.execute('''SELECT cidr,state,department_code FROM ipam.pool_leaf
                               WHERE vrf=%s AND root=%s ORDER BY cidr''', (vrf, root)).fetchall()
        dest = IPv4Network(body['destination']) if 'destination' in body else None
        if 'from_department' in body:
            require((net, 'DELEGATED', body['from_department']) in before, 409, 'POOL_OWNER')
        try:
            after = space.mutate(before, op, net, body.get('department_code'), dest)
        except ValueError:
            raise ChangeError(409, 'POOL_CONFLICT') from None
        # A new import or scheduled prefix can protect a disjoint sibling
        # in the same /24 after registration, even while approval is pending.
        protected = legacy(db, vrf, at)
        for block in (net, dest):
            if block is None:
                continue
            enrolled = block == net and 'from_department' in body
            owners = db.execute('''SELECT network,department_code,valid_from<%s AND valid_to IS NULL
                                  FROM ipam.prefix WHERE vrf=%s AND masklen(network)>=16 AND network && %s
                                    AND (valid_to IS NULL OR valid_to>%s)''', (at, vrf, block, at)).fetchall()
            require(owners == ([(net, body['from_department'], True)] if enrolled else []), 409, 'POOL_CONFLICT')
            if enrolled or block == dest or op == 'POOL_ALLOCATE':
                _idle(db, vrf, root, block, at, enrolled)
            require(not any(block.overlaps(b) for b in protected), 409, 'POOL_CONFLICT')
    count, = db.execute('SELECT count(*) FROM ipam.pool_leaf WHERE vrf=%s', (vrf,)).fetchone()
    require(count + len(after) - len(before) <= LIMIT, 409, 'POOL_LIMIT')
    return Transition(root, before, after)


def _enroll(db, vrf, root, net, at):
    lo, hi = net.network_address, net.broadcast_address
    db.execute('''INSERT INTO ipam.address(vrf,ip,pool_root)
                  SELECT %s,%s::inet+i,%s FROM generate_series(0,%s) i ON CONFLICT (vrf,ip) DO NOTHING''',
               (vrf, lo, root, net.num_addresses - 1))
    opened = db.execute('''INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                           SELECT id,%s FROM ipam.address WHERE vrf=%s AND pool_root=%s AND ip BETWEEN %s AND %s''',
                        (at, vrf, root, lo, hi))
    require(opened.rowcount == net.num_addresses, 503, 'WRITE_FAILED')
    if net.prefixlen <= 30:
        edges = db.execute('''INSERT INTO ipam.allocation(address_id,state,purpose,valid_from,pool_boundary)
                              SELECT id,'BLOCKED','대역 경계',%s,true FROM ipam.address
                              WHERE vrf=%s AND pool_root=%s AND ip IN (%s,%s)''', (at, vrf, root, lo, hi))
        require(edges.rowcount == 2, 503, 'WRITE_FAILED')


def _retire(db, vrf, root, net, at):
    params = (at, vrf, root, net.network_address, net.broadcast_address)
    edges = db.execute('''UPDATE ipam.allocation l SET valid_to=%s FROM ipam.address a
                          WHERE a.vrf=%s AND a.pool_root=%s AND a.ip BETWEEN %s AND %s
                            AND a.id=l.address_id AND l.pool_boundary AND l.valid_to IS NULL''', params)
    require(edges.rowcount == (2 if net.prefixlen <= 30 else 0), 409, 'POOL_CONFLICT')
    closed = db.execute('''UPDATE ipam.address_lifecycle c SET valid_to=%s FROM ipam.address a
                           WHERE a.vrf=%s AND a.pool_root=%s AND a.ip BETWEEN %s AND %s
                             AND a.id=c.address_id AND c.valid_to IS NULL''', params)
    require(closed.rowcount == net.num_addresses, 503, 'WRITE_FAILED')


def apply(db, body, current):
    vrf, op, version = body['vrf'], body['action'], body['policy_version']
    change, net, at = current.pool, current.block, current.at
    root = change.root
    if op == 'POOL_REGISTER':
        added = db.execute('INSERT INTO ipam.pool(vrf,cidr,name) VALUES (%s,%s,%s)', (vrf, root, body['name']))
        require(added.rowcount == 1, 503, 'WRITE_FAILED')
    removed = db.execute('DELETE FROM ipam.pool_leaf WHERE vrf=%s AND root=%s', (vrf, root))
    require(removed.rowcount == len(change.before), 503, 'WRITE_FAILED')
    leaves = db.execute('''INSERT INTO ipam.pool_leaf(vrf,root,cidr,state,department_code)
                           SELECT %s,%s,x.* FROM unnest(%s::cidr[],%s::text[],%s::text[]) x''',
                        (vrf, root, *[list(col) for col in zip(*change.after, strict=True)]))
    require(leaves.rowcount == len(change.after), 503, 'WRITE_FAILED')
    if 'from_department' in body:
        closed = db.execute('''UPDATE ipam.prefix SET valid_to=%s WHERE vrf=%s AND network=%s
                               AND department_code=%s AND valid_to IS NULL''', (at, vrf, net, body['from_department']))
        require(closed.rowcount == 1, 409, 'POOL_CONFLICT')
        if op != 'POOL_TRANSFER':
            _retire(db, vrf, root, net, at)
    if op in ('POOL_ALLOCATE', 'POOL_TRANSFER', 'POOL_MOVE'):
        target = IPv4Network(body['destination']) if op == 'POOL_MOVE' else net
        if op != 'POOL_TRANSFER':
            _enroll(db, vrf, root, target, at)
        assigned = db.execute('''INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                                VALUES (%s,%s,%s,%s)''', (vrf, target, body.get('department_code') or body['from_department'], at))
        require(assigned.rowcount == 1, 503, 'WRITE_FAILED')
    evidence = change.evidence()
    return (None, vrf, {'version': version, 'root': str(root), 'leaves': evidence['removed']},
            {'version': version + 1, 'root': str(root), 'cidr': str(net), 'leaves': evidence['added'],
             'name': body.get('name'), 'destination': body.get('destination')})
