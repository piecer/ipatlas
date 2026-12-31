"""Sparse administrator-owned IPv4 pools. Use only through the change workflow."""
from dataclasses import dataclass
from ipaddress import IPv4Network

from auth import management_scope

from . import space
from ._plan import MANUAL_GAPS, ChangeError, force_fields, require

FIELDS = {
    'POOL_REGISTER': {'name'}, 'POOL_SPLIT': set(), 'POOL_MERGE': set(),
    'POOL_HOLD': set(), 'POOL_UNHOLD': set(), 'POOL_ALLOCATE': {'department_code'},
    'POOL_TRANSFER': {'from_department', 'department_code'},
    'POOL_RECLAIM': {'from_department'}, 'POOL_MOVE': {'from_department', 'destination'},
}
LIMIT = 512
ROOT_LIMIT = 256
LEGACY_LIMIT = 256


def require_full_ledger(db):
    # PostgreSQL must raise instead of silently omitting protected inventory.
    # This does not grant access to any row, and lasts only for this transaction.
    require(not db.autocommit, 503, 'UNSAFE_TRANSACTION')
    db.execute('SET LOCAL row_security = off')


def permitted(actor, vrf, action, *targets):
    scope = actor.management_scope(vrf)
    if scope is None or action not in actor.actions:
        return False
    # A collection of narrower or department-specific grants is not a pool grant.
    cidr = str(scope)
    return (all(net.subnet_of(scope) for net in targets)
            and any(g.cidr == cidr and g.department_code is None for g in actor.matching(vrf, action)))


def validate(body):
    op = body['action']
    common = {'action', 'vrf', 'cidr', 'policy_version', 'reason', 'ticket'}
    require(op in FIELDS and body.keys() == FIELDS[op] | common | force_fields(body, 'cidr'))
    version = body['policy_version']
    require(type(version) is int and 0 <= version < 2**53 - 1)
    for field in body.keys() - {'policy_version'}:
        value = body[field]
        limit = {'name': 60, 'ticket': 100, 'reason': 500, 'confirm_target': 150}.get(field, 128)
        require(isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() and value == value.strip())
    try:
        net = IPv4Network(body['cidr'])
        require(str(net) == body['cidr'])
        if op in space.DEPARTMENT_ACTIONS:
            require(net.num_addresses <= space.MAX_ENROLLMENT)
        if 'destination' in body:
            dest = IPv4Network(body['destination'])
            require(str(dest) == body['destination'] and dest.prefixlen == net.prefixlen and dest != net)
    except ValueError:
        raise ChangeError(422, 'INVALID_INPUT') from None
    return net


def legacy(db, vrf, at):
    """Protect occupied /24s, clipped to the VRF; never walk empty address space."""
    scope = management_scope(db, vrf)
    if scope is None:
        raise ChangeError(404, 'NOT_FOUND')
    # Keep the historical /16 detail boundary for narrow VRFs. In a wider
    # VRF, delegations inside it are also local, not inherited supernets.
    rows = db.execute('''
        WITH occupied(net) AS (
            SELECT ip FROM ipam.address
            WHERE vrf=%(vrf)s AND pool_root IS NULL AND ip <<= %(scope)s::cidr
            UNION ALL
            SELECT CASE WHEN p.network >>= %(scope)s::cidr THEN %(scope)s::cidr ELSE p.network END
            FROM ipam.prefix p
            WHERE p.vrf=%(vrf)s AND p.network && %(scope)s::cidr AND masklen(p.network)>=%(detail)s
              AND (p.valid_to IS NULL OR p.valid_to>%(at)s)
              AND NOT EXISTS (SELECT FROM ipam.pool_leaf l WHERE l.vrf=p.vrf AND l.cidr=p.network
                              AND l.state='DELEGATED' AND l.department_code=p.department_code)
            UNION ALL
            SELECT cidr FROM ipam.pool_leaf WHERE vrf=%(vrf)s AND state='LEGACY'
        )
        SELECT network(set_masklen(net,%(bits)s)) AS first_block, min(masklen(net))
        FROM occupied GROUP BY first_block ORDER BY first_block LIMIT %(cap)s
    ''', {'vrf': vrf, 'scope': scope, 'at': at, 'detail': min(16, scope.prefixlen),
          'bits': max(24, scope.prefixlen), 'cap': LEGACY_LIMIT + 1})
    return _legacy_blocks(rows)


def _legacy_blocks(rows):
    """Expand only protected blocks, from distinct starts in address order."""
    # The query keeps the widest prefix at each start. Later overlapping
    # CIDRs are nested, and every distinct start is itself a protected block.
    protected = set()
    for first, bits in rows:
        if first in protected:
            continue
        size = 1 << max(0, first.prefixlen - bits)
        require(len(protected) + size <= LEGACY_LIMIT, 409, 'POOL_LIMIT')
        if size == 1:
            protected.add(first)
        else:
            protected.update(first.supernet(new_prefix=bits).subnets(new_prefix=first.prefixlen))
    return protected


def check_expansion(db, vrf, at):
    """An enlarged protected block must not invalidate an existing root."""
    # Recompute with the tentative management network. For example, a /25
    # protected at creation can become a /24 that straddles its old root.
    protected = legacy(db, vrf, at)
    if protected:
        conflict = db.execute('''
            SELECT FROM unnest(%s::cidr[]) AS b(cidr)
            JOIN ipam.pool p ON p.vrf=%s AND p.cidr && b.cidr
            WHERE NOT EXISTS (SELECT FROM ipam.pool_leaf l WHERE l.vrf=p.vrf
                              AND l.cidr=b.cidr AND l.state='LEGACY') LIMIT 1
        ''', (sorted(protected), vrf)).fetchone()
        require(conflict is None, 409, 'POOL_CONFLICT')


def check_owner(db, body, block, at):
    require_full_ledger(db)
    # Check both directions: leaves protect even empty space, and an active
    # pool host must not become a legacy host just because its leaf vanished.
    conflict, = db.execute('''
        WITH leaves AS (
            SELECT root,cidr,state,department_code FROM ipam.pool_leaf
            WHERE vrf=%(vrf)s AND cidr && %(block)s AND state<>'LEGACY'
        )
        SELECT EXISTS (
            SELECT FROM leaves l WHERE %(delegate)s OR l.state<>'DELEGATED' OR l.department_code<>%(owner)s
              OR NOT EXISTS (SELECT FROM ipam.prefix p WHERE p.vrf=%(vrf)s AND p.network=l.cidr
                             AND p.department_code=l.department_code
                             AND tstzrange(p.valid_from,p.valid_to,'[)') @> %(at)s)
        ) OR EXISTS (
            SELECT FROM ipam.address a JOIN ipam.address_lifecycle c ON c.address_id=a.id
              AND tstzrange(c.valid_from,c.valid_to,'[)') @> %(at)s
            LEFT JOIN leaves l ON a.ip <<= l.cidr
            WHERE a.vrf=%(vrf)s AND a.ip BETWEEN %(lo)s AND %(hi)s AND a.pool_root IS DISTINCT FROM l.root
        )
    ''', {'vrf': body['vrf'], 'block': block, 'lo': block.network_address, 'hi': block.broadcast_address,
          'delegate': body['action'] == 'DELEGATE', 'owner': body['department_code'], 'at': at}).fetchone()
    require(not conflict, 409, 'POOL_OWNER')


def _idle(db, vrf, root, net, at, enrolled, *, manual=False):
    # A never-issued empty subnet is a capacity decision, not a claim of
    # observed inactivity. Used hosts need quiet coverage or explicit manual
    # confirmation of a gap. Neither path can override positive observations.
    params = {'vrf': vrf, 'root': root, 'lo': net.network_address, 'hi': net.broadcast_address, 'at': at,
              'manual': manual, 'gaps': list(MANUAL_GAPS)}
    active, conflict, gaps = db.execute('''
        WITH hosts AS MATERIALIZED (
            SELECT id,pool_root FROM ipam.address WHERE vrf=%(vrf)s AND ip BETWEEN %(lo)s AND %(hi)s
        ), usage AS MATERIALIZED (
            SELECT l.address_id,l.valid_to FROM ipam.allocation l JOIN hosts h ON h.id=l.address_id
            WHERE NOT l.pool_boundary
        ), evidence AS MATERIALIZED (
            SELECT u.address_id,e.coverage_reason,
                   (e.covered IS TRUE AND e.activity='QUIET') AS quiet,
                   (e.covered IS FALSE AND e.activity='UNKNOWN' AND e.coverage_reason=ANY(%(gaps)s)) AS gap
            FROM (SELECT DISTINCT address_id FROM usage) u
            LEFT JOIN LATERAL ipam.evidence_at(u.address_id,%(at)s) e ON true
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
          OR EXISTS(SELECT FROM evidence WHERE quiet IS NOT TRUE AND NOT (%(manual)s AND gap IS TRUE)),
          CASE WHEN %(manual)s THEN (SELECT encode(sha256(string_agg(
              int8send(address_id) || sha256(convert_to(coverage_reason,'UTF8')), ''::bytea ORDER BY address_id)), 'hex')
              FROM evidence WHERE gap IS TRUE) END
    ''', params).fetchone()
    require(not conflict and active == (net.num_addresses if enrolled else 0), 409, 'POOL_IN_USE')
    require(not manual or gaps, 409, 'FORCE_NOT_NEEDED')
    return gaps


def _changes(rows, other):
    unchanged = set(other)
    return [[str(net), state, dept] for net, state, dept in rows if (net, state, dept) not in unchanged]


@dataclass
class Transition:
    root: IPv4Network
    before: list
    after: list
    gap_digest: str | None = None

    def evidence(self):
        return {'root': str(self.root), 'removed': _changes(self.before, self.after),
                'added': _changes(self.after, self.before),
                **({'gap_digest': self.gap_digest} if self.gap_digest else {})}


def prepare(db, body, net, at):
    require_full_ledger(db)
    vrf, op = body['vrf'], body['action']
    gap_digest = None
    require(db.execute('''SELECT FROM ipam.policy_history WHERE vrf=%s AND version=%s
                          AND valid_from<%s AND valid_to IS NULL''',
                       (vrf, body['policy_version'], at)).fetchone() is not None, 409, 'VERSION_CONFLICT')
    roots = db.execute('''SELECT cidr,cidr <<= management_cidr FROM ipam.pool JOIN ipam.vrf USING(vrf)
                          WHERE vrf=%s LIMIT %s''', (vrf, ROOT_LIMIT + 1)).fetchall()
    require(len(roots) <= ROOT_LIMIT, 409, 'POOL_LIMIT')
    require(all(inside for _, inside in roots), 409, 'POOL_CONFLICT')
    matches = [cidr for cidr, _ in roots if net.overlaps(cidr)]
    if op == 'POOL_REGISTER':
        require(not matches, 409, 'POOL_OVERLAP')
        require(len(roots) < ROOT_LIMIT, 409, 'POOL_LIMIT')
        root, before = net, []
        occupied = [b for b in legacy(db, vrf, at) if b.overlaps(net)]
        # Never carve a smaller root out of a protected /24.
        require(all(b.subnet_of(net) for b in occupied), 409, 'POOL_CONFLICT')
        after = space.partition(net, occupied)
    else:
        require(len(matches) == 1 and net.subnet_of(matches[0]), 409, 'POOL_CONFLICT')
        root = matches[0]
        before = db.execute('''SELECT cidr,state,department_code FROM ipam.pool_leaf
                               WHERE vrf=%s AND root=%s ORDER BY cidr LIMIT %s''', (vrf, root, LIMIT + 1)).fetchall()
        require(len(before) <= LIMIT, 409, 'POOL_LIMIT')
        dest = IPv4Network(body['destination']) if 'destination' in body else None
        if 'from_department' in body:
            require((net, 'DELEGATED', body['from_department']) in before, 409, 'POOL_OWNER')
        # The exclusion constraint prevents overlap, but a missing sibling
        # would not appear in the change diff. Verify the whole root first.
        require(all(leaf.subnet_of(root) for leaf, _, _ in before)
                and sum(leaf.num_addresses for leaf, _, _ in before) == root.num_addresses, 409, 'POOL_CONFLICT')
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
            # Pool-owned prefixes can only be /16 or narrower. The legacy
            # check also covers independent wider delegations in this VRF.
            owners = db.execute('''SELECT network,department_code,valid_from<%s AND valid_to IS NULL
                                  FROM ipam.prefix WHERE vrf=%s AND masklen(network)>=16 AND network && %s
                                    AND (valid_to IS NULL OR valid_to>%s) LIMIT 2''', (at, vrf, block, at)).fetchall()
            require(owners == ([(net, body['from_department'], True)] if enrolled else []), 409, 'POOL_CONFLICT')
            if enrolled or block == dest or op == 'POOL_ALLOCATE':
                gap_digest = _idle(db, vrf, root, block, at, enrolled, manual='force' in body)
            require(not any(block.overlaps(b) for b in protected), 409, 'POOL_CONFLICT')
    count, = db.execute('SELECT count(*) FROM ipam.pool_leaf WHERE vrf=%s', (vrf,)).fetchone()
    require(count <= LIMIT and count + len(after) - len(before) <= LIMIT, 409, 'POOL_LIMIT')
    return Transition(root, before, after, gap_digest)


def _enroll(db, vrf, root, net, at):
    require(net.num_addresses <= space.MAX_ENROLLMENT)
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
