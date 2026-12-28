"""One authorized snapshot of the capacity ledger and actual host commitments."""
import re
from uuid import UUID

from workflow._plan import ChangeError, authorize, stamp, validate
from workflow.pools import LIMIT, ROOT_LIMIT, legacy, permitted, require_full_ledger
from workflow.space import MAX_DEMAND, recommend, usable

from .inputs import Problem, check_keys, network


def eligible(actor, vrf):
    return permitted(actor, vrf, 'read') and any(permitted(actor, vrf, a) for a in ('request', 'approve'))


def _history(db, actor, vrf, at, before):
    filters = {'all': permitted(actor, vrf, 'approve'), 'subject': actor.subject, 'vrf': vrf, 'before': before}
    rows = db.execute('''
        WITH visible AS NOT MATERIALIZED (
            SELECT change_id,requested_at,expires_at,approved_at,requester,approver,audit_id,payload
            FROM ipam.change_request WHERE payload->>'vrf'=%(vrf)s AND left(payload->>'action',5)='POOL_'
              AND (%(all)s OR requester=%(subject)s)
        ) SELECT * FROM visible WHERE %(before)s::uuid IS NULL OR
            (requested_at,change_id) < (SELECT requested_at,change_id FROM visible WHERE change_id=%(before)s::uuid)
        ORDER BY requested_at DESC,change_id DESC LIMIT 21
    ''', filters).fetchall()
    # The history payload is JSON, not constrained by the pool/leaf foreign keys.
    for *_, payload in rows:
        try:
            authorize(actor, 'read', payload, validate(payload))
        except ChangeError as exc:
            raise Problem(409, 'HISTORY_INCOMPLETE') from exc
    items = [{'change_id': str(key), 'requested_at': stamp(start), 'expires_at': stamp(end), 'approved_at': stamp(approved),
              'requester': author, 'approver': reviewer, 'audit_id': audit, 'payload': payload,
              'status': 'APPLIED' if approved else ('EXPIRED' if end <= at else 'PENDING')}
             for key, start, end, approved, author, reviewer, audit, payload in rows[:20]]
    return items, items[-1]['change_id'] if len(rows) > 20 else None


def _counts(db, vrf, at, owners):
    if not owners:
        return {}
    rows = db.execute('''
        SELECT n.cidr, count(*), count(*) FILTER (WHERE l.state='ASSIGNED'),
               count(*) FILTER (WHERE l.state='RESERVED'), count(*) FILTER (WHERE l.state='BLOCKED'),
               bool_and(a.pool_root IS NOT DISTINCT FROM n.root)
        FROM unnest(%s::cidr[],%s::cidr[]) AS n(cidr,root)
        JOIN ipam.address a ON a.vrf=%s AND a.ip BETWEEN host(n.cidr)::inet AND host(broadcast(n.cidr))::inet
        JOIN ipam.address_lifecycle c ON c.address_id=a.id AND tstzrange(c.valid_from,c.valid_to,'[)') @> %s
        LEFT JOIN ipam.allocation l ON l.address_id=a.id AND tstzrange(l.valid_from,l.valid_to,'[)') @> %s
        GROUP BY n.cidr
    ''', (list(owners), list(owners.values()), vrf, at, at))
    counts = {}
    for net, *values, owned in rows:
        if not owned:
            raise Problem(409, 'HISTORY_INCOMPLETE')
        counts[net] = values
    return counts


def report(db, actor, params):
    history_only = params.get('view') == 'history'
    check_keys(params, ('vrf',), ('view', 'before') if history_only else ('demand', 'root', 'before'))
    vrf = params['vrf']
    scope = actor.management_scope(vrf)
    if scope is None or not eligible(actor, vrf):
        raise Problem(404, 'NOT_FOUND')
    before = params.get('before')
    if before:
        try:
            if str(UUID(before)) != before:
                raise Problem()
        except ValueError as exc:
            raise Problem() from exc
    demand = params.get('demand')
    if demand is not None:
        if not re.fullmatch('[1-9][0-9]{0,4}', demand) or int(demand) > MAX_DEMAND:
            raise Problem()
        demand = int(demand)
    selected = network(params['root']) if 'root' in params else None
    if selected and not demand:
        raise Problem()
    if selected and not selected.subnet_of(scope):
        raise Problem(404, 'NOT_FOUND')
    if not history_only:
        require_full_ledger(db)
    policy = db.execute('''SELECT transaction_timestamp(),version FROM ipam.policy_history
                           WHERE vrf=%s AND tstzrange(valid_from,valid_to,'[)') @> transaction_timestamp()''',
                        (vrf,)).fetchone()
    if not policy:
        raise Problem(409, 'HISTORY_INCOMPLETE')
    at, version = policy
    departments = db.execute('''SELECT code,name FROM ipam.department_history
                                WHERE tstzrange(valid_from,valid_to,'[)') @> %s ORDER BY code LIMIT 257''', (at,)).fetchall()
    header = {'vrf': vrf, 'scope': str(scope), 'as_of': stamp(at), 'policy_version': version,
              'departments': [{'code': code, 'name': name} for code, name in departments]}
    if history_only:
        # A history page cannot supply or refresh capacity. Recommendations still
        # require the full partition, current host counts and legacy checks below.
        if len(departments) > 256:
            raise Problem(503, 'POOL_LIMIT')
        history, cursor = _history(db, actor, vrf, at, before)
        return {**header, 'view': 'history', 'history': history, 'next_before': cursor}

    roots: dict = {cidr: {'cidr': str(cidr), 'name': name, 'leaves': []} for cidr, name in db.execute(
        'SELECT cidr,name FROM ipam.pool WHERE vrf=%s ORDER BY cidr LIMIT %s', (vrf, ROOT_LIMIT + 1))}
    if len(roots) > ROOT_LIMIT:
        raise Problem(503, 'POOL_LIMIT')
    if any(not root.subnet_of(scope) for root in roots):
        raise Problem(409, 'HISTORY_INCOMPLETE')
    if selected and selected not in roots:
        raise Problem(404, 'NOT_FOUND')
    # An expired department may still own a block. Require its exact current
    # delegation, not a directory entry or an inherited parent prefix.
    rows = db.execute('''
        SELECT l.root,l.cidr,l.state,p.department_code FROM ipam.pool_leaf l
        LEFT JOIN ipam.prefix p ON p.vrf=l.vrf AND p.network=l.cidr AND p.department_code=l.department_code
          AND tstzrange(p.valid_from,p.valid_to,'[)') @> %s
        WHERE l.vrf=%s ORDER BY l.cidr LIMIT %s
    ''', (at, vrf, LIMIT + 1)).fetchall()
    if len(rows) > LIMIT or len(departments) > 256:
        raise Problem(503, 'POOL_LIMIT')
    if any(state == 'DELEGATED' and code is None for _, _, state, code in rows):
        raise Problem(409, 'HISTORY_INCOMPLETE')
    recorded = {n for _, n, state, _ in rows if state == 'LEGACY'}
    try:
        outside = sorted(legacy(db, vrf, at) - recorded)
    except ChangeError as exc:
        raise Problem(503 if exc.code == 'POOL_LIMIT' else exc.status, exc.code) from exc
    # Never report capacity from a partition contradicted by a new protected /24.
    if any(not b.subnet_of(scope) or any(b.overlaps(r) for r in roots) for b in outside):
        raise Problem(409, 'HISTORY_INCOMPLETE')
    owners = {net: root if state == 'DELEGATED' else None for root, net, state, _ in rows}
    counts = _counts(db, vrf, at, owners | dict.fromkeys(outside))

    def leaf(net, state, code):
        registered, assigned, reserved, blocked = counts.get(net, (0, 0, 0, 0))
        if state != 'LEGACY' and registered != (net.num_addresses if state == 'DELEGATED' else 0):
            raise Problem(409, 'HISTORY_INCOMPLETE')
        return {'cidr': str(net), 'state': state, 'department_code': code, 'registered': registered,
                'assigned': assigned, 'reserved': reserved, 'blocked': blocked}

    capacity = dict.fromkeys(roots, 0)
    candidates = []
    for root, net, state, code in rows:
        roots[root]['leaves'].append(leaf(net, state, code))
        capacity[root] += net.num_addresses
        if not selected or root == selected:
            candidates.append((net, state, code))
    if any(capacity[root] != root.num_addresses for root in roots):
        raise Problem(409, 'HISTORY_INCOMPLETE')
    recommendation = None
    if demand and candidates:
        match = recommend(candidates, demand)
        if match:
            # Each split adds one leaf. The budget is shared across roots.
            parent, source = next((r, n) for r, n, _, _ in rows if match.subnet_of(n))
            if len(rows) + match.prefixlen - source.prefixlen <= LIMIT:
                recommendation = {'cidr': str(match), 'root': str(parent), 'usable': usable(match)}
    history, cursor = _history(db, actor, vrf, at, before)
    return {**header, 'pools': list(roots.values()), 'legacy': [leaf(b, 'LEGACY', None) for b in outside],
            'demand': demand, 'recommendation': recommendation, 'history': history, 'next_before': cursor}
