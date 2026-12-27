"""Read-only diagnostics for proposed observation scopes in the caller's snapshot."""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256

from psycopg import sql

MAX_ADDRESS_SCOPES = 32


def required_filter(policy):
    # Installations without 025 have no replacement table or window function.
    return sql.SQL('AND NOT isempty(ipam.scope_window(scope_id,%s))' if policy else '')


def block_limits(block, hosts, weights):
    """Count requirements on real hosts, once per scope in each containing slice."""
    depths = {}
    suggested = None

    def visit(net, inherited, lo, hi):
        nonlocal suggested
        if lo == hi:
            return 0  # Neither this prefix nor its descendants cover any inventory.
        local = weights[net]
        if net.prefixlen == 32:
            depths[hosts[lo]] = inherited + local
        else:
            left, right = net.subnets()
            mid = bisect_left(hosts, right.network_address, lo, hi)
            # Pass ancestors down both paths but add only the disjoint local counts back up.
            children = visit(left, inherited + local, lo, mid) + visit(right, inherited + local, mid, hi)
            local += children
            if inherited + local > MAX_ADDRESS_SCOPES:
                # Every non-empty slice at this common prefix length must fit.
                suggested = max(suggested or 0, net.prefixlen + 1)
        return local

    ancestors = sum(weights[block.supernet(new_prefix=p)] for p in range(block.prefixlen)) if hosts else 0
    distinct = ancestors + visit(block, ancestors, 0, len(hosts))
    excessive = sum(n > MAX_ADDRESS_SCOPES for n in depths.values())
    if not hosts:
        status = 'EMPTY_BLOCK'
    elif excessive:
        status, suggested = 'ADDRESS_LIMIT_EXCEEDED', None
    elif suggested:
        status = 'NARROW_BLOCK'
    else:
        status = 'WITHIN_LIMIT'
    return {'cidr': str(block), 'address_count': len(hosts), 'scope_count': distinct,
            'max_scopes_per_ip': max(depths.values(), default=None), 'over_limit_ip_count': excessive,
            'status': status, 'suggested_prefix': suggested}, depths


def diagnostic_limits(db, vrf, proposed):
    # Coverage samples historically need no address grant. Never infer a safe
    # count from missing columns or an inventory filtered by row policies.
    unchecked = {'status': 'NOT_CHECKED', 'scope_limit': MAX_ADDRESS_SCOPES}
    visible, policy, at = db.execute('''SELECT has_column_privilege('ipam.address','vrf','SELECT')
        AND has_column_privilege('ipam.address','ip','SELECT')
        AND NOT row_security_active('ipam.address') AND NOT row_security_active('ipam.observation_scope')
        AND (history IS NULL OR (has_column_privilege(history,'old_scope','SELECT')
             AND has_column_privilege(history,'effective_at','SELECT') AND NOT row_security_active(history))),
        history IS NOT NULL, statement_timestamp()
        FROM (SELECT to_regclass('ipam.scope_replacement') AS history) config''').fetchone()
    if not visible:
        return unchecked

    # Even a new /32 can push a /24 over the limit without overlapping another
    # scope. Group equal networks, not sources: every scope ID counts once.
    window = proposed.supernet(new_prefix=24) if proposed.prefixlen > 24 else proposed
    query = sql.SQL('''SELECT network, count(*) FROM ipam.observation_scope
        WHERE vrf=%s AND mandatory AND network::inet && %s::inet {} GROUP BY network''').format(required_filter(policy))
    weights = Counter(dict(db.execute(query, (vrf, window, at) if policy else (vrf, window))))
    # Recheck with both read locks held. NULL means filtered; an empty array is a real empty ledger.
    (hosts,), = db.execute('''SELECT CASE WHEN NOT row_security_active('ipam.address')
        AND NOT row_security_active('ipam.observation_scope') THEN ARRAY(
            SELECT ip FROM ipam.address WHERE vrf=%s AND ip BETWEEN %s AND %s ORDER BY ip
        ) END''', (vrf, window.network_address, window.broadcast_address)).fetchall()
    if hosts is None:
        return unchecked
    weights[proposed] += 1
    blocks = []
    affected_count, peak = 0, None
    start = 0
    for block in window.subnets(new_prefix=24):
        end = bisect_right(hosts, block.broadcast_address, start)
        report, depths = block_limits(block, hosts[start:end], weights)
        blocks.append(report)
        for ip, n in depths.items():
            if ip in proposed:
                affected_count += 1
                peak = max(peak or 0, n)
        start = end
    ok = affected_count > 0 and all(b['status'] == 'WITHIN_LIMIT' for b in blocks)
    return {'status': 'WITHIN_LIMIT' if ok else 'REVIEW', 'scope_limit': MAX_ADDRESS_SCOPES,
            'address_count': affected_count, 'max_scopes_per_ip': peak, 'blocks': blocks}


def sample_report(db, args, net, raw, *, overlap):
    """Check the exact bytes read by the CLI against its validated proposal."""
    from connectors.ingest import Scope
    from connectors.preview import inspect_sample

    (at,) = db.execute('SELECT clock_timestamp()').fetchone()
    scope = Scope(args.scope, args.source, args.vrf, args.evidence_type, net, at)
    counts = inspect_sample(db, raw, scope=scope, kind=args.kind)
    return {'operation': args.operation, 'kind': args.kind, 'scope_id': args.scope, 'sha256': sha256(raw).hexdigest(),
            'diagnostic_limits': diagnostic_limits(db, args.vrf, net),
            'overlaps_mandatory': overlap, 'freshness_seconds': args.freshness_seconds, **counts}
