"""Recompute one slice of a committed /24 in the caller's read-only snapshot."""
from psycopg.rows import dict_row

_FIELDS = ('managing_department_code', 'using_department_code', 'department_code', 'allocation', 'activity')
_LEDGER_STATUS = {True: 'COMPLETE', False: 'INCOMPLETE', None: 'ABSENT'}

# Compare membership, not just group counts: exchanging two bits can leave every
# total unchanged. Neither department values nor raw bitmaps leave PostgreSQL.
_COMPARE = '''
    WITH published AS MATERIALIZED (
        SELECT managing_department_code, using_department_code, department_code, allocation, activity, members
        FROM ipam.rollup
        WHERE generation=%(generation)s AND vrf=%(vrf)s AND block=%(block)s
          AND bit_count(substring(members FROM %(offset)s::int + 1 FOR %(size)s::int)) > 0
        LIMIT 257
    ), ledger AS MATERIALIZED (
        SELECT ip, history_complete, managing_department_code, using_department_code, department_code, allocation, activity
        FROM ipam.inventory_at(%(vrf)s, %(net)s, %(at)s)
    )
    SELECT slot.n AS slot_index, l.history_complete, count(p.members) AS memberships,
           (SELECT count(*) FROM published) AS group_count,
           bool_or(l.managing_department_code IS DISTINCT FROM p.managing_department_code) AS managing_department_code,
           bool_or(l.using_department_code IS DISTINCT FROM p.using_department_code) AS using_department_code,
           bool_or(l.department_code IS DISTINCT FROM p.department_code) AS department_code,
           bool_or(l.allocation IS DISTINCT FROM p.allocation) AS allocation,
           bool_or(l.activity IS DISTINCT FROM p.activity) AS activity
    FROM generate_series(0, %(size)s::int - 1) AS slot(n)
    LEFT JOIN ledger l ON l.ip = %(first)s::inet + slot.n
    LEFT JOIN published p ON get_bit(p.members, %(offset)s::int + slot.n) = 1
    GROUP BY slot.n, l.history_complete
    ORDER BY slot.n'''


def compare_block(db, vrf, net, generation, at, *, details=False, include_matches=False):
    """Use the publisher's history rule, retaining missing and stray members separately."""
    if net.version != 4 or net.prefixlen < 24:
        raise ValueError('expected one IPv4 /24 or smaller block')
    block = net.supernet(new_prefix=24)
    params = {'generation': generation, 'vrf': vrf, 'at': at, 'net': net, 'block': block,
              'first': net.network_address, 'size': net.num_addresses,
              'offset': int(net.network_address) - int(block.network_address)}
    with db.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(_COMPARE, params).fetchall()
    # A valid /24 can have at most 256 nonempty groups. Never use a truncated comparison.
    if len(rows) != net.num_addresses or rows[0]['group_count'] > 256:
        raise ValueError('invalid rollup cardinality')
    fields = dict.fromkeys(_FIELDS, 0)
    counts = {'ledger_count': 0, 'history_incomplete_count': 0, 'published_count': 0,
              'matched_count': 0, 'missing_count': 0, 'unexpected_count': 0, 'duplicate_count': 0, 'changed_count': 0}
    issues, matches = [], []
    for row in rows:
        complete, memberships = row['history_complete'], row['memberships']
        # NULL means no ledger host. False is a host excluded by the publisher.
        counts['ledger_count'] += complete is True
        counts['history_incomplete_count'] += complete is False
        counts['published_count'] += memberships > 0
        # Preserve history gaps even when the publication correctly excluded
        # the host. A published gap gets just one issue, with both facts.
        changed = []
        if memberships > 1:
            reason = 'DUPLICATE'
        elif not complete and memberships:
            reason = 'UNEXPECTED'
        elif complete is None:
            continue  # Neither a ledger host nor a published member.
        elif not complete:
            reason = 'HISTORY_INCOMPLETE'
        elif not memberships:
            reason = 'MISSING'
        else:
            changed = [key for key in _FIELDS if row[key]]
            if not changed:
                counts['matched_count'] += 1
                if include_matches:
                    matches.append(str(net.network_address + row['slot_index']))
                continue
            reason = 'CHANGED'
            for key in changed:
                fields[key] += 1
        if reason != 'HISTORY_INCOMPLETE':
            counts[reason.lower() + '_count'] += 1
        if details:
            issues.append({'ip': str(net.network_address + row['slot_index']), 'reason': reason,
                           'ledger_status': _LEDGER_STATUS[complete],
                           'published_memberships': memberships, 'changed_fields': changed})
    counts['difference_count'] = sum(counts[key] for key in (
        'duplicate_count', 'unexpected_count', 'missing_count', 'changed_count'))
    result = {**counts, 'field_differences': fields}
    if details:
        result['details'] = issues
    if include_matches:
        result['matched_ips'] = matches
    return result
