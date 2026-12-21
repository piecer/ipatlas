"""Recompute one slice of a committed /24 in the caller's read-only snapshot."""
from psycopg.rows import dict_row

_FIELDS = ('managing_department_code', 'using_department_code', 'department_code', 'allocation', 'activity')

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
    SELECT l.history_complete, count(p.members) AS memberships, (SELECT count(*) FROM published) AS group_count,
           bool_or(l.managing_department_code IS DISTINCT FROM p.managing_department_code) AS managing_department_code,
           bool_or(l.using_department_code IS DISTINCT FROM p.using_department_code) AS using_department_code,
           bool_or(l.department_code IS DISTINCT FROM p.department_code) AS department_code,
           bool_or(l.allocation IS DISTINCT FROM p.allocation) AS allocation,
           bool_or(l.activity IS DISTINCT FROM p.activity) AS activity
    FROM generate_series(0, %(size)s::int - 1) AS slot(n)
    LEFT JOIN ledger l ON l.ip = %(first)s::inet + slot.n
    LEFT JOIN published p ON get_bit(p.members, %(offset)s::int + slot.n) = 1
    GROUP BY slot.n, l.history_complete'''


def compare_block(db, vrf, net, generation, at):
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
    for row in rows:
        complete, memberships = row['history_complete'], row['memberships']
        # NULL means no ledger host. False is a host excluded by the publisher.
        counts['ledger_count'] += complete is True
        counts['history_incomplete_count'] += complete is False
        counts['published_count'] += memberships > 0
        if memberships > 1:
            counts['duplicate_count'] += 1
        elif not complete:
            counts['unexpected_count'] += memberships
        elif not memberships:
            counts['missing_count'] += 1
        elif any(row[key] for key in fields):
            counts['changed_count'] += 1
            for key in fields:
                fields[key] += row[key]
        else:
            counts['matched_count'] += 1
    counts['difference_count'] = sum(counts[key] for key in (
        'duplicate_count', 'unexpected_count', 'missing_count', 'changed_count'))
    return {**counts, 'field_differences': fields}
