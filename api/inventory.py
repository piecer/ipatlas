"""Point-in-time, scope-filtered reads. One repeatable-read transaction per request."""
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from auth.scopes import partition
from .inputs import AddressQuery, Problem, check_keys, host, network, timestamp


def utc(instant):
    return instant.astimezone(UTC).isoformat().replace('+00:00', 'Z')


def scope(actor, vrf, requested=None, action='read'):
    allowed = partition([(g.cidr, g.department_code) for g in actor.matching(vrf, action)], requested)
    if not allowed:
        raise Problem(404, 'NOT_FOUND')
    return allowed


def parameters(parts):
    # Parallel arrays preserve the per-network department set, including unrestricted NULL.
    return dict(nets=[net for net, _ in parts],
                departments=[None if codes is None else Jsonb(sorted(codes)) for _, codes in parts])


def public(row, departments):
    item = {k: utc(v) if isinstance(v, datetime) else v for k, v in row.items()
            if k not in ('id', 'history_complete', 'allowed_codes', 'release_id', 'eligible_at')}
    if row.get('release_id'):
        item['release_hold'] = dict(release_id=str(row['release_id']), eligible_at=utc(row['eligible_at']))
    item['ip'] = str(row['ip'])
    if item['matched_prefix'] is not None:
        item['matched_prefix'] = str(item['matched_prefix'])
    if departments is not None:
        for field in ('managing_department', 'using_department'):
            if item[field + '_code'] not in departments:
                item[field + '_code'] = item[field + '_name'] = None
    return item


# Scope and optional predicates are applied before LIMIT, including to partial /24s.
# Preserve the correlated range scan. Flattening this lateral query lets PG
# evaluate evidence over an entire VRF before applying the IP range as a join filter.
_ADDRESSES = """
SELECT r.*, n.codes AS allowed_codes, h.release_id, h.eligible_at
FROM unnest(%(nets)s::cidr[], %(departments)s::jsonb[]) AS n(cidr, codes)
{batches}
CROSS JOIN LATERAL (
    SELECT * FROM ipam.inventory_at(%(vrf)s, {network}, %(instant)s) OFFSET 0
) AS r
LEFT JOIN ipam.release_hold h ON r.allocation='BLOCKED' AND h.address_id=r.id AND h.released_at=r.valid_from
WHERE (n.codes IS NULL OR n.codes ? r.department_code)
  AND ((NOT r.history_complete AND %(include_gap)s) OR
       (r.history_complete
        AND (%(code)s::text IS NULL OR coalesce(r.department_code, '-') = %(code)s)
        AND (%(allocation)s::text IS NULL OR r.allocation = %(allocation)s)
        AND (%(activity)s::text IS NULL OR r.activity = %(activity)s)))
"""

ADDRESS_SQL = _ADDRESSES.format(batches='', network='n.cidr')

# inventory_at materializes host evidence before applying result filters.
# Walk the (vrf, ip) index to the next occupied /16 within each disjoint
# grant partition. Pass smaller partitions through without rounding up.
_PAGE_BATCHES = """
CROSS JOIN LATERAL (
    WITH RECURSIVE occupied(cidr) AS (
        (SELECT network(set_masklen(a.ip, 16)) FROM ipam.address a
         WHERE masklen(n.cidr) < 16 AND a.vrf=%(vrf)s
           AND a.ip BETWEEN host(n.cidr)::inet AND host(broadcast(n.cidr))::inet
         ORDER BY a.ip LIMIT 1)
        UNION ALL
        SELECT next_block.cidr FROM occupied o CROSS JOIN LATERAL (
            SELECT network(set_masklen(a.ip, 16)) AS cidr FROM ipam.address a
            WHERE a.vrf=%(vrf)s AND a.ip > host(broadcast(o.cidr))::inet
              AND a.ip <= host(broadcast(n.cidr))::inet
            ORDER BY a.ip LIMIT 1
        ) next_block
    )
    SELECT n.cidr WHERE masklen(n.cidr) >= 16
    UNION ALL SELECT cidr FROM occupied
) AS batch(cidr)
"""
_PAGED_ADDRESSES = _ADDRESSES.format(batches=_PAGE_BATCHES, network='batch.cidr')

# A broader management CIDR need not be dense. Bound the authorized,
# filtered rows used for cursor hashing, not the size of the address space.
MAX_SNAPSHOT_ROWS = 65_536

# Compare only this authorized result at the original instant. Changes to
# unrelated VRFs, rollup publication and unrelated transactions must not
# invalidate it. Hash fixed-size row digests in IP order, not one giant JSON.
# Materialize the digest too: on the last page the planner can estimate only
# one surviving IP and otherwise repeat the entire aggregate per returned row.
# Keep every column, including NULLs, in PostgreSQL's typed binary record.
# This avoids JSON construction and session-dependent timestamp formatting.
# The revision is internal to the short-lived cursor store, not a wire format.
PAGE_SQL = f"""
WITH hits AS MATERIALIZED ({_PAGED_ADDRESSES} LIMIT {MAX_SNAPSHOT_ROWS + 1}), revision AS MATERIALIZED (
    SELECT sha256(string_agg(sha256(pg_catalog.record_send(h)),
                             ''::bytea ORDER BY h.ip)) AS fingerprint, count(*) AS snapshot_rows FROM hits h
)
SELECT h.*, revision.fingerprint, revision.snapshot_rows FROM hits h CROSS JOIN revision
WHERE %(after)s::inet IS NULL OR h.ip > %(after)s::inet
ORDER BY h.ip LIMIT %(limit)s
"""


def _restrictions(db, actor, vrf, rows, instant):
    # As in workflow.snapshot, request authority must cover both departments.
    # No dependencies, policy kinds or identities are sent to the browser.
    targets = {r['id']: str(r['ip']) for r in rows if all(
        actor.allows('request', vrf, r['ip'], r[column])
        for column in ('department_code', 'managing_department_code'))}
    if not targets:
        return []
    flags = db.execute('''SELECT id,
        EXISTS (SELECT FROM ipam.release_blocker WHERE address_id=t.id),
        EXISTS (SELECT FROM ipam.allocation WHERE address_id=t.id AND valid_from > %s)
        FROM unnest(%s::bigint[]) t(id)''', (instant, list(targets)))
    return [{'ip': targets[aid], 'protected': protected, 'scheduled': scheduled}
            for aid, protected, scheduled in flags]


def addresses(db, actor, params, cursors):
    params = dict(params)
    token = params.pop('cursor', None)
    review = params.pop('review', None)
    q = AddressQuery.parse(params)
    if review is not None:
        if (review != 'true' or q.as_of or token is not None or q.network.prefixlen < 24
                or q.limit < q.network.num_addresses):
            raise Problem()
        if 'request' not in actor.actions:
            raise Problem(403, 'FORBIDDEN')
    if q.as_of and 'history' not in actor.actions:
        raise Problem(403, 'FORBIDDEN')
    parts = scope(actor, q.vrf, q.network, 'history' if q.as_of else 'read')
    binding = (actor.subject, actor.revision, parts)
    now, = db.execute('SELECT transaction_timestamp()').fetchone()
    if q.as_of and q.as_of > now:
        raise Problem()
    instant, after = (q.as_of or now, None) if token is None else cursors.position(token, binding, q)
    paged = q.network.num_addresses > q.limit
    sql = PAGE_SQL if paged else ADDRESS_SQL + ' ORDER BY r.ip LIMIT %(limit)s'
    with db.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(sql, dict(**parameters(parts), vrf=q.vrf, instant=instant,
                           include_gap=q.single and parts[0][1] is None, after=after, code=q.department_code,
                           allocation=q.allocation, activity=q.activity, limit=q.limit + 1)).fetchall()
    revision = None
    if paged:
        for row in rows:
            if row.pop('snapshot_rows') > MAX_SNAPSHOT_ROWS:
                raise Problem(429, 'RANGE_TOO_DENSE')
            revision = row.pop('fingerprint')
        if token is not None:
            cursors.resume(token, binding, q, revision)
    if q.single and not rows:
        raise Problem(404, 'NOT_FOUND')
    if q.single and not rows[0]['history_complete']:
        raise Problem(409, 'HISTORY_INCOMPLETE')
    items = [public(r, r['allowed_codes']) for r in rows[:q.limit]]
    if items and not q.as_of and 'request' in actor.actions:
        # Only annotate the authorized page. The root and other departments
        # are not needed to constrain the single-address editor.
        managed = {r[0] for r in db.execute('''SELECT id FROM ipam.address
            WHERE id=ANY(%s::bigint[]) AND pool_root IS NOT NULL''', ([r['id'] for r in rows[:q.limit]],))}
        for row, item in zip(rows[:q.limit], items, strict=True):
            if row['id'] in managed and actor.allows('request', q.vrf, row['ip'], row['managing_department_code']):
                item['pool_managed'] = True
    cursor = None
    if len(rows) > q.limit:
        cursor = cursors.issue(binding, q, revision, instant, items[-1]['ip'])
    page = dict(as_of=utc(instant), vrf=q.vrf, items=items, next_cursor=cursor)
    if review is not None:
        page['restrictions'] = _restrictions(db, actor, q.vrf, rows, instant)
    return page


# Include changes in ownership, names, quality and evidence. Inclusive observations
# expire one PostgreSQL timestamp tick *after* the 720-hour boundary.
HISTORY_TIMES = """
WITH target AS (
    SELECT id, vrf, ip FROM ipam.address WHERE vrf=%(vrf)s AND ip=%(ip)s
), assignments AS (
    SELECT l.* FROM ipam.allocation l JOIN target t ON t.id=l.address_id
), prefixes AS (
    SELECT p.* FROM ipam.prefix p JOIN target t ON p.vrf=t.vrf AND p.network::inet >>= t.ip
), observations AS (
    SELECT observed_at AS ts FROM ipam.observation_event o JOIN target t ON o.address_id=t.id
    UNION ALL SELECT seen_at FROM ipam.last_observation o JOIN target t ON o.address_id=t.id
    UNION ALL SELECT seen_at FROM ipam.observation_legacy o JOIN target t ON o.address_id=t.id
), boundaries(ts) AS (
    SELECT %(start)s::timestamptz
    UNION ALL SELECT unnest(ARRAY[valid_from,valid_to]) FROM assignments
    UNION ALL SELECT unnest(ARRAY[valid_from,valid_to]) FROM prefixes
    UNION ALL SELECT unnest(ARRAY[valid_from,valid_to]) FROM ipam.address_lifecycle l
              JOIN target t ON l.address_id=t.id
    UNION ALL SELECT unnest(ARRAY[valid_from,valid_to]) FROM ipam.policy_history WHERE vrf=%(vrf)s
    UNION ALL SELECT unnest(ARRAY[valid_from,valid_to]) FROM ipam.department_history
              WHERE code IN (SELECT department_code FROM assignments UNION SELECT department_code FROM prefixes)
    UNION ALL SELECT ts FROM observations
    UNION ALL SELECT ts + interval '720 hours 1 microsecond' FROM observations
    UNION ALL SELECT * FROM ipam.coverage_boundaries(%(vrf)s, %(ip)s)
), times AS (
    SELECT DISTINCT ts FROM boundaries WHERE ts >= %(start)s AND ts < %(end)s ORDER BY ts LIMIT 501
)
"""

TIMELINE = HISTORY_TIMES + """
SELECT times.ts, r.*, h.release_id, h.eligible_at
FROM times CROSS JOIN LATERAL ipam.inventory_at(%(vrf)s,%(net)s,times.ts) r
LEFT JOIN ipam.release_hold h ON r.allocation='BLOCKED' AND h.address_id=r.id AND h.released_at=r.valid_from
ORDER BY times.ts
"""


def history(db, actor, params):
    check_keys(params, ('vrf', 'ip', 'from', 'to'))
    vrf, ip = params['vrf'], host(params['ip'])
    start, end = timestamp(params['from']), timestamp(params['to'])
    net = IPv4Network(ip)
    (_, departments), = scope(actor, vrf, net, 'history')
    now, = db.execute('SELECT transaction_timestamp()').fetchone()
    if not start < end <= now or end - start > timedelta(days=366):
        raise Problem()
    with db.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(TIMELINE, dict(vrf=vrf, ip=ip, start=start, end=end, net=net)).fetchall()
    # Never reveal gaps or transition times belonging to a different department.
    if not rows or (departments is not None and any(
            not r['history_complete'] or r['department_code'] not in departments for r in rows)):
        raise Problem(404, 'NOT_FOUND')
    if len(rows) > 500:
        raise Problem(429, 'RANGE_TOO_DENSE')
    items = []
    for row in rows:
        stamp = utc(row.pop('ts'))
        item = public(row, departments) if row['history_complete'] else None
        if items and items[-1]['item'] == item:
            continue
        if items:
            items[-1]['to'] = stamp
        items.append({'from': stamp, 'to': utc(end), 'item': item,
                      'code': None if item else 'HISTORY_INCOMPLETE'})
    return dict(as_of=utc(now), vrf=vrf, ip=str(ip), items=items)


_BLOCKS = """
WITH ranges AS (
    SELECT * FROM unnest(%(nets)s::cidr[], %(departments)s::jsonb[]) AS n(cidr, codes)
), visible AS (
    SELECT block, managing_department_code, using_department_code, department_code,
           allocation, activity, CASE WHEN masklen(n.cidr) <= 24 THEN count
           ELSE bit_count(substring(members
               FROM (host(n.cidr)::inet - host(block)::inet)::int + 1
               FOR 1 << (32 - masklen(n.cidr)))) END AS count, n.codes
    FROM ranges n CROSS JOIN LATERAL (
        -- Every stored block is a /24. The two endpoints therefore give an
        -- exact btree range even for grants covering only part of a block.
        SELECT * FROM ipam.rollup
        WHERE generation=%(generation)s AND vrf=%(vrf)s
          AND block BETWEEN network(set_masklen(n.cidr::inet, 24))
                        AND network(set_masklen(broadcast(n.cidr), 24))
        OFFSET 0
    ) r
)
"""

_REGIONS = """
WITH visible AS (
    SELECT NULL::cidr AS block, managing_department_code, using_department_code, department_code,
           allocation, activity, count, n.codes
    FROM unnest(%(nets)s::cidr[], %(departments)s::jsonb[]) AS n(cidr, codes)
    CROSS JOIN LATERAL (
        SELECT * FROM ipam.rollup_region
        WHERE generation=%(generation)s AND vrf=%(vrf)s
          AND region BETWEEN network(set_masklen(n.cidr::inet, 16))
                         AND network(set_masklen(broadcast(n.cidr), 16))
        OFFSET 0
    ) r
)
"""

# A block drill-down must compare the same masked key as its parent group.
_GROUP_KEY = """CASE %(group)s::text
      WHEN 'block' THEN block::text
      WHEN 'managing' THEN CASE WHEN codes IS NULL OR codes ? managing_department_code THEN managing_department_code END
      WHEN 'using' THEN CASE WHEN codes IS NULL OR codes ? using_department_code THEN using_department_code END
      WHEN 'department' THEN department_code END"""
_GROUP_QUERY = """
, scoped AS (
    SELECT {key} AS key,
      allocation, activity, count
    FROM visible WHERE count > 0
      AND (codes IS NULL OR codes ? department_code)
      AND {predicate}
)
SELECT key, allocation, activity, sum(count)::bigint AS count FROM scoped
GROUP BY key, allocation, activity ORDER BY key, allocation, activity LIMIT 4097
"""
_GROUPS = _GROUP_QUERY.format(
    key=_GROUP_KEY, predicate="(%(code)s::text IS NULL OR coalesce(department_code, '-') = %(code)s)")
ROLLUPS = _BLOCKS + _GROUPS
REGION_ROLLUPS = _REGIONS + _GROUPS
_FILTERED_BLOCKS = _BLOCKS + _GROUP_QUERY.format(
    key='block::text', predicate=f"{_GROUP_KEY} IS NOT DISTINCT FROM NULLIF(%(code)s::text, '-')")
_DEPARTMENT_ROLES = ('department', 'managing', 'using')


def rollups(db, actor, params):
    check_keys(params, ('vrf',), ('cidr', 'group_by', 'department_code', 'names', 'filter_role'))
    vrf = params['vrf']
    group = params.get('group_by', 'department')
    filter_role = params.get('filter_role')
    if group not in (*_DEPARTMENT_ROLES, 'total', 'block'):
        raise Problem()
    if 'names' in params and (params['names'] != 'true' or group not in _DEPARTMENT_ROLES):
        raise Problem()
    if filter_role is not None and (group != 'block' or 'department_code' not in params
                                    or filter_role not in _DEPARTMENT_ROLES):
        raise Problem()
    parts = scope(actor, vrf, network(params['cidr']) if 'cidr' in params else None)
    head = db.execute('SELECT generation, as_of, transaction_timestamp() FROM ipam.rollup_head').fetchone()
    if not head:
        raise Problem(503, 'ROLLUP_NOT_READY')
    generation, instant, now = head
    # A partial grant always needs the original member masks; never round up.
    regional = group != 'block' and all(net.prefixlen <= 16 for net, _ in parts)
    sql = REGION_ROLLUPS if regional else ROLLUPS
    if filter_role is not None:
        sql = _FILTERED_BLOCKS
    with db.cursor(row_factory=dict_row) as cur:
        values = dict(vrf=vrf, generation=generation, **parameters(parts),
                      code=params.get('department_code'), group=filter_role or group)
        rows = cur.execute(sql, values).fetchall()
        if len(rows) > 4096:
            raise Problem(429, 'RANGE_TOO_DENSE')
        result = dict(as_of=utc(instant), generation=generation, lag_seconds=max(0, (now - instant).total_seconds()),
                      vrf=vrf, group_by=group, groups=rows, total=sum(r['count'] for r in rows))
        if 'names' in params:
            # Only masked output keys; history intervals cannot overlap for a code.
            codes = sorted({r['key'] for r in rows if r['key'] is not None})
            result['department_names'] = cur.execute("""
                SELECT code, name FROM ipam.department_history
                WHERE code = ANY(%s::text[]) AND tstzrange(valid_from, valid_to, '[)') @> %s
                ORDER BY code
            """, (codes, instant)).fetchall()
        return result
