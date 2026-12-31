"""Bounded audit reads in the caller's authorized, repeatable-read snapshot."""
from ipaddress import IPv4Network
import re

from psycopg.rows import dict_row

from auth.scopes import partition
from .inputs import Problem, check_keys, host
from .inventory import utc


PAGE_SIZE = 50


def _before(params, required):
    if any(type(value) is not str for value in params.values()):
        raise Problem()
    check_keys(params, required, ('before',))
    if 'before' not in params:
        return None
    value = params['before']
    if not re.fullmatch('[1-9][0-9]{0,18}', value) or int(value) >= 2**63:
        raise Problem()
    return int(value)


def _scope(actor, vrf, net=None):
    if 'audit' not in actor.actions:
        raise Problem(403, 'FORBIDDEN')
    rules = ((g.cidr, g.department_code) for g in actor.matching(vrf, 'audit') if 'read' in g.actions)
    parts = partition(rules, net)
    if not parts:
        raise Problem(404, 'NOT_FOUND')
    return parts


def _page(db, sql, args, key, times, now):
    with db.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(sql, dict(args, cap=PAGE_SIZE + 1)).fetchall()
    items = rows[:PAGE_SIZE]
    for row in items:
        for field in times:
            if row[field] is not None:
                row[field] = utc(row[field])
    return dict(as_of=utc(now), vrf=args['vrf'], items=items,
                next_before=items[-1][key] if len(rows) > PAGE_SIZE else None)


# Only approved interactive changes link an audit row to a request. The original
# department set includes the manager even when an allocation overrides it.
# Array containment rejects NULL department entries for restricted grants.
ADDRESS_SQL = """
SELECT a.id AS audit_id, c.change_id::text, c.payload->>'action' AS action,
       c.requester, c.approver, c.requested_at, c.approved_at, a.after_data->>'force' AS force,
       c.payload->>'ticket' AS ticket, a.reason, a.version,
       (c.payload->>'policy_version')::bigint AS policy_version,
       a.before_data->>'allocation' AS before, a.after_data->>'allocation' AS after,
       a.before_data->>'department_code' AS before_department,
       a.after_data->>'department_code' AS after_department, o.published_at,
       CASE WHEN c.payload->>'action'='RELEASE' THEN c.change_id::text
            WHEN c.payload->>'action' IN ('COMPENSATE', 'FINALIZE')
             AND pg_input_is_valid(coalesce(a.after_data->>'release_id', c.payload->>'release_id'), 'uuid')
            THEN coalesce(a.after_data->>'release_id', c.payload->>'release_id')::uuid::text END AS release_id
FROM ipam.audit a
JOIN ipam.change_request c ON c.audit_id=a.id
LEFT JOIN ipam.outbox o ON o.audit_id=a.id
WHERE a.address_id=%(aid)s AND c.approved_at IS NOT NULL
  AND (%(before)s::bigint IS NULL OR a.id < %(before)s::bigint)
  AND c.payload->>'vrf'=%(vrf)s AND c.payload->>'ip'=%(ip)s
  AND c.payload->>'action' IN ('ASSIGN','RESERVE','RELEASE','COMPENSATE','FINALIZE')
  AND jsonb_typeof(c.payload->'ticket')='string'
  AND pg_input_is_valid(c.payload->>'policy_version', 'bigint')
  AND a.before_data->>'allocation' IN ('FREE','ASSIGNED','RESERVED','BLOCKED')
  AND a.after_data->>'allocation' IN ('FREE','ASSIGNED','RESERVED','BLOCKED')
  AND jsonb_typeof(a.before_data->'department_code') IN ('string','null')
  AND jsonb_typeof(a.after_data->'department_code') IN ('string','null')
  AND (%(codes)s::text[] IS NULL OR (
       c.original_departments <@ %(codes)s::text[]
       AND a.before_data->>'department_code' = ANY(%(codes)s::text[])
       AND a.after_data->>'department_code' = ANY(%(codes)s::text[])
       AND (NOT a.before_data ? 'managing_department_code'
            OR a.before_data->>'managing_department_code' = ANY(%(codes)s::text[]))
       AND (NOT a.after_data ? 'managing_department_code'
            OR a.after_data->>'managing_department_code' = ANY(%(codes)s::text[]))
       AND (NOT c.payload ? 'department_code' OR c.payload->>'department_code' = ANY(%(codes)s::text[]))
  ))
ORDER BY a.id DESC LIMIT %(cap)s
"""


def address(db, actor, params):
    before = _before(params, ('vrf', 'ip'))
    vrf, ip = params['vrf'], params['ip']
    net = IPv4Network(host(ip))
    (_, codes), = _scope(actor, vrf, net)
    target = db.execute("""
        SELECT id, transaction_timestamp(), department_code, managing_department_code
        FROM ipam.ledger_at(%s,%s,transaction_timestamp()) WHERE history_complete
    """, (vrf, net)).fetchone()
    if not target:
        raise Problem(404, 'NOT_FOUND')
    aid, now, effective, managing = target
    if codes is not None and not {effective, managing} <= codes:
        raise Problem(404, 'NOT_FOUND')
    args = dict(vrf=vrf, ip=ip, aid=aid, before=before, codes=sorted(codes) if codes is not None else None)
    page = _page(db, ADDRESS_SQL, args, 'audit_id', ('requested_at', 'approved_at', 'published_at'), now)
    for item in page['items']:
        if item['force'] is None:
            del item['force']
    return dict(page, ip=ip)


EXPORT_SQL = """
SELECT id, job_id::text, actor, action, at, cidr::text, reason, row_count
FROM ipam.export_audit
WHERE vrf=%(vrf)s AND cidr <<= ANY(%(nets)s::cidr[])
  AND (%(before)s::bigint IS NULL OR id < %(before)s::bigint)
  AND action IN ('REQUESTED','READY','FAILED','DOWNLOADED')
ORDER BY id DESC LIMIT %(cap)s
"""


def exports(db, actor, params):
    before = _before(params, ('vrf',))
    vrf = params['vrf']
    # partition coalesces adjacent unrestricted grants into maximal CIDRs.
    # A whole export must fit inside one such block, not merely overlap it.
    nets = [net for net, codes in _scope(actor, vrf) if codes is None]
    now, = db.execute('SELECT transaction_timestamp()').fetchone()
    args = dict(vrf=vrf, nets=nets, before=before)
    return _page(db, EXPORT_SQL, args, 'id', ('at',), now)
