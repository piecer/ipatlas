"""Current, authorized keyset pages of individual IP requests, not approval decisions."""
from workflow.pools import permitted

from .inputs import Problem, check_keys
from .inventory import parameters, scope, utc

# ledger_at supplies the same ownership and completeness fields as inventory_at
# without computing observations. Keep the lookup correlated to a single /32.
# Scope partitions are disjoint; never combine department grants across IPs.
_PAGE = '''
SELECT c.change_id, c.requester, c.payload->>'action', host(i.ip),
       c.requested_at, c.expires_at, c.audit_id, c.payload->>'force'
FROM ipam.change_request c
JOIN unnest(%(nets)s::cidr[], %(departments)s::jsonb[]) AS n(net, codes)
  ON (c.payload->>'ip')::inet <<= n.net
CROSS JOIN LATERAL (
    SELECT id, ip, department_code, managing_department_code, history_complete
    FROM ipam.ledger_at(%(vrf)s, (c.payload->>'ip')::cidr, %(at)s) OFFSET 0
) i
LEFT JOIN ipam.release_hold h ON h.address_id=i.id AND h.release_id=(c.payload->>'release_id')::uuid
LEFT JOIN ipam.change_request original ON original.change_id=h.release_id
WHERE c.payload->>'vrf'=%(vrf)s
  AND c.payload->>'action' IN ('ASSIGN','RESERVE','RELEASE','FINALIZE','COMPENSATE')
  AND (%(whole_scope)s OR NOT (c.payload ? 'force'))
  AND c.requested_at <= %(ceiling)s
  AND (%(before)s::timestamptz IS NULL OR (c.requested_at,c.change_id) < (%(before)s,%(key)s::uuid))
  AND ((%(mine)s AND c.requester=%(subject)s) OR
       (NOT %(mine)s AND c.requester<>%(subject)s AND c.audit_id IS NULL AND c.expires_at>%(at)s))
  AND i.history_complete AND host(i.ip)=c.payload->>'ip'
  AND (n.codes IS NULL OR (
       n.codes ? i.department_code AND n.codes ? i.managing_department_code
       AND (NOT (c.payload ? 'department_code') OR n.codes ? (c.payload->>'department_code'))
       AND NOT EXISTS (
           SELECT FROM unnest(c.original_departments || original.original_departments) AS d(code)
           WHERE d.code IS NULL OR NOT (n.codes ? d.code))))
ORDER BY c.requested_at DESC, c.change_id DESC LIMIT 21
'''


def page(db, actor, params, cursors):
    check_keys(params, ('vrf', 'box'), ('cursor',))
    vrf, box = params['vrf'], params['box']
    if box not in ('mine', 'review'):
        raise Problem()
    action = 'request' if box == 'mine' else 'approve'
    token = params.get('cursor')
    binding = ('changes', actor.subject, actor.revision)
    query = (vrf, box)
    if token:
        # Reject a different identity, directory revision or box before scope lookup.
        cursors.position(token, binding, query)
    if action not in actor.actions:
        raise Problem(403, 'FORBIDDEN')
    parts = scope(actor, vrf, action=action)
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    policy = db.execute('''SELECT version FROM ipam.policy_history
                           WHERE vrf=%s AND tstzrange(valid_from,valid_to,'[)') @> %s''', (vrf, at)).fetchone()
    if not policy:
        raise Problem(409, 'HISTORY_INCOMPLETE')
    ceiling, (before, key) = cursors.resume(token, binding, query, policy) if token else (at, (None, None))
    rows = db.execute(_PAGE, {**parameters(parts), 'vrf': vrf, 'at': at, 'ceiling': ceiling,
                              'whole_scope': permitted(actor, vrf, action),
                              'mine': box == 'mine', 'subject': actor.subject, 'before': before, 'key': key}).fetchall()
    items = [{'change_id': str(ident), 'requester': requester, 'action': kind, 'ip': ip,
              **({'force': force} if force is not None else {}),
              'requested_at': utc(start), 'expires_at': utc(end),
              'status': 'APPLIED' if audit is not None else 'EXPIRED' if end <= at else 'PENDING'}
             for ident, requester, kind, ip, start, end, audit, force in rows[:20]]
    cursor = None
    if len(rows) > 20:
        cursor = cursors.issue(binding, query, policy, ceiling, (rows[19][4], rows[19][0]))
    return {'as_of': utc(at), 'vrf': vrf, 'box': box, 'items': items, 'next_cursor': cursor}
