"""Receipt linkage for a dedicated, portal-managed small site, inside preflight.snapshot."""
from workflow import DIRECT

# Match the common envelope emitted by workflow._apply._record_event. A missing
# field yields SQL NULL, which must not be counted as a successful link.
_LINKS = '''
WITH setup AS (
    SELECT request_id::text AS trace, actor, op, target, at, after_data AS result
    FROM ipam.access_audit WHERE op IN ('create_pool','expand_vrf')
), releases AS (
    SELECT h.address_id, a.version, h.release_id::text AS release_id
    FROM ipam.release_hold h JOIN ipam.change_request c ON c.change_id=h.release_id
    JOIN ipam.audit a ON a.id=c.audit_id AND a.address_id=h.address_id AND a.changed_at=h.released_at
    WHERE c.payload->>'action'='RELEASE' AND a.after_data->>'action'='RELEASE'
      AND a.after_data->>'change_id'=h.release_id::text AND a.after_data->>'release_id'=h.release_id::text
), timeline AS (
    -- Sort once rather than scanning all publication receipts for every ACK.
    -- At equal instants count ACKs after the opening edge and before the closing edge.
    SELECT audit_id, as_of, count(audit_id) OVER (ORDER BY instant, edge) AS pos
    FROM (
        SELECT audit_id, NULL::timestamptz AS as_of, published_at AS instant, 1 AS edge
        FROM ipam.outbox WHERE published_at IS NOT NULL
        UNION ALL
        SELECT NULL, p.as_of, b.instant, b.edge
        FROM ipam.observation_audit p CROSS JOIN ipam.rollup_head h
        CROSS JOIN LATERAL (VALUES (p.as_of,0),(p.at,2)) b(instant,edge)
        WHERE p.operation='publish' AND p.at BETWEEN p.as_of AND %(checked)s
          AND p.generation<=h.generation AND p.as_of<=h.as_of
          AND (p.generation<h.generation OR p.as_of=h.as_of)
    ) points
), receipts AS (
    SELECT as_of, min(pos) AS before_open, max(pos) AS through_close
    FROM timeline WHERE as_of IS NOT NULL GROUP BY as_of HAVING min(pos)<max(pos)
), coverage AS (
    -- The latest covering as_of must include the change, even if receipt intervals overlap.
    SELECT ack.pos, max(as_of) AS as_of FROM receipts
    CROSS JOIN LATERAL generate_series(before_open+1,through_close) ack(pos)
    GROUP BY ack.pos
), links AS (
    SELECT a.id, a.after_data AS data, a.version, a.actor, a.changed_at,
           a.policy_vrf, a.address_id, host(s.ip) AS ip, coalesce(s.vrf,a.policy_vrf) AS vrf,
           c.change_id, c.requester, c.requested_at, c.approver, c.approved_at, c.payload, c.diff_hash, c.affected_count,
           r.release_id, d.trace, d.actor AS admin, d.target, d.op, d.at AS admin_at, d.result,
           o.event, o.published_at, p.as_of AS covered_as_of,
           CASE WHEN o.event->>'recorded_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{6})?Z$'
                     AND pg_input_is_valid(o.event->>'recorded_at','timestamptz')
                THEN (o.event->>'recorded_at')::timestamptz END AS recorded_at
    FROM ipam.audit a
    LEFT JOIN ipam.address s ON s.id=a.address_id
    LEFT JOIN ipam.change_request c ON c.audit_id=a.id
    LEFT JOIN releases r ON r.address_id=a.address_id
        AND r.version=CASE WHEN a.after_data->>'action'='RELEASE' THEN a.version ELSE a.version-1 END
    LEFT JOIN setup d ON a.after_data->>'request_id'=d.trace
    LEFT JOIN ipam.outbox o ON o.audit_id=a.id
    LEFT JOIN timeline t ON t.audit_id=a.id
    LEFT JOIN coverage p ON p.pos=t.pos
)
SELECT count(*), (SELECT count(*) FROM ipam.outbox), (SELECT count(*) FROM setup),
       count(*) FILTER (WHERE
           data->>'result'='APPLIED' AND data->'version'=to_jsonb(version) AND data->'vrf'=to_jsonb(vrf)
           AND event->'schema_version'='1'::jsonb AND event->'event_id'=to_jsonb(id)
           AND event->'version'=to_jsonb(version) AND event->'vrf'=to_jsonb(vrf)
           -- stamp() emits UTC with either zero or six fractional digits.
           AND event->>'effective_at'=coalesce(payload->>'valid_from',
               replace(to_char(changed_at,'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'.000000Z','Z'))
           AND recorded_at BETWEEN changed_at AND coalesce(published_at,%(checked)s)
           AND changed_at<=%(checked)s
           AND (published_at IS NULL OR changed_at<=covered_as_of)
           AND CASE WHEN address_id IS NOT NULL THEN
               event->>'subject_type'='address' AND event->'subject_id'=to_jsonb(address_id)
               AND data->>'ip'=ip AND payload->>'ip'=ip AND event->>'affected_cidr'=ip||'/32'
               AND payload->'address_version'=to_jsonb(version-1)
               AND CASE WHEN data->>'action'='RELEASE' THEN release_id=change_id::text
                        WHEN data->>'action' IN ('FINALIZE','COMPENSATE') THEN
                            data->>'release_id'=release_id AND payload->>'release_id'=release_id
                        ELSE data->>'action' IN ('ASSIGN','RESERVE') END
           ELSE
               event->>'subject_type'='policy' AND event->'subject_id'=to_jsonb(policy_vrf)
               AND data->'expected_policy_version'=to_jsonb(version-1)
               AND (data->>'action'<>'POOL_MOVE' OR (jsonb_typeof(payload->'destination')='string'
                    AND data->'destination'=payload->'destination'))
               AND event->>'affected_cidr'=CASE data->>'action'
                   WHEN 'POOL_MOVE' THEN data->>'root' WHEN 'EXPAND_VRF' THEN data->>'scope'
                   ELSE data->>'cidr' END
           END
           AND CASE WHEN change_id IS NOT NULL THEN
               NOT (data ? 'request_id' OR data ? 'mode') AND data->>'change_id'=change_id::text
               AND event->>'trace_id'=change_id::text AND data->>'diff_hash'=diff_hash
               AND data->>'requester'=requester AND data->>'approver'=approver AND approved_at=changed_at
               AND data->>'requested_at'=replace(to_char(requested_at,'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'.000000Z','Z')
               AND data->'affected_count'=to_jsonb(affected_count) AND payload->>'vrf'=vrf
               AND data->>'ticket'=payload->>'ticket' AND data->>'action'=payload->>'action'
               AND data->'expected_policy_version'=payload->'policy_version'
               AND (address_id IS NOT NULL OR (data->>'cidr'=payload->>'cidr'
                    AND (data->>'action'='DELEGATE' OR left(data->>'action',5)='POOL_')))
               AND CASE WHEN approver=%(direct)s THEN requester='access' AND actor='access'
                        ELSE actor=approver AND approver ~ '^[a-z][a-z0-9_-]{0,31}$' END
           ELSE
               policy_vrf IS NOT NULL AND data->>'mode'='ADMIN_DIRECT' AND actor='access' AND admin=actor
               AND admin_at BETWEEN recorded_at AND coalesce(published_at,%(checked)s)
               AND NOT (data ? 'change_id' OR data ? 'approver' OR data ? 'requester')
               AND data->>'request_id'=trace AND event->>'trace_id'=trace AND target=vrf
               AND result->>'vrf'=vrf AND result->'policy_version'=to_jsonb(version)
               AND ((op='create_pool' AND data->>'action'='POOL_REGISTER' AND result->>'cidr'=data->>'cidr'
                     AND result->>'ticket'=data->>'ticket')
                    OR (op='expand_vrf' AND data->>'action'='EXPAND_VRF' AND result->>'scope'=data->>'scope'))
           END)
FROM links
'''

# Reconcile independent populations, not just rows surviving an inner join.
# Address versions start at zero. VRF creation starts at one without an event.
_VERSIONS = '''
WITH changes AS (
    SELECT address_id, count(*) AS n, max(version) AS last FROM ipam.audit
    WHERE address_id IS NOT NULL GROUP BY address_id
), policies AS (
    SELECT vrf, count(*) AS n, min(version) AS first, max(version) AS last
    FROM ipam.policy_history GROUP BY vrf
)
SELECT EXISTS (SELECT FROM ipam.address s LEFT JOIN changes c ON s.id=c.address_id
               WHERE s.version<>coalesce(c.n,0) OR s.version<>coalesce(c.last,0))
    OR EXISTS (SELECT FROM ipam.vrf v LEFT JOIN policies p USING(vrf)
               WHERE p.n IS NULL OR p.first<>1 OR p.last<>p.n)
    OR EXISTS (SELECT FROM ipam.policy_history h FULL JOIN
                   (SELECT policy_vrf,version,changed_at FROM ipam.audit WHERE policy_vrf IS NOT NULL) a
               ON a.policy_vrf=h.vrf AND a.version=h.version
               WHERE h.version IS NULL OR (h.version=1 AND a.version IS NOT NULL)
                  OR (h.version>1 AND h.valid_from IS DISTINCT FROM a.changed_at))
'''


def inspect_changes(db, checked, issues):
    params = {'checked': checked, 'direct': DIRECT}
    pending, expired, approved, single, future = db.execute('''
        SELECT count(*) FILTER (WHERE audit_id IS NULL AND expires_at>%(checked)s),
               count(*) FILTER (WHERE audit_id IS NULL AND expires_at<=%(checked)s),
               count(*) FILTER (WHERE audit_id IS NOT NULL AND approver<>%(direct)s),
               count(*) FILTER (WHERE audit_id IS NOT NULL AND approver=%(direct)s),
               bool_or(requested_at>%(checked)s)
        FROM ipam.change_request''', params).fetchone()
    audits, events, admin, linked = db.execute(_LINKS, params).fetchone()
    if pending:
        issues.append('OPEN_CHANGES')
    if future or not (approved + single + admin == audits == events == linked) or db.execute(_VERSIONS).fetchone()[0]:
        issues.append('CHANGE_AUDIT_MISMATCH')
    return {'pending': pending, 'expired': expired, 'approved': approved, 'single_operator': single,
            'admin_direct': admin, 'audits': audits, 'events': events, 'linked': linked}
