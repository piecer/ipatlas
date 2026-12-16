-- Authoritative point-in-time decision, shared by HTTP, approval and projection.
BEGIN;
-- Effective-time transitions used to split a single address's timeline.
CREATE FUNCTION ipam.coverage_boundaries(p_vrf text, p_ip inet)
RETURNS SETOF timestamptz LANGUAGE sql STABLE AS $$
    SELECT unnest(ARRAY[c.start_at, c.start_at + interval '720 hours',
        c.end_at + interval '1 microsecond', c.end_at + interval '720 hours 1 microsecond',
        c.end_at + make_interval(secs => s.freshness_seconds) + interval '1 microsecond'])
    FROM ipam.observation_scope s JOIN ipam.coverage_interval c USING (scope_id)
    WHERE s.vrf = p_vrf AND s.network::inet >>= p_ip AND s.mandatory
$$;

CREATE FUNCTION ipam.inventory_at(p_vrf text, p_network cidr, p_at timestamptz)
RETURNS TABLE (
    id bigint, vrf text, ip inet, address_version bigint, policy_version bigint,
    managing_department_code text, managing_department_name text,
    using_department_code text, using_department_name text,
    department_code text, department text, origin text, matched_prefix cidr,
    allocation text, purpose text, valid_from timestamptz, valid_to timestamptz,
    history_complete boolean, last_seen timestamptz, source text, covered boolean,
    activity text, coverage_reason text, reason text, seen_during_assignment boolean,
    future_reserved boolean
) LANGUAGE sql STABLE AS $$
    SELECT a.id, a.vrf, a.ip, a.address_version, a.policy_version,
           a.managing_department_code, a.managing_department_name,
           a.using_department_code, a.using_department_name,
           a.department_code, a.department, a.origin, a.matched_prefix,
           a.allocation, nullif(a.purpose, ''), a.valid_from, a.valid_to, a.history_complete,
           e.last_seen, e.source, e.covered, e.activity, e.coverage_reason,
           CASE
               WHEN e.activity = 'UNKNOWN' THEN 'COVERAGE_GAP'
               WHEN a.allocation = 'ASSIGNED' AND e.activity = 'QUIET' THEN 'ASSIGNED_QUIET'
               WHEN e.activity = 'SEEN' AND (
                   (a.allocation = 'ASSIGNED' AND e.last_seen < a.valid_from) OR
                   (a.allocation = 'FREE' AND EXISTS (
                       SELECT FROM ipam.allocation previous
                       WHERE previous.address_id = a.id AND previous.state = 'ASSIGNED'
                         AND previous.valid_from <= e.last_seen AND previous.valid_to > e.last_seen
                   ))
               ) THEN 'PREVIOUS_ALLOCATION'
               WHEN e.activity = 'SEEN' AND a.allocation = 'FREE' THEN 'UNALLOCATED_SEEN'
               WHEN e.activity = 'SEEN' AND a.allocation IN ('RESERVED','BLOCKED') THEN 'POLICY_SEEN'
           END,
           coalesce(a.allocation = 'ASSIGNED' AND e.last_seen >= a.valid_from, false),
           EXISTS (SELECT FROM ipam.allocation r WHERE r.address_id = a.id
                   AND r.state = 'RESERVED' AND r.valid_from > p_at)
    FROM ipam.ledger_at(p_vrf, p_network, p_at) a
    CROSS JOIN LATERAL ipam.evidence_at(a.id, p_at) e
$$;
COMMIT;
