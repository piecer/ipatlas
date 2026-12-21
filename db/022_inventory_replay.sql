-- Share the mandatory scope checks inside each inventory request. No cache
-- crosses query instants, caller permissions or ledger snapshots.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.inventory_at(text,cidr,timestamptz)'::regprocedure;
    PERFORM 'ipam.scope_issue(text,integer,timestamptz)'::regprocedure;
    PERFORM 'ipam.address_activity(bigint,timestamptz,text)'::regprocedure;
END $$;

-- The set-based path no longer calls evidence_at per host. Do not bypass
-- an installation's explicit revocation of that function from map readers.
CREATE FUNCTION ipam.require_evidence_reader() RETURNS void
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT has_function_privilege('ipam.evidence_at(bigint,timestamptz)'::regprocedure, 'EXECUTE') THEN
        RAISE EXCEPTION 'permission denied for function evidence_at' USING ERRCODE = '42501';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION ipam.inventory_at(p_vrf text, p_network cidr, p_at timestamptz)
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
    WITH hosts AS MATERIALIZED (
        SELECT a.* FROM ipam.ledger_at(p_vrf, p_network, p_at) a
        CROSS JOIN ipam.require_evidence_reader()
    ), matches AS MATERIALIZED (
        SELECT a.id, s.scope_id, s.freshness_seconds
        FROM hosts a JOIN ipam.observation_scope s
          ON s.vrf = a.vrf AND s.network::inet >>= a.ip AND s.mandatory
    ), checks AS MATERIALIZED (
        SELECT s.scope_id, c.issue
        FROM (SELECT DISTINCT scope_id, freshness_seconds FROM matches) s
        CROSS JOIN LATERAL ipam.scope_issue(s.scope_id, s.freshness_seconds, p_at) c
    ), decisions AS (
        -- A NULL issue with a match is healthy. No match is NO_SCOPE.
        SELECT m.id, min(c.issue) AS problem
        FROM matches m JOIN checks c USING (scope_id) GROUP BY m.id
    )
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
    FROM hosts a LEFT JOIN decisions d ON d.id = a.id
    CROSS JOIN LATERAL ipam.address_activity(a.id, p_at,
        CASE WHEN d.id IS NULL THEN 'NO_SCOPE' ELSE d.problem END) e
$$;
COMMIT;
