-- Upgrade 013 in place. Preserve the original owner, EXECUTE grants and
-- publication transaction; only the per-scope replay check changes.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.refresh_rollup_bulk(timestamptz)'::regprocedure;
END $$;

CREATE OR REPLACE FUNCTION ipam.refresh_rollup_bulk(p_as_of timestamptz) RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, ipam AS $$
DECLARE
    next_generation bigint;
    pending bigint[];
    expected_total bigint;
    written_total bigint;
    acknowledged bigint;
    empty_mask CONSTANT bit(256) := B'0'::bit(256);
    full_mask CONSTANT bit(256) := ~empty_mask;
    window_start timestamptz;
BEGIN
    LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF p_as_of IS NULL OR NOT isfinite(p_as_of)
       OR EXISTS (SELECT FROM ipam.rollup_head WHERE as_of > p_as_of) THEN
        RAISE EXCEPTION 'invalid or stale rollup time' USING ERRCODE = '22023';
    END IF;
    window_start := p_as_of - interval '720 hours';

    SELECT ARRAY(
        SELECT o.audit_id FROM ipam.outbox o JOIN ipam.audit a ON a.id = o.audit_id
        WHERE o.published_at IS NULL AND a.changed_at <= p_as_of
        ORDER BY o.audit_id LIMIT 1024 FOR UPDATE OF o SKIP LOCKED
    ) INTO pending;
    DELETE FROM ipam.rollup_head RETURNING generation + 1 INTO next_generation;
    next_generation := coalesce(next_generation, 1);
    INSERT INTO ipam.rollup_head(generation, as_of) VALUES (next_generation, p_as_of);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rollup head not written' USING ERRCODE = '23514';
    END IF;

    -- One source snapshot. Only the activity decision needs the latest sample:
    -- max(seen_at <= as_of) >= window_start iff any sample is in the closed
    -- window. Include displaced legacy values and events behind future maxima.
    WITH recent AS (
        SELECT DISTINCT ON (address_id) address_id FROM (
            (SELECT address_id FROM ipam.last_observation
             WHERE seen_at BETWEEN window_start AND p_as_of ORDER BY address_id)
            UNION ALL
            (SELECT address_id FROM ipam.observation_event
             WHERE observed_at BETWEEN window_start AND p_as_of ORDER BY address_id)
            UNION ALL
            (SELECT address_id FROM ipam.observation_legacy
             WHERE seen_at BETWEEN window_start AND p_as_of ORDER BY address_id)
        ) samples ORDER BY address_id
    ), hosts AS (
        -- Non-overlap constraints give at most one lifecycle and allocation.
        -- Retain the common index order for merge append / merge joins, so
        -- dense inputs need not build address-sized hash tables or a sample sort.
        SELECT a.vrf, a.ip, l.department_code AS override_code, l.state,
               r.address_id IS NOT NULL AS seen
        FROM ipam.address a
        JOIN ipam.address_lifecycle c ON c.address_id = a.id
            AND c.valid_from <= p_as_of AND (c.valid_to IS NULL OR c.valid_to > p_as_of)
        LEFT JOIN ipam.allocation l ON l.address_id = a.id
            AND l.valid_from <= p_as_of AND (l.valid_to IS NULL OR l.valid_to > p_as_of)
        LEFT JOIN recent r ON r.address_id = a.id
        ORDER BY a.id
    ), buckets AS MATERIALIZED (
        -- Collapse hosts before resolving any network or department rules.
        SELECT vrf, network(set_masklen(ip, 24)) AS block, override_code,
               coalesce(state, 'FREE') AS allocation, seen,
               bit_or(set_bit(empty_mask, ((ip - inet '0.0.0.0') & 255)::int, 1)) AS members
        FROM hosts GROUP BY 1,2,3,4,5
    ), scopes AS MATERIALIZED (
        -- Boolean projection of evidence_at's checks, once per mandatory scope.
        -- Freshness forgives only a trailing delay. A later replay must cover
        -- the entire intersection of each fault with the evidence window.
        SELECT s.vrf, s.network,
               good.through_at IS NOT NULL AND p_as_of <= statement_timestamp()
               AND good.spans @> tstzrange(window_start, least(p_as_of, good.through_at), '[]')
               AND p_as_of <= good.through_at + make_interval(secs => s.freshness_seconds)
               AND NOT EXISTS (
                   SELECT FROM ipam.coverage_interval bad
                   WHERE bad.scope_id = s.scope_id AND bad.quality <> 'COMPLETE'
                     AND bad.start_at <= p_as_of AND bad.end_at >= window_start
                     -- Only completions intersecting the window can repair its clipped fault.
                     -- A tie never repairs it. Reuse the union only if every contributing
                     -- completion is later, or one later completion spans the entire window.
                     AND NOT coalesce(CASE
                         WHEN good.last_done IS NULL OR good.last_done <= bad.completed_at THEN NULL
                         WHEN good.first_done > bad.completed_at OR good.last_full > bad.completed_at THEN good.spans
                         ELSE (
                             SELECT range_agg(tstzrange(replay.start_at, replay.end_at, '[]'))
                             FROM ipam.coverage_interval replay
                             WHERE replay.scope_id = bad.scope_id AND replay.quality = 'COMPLETE'
                               AND replay.completed_at > bad.completed_at
                               AND replay.start_at <= bad.end_at AND replay.end_at >= bad.start_at
                         ) END @> (tstzrange(bad.start_at, bad.end_at, '[]') *
                                    tstzrange(window_start, p_as_of, '[]')), false)
               ) AS healthy
        FROM ipam.observation_scope s
        CROSS JOIN LATERAL (
            SELECT range_agg(tstzrange(c.start_at, c.end_at, '[]')) AS spans, max(c.end_at) AS through_at,
                   min(c.completed_at) AS first_done, max(c.completed_at) AS last_done,
                   max(c.completed_at) FILTER (WHERE c.start_at <= window_start AND c.end_at >= p_as_of) AS last_full
            FROM ipam.coverage_interval c
            WHERE c.scope_id = s.scope_id AND c.quality = 'COMPLETE'
              AND c.start_at <= p_as_of AND c.end_at >= window_start
        ) good
        WHERE s.mandatory
    ), rules AS MATERIALIZED (
        -- Resolve each occupied /24 once. A network either covers the block or
        -- selects a contiguous run of bits in it. The final NULL prefix owns
        -- only hosts with no delegation. NULL healthy marks prefix rows; a
        -- missing completion makes a scope false, not NULL. A host must be
        -- inside at least one healthy scope and outside every failed scope.
        SELECT b.vrf, b.block, m.owner_code, m.owned, m.covered
        FROM (SELECT DISTINCT vrf, block FROM buckets) b
        JOIN ipam.policy_history h ON h.vrf = b.vrf
            AND h.valid_from <= p_as_of AND (h.valid_to IS NULL OR h.valid_to > p_as_of)
        CROSS JOIN LATERAL (
            WITH networks AS (
                SELECT p.network, p.department_code AS owner_code, NULL::boolean AS healthy
                FROM ipam.prefix p
                WHERE p.vrf = b.vrf AND p.network::inet && b.block::inet
                  AND p.valid_from <= p_as_of AND (p.valid_to IS NULL OR p.valid_to > p_as_of)
                UNION ALL SELECT NULL, NULL, NULL
                UNION ALL
                SELECT s.network, NULL, s.healthy FROM scopes s
                WHERE s.vrf = b.vrf AND s.network::inet && b.block::inet
            ), bits AS (
                SELECT owner_code, healthy, masklen(network) AS specificity,
                       CASE WHEN masklen(network) > 24 THEN
                           (full_mask << (256 - (1 << (32 - masklen(network)))))
                               >> (network::inet - b.block::inet)::int
                       ELSE full_mask END AS mask
                FROM networks
            ), ranked AS (
                SELECT owner_code, healthy,
                       mask & ~coalesce(bit_or(mask) FILTER (WHERE healthy IS NULL) OVER (
                           ORDER BY specificity DESC NULLS LAST
                           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), empty_mask) AS owned,
                       coalesce(bit_or(mask) FILTER (WHERE healthy) OVER (), empty_mask)
                       & ~coalesce(bit_or(mask) FILTER (WHERE NOT healthy) OVER (), empty_mask) AS covered
                FROM bits
            )
            SELECT owner_code, owned, covered FROM ranked WHERE healthy IS NULL AND owned <> empty_mask
        ) m
    ), departments AS MATERIALIZED (
        SELECT code FROM ipam.department_history
        WHERE valid_from <= p_as_of AND (valid_to IS NULL OR valid_to > p_as_of)
    ), merged AS (
        -- Check both histories AFTER longest-prefix selection. Coalesce explicit
        -- overrides equal to the owner and reunite disjoint runs of that owner.
        SELECT b.vrf, b.block, m.owner_code,
               CASE WHEN b.allocation = 'ASSIGNED' THEN coalesce(b.override_code, m.owner_code) END AS using_code,
               coalesce(b.override_code, m.owner_code) AS department_code, b.allocation, a.activity,
               bit_or(b.members & m.owned & a.mask) AS members
        FROM buckets b JOIN rules m USING (vrf, block)
        LEFT JOIN departments manager ON manager.code = m.owner_code
        LEFT JOIN departments assigned ON assigned.code = b.override_code
        CROSS JOIN LATERAL (VALUES ('SEEN', b.seen, full_mask),
                                   ('QUIET', NOT b.seen, m.covered),
                                   ('UNKNOWN', NOT b.seen, ~m.covered)) a(activity, applies, mask)
        WHERE (m.owner_code IS NULL OR manager.code IS NOT NULL)
          AND (b.override_code IS NULL OR assigned.code IS NOT NULL)
          AND a.applies AND (b.members & m.owned & a.mask) <> empty_mask
        GROUP BY 1,2,3,4,5,6,7
    ), groups AS MATERIALIZED (
        SELECT vrf, block, owner_code, using_code, department_code, allocation, activity,
               bit_count(members) AS count, members FROM merged
    ), written AS (
        INSERT INTO ipam.rollup(generation, vrf, block, managing_department_code,
                                using_department_code, department_code, allocation, activity, count, members)
        SELECT next_generation, groups.* FROM groups
        RETURNING count
    )
    SELECT (SELECT sum(count) FROM groups), (SELECT sum(count) FROM written)
    INTO expected_total, written_total;
    IF expected_total IS DISTINCT FROM written_total THEN
        RAISE EXCEPTION 'rollup total mismatch' USING ERRCODE = '23514';
    END IF;

    UPDATE ipam.outbox SET published_at = clock_timestamp()
    WHERE audit_id = ANY(pending) AND published_at IS NULL;
    GET DIAGNOSTICS acknowledged = ROW_COUNT;
    IF acknowledged <> cardinality(pending) THEN
        RAISE EXCEPTION 'outbox acknowledgement mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN next_generation;
END $$;
COMMIT;
