-- Upgrade the point evaluator installed by 004 without replacing evidence or grants.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.evidence_at(bigint,timestamptz)'::regprocedure;
END $$;

CREATE OR REPLACE FUNCTION ipam.evidence_at(p_address bigint, p_at timestamptz)
RETURNS TABLE(last_seen timestamptz, source text, covered boolean, activity text, coverage_reason text)
LANGUAGE sql STABLE ROWS 1 AS $$
WITH latest AS (
    (SELECT observed_at AS seen_at, source COLLATE "C" AS source
     FROM ipam.observation_event WHERE address_id = p_address AND observed_at <= p_at
     ORDER BY observed_at DESC, source COLLATE "C" DESC, event_id COLLATE "C" DESC LIMIT 1)
    UNION ALL
    SELECT seen_at, source COLLATE "C" AS source
    FROM ipam.last_observation WHERE address_id = p_address AND seen_at <= p_at
    UNION ALL
    SELECT seen_at, source COLLATE "C" AS source
    FROM ipam.observation_legacy WHERE address_id = p_address AND seen_at <= p_at
    ORDER BY seen_at DESC, source DESC LIMIT 1
), required AS (
    SELECT s.scope_id, s.freshness_seconds
    FROM ipam.address a JOIN ipam.observation_scope s
      ON s.vrf = a.vrf AND s.network::inet >>= a.ip
    WHERE a.id = p_address AND s.mandatory
), checks AS (
    SELECT CASE
        -- On equal completion timestamps the quality failure wins. A replay
        -- must cover every affected instant still inside this evidence window.
        WHEN fault.quality IS NOT NULL THEN fault.quality
        -- Tolerance only for the trailing delay, never for interior holes or future queries.
        WHEN good.through_at IS NULL OR NOT (good.spans @>
             tstzrange(p_at - interval '720 hours', least(p_at, good.through_at), '[]'))
            THEN 'COVERAGE_GAP'
        WHEN p_at > statement_timestamp()
          OR p_at > good.through_at + make_interval(secs => s.freshness_seconds)
            THEN 'STALE'
    END AS issue
    FROM required s
    CROSS JOIN LATERAL (
        SELECT range_agg(tstzrange(c.start_at, c.end_at, '[]')) AS spans, max(c.end_at) AS through_at,
               min(c.completed_at) AS first_done, max(c.completed_at) AS last_done,
               max(c.completed_at) FILTER (WHERE c.start_at <= p_at - interval '720 hours'
                                           AND c.end_at >= p_at) AS last_full
        FROM ipam.coverage_interval c
        WHERE c.scope_id = s.scope_id AND c.quality = 'COMPLETE'
          AND c.start_at <= p_at AND c.end_at >= p_at - interval '720 hours'
    ) good
    LEFT JOIN LATERAL (
        SELECT bad.quality FROM ipam.coverage_interval bad
        WHERE bad.scope_id = s.scope_id AND bad.quality <> 'COMPLETE'
          AND bad.start_at <= p_at AND bad.end_at >= p_at - interval '720 hours'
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
                         tstzrange(p_at - interval '720 hours', p_at, '[]')), false)
        ORDER BY bad.completed_at DESC, bad.quality LIMIT 1
    ) fault ON true
), decision AS (
    SELECT CASE WHEN count(*) = 0 THEN 'NO_SCOPE' ELSE min(issue) END AS problem
    FROM checks
)
SELECT l.seen_at, l.source, d.problem IS NULL,
       CASE WHEN l.seen_at >= p_at - interval '720 hours' THEN 'SEEN'
            WHEN d.problem IS NULL THEN 'QUIET' ELSE 'UNKNOWN' END,
       d.problem
FROM decision d LEFT JOIN latest l ON true
$$;
COMMIT;
