-- Upgrade 018 in place. The caller retains all ledger and function privileges.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.evidence_at(bigint,timestamptz)'::regprocedure;
END $$;

-- A pure calculation over caller-supplied facts. No new read path to any ledger.
CREATE TYPE ipam.replay_fact AS (
    quality text, start_at timestamptz, end_at timestamptz, completed_at timestamptz
);

CREATE FUNCTION ipam.replay_faults(facts ipam.replay_fact[], since_at timestamptz,
                                   until_at timestamptz, max_faults integer)
RETURNS SETOF ipam.replay_fact
LANGUAGE plpgsql IMMUTABLE STRICT SECURITY INVOKER ROWS 1 SET search_path = pg_catalog AS $$
DECLARE
    entry record;
    -- Each fact has at most two endpoints. Odd cells are endpoints, even cells
    -- are open gaps: even adjacent microseconds must not become contiguous.
    jump integer[] := array_fill(0, ARRAY[4 * cardinality(facts)]);
    pos integer;
    following integer;
    emitted integer := 0;
BEGIN
    IF max_faults <= 0 THEN RETURN; END IF;
    -- Newest first, failures before COMPLETE at a tie. At a failure the cells
    -- marked so far are exactly the union of strictly newer completions.
    FOR entry IN
        WITH reports AS (
            SELECT quality, start_at, end_at, completed_at FROM unnest(facts)
            WHERE start_at <= until_at AND end_at >= since_at
        ), endpoints AS (
            SELECT r.*, dense_rank() OVER (ORDER BY edge.at) AS rank
            FROM reports r CROSS JOIN LATERAL
                (VALUES (greatest(r.start_at, since_at)), (least(r.end_at, until_at))) edge(at)
        )
        SELECT quality, start_at, end_at, completed_at,
               (2 * min(rank) - 1)::integer AS lo, (2 * max(rank) - 1)::integer AS hi
        FROM endpoints GROUP BY quality, start_at, end_at, completed_at
        ORDER BY completed_at DESC, (quality = 'COMPLETE'), quality, start_at, end_at
    LOOP
        pos := entry.lo;
        WHILE pos <= entry.hi LOOP
            IF jump[pos] = 0 THEN
                IF entry.quality <> 'COMPLETE' THEN
                    RETURN NEXT (entry.quality, entry.start_at, entry.end_at, entry.completed_at)::ipam.replay_fact;
                    emitted := emitted + 1;
                    IF emitted >= max_faults THEN RETURN; END IF;
                    EXIT;
                END IF;
                jump[pos] := pos + 1;
            END IF;
            -- A nonzero link skips only covered cells. Shorten chains while
            -- traversing them, whether marking a repair or checking a fault.
            following := jump[pos];
            IF jump[following] <> 0 THEN
                jump[pos] := jump[following];
            END IF;
            pos := jump[pos];
        END LOOP;
    END LOOP;
END $$;

-- A scope's issue depends on its reports and the query instant, never on
-- which of its addresses is being displayed. Keep this SQL function inlineable.
CREATE FUNCTION ipam.scope_issue(p_scope text, p_freshness integer, p_at timestamptz)
RETURNS TABLE(issue text)
LANGUAGE sql STABLE ROWS 1 AS $$
    SELECT CASE
        -- On equal completion timestamps the quality failure wins. A replay
        -- must cover every affected instant still inside this evidence window.
        WHEN fault.quality IS NOT NULL THEN fault.quality
        -- Tolerance only for the trailing delay, never for interior holes or future queries.
        WHEN good.through_at IS NULL OR NOT (good.spans @>
             tstzrange(p_at - interval '720 hours', least(p_at, good.through_at), '[]'))
            THEN 'COVERAGE_GAP'
        WHEN p_at > statement_timestamp()
          OR p_at > good.through_at + make_interval(secs => p_freshness)
            THEN 'STALE'
    END AS issue
    FROM (
        SELECT range_agg(tstzrange(c.start_at, c.end_at, '[]')) FILTER (WHERE c.quality = 'COMPLETE') AS spans,
               max(c.end_at) FILTER (WHERE c.quality = 'COMPLETE') AS through_at,
               min(c.completed_at) FILTER (WHERE c.quality = 'COMPLETE') AS first_done,
               max(c.completed_at) FILTER (WHERE c.quality = 'COMPLETE') AS last_done,
               max(c.completed_at) FILTER (WHERE c.quality = 'COMPLETE' AND c.start_at <= p_at - interval '720 hours'
                                           AND c.end_at >= p_at) AS last_full,
               min(c.completed_at) FILTER (WHERE c.quality <> 'COMPLETE') AS first_bad,
               max(c.completed_at) FILTER (WHERE c.quality <> 'COMPLETE') AS last_bad
        FROM ipam.coverage_interval c
        WHERE c.scope_id = p_scope AND c.start_at <= p_at AND c.end_at >= p_at - interval '720 hours'
    ) good
    -- Reuse the union if all completions are later or a later full report suffices.
    -- At or above the last completion the latest failure always wins, so
    -- only expanded CLI lists need to classify older failures in that case.
    CROSS JOIN LATERAL (
        SELECT coalesce(good.last_bad >= greatest(good.first_done, good.last_full)
                    AND good.last_done > good.last_bad, false) AS needs_cutoff
    ) cutoff
    -- One common cutoff needs just one filtered union. Keep it outside the
    -- fault scan, even when thousands of reports share that completion time.
    CROSS JOIN LATERAL (
        SELECT cutoff.needs_cutoff AND good.first_bad <> good.last_bad AS mixed,
               CASE WHEN cutoff.needs_cutoff AND good.first_bad = good.last_bad THEN (
                   SELECT range_agg(tstzrange(r.start_at, r.end_at, '[]'))
                   FROM ipam.coverage_interval r
                   WHERE r.scope_id = p_scope AND r.quality = 'COMPLETE' AND r.completed_at > good.last_bad
                     AND r.start_at <= p_at AND r.end_at >= p_at - interval '720 hours'
               ) ELSE good.spans END AS spans OFFSET 0
    ) replay
    LEFT JOIN LATERAL (
        SELECT bad.quality, bad.start_at, bad.end_at, bad.completed_at
        FROM ipam.coverage_interval bad
        -- A sequential plan must not search again for faults in healthy peers.
        WHERE good.last_bad IS NOT NULL AND NOT replay.mixed
          AND bad.scope_id = p_scope AND bad.quality <> 'COMPLETE'
          AND bad.start_at <= p_at AND bad.end_at >= p_at - interval '720 hours'
          AND (good.last_done IS NULL OR bad.completed_at >= good.last_done
               OR NOT (replay.spans @> (tstzrange(bad.start_at, bad.end_at, '[]') *
                                        tstzrange(p_at - interval '720 hours', p_at, '[]'))))
        UNION ALL
        SELECT f.* FROM ipam.replay_faults(ARRAY(
            SELECT (r.quality, r.start_at, r.end_at, r.completed_at)::ipam.replay_fact
            FROM ipam.coverage_interval r
            WHERE r.scope_id = p_scope AND r.start_at <= p_at AND r.end_at >= p_at - interval '720 hours'
        ), p_at - interval '720 hours', p_at, 1) f
        WHERE replay.mixed
        ORDER BY completed_at DESC, quality LIMIT 1
    ) fault ON true
$$;

-- Share only the coverage decision. Each host still has its own history,
-- including observations displaced from the latest-value table.
CREATE FUNCTION ipam.address_activity(p_address bigint, p_at timestamptz, p_problem text)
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
)
SELECT l.seen_at, l.source, p_problem IS NULL,
       CASE WHEN l.seen_at >= p_at - interval '720 hours' THEN 'SEEN'
            WHEN p_problem IS NULL THEN 'QUIET' ELSE 'UNKNOWN' END,
       p_problem
FROM (VALUES (1)) anchor(n) LEFT JOIN latest l ON true
$$;

CREATE OR REPLACE FUNCTION ipam.evidence_at(p_address bigint, p_at timestamptz)
RETURNS TABLE(last_seen timestamptz, source text, covered boolean, activity text, coverage_reason text)
LANGUAGE sql STABLE ROWS 1 AS $$
WITH decision AS (
    SELECT CASE WHEN count(*) = 0 THEN 'NO_SCOPE' ELSE min(issue) END AS problem
    FROM ipam.address a JOIN ipam.observation_scope s
      ON s.vrf = a.vrf AND s.network::inet >>= a.ip
    CROSS JOIN LATERAL ipam.scope_issue(s.scope_id, s.freshness_seconds, p_at) c
    WHERE a.id = p_address AND s.mandatory
)
SELECT e.* FROM decision d CROSS JOIN LATERAL ipam.address_activity(p_address, p_at, d.problem) e
$$;
COMMIT;
