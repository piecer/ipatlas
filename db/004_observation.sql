-- PostgreSQL 16+. Requires db/001_init.sql.
BEGIN;

-- Operator-controlled source policy. An input file cannot grant itself scope.
CREATE TABLE ipam.observation_scope (
    scope_id text PRIMARY KEY CHECK (btrim(scope_id) <> ''),
    source text NOT NULL CHECK (btrim(source) <> ''),
    vrf text NOT NULL REFERENCES ipam.vrf,
    network cidr NOT NULL CHECK (family(network) = 4),
    mandatory boolean NOT NULL DEFAULT true,
    freshness_seconds integer NOT NULL DEFAULT 0 CHECK (freshness_seconds BETWEEN 0 AND 300),
    evidence_type text NOT NULL DEFAULT 'FLOW_SRC'
        CHECK (evidence_type IN ('FLOW_SRC','ARP','LEASE','SESSION')),
    UNIQUE (scope_id, source, evidence_type)
);
CREATE INDEX observation_scope_lookup ON ipam.observation_scope
    USING gist (vrf, (network::inet) inet_ops);

-- A scope qualifies the historical evidence, not just future submissions.
-- Changing its network/VRF or trust rules would retroactively lend coverage.
CREATE FUNCTION ipam.fixed_scope() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'register a new observation scope' USING ERRCODE = '23514';
END $$;
CREATE TRIGGER fixed_scope BEFORE UPDATE ON ipam.observation_scope
    FOR EACH ROW WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION ipam.fixed_scope();

CREATE TABLE ipam.observation_event (
    address_id bigint NOT NULL REFERENCES ipam.address,
    source text NOT NULL,
    event_id text NOT NULL CHECK (btrim(event_id) <> '' AND octet_length(event_id) <= 256),
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    scope_id text NOT NULL,
    evidence_type text NOT NULL DEFAULT 'FLOW_SRC',
    schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    PRIMARY KEY (source, event_id),
    FOREIGN KEY (scope_id, source, evidence_type)
        REFERENCES ipam.observation_scope(scope_id, source, evidence_type),
    CHECK (observed_at <= received_at AND received_at <= clock_timestamp())
);
CREATE INDEX observation_event_history ON ipam.observation_event
    (address_id, observed_at DESC, source COLLATE "C" DESC, event_id COLLATE "C" DESC);

CREATE FUNCTION ipam.record_seen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, ipam AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM ipam.observation_scope s JOIN ipam.address a ON a.vrf = s.vrf
        WHERE s.scope_id = NEW.scope_id AND a.id = NEW.address_id AND s.network >>= a.ip
    ) THEN
        RAISE EXCEPTION 'out_of_scope' USING ERRCODE = '23514';
    END IF;
    INSERT INTO ipam.last_observation AS lo(address_id, source, seen_at)
    VALUES (NEW.address_id, NEW.source, NEW.observed_at)
    ON CONFLICT (address_id, source) DO UPDATE SET seen_at = EXCLUDED.seen_at
    WHERE lo.seen_at < EXCLUDED.seen_at;
    RETURN NEW;
END $$;
CREATE TRIGGER record_seen AFTER INSERT ON ipam.observation_event
    FOR EACH ROW EXECUTE FUNCTION ipam.record_seen();

-- Store diagnostics, not source files, service/session identifiers or raw customer data.
CREATE TABLE ipam.observation_quarantine (
    scope_id text NOT NULL REFERENCES ipam.observation_scope,
    reason text NOT NULL,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    line_no integer NOT NULL CHECK (line_no > 0),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (scope_id, reason, fingerprint)
);

-- Keep any displaced v1 samples; do not invent source event IDs for them.
CREATE TABLE ipam.observation_legacy (
    address_id bigint NOT NULL REFERENCES ipam.address,
    source text NOT NULL,
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (address_id, source, seen_at)
);
CREATE FUNCTION ipam.protect_seen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, ipam AS $$
BEGIN
    IF (NEW.address_id, NEW.source) <> (OLD.address_id, OLD.source)
       OR NEW.seen_at < OLD.seen_at THEN
        RAISE EXCEPTION 'non_monotone' USING ERRCODE = '23514';
    END IF;
    IF NEW.seen_at > OLD.seen_at AND NOT EXISTS (
        SELECT FROM ipam.observation_event
        WHERE address_id = OLD.address_id AND source = OLD.source AND observed_at = OLD.seen_at
    ) THEN
        INSERT INTO ipam.observation_legacy(address_id, source, seen_at)
        VALUES (OLD.address_id, OLD.source, OLD.seen_at) ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER protect_seen BEFORE UPDATE ON ipam.last_observation
    FOR EACH ROW EXECUTE FUNCTION ipam.protect_seen();

-- Closed evidence intervals, never scheduled coverage. Corrections append a
-- new completion and retain the original report (effective-time history).
CREATE TABLE ipam.coverage_interval (
    scope_id text NOT NULL REFERENCES ipam.observation_scope,
    start_at timestamptz NOT NULL CHECK (isfinite(start_at)),
    end_at timestamptz NOT NULL,
    completed_at timestamptz NOT NULL,
    quality text NOT NULL CHECK (quality IN ('COMPLETE','OUTAGE','SAMPLED','DELAYED','INVALID')),
    reason text NOT NULL CHECK (reason ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (scope_id, start_at, end_at, completed_at, quality, reason),
    CHECK ((quality = 'COMPLETE') = (reason = 'OK')),
    CHECK (start_at <= end_at AND end_at <= completed_at AND completed_at <= received_at
           AND received_at <= clock_timestamp())
);
CREATE INDEX coverage_window ON ipam.coverage_interval(scope_id, end_at, start_at);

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
        SELECT range_agg(tstzrange(c.start_at, c.end_at, '[]')) AS spans, max(c.end_at) AS through_at
        FROM ipam.coverage_interval c
        WHERE c.scope_id = s.scope_id AND c.quality = 'COMPLETE'
          AND c.start_at <= p_at AND c.end_at >= p_at - interval '720 hours'
    ) good
    LEFT JOIN LATERAL (
        SELECT bad.quality FROM ipam.coverage_interval bad
        WHERE bad.scope_id = s.scope_id AND bad.quality <> 'COMPLETE'
          AND bad.start_at <= p_at AND bad.end_at >= p_at - interval '720 hours'
          AND NOT coalesce((
              SELECT range_agg(tstzrange(replay.start_at, replay.end_at, '[]'))
                   @> (tstzrange(bad.start_at, bad.end_at, '[]') *
                       tstzrange(p_at - interval '720 hours', p_at, '[]'))
              FROM ipam.coverage_interval replay
              WHERE replay.scope_id = bad.scope_id AND replay.quality = 'COMPLETE'
                AND replay.completed_at > bad.completed_at
                AND replay.start_at <= bad.end_at AND replay.end_at >= bad.start_at
          ), false)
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
