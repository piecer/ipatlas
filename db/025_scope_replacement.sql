-- Optional, after 016, 017 and 024. Never installed by demo, bootstrap or intake.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.observation_audit'::regclass, 'ipam.export_jobs_by_owner'::regclass,
            'ipam.require_evidence_reader()'::regprocedure;
    IF NOT EXISTS (SELECT FROM ipam.login_profile WHERE version = 1 AND NOT local_only)
       OR NOT EXISTS (SELECT FROM ipam.login_user WHERE subject = 'access' AND NOT must_change) THEN
        RAISE EXCEPTION 'dedicated account profile required';
    END IF;
END $$;

-- Separate append-only receipts. No update of the registration, evidence or its audit.
CREATE TABLE ipam.scope_replacement_request (
    request_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    vrf text NOT NULL REFERENCES ipam.vrf CHECK (vrf ~ '^[a-z][a-z0-9_-]{0,31}$'),
    old_scope text NOT NULL REFERENCES ipam.observation_scope CHECK (old_scope ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'),
    new_scope text NOT NULL REFERENCES ipam.observation_scope CHECK (new_scope ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$' AND new_scope <> old_scope),
    ticket text NOT NULL CHECK (ticket ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'),
    requester name NOT NULL,
    requester_oid oid NOT NULL,
    requested_at timestamptz NOT NULL,
    UNIQUE (requester_oid, ticket),
    UNIQUE (request_id, vrf, old_scope, new_scope)
);
CREATE TABLE ipam.scope_replacement (
    request_id uuid PRIMARY KEY,
    vrf text NOT NULL,
    old_scope text NOT NULL UNIQUE,
    new_scope text NOT NULL UNIQUE,
    ticket text NOT NULL CHECK (ticket ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'),
    approver name NOT NULL,
    effective_at timestamptz NOT NULL CHECK (isfinite(effective_at)),
    FOREIGN KEY (request_id, vrf, old_scope, new_scope)
        REFERENCES ipam.scope_replacement_request(request_id, vrf, old_scope, new_scope)
);
REVOKE ALL ON ipam.scope_replacement_request, ipam.scope_replacement FROM PUBLIC;

-- Both members were mandatory before approval; never erase the successor's
-- earlier obligations. At T+720h no part of the old requirement remains.
CREATE FUNCTION ipam.scope_window(p_scope text, p_at timestamptz) RETURNS tstzrange
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET row_security = off AS $$
    SELECT tstzrange(p_at - interval '720 hours', p_at, '[]') *
           tstzrange(NULL, (SELECT effective_at FROM ipam.scope_replacement WHERE old_scope=p_scope), '[)')
$$;

-- One decision per required scope, shared by point, map, both publishers
-- and the CLI. Preview facts are isolated to this scope by the caller.
CREATE FUNCTION ipam.scope_assessment(p_scope text, p_freshness integer, p_at timestamptz,
                                      proposal ipam.replay_fact[], fault_limit integer)
RETURNS TABLE(required tstzrange, through_at timestamptz, issue text, start_at timestamptz,
              end_at timestamptz, completed_at timestamptz)
LANGUAGE sql STABLE SECURITY INVOKER ROWS 1 SET row_security = off AS $$
    WITH bounds AS MATERIALIZED (
        SELECT ipam.scope_window(p_scope,p_at) AS part
    ), facts AS NOT MATERIALIZED (
        SELECT c.quality,c.start_at,c.end_at,c.completed_at
        FROM bounds w JOIN ipam.coverage_interval c ON c.scope_id=p_scope
          AND c.end_at >= lower(w.part) AND c.start_at <= upper(w.part)
          AND (upper_inc(w.part) OR c.start_at < upper(w.part))
        UNION ALL
        SELECT f.* FROM bounds w CROSS JOIN unnest(proposal) f
        WHERE tstzrange(f.start_at,f.end_at,'[]') && w.part
    ), summary AS (
        SELECT range_agg(tstzrange(f.start_at,f.end_at,'[]')) FILTER (WHERE f.quality='COMPLETE') AS spans,
               max(f.end_at) FILTER (WHERE f.quality='COMPLETE') AS last_end,
               max(f.completed_at) FILTER (WHERE f.quality='COMPLETE'
                   AND f.start_at<=lower(w.part) AND f.end_at>=upper(w.part)) AS last_full,
               min(f.completed_at) FILTER (WHERE f.quality<>'COMPLETE') AS first_bad,
               max(f.completed_at) FILTER (WHERE f.quality<>'COMPLETE') AS last_bad
        FROM facts f CROSS JOIN bounds w
    )
    SELECT w.part, s.last_end,
           CASE WHEN bad.quality IS NOT NULL THEN bad.quality
                WHEN s.last_end IS NULL THEN 'COVERAGE_GAP'
                -- Delivery tolerance can cover the live tail only, never a
                -- gap in the middle of the window left by a stopped source.
                WHEN NOT upper_inc(w.part) THEN
                    CASE WHEN NOT (s.spans @> w.part) THEN 'COVERAGE_GAP' END
                WHEN NOT (s.spans @> tstzrange(lower(w.part),least(p_at,s.last_end),'[]')) THEN 'COVERAGE_GAP'
                WHEN p_at > s.last_end + make_interval(secs => p_freshness) THEN 'STALE'
           END, bad.start_at,bad.end_at,bad.completed_at
    FROM bounds w CROSS JOIN summary s
    -- For the common single-cutoff case share one repair union and retain
    -- only the first fault. Avoid sorting/materializing the full history.
    CROSS JOIN LATERAL (
        SELECT fault_limit=1 AND s.first_bad=s.last_bad AS single_cutoff,
               CASE WHEN fault_limit=1 AND s.first_bad=s.last_bad THEN (
                   SELECT range_agg(tstzrange(r.start_at,r.end_at,'[]')) FROM facts r
                   WHERE r.quality='COMPLETE' AND r.completed_at>s.last_bad
               ) END AS repaired OFFSET 0
    ) cutoff
    LEFT JOIN LATERAL (
        (SELECT f.* FROM facts f
         WHERE cutoff.single_cutoff AND f.quality<>'COMPLETE'
           AND NOT coalesce(cutoff.repaired @> (tstzrange(f.start_at,f.end_at,'[]') * w.part),false)
         ORDER BY f.quality,f.start_at,f.end_at LIMIT 1)
        UNION ALL
        -- Reports beginning at the excluded endpoint have already been
        -- removed. A finite union of closed repairs covering [x,T) reaches
        -- T, so the existing sweep is exact even for a sub-tick hole.
        -- A strictly later full report repairs every cutoff, including ties
        -- among faults. Do not build a history array for an empty result.
        SELECT f.* FROM ipam.replay_faults(CASE WHEN s.last_bad IS NOT NULL AND NOT cutoff.single_cutoff
            AND (s.last_full IS NULL OR s.last_full<=s.last_bad) THEN ARRAY(
            SELECT (r.quality,r.start_at,r.end_at,r.completed_at)::ipam.replay_fact FROM facts r
        ) END, lower(w.part), upper(w.part), fault_limit) f
    ) bad ON true
    WHERE NOT isempty(w.part)
$$;

-- All three existing SQL consumers use a lateral join. Zero rows removes a
-- retired requirement; returning one NULL issue would mean healthy instead.
CREATE OR REPLACE FUNCTION ipam.scope_issue(p_scope text, p_freshness integer, p_at timestamptz)
RETURNS TABLE(issue text) LANGUAGE sql STABLE ROWS 1 AS $$
    SELECT CASE WHEN c.issue IS NULL AND p_at > statement_timestamp() THEN 'STALE' ELSE c.issue END
    FROM ipam.scope_assessment(p_scope, p_freshness, p_at, NULL, 1) c
$$;

CREATE OR REPLACE FUNCTION ipam.coverage_boundaries(p_vrf text, p_ip inet)
RETURNS SETOF timestamptz LANGUAGE sql STABLE SET row_security = off AS $$
    WITH matching AS MATERIALIZED (
        SELECT s.scope_id, s.freshness_seconds, h.effective_at AS stop_at
        FROM ipam.observation_scope s LEFT JOIN ipam.scope_replacement h ON s.scope_id=h.old_scope
        WHERE s.vrf=p_vrf AND s.network::inet >>= p_ip AND s.mandatory
    )
    -- A report crossing T can affect earlier instants, but its original
    -- end and delivery tolerance must not consume the timeline budget.
    SELECT edge.at FROM matching s JOIN ipam.coverage_interval c USING (scope_id)
    CROSS JOIN LATERAL (VALUES
        (c.start_at, c.start_at), (c.start_at, c.start_at + interval '720 hours'),
        (c.end_at, c.end_at + interval '1 microsecond'),
        (c.end_at, c.end_at + interval '720 hours 1 microsecond'),
        (c.end_at + make_interval(secs => s.freshness_seconds),
         c.end_at + make_interval(secs => s.freshness_seconds) + interval '1 microsecond')
    ) edge(origin,at)
    WHERE s.stop_at IS NULL OR edge.origin<s.stop_at
    UNION ALL
    SELECT unnest(ARRAY[stop_at,stop_at + interval '720 hours']) FROM matching WHERE stop_at IS NOT NULL
$$;

-- This trigger only locks fixed relations. Signers must not receive UPDATE or
-- DELETE on the immutable scope ledger just to serialize with other writers.
CREATE FUNCTION ipam.lock_replacement_sources() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    LOCK TABLE ipam.rollup_head, ipam.observation_scope IN SHARE ROW EXCLUSIVE MODE;
    LOCK TABLE ipam.coverage_interval IN SHARE MODE;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION ipam.lock_replacement_sources() FROM PUBLIC;
CREATE TRIGGER lock_replacement_sources BEFORE INSERT ON ipam.scope_replacement
    FOR EACH STATEMENT EXECUTE FUNCTION ipam.lock_replacement_sources();

CREATE FUNCTION ipam.validate_replacement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp SET row_security = off AS $$
DECLARE
    proposed ipam.scope_replacement_request%ROWTYPE;
    login_oid oid;
    tolerance integer;
    stamp timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR NOT EXISTS (SELECT FROM ipam.login_profile WHERE version = 1 AND NOT local_only FOR SHARE)
       OR NOT EXISTS (SELECT FROM ipam.login_user WHERE subject = 'access' AND NOT must_change) THEN
        RAISE EXCEPTION 'invalid replacement context' USING ERRCODE = '23514';
    END IF;
    -- Existing mandatory pairs only. Never silently widen a CIDR, relax a
    -- trust requirement, promote an optional scope or clear another source.
    SELECT n.freshness_seconds INTO tolerance
    FROM ipam.observation_scope o JOIN ipam.observation_scope n
      ON (o.vrf,o.network,o.evidence_type,o.freshness_seconds) =
         (n.vrf,n.network,n.evidence_type,n.freshness_seconds)
    JOIN ipam.observation_audit ao ON ao.scope_id=o.scope_id AND ao.operation='register'
    JOIN ipam.observation_audit an ON an.scope_id=n.scope_id AND an.operation='register'
    WHERE o.scope_id=NEW.old_scope AND n.scope_id=NEW.new_scope AND o.scope_id<>n.scope_id
      AND o.mandatory AND n.mandatory AND o.vrf=NEW.vrf AND o.network <<= '10.10.0.0/16'::cidr
      AND o.source ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$' AND n.source ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'
      AND EXISTS (SELECT FROM ipam.pool_leaf WHERE vrf=o.vrf AND state='DELEGATED' AND cidr >>= o.network)
      AND EXISTS (SELECT FROM ipam.address WHERE vrf=o.vrf AND ip <<= o.network);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'incompatible pair' USING ERRCODE = 'P2501';
    END IF;
    stamp := clock_timestamp();
    IF EXISTS (SELECT FROM ipam.scope_replacement
               WHERE old_scope IN (NEW.old_scope, NEW.new_scope) OR new_scope=NEW.new_scope
                  OR (new_scope=NEW.old_scope AND effective_at>=stamp)) THEN
        RAISE EXCEPTION 'replacement conflict' USING ERRCODE = 'P2502';
    END IF;
    SELECT oid INTO STRICT login_oid FROM pg_roles WHERE rolname=session_user;
    IF TG_TABLE_NAME='scope_replacement_request' THEN
        NEW.requester := session_user;
        NEW.requester_oid := login_oid;
        NEW.requested_at := stamp;
        RETURN NEW;
    END IF;
    SELECT * INTO proposed FROM ipam.scope_replacement_request
    WHERE request_id=NEW.request_id AND vrf=NEW.vrf AND old_scope=NEW.old_scope AND new_scope=NEW.new_scope;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown request' USING ERRCODE = 'P2503';
    END IF;
    IF proposed.requester_oid=login_oid OR proposed.requester=session_user THEN
        RAISE EXCEPTION 'separate signer required' USING ERRCODE = 'P2504';
    END IF;
    -- Revalidate the login's request permissions, not just its ability to
    -- insert a row. Column-level grants remain valid; no extra read grants.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE oid=proposed.requester_oid AND rolname=proposed.requester
                   AND rolcanlogin AND has_database_privilege(oid,current_database(),'CONNECT')
                   AND has_schema_privilege(oid,'ipam','USAGE')
                   AND has_table_privilege(oid,'ipam.scope_replacement_request','INSERT')
                   AND has_column_privilege(oid,'ipam.login_profile','version','UPDATE'))
       OR EXISTS (
           SELECT FROM (VALUES
               ('ipam.login_profile', 'version,local_only'),
               ('ipam.login_user', 'subject,must_change'),
               ('ipam.pool_leaf', 'vrf,cidr,state'),
               ('ipam.address', 'vrf,ip'),
               ('ipam.observation_scope', 'scope_id,source,vrf,network,evidence_type,freshness_seconds,mandatory'),
               ('ipam.observation_audit', 'scope_id,operation'),
               ('ipam.scope_replacement', 'old_scope,new_scope,effective_at'),
               ('ipam.scope_replacement_request', 'request_id,requested_at')
           ) permissions(relation_name,fields)
           CROSS JOIN LATERAL unnest(string_to_array(fields,',')) field(col)
           WHERE has_column_privilege(proposed.requester_oid,relation_name,col,'SELECT') IS NOT TRUE
       )
       OR stamp < proposed.requested_at OR stamp >= proposed.requested_at + interval '15 minutes' THEN
        RAISE EXCEPTION 'request no longer valid' USING ERRCODE = 'P2505';
    END IF;
    -- Use the same post-lock clock for admission and effect. The public
    -- scope_issue additionally refuses user-supplied future queries.
    IF NOT EXISTS (SELECT FROM ipam.scope_assessment(NEW.new_scope, tolerance, stamp, NULL, 1)
                   WHERE issue IS NULL) THEN
        RAISE EXCEPTION 'successor incomplete' USING ERRCODE = 'P2506';
    END IF;
    NEW.approver := session_user;
    NEW.effective_at := stamp;
    RETURN NEW;
END $$;
CREATE TRIGGER check_request BEFORE INSERT ON ipam.scope_replacement_request
    FOR EACH ROW EXECUTE FUNCTION ipam.validate_replacement();
CREATE TRIGGER check_approval BEFORE INSERT ON ipam.scope_replacement
    FOR EACH ROW EXECUTE FUNCTION ipam.validate_replacement();
CREATE TRIGGER immutable_request BEFORE UPDATE OR DELETE OR TRUNCATE ON ipam.scope_replacement_request
    FOR EACH STATEMENT EXECUTE FUNCTION ipam.fixed_scope();
CREATE TRIGGER immutable_replacement BEFORE UPDATE OR DELETE OR TRUNCATE ON ipam.scope_replacement
    FOR EACH STATEMENT EXECUTE FUNCTION ipam.fixed_scope();
COMMIT;
