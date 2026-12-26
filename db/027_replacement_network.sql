-- Optional upgrade for databases with BOTH 025 and 026, installed in either order.
-- Keep 025's receipts, triggers, locking and authorization. Only the source of
-- the VRF limit changes. Replacing this function preserves its existing ACL.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.validate_replacement()'::regprocedure;
    PERFORM management_cidr FROM ipam.vrf LIMIT 0;
END $$;

CREATE OR REPLACE FUNCTION ipam.validate_replacement() RETURNS trigger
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
    JOIN ipam.vrf v ON v.vrf=o.vrf
    JOIN ipam.observation_audit ao ON ao.scope_id=o.scope_id AND ao.operation='register'
    JOIN ipam.observation_audit an ON an.scope_id=n.scope_id AND an.operation='register'
    WHERE o.scope_id=NEW.old_scope AND n.scope_id=NEW.new_scope AND o.scope_id<>n.scope_id
      AND o.mandatory AND n.mandatory AND o.vrf=NEW.vrf AND o.network <<= v.management_cidr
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
               ('ipam.vrf', 'vrf,management_cidr'),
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
-- A distinct validator name identifies the completed upgrade to the CLI.
-- Both existing triggers continue to reference the same function OID.
ALTER FUNCTION ipam.validate_replacement() RENAME TO validate_managed_replacement;
COMMIT;
