-- Common upgrade after 026, independent of optional 025 and 027.
BEGIN;

-- The cidr type already bounds IPv4 prefix lengths to 0..32.
ALTER TABLE ipam.vrf DROP CONSTRAINT vrf_management_cidr_check,
    ADD CONSTRAINT vrf_management_cidr_check CHECK (family(management_cidr) = 4);
ALTER TABLE ipam.access_grant DROP CONSTRAINT access_grant_cidr_check,
    ADD CONSTRAINT access_grant_cidr_check CHECK (family(cidr) = 4);
ALTER TABLE ipam.pool DROP CONSTRAINT pool_cidr_check,
    ADD CONSTRAINT pool_cidr_check CHECK (family(cidr) = 4);

-- 015's two-column CHECK has a generated name. A /0 pool spans 2^32 addresses.
ALTER TABLE ipam.change_request DROP CONSTRAINT change_request_check4,
    ALTER COLUMN affected_count TYPE bigint,
    ADD CONSTRAINT change_request_affected_count_check CHECK (
        affected_count BETWEEN 0 AND CASE WHEN left(payload->>'action',5) = 'POOL_'
                                          THEN 4294967296 ELSE 256 END);

-- Keep 026's trigger and function identity. Only the explicit expansion
-- transaction may widen the network; grants and pools remain unchanged.
CREATE OR REPLACE FUNCTION ipam.fixed_management_cidr() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF current_setting('ipam.expand_vrf', true) = 'yes' AND NEW.management_cidr >> OLD.management_cidr THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'management network is fixed at VRF creation' USING ERRCODE = '23514';
END $$;
COMMIT;
