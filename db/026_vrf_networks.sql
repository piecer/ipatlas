-- Base schema after 024. Optional observation handoffs (025) also need 027.
BEGIN;
DO $$ BEGIN
    PERFORM 'ipam.export_jobs_by_owner'::regclass;
END $$;

-- The old constant applies to existing VRFs only. No implicit scope for a
-- future insert, and no new grants or changes to the historical ledgers.
ALTER TABLE ipam.vrf ADD COLUMN management_cidr cidr NOT NULL DEFAULT '10.10.0.0/16'
    CHECK (family(management_cidr)=4 AND masklen(management_cidr)=16);
ALTER TABLE ipam.vrf ALTER COLUMN management_cidr DROP DEFAULT;

CREATE FUNCTION ipam.fixed_management_cidr() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'management network is fixed at VRF creation' USING ERRCODE = '23514';
END $$;
CREATE TRIGGER fixed_management_cidr BEFORE UPDATE ON ipam.vrf
    FOR EACH ROW WHEN (OLD.management_cidr IS DISTINCT FROM NEW.management_cidr)
    EXECUTE FUNCTION ipam.fixed_management_cidr();
COMMIT;
