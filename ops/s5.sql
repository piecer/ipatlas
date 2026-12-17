-- Only installed by ops.s5 on its own freshly seeded, disposable cluster.
CREATE TABLE ipam_demo.cutover (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    run_id uuid NOT NULL DEFAULT gen_random_uuid(),
    phase text NOT NULL CHECK (phase IN ('LEGACY','FROZEN','ATLAS','STOPPED','REPLAYED','RETURNED')),
    frozen_at timestamptz, last_delta bigint, outside_hash text NOT NULL
);
CREATE TABLE ipam_demo.handover_log (
    step int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    phase text UNIQUE NOT NULL, operator text NOT NULL
);
CREATE TABLE ipam_demo.legacy (
    ip inet PRIMARY KEY CHECK (masklen(ip)=32 AND ip <<= '10.10.10.128/28'::cidr),
    version bigint NOT NULL, allocation text NOT NULL,
    managing text, department text, purpose text,
    valid_from timestamptz, valid_to timestamptz
);
CREATE TABLE ipam_demo.backup (LIKE ipam_demo.legacy INCLUDING ALL);
CREATE TABLE ipam_demo.delta (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ip inet UNIQUE NOT NULL REFERENCES ipam_demo.legacy,
    department text NOT NULL, purpose text NOT NULL, assigned_at timestamptz NOT NULL
);
CREATE TABLE ipam_demo.replayed (
    audit_id bigint PRIMARY KEY REFERENCES ipam.audit,
    change_id uuid UNIQUE NOT NULL REFERENCES ipam.change_request,
    ip inet UNIQUE NOT NULL REFERENCES ipam_demo.legacy
);

-- Only the synthetic change roles have write grants. Read-only ancestor grants
-- remain independent so the tests can contrast a readable and a writable IP.
DELETE FROM ipam.access_grant WHERE group_id IN ('managers','approvers');
INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
    ('managers','lab','10.10.10.128/28',ARRAY['read','request','approve']),
    ('approvers','lab','10.10.10.128/28',ARRAY['read','approve']);

-- Backstop even non-HTTP workflow calls. No v1 command, policy change or
-- additional mutation type may be admitted into this rehearsal's journal.
CREATE FUNCTION ipam_demo.guard_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (SELECT phase FROM ipam_demo.cutover FOR SHARE) IS DISTINCT FROM 'ATLAS'
       OR NEW.payload->>'action' IS DISTINCT FROM 'ASSIGN'
       OR NEW.payload->>'vrf' IS DISTINCT FROM 'lab'
       OR NEW.payload ?| ARRAY['valid_from','valid_to']
       OR ((NEW.payload->>'ip')::inet <<= '10.10.10.128/28'::cidr) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid drill change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER drill_guard BEFORE INSERT OR UPDATE ON ipam.change_request
    FOR EACH ROW EXECUTE FUNCTION ipam_demo.guard_change();
ALTER TABLE ipam.command_receipt ADD CONSTRAINT no_v1_during_drill CHECK (false);
