-- S3. Holds use real open-ended BLOCKED intervals, so existing readers,
-- rollups, overlap constraints and legacy writers agree about availability.
BEGIN;
ALTER TABLE ipam.access_grant DROP CONSTRAINT access_grant_actions_check,
    ADD CONSTRAINT access_grant_actions_check CHECK (
        cardinality(actions) BETWEEN 1 AND 6 AND actions @> ARRAY['read'] AND
        actions <@ ARRAY['read','history','request','approve','audit','export']);

CREATE TABLE ipam.release_hold (
    release_id uuid PRIMARY KEY REFERENCES ipam.change_request(change_id),
    address_id bigint NOT NULL,
    released_at timestamptz NOT NULL,
    eligible_at timestamptz NOT NULL CHECK (eligible_at = released_at + interval '24 hours'),
    UNIQUE (address_id, released_at),
    FOREIGN KEY (address_id, released_at) REFERENCES ipam.allocation(address_id, valid_from)
);
-- Operator-maintained deny list in addition to the requester's attestation.
-- No browser or address writer can clear these dependencies.
CREATE TABLE ipam.release_blocker (
    address_id bigint NOT NULL REFERENCES ipam.address,
    kind text NOT NULL CHECK (kind IN ('ASSET','DNS','SECURITY','DR','VIP','SHARED')),
    PRIMARY KEY (address_id, kind)
);
CREATE INDEX audit_by_address ON ipam.audit(address_id, id DESC) WHERE address_id IS NOT NULL;
COMMIT;
