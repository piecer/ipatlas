-- Root registration is sparse. Only department allocations enroll hosts.
BEGIN;
CREATE TABLE ipam.pool (
    vrf text NOT NULL REFERENCES ipam.vrf,
    cidr cidr NOT NULL CHECK (family(cidr)=4 AND masklen(cidr) BETWEEN 16 AND 24),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 60),
    PRIMARY KEY(vrf, cidr),
    EXCLUDE USING gist (vrf WITH =, (cidr::inet) inet_ops WITH &&)
);
CREATE TABLE ipam.pool_leaf (
    vrf text NOT NULL,
    root cidr NOT NULL,
    cidr cidr NOT NULL CHECK (cidr <<= root),
    state text NOT NULL CHECK (state IN ('FREE','HELD','LEGACY','DELEGATED')),
    department_code text REFERENCES ipam.department,
    PRIMARY KEY(vrf, cidr),
    FOREIGN KEY(vrf,root) REFERENCES ipam.pool,
    CHECK ((state='DELEGATED') = (department_code IS NOT NULL)),
    EXCLUDE USING gist (vrf WITH =, (cidr::inet) inet_ops WITH &&)
);
-- Preserve old address identities and history when an empty subnet returns.
ALTER TABLE ipam.address ADD COLUMN pool_root cidr,
    ADD FOREIGN KEY (vrf,pool_root) REFERENCES ipam.pool(vrf,cidr),
    ADD CHECK (ip <<= pool_root);
ALTER TABLE ipam.allocation ADD COLUMN pool_boundary boolean NOT NULL DEFAULT false,
    ADD CHECK (NOT pool_boundary OR state='BLOCKED');
ALTER TABLE ipam.change_request DROP CONSTRAINT change_request_affected_count_check,
    ADD CHECK (affected_count BETWEEN 0 AND CASE WHEN left(payload->>'action',5)='POOL_' THEN 65536 ELSE 256 END);
CREATE INDEX pool_changes ON ipam.change_request ((payload->>'vrf'), requested_at DESC, change_id DESC)
    WHERE left(payload->>'action',5)='POOL_';
COMMIT;
