-- Common upgrade after 031. Full management-network scope is checked by the application.
BEGIN;

ALTER TABLE ipam.access_grant DROP CONSTRAINT access_grant_actions_check,
    ADD CONSTRAINT access_grant_actions_check CHECK (
        cardinality(actions) BETWEEN 1 AND 7 AND actions @> ARRAY['read'] AND
        actions <@ ARRAY['read','history','request','approve','audit','export','manage_probes'] AND
        (department_code IS NULL OR NOT (actions @> ARRAY['manage_probes'])));

CREATE TABLE ipam.probe (
    vrf text NOT NULL REFERENCES ipam.vrf,
    id text NOT NULL CHECK (id ~ '^[a-z][a-z0-9_]{0,31}$'),
    kind text NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 40),
    local_cidr cidr NOT NULL CHECK (family(local_cidr) = 4),
    enabled boolean NOT NULL,
    origin text CHECK (btrim(origin) <> ''),
    scope_id text REFERENCES ipam.observation_scope,
    sealed bytea CHECK (octet_length(sealed) <= 2048),
    version uuid NOT NULL,
    PRIMARY KEY (vrf, id),
    UNIQUE (vrf, origin),
    UNIQUE (vrf, scope_id),
    CHECK ((kind = 'revealnetwork' AND origin IS NOT NULL AND scope_id IS NULL) OR
           (kind IN ('arp','lease') AND scope_id IS NOT NULL AND origin IS NULL AND sealed IS NULL))
);

-- Audit snapshots survive deletion of the registry entry.
CREATE TABLE ipam.probe_audit (
    request_id uuid PRIMARY KEY,
    vrf text NOT NULL REFERENCES ipam.vrf,
    id text NOT NULL,
    kind text NOT NULL,
    actor text NOT NULL REFERENCES ipam.access_user,
    op text NOT NULL CHECK (op IN ('create','update','delete')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 200),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    before_data jsonb,
    after_data jsonb,
    token_changed boolean NOT NULL,
    CHECK (num_nonnulls(before_data, after_data) >= 1)
);
CREATE INDEX probe_audit_history ON ipam.probe_audit(vrf, at DESC, request_id DESC);
CREATE INDEX observation_event_probe ON ipam.observation_event(scope_id, received_at DESC);
REVOKE ALL ON ipam.probe, ipam.probe_audit FROM PUBLIC;

COMMIT;