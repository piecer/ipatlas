-- No implicit grants or bootstrap users. Only the disposable seed provisions identities.
BEGIN;
CREATE TABLE ipam.access_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision BETWEEN 1 AND 9007199254740991)
);
INSERT INTO ipam.access_state DEFAULT VALUES;

CREATE TABLE ipam.access_group (
    id text PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9_-]{0,31}$'),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 60),
    parent_id text REFERENCES ipam.access_group,
    CHECK (parent_id <> id AND parent_id <> 'access-admin' AND id <> 'access-admin' OR parent_id IS NULL)
);
CREATE INDEX access_children ON ipam.access_group(parent_id);

CREATE TABLE ipam.access_user (
    subject text PRIMARY KEY CHECK (subject ~ '^[a-z][a-z0-9_-]{0,31}$'),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 60),
    enabled boolean NOT NULL CHECK (subject <> 'access' OR enabled)
);
CREATE TABLE ipam.access_member (
    subject text NOT NULL REFERENCES ipam.access_user,
    group_id text NOT NULL REFERENCES ipam.access_group,
    PRIMARY KEY (subject, group_id),
    CHECK ((subject = 'access') = (group_id = 'access-admin'))
);
CREATE TABLE ipam.access_grant (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id text NOT NULL REFERENCES ipam.access_group CHECK (group_id <> 'access-admin'),
    vrf text NOT NULL REFERENCES ipam.vrf,
    cidr cidr NOT NULL CHECK (family(cidr) = 4 AND masklen(cidr) >= 16),
    department_code text REFERENCES ipam.department,
    actions text[] NOT NULL CHECK (cardinality(actions) BETWEEN 1 AND 4
        AND actions <@ ARRAY['read','history','request','approve'] AND actions @> ARRAY['read']),
    UNIQUE NULLS NOT DISTINCT (group_id, vrf, cidr, department_code, actions)
);
-- Policy events are not address mutations and must not enter the inventory outbox.
CREATE TABLE ipam.access_audit (
    revision bigint PRIMARY KEY,
    request_id uuid NOT NULL UNIQUE,
    actor text NOT NULL REFERENCES ipam.access_user,
    op text NOT NULL,
    target text NOT NULL,
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 200),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    before_data jsonb, after_data jsonb,
    CHECK (num_nonnulls(before_data, after_data) >= 1)
);
COMMIT;
