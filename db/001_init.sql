-- PostgreSQL 16+. Install once in an empty, dedicated database.
BEGIN;
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE SCHEMA ipam;

CREATE TABLE ipam.vrf (
    vrf text PRIMARY KEY CHECK (btrim(vrf) <> '')
);
CREATE TABLE ipam.department (
    code text PRIMARY KEY CHECK (btrim(code) <> ''),
    name text NOT NULL CHECK (btrim(name) <> '')
);

-- Delegations may be nested. A specific CIDR cannot have two simultaneous owners.
CREATE TABLE ipam.prefix (
    vrf text NOT NULL REFERENCES ipam.vrf,
    network cidr NOT NULL CHECK (family(network) = 4),
    department_code text NOT NULL REFERENCES ipam.department,
    valid_from timestamptz NOT NULL CHECK (isfinite(valid_from)),
    valid_to timestamptz CHECK (isfinite(valid_to) AND valid_to > valid_from),
    PRIMARY KEY (vrf, network, valid_from),
    EXCLUDE USING gist (vrf WITH =, (network::inet) inet_ops WITH =,
                        tstzrange(valid_from, valid_to, '[)') WITH &&)
);
CREATE INDEX prefix_lookup ON ipam.prefix USING gist (vrf, (network::inet) inet_ops);

-- One row per managed IPv4 host including FREE addresses. Dynamic leases are separate.
CREATE TABLE ipam.address (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    vrf text NOT NULL REFERENCES ipam.vrf,
    ip inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    UNIQUE (vrf, ip)
);
-- FREE means there is no interval covering the query instant.
CREATE TABLE ipam.allocation (
    address_id bigint NOT NULL REFERENCES ipam.address,
    state text NOT NULL CHECK (state IN ('ASSIGNED','RESERVED','BLOCKED')),
    department_code text REFERENCES ipam.department,
    purpose text NOT NULL DEFAULT '',
    valid_from timestamptz NOT NULL CHECK (isfinite(valid_from)),
    valid_to timestamptz CHECK (isfinite(valid_to) AND valid_to > valid_from),
    PRIMARY KEY (address_id, valid_from),
    EXCLUDE USING gist (address_id WITH =, tstzrange(valid_from, valid_to, '[)') WITH &&)
);

-- One newest accepted event per address and source. No implied status from absence.
CREATE TABLE ipam.last_observation (
    address_id bigint NOT NULL REFERENCES ipam.address,
    source text NOT NULL CHECK (btrim(source) <> ''),
    seen_at timestamptz NOT NULL CHECK (isfinite(seen_at)),
    PRIMARY KEY (address_id, source)
) WITH (fillfactor = 85);

-- Writers append one audit and one outbox entry per version in the same transaction.
CREATE TABLE ipam.audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    address_id bigint NOT NULL REFERENCES ipam.address,
    version bigint NOT NULL CHECK (version > 0),
    actor text NOT NULL CHECK (btrim(actor) <> ''),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    before_data jsonb NOT NULL,
    after_data jsonb NOT NULL,
    UNIQUE (address_id, version)
);
CREATE TABLE ipam.outbox (
    audit_id bigint PRIMARY KEY REFERENCES ipam.audit,
    published_at timestamptz
);
CREATE INDEX outbox_pending ON ipam.outbox (audit_id) WHERE published_at IS NULL;

-- Point and bounded range reads only. Department ownership and actual use are distinct.
CREATE VIEW ipam.current_address AS
SELECT a.id, a.vrf, a.ip, a.version, coalesce(l.state, 'FREE') AS allocation,
       l.department_code AS override_code, p.department_code AS prefix_code,
       coalesce(l.department_code, p.department_code) AS department_code,
       p.network AS matched_prefix, l.purpose, l.valid_from, l.valid_to,
       (SELECT max(o.seen_at) FROM ipam.last_observation o
        WHERE o.address_id = a.id) AS last_seen_at
FROM ipam.address a
LEFT JOIN ipam.allocation l
  ON l.address_id = a.id
 AND l.valid_from <= statement_timestamp()
 AND (l.valid_to IS NULL OR l.valid_to > statement_timestamp())
LEFT JOIN LATERAL (
    SELECT network, department_code
    FROM ipam.prefix
    WHERE vrf = a.vrf AND network::inet >>= a.ip
      AND valid_from <= statement_timestamp()
      AND (valid_to IS NULL OR valid_to > statement_timestamp())
    ORDER BY masklen(network) DESC
    LIMIT 1
) p ON true;
COMMIT;
