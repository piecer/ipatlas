-- Run once after 001. A legacy address is not evidence of historical management.
BEGIN;

CREATE TABLE ipam.address_lifecycle (
    address_id bigint NOT NULL REFERENCES ipam.address,
    valid_from timestamptz NOT NULL CHECK (isfinite(valid_from)),
    valid_to timestamptz CHECK (isfinite(valid_to) AND valid_to > valid_from),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (address_id, valid_from),
    EXCLUDE USING gist (address_id WITH =, tstzrange(valid_from, valid_to, '[)') WITH &&)
);

CREATE TABLE ipam.department_history (
    code text NOT NULL REFERENCES ipam.department,
    name text NOT NULL CHECK (btrim(name) <> ''),
    parent_code text REFERENCES ipam.department CHECK (parent_code <> code),
    valid_from timestamptz NOT NULL CHECK (isfinite(valid_from)),
    valid_to timestamptz CHECK (isfinite(valid_to) AND valid_to > valid_from),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (code, valid_from),
    EXCLUDE USING gist (code WITH =, tstzrange(valid_from, valid_to, '[)') WITH &&)
);

CREATE TABLE ipam.policy_history (
    vrf text NOT NULL REFERENCES ipam.vrf,
    version bigint NOT NULL CHECK (version >= 0),
    valid_from timestamptz NOT NULL CHECK (isfinite(valid_from)),
    valid_to timestamptz CHECK (isfinite(valid_to) AND valid_to > valid_from),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (vrf, version),
    EXCLUDE USING gist (vrf WITH =, tstzrange(valid_from, valid_to, '[)') WITH &&)
);

-- A source digest and physical line identify the record without retaining raw input.
CREATE TABLE ipam.import_quarantine (
    source_sha256 text NOT NULL CHECK (source_sha256 ~ '^[a-f0-9]{64}$'),
    as_of timestamptz NOT NULL CHECK (isfinite(as_of)),
    line_no integer NOT NULL CHECK (line_no >= 2),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (source_sha256, as_of, line_no, reason)
);

-- Choose the longest prefix *before* resolving the organization so a history
-- gap cannot silently select a less-specific owner. Also used by CSV staging.
CREATE FUNCTION ipam.ledger_prefix_at(p_vrf text, p_ip inet, p_at timestamptz)
RETURNS TABLE (network cidr, department_code text, name text) LANGUAGE sql STABLE AS $$
    SELECT p.network, p.department_code, m.name
    FROM (
        SELECT network, department_code FROM ipam.prefix
        WHERE vrf = p_vrf AND network::inet >>= p_ip
          AND tstzrange(valid_from, valid_to, '[)') @> p_at
        ORDER BY masklen(network) DESC LIMIT 1
    ) p
    LEFT JOIN ipam.department_history m ON m.code = p.department_code
        AND tstzrange(m.valid_from, m.valid_to, '[)') @> p_at
$$;

-- address_version is the current concurrency token, not a reconstructed past version.
CREATE FUNCTION ipam.ledger_at(p_vrf text, p_net cidr, p_at timestamptz)
RETURNS TABLE (
    id bigint, vrf text, ip inet, address_version bigint, policy_version bigint,
    managing_department_code text, managing_department_name text,
    using_department_code text, using_department_name text,
    department_code text, department text, origin text, matched_prefix cidr,
    allocation text, purpose text, valid_from timestamptz, valid_to timestamptz,
    history_complete boolean
) LANGUAGE sql STABLE AS $$
    SELECT a.id, a.vrf, a.ip, a.version, h.version,
           p.department_code, p.name,
           CASE WHEN l.state = 'ASSIGNED' THEN coalesce(l.department_code, p.department_code) END,
           CASE WHEN l.state = 'ASSIGNED' THEN d.name END,
           coalesce(l.department_code, p.department_code), d.name,
           CASE WHEN l.department_code IS NOT NULL THEN 'override'
                WHEN p.department_code IS NOT NULL THEN 'prefix' END,
           p.network, CASE WHEN c.address_id IS NOT NULL THEN coalesce(l.state, 'FREE') END,
           l.purpose, l.valid_from, l.valid_to,
           c.address_id IS NOT NULL AND h.version IS NOT NULL
           AND (p.department_code IS NULL OR p.name IS NOT NULL)
           AND (l.department_code IS NULL OR d.code IS NOT NULL)
    FROM ipam.address a
    LEFT JOIN ipam.address_lifecycle c ON c.address_id = a.id
        AND tstzrange(c.valid_from, c.valid_to, '[)') @> p_at
    LEFT JOIN ipam.policy_history h ON h.vrf = a.vrf
        AND tstzrange(h.valid_from, h.valid_to, '[)') @> p_at
    LEFT JOIN ipam.allocation l ON l.address_id = a.id
        AND tstzrange(l.valid_from, l.valid_to, '[)') @> p_at
    LEFT JOIN LATERAL ipam.ledger_prefix_at(a.vrf, a.ip, p_at) p ON true
    LEFT JOIN ipam.department_history d ON d.code = coalesce(l.department_code, p.department_code)
        AND tstzrange(d.valid_from, d.valid_to, '[)') @> p_at
    WHERE a.vrf = p_vrf AND family(p_net) = 4
      AND a.ip BETWEEN host(p_net)::inet AND host(broadcast(p_net))::inet
$$;
COMMIT;
