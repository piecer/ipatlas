-- A generic plan doesn't know either the CIDR or the instant. A join on
-- tstzrange @> $1 alone can fetch every open interval before filtering the
-- address. Make both lookups depend on the host and use the existing PKs.
BEGIN;
CREATE OR REPLACE FUNCTION ipam.ledger_at(p_vrf text, p_net cidr, p_at timestamptz)
RETURNS TABLE (
    id bigint, vrf text, ip inet, address_version bigint, policy_version bigint,
    managing_department_code text, managing_department_name text,
    using_department_code text, using_department_name text,
    department_code text, department text, origin text, matched_prefix cidr,
    allocation text, purpose text, valid_from timestamptz, valid_to timestamptz,
    history_complete boolean
) LANGUAGE sql STABLE AS $$
    SELECT a.id, a.vrf, a.ip, a.version, h.version,
           p.department_code, m.name,
           CASE WHEN l.state = 'ASSIGNED' THEN coalesce(l.department_code, p.department_code) END,
           CASE WHEN l.state = 'ASSIGNED' THEN d.name END,
           coalesce(l.department_code, p.department_code), d.name,
           CASE WHEN l.department_code IS NOT NULL THEN 'override'
                WHEN p.department_code IS NOT NULL THEN 'prefix' END,
           p.network, CASE WHEN c.address_id IS NOT NULL THEN coalesce(l.state, 'FREE') END,
           l.purpose, l.valid_from, l.valid_to,
           c.address_id IS NOT NULL AND h.version IS NOT NULL
           AND (p.department_code IS NULL OR m.name IS NOT NULL)
           AND (l.department_code IS NULL OR d.code IS NOT NULL)
    FROM ipam.address a
    -- Intervals cannot overlap. If the most recent start has expired, no
    -- earlier interval can be active. Check the end AFTER the LIMIT.
    LEFT JOIN LATERAL (
        SELECT address_id, valid_to FROM ipam.address_lifecycle
        WHERE address_id = a.id AND valid_from <= p_at ORDER BY valid_from DESC LIMIT 1
    ) c ON c.valid_to IS NULL OR c.valid_to > p_at
    LEFT JOIN ipam.policy_history h ON h.vrf = a.vrf
        AND tstzrange(h.valid_from, h.valid_to, '[)') @> p_at
    LEFT JOIN LATERAL (
        SELECT state, department_code, purpose, valid_from, valid_to FROM ipam.allocation
        WHERE address_id = a.id AND valid_from <= p_at ORDER BY valid_from DESC LIMIT 1
    ) l ON l.valid_to IS NULL OR l.valid_to > p_at
    -- Select the most specific delegation before checking its name. Join
    -- history outside the lateral lookup to share it across hosts.
    LEFT JOIN LATERAL (
        SELECT network, department_code FROM ipam.prefix
        WHERE vrf = a.vrf AND network::inet >>= a.ip
          AND tstzrange(valid_from, valid_to, '[)') @> p_at
        ORDER BY masklen(network) DESC LIMIT 1
    ) p ON true
    LEFT JOIN ipam.department_history m ON m.code = p.department_code
        AND tstzrange(m.valid_from, m.valid_to, '[)') @> p_at
    LEFT JOIN ipam.department_history d ON d.code = coalesce(l.department_code, p.department_code)
        AND tstzrange(d.valid_from, d.valid_to, '[)') @> p_at
    WHERE a.vrf = p_vrf AND family(p_net) = 4
      AND a.ip BETWEEN host(p_net)::inet AND host(broadcast(p_net))::inet
$$;
COMMIT;
