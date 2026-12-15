-- psycopg parameters: vrf (text), network (/24, aligned and authorized upstream).
-- Read all matching parent and child delegations once for this page.
WITH target AS NOT MATERIALIZED (
    SELECT %s::text AS vrf, %s::cidr AS net
), candidates AS MATERIALIZED (
    SELECT p.network, p.department_code
    FROM ipam.prefix p, target t
    WHERE p.vrf = t.vrf AND p.network::inet && t.net::inet
      AND p.valid_from <= statement_timestamp()
      AND (p.valid_to IS NULL OR p.valid_to > statement_timestamp())
)
SELECT a.id, a.vrf, a.ip, a.version, coalesce(l.state, 'FREE') AS allocation,
       l.department_code AS override_code, p.department_code AS prefix_code,
       coalesce(l.department_code, p.department_code) AS department_code,
       p.network AS matched_prefix, l.purpose, l.valid_from, l.valid_to,
       (SELECT max(o.seen_at) FROM ipam.last_observation o
        WHERE o.address_id = a.id) AS last_seen_at
FROM target t
JOIN ipam.address a ON a.vrf = t.vrf
 AND a.ip BETWEEN host(t.net)::inet AND host(broadcast(t.net))::inet
LEFT JOIN ipam.allocation l
  ON l.address_id = a.id
 AND l.valid_from <= statement_timestamp()
 AND (l.valid_to IS NULL OR l.valid_to > statement_timestamp())
LEFT JOIN LATERAL (
    SELECT network, department_code
    FROM candidates
    WHERE network::inet >>= a.ip
    ORDER BY masklen(network) DESC
    LIMIT 1
) p ON true
WHERE family(t.net) = 4 AND masklen(t.net) = 24
ORDER BY a.ip
