"""Preliminary contiguity, not allocation authority."""
from .inventory import parameters

# Keep the correlated /24 index range used by inventory._BLOCKS.
_MASKS = """
SELECT block, bit_or(CASE WHEN masklen(n.cidr) <= 24 THEN members
    -- Right-pad the grant with zeros, then align it to the original octet.
    ELSE members & (repeat('1', 1 << (32 - masklen(n.cidr)))::bit(256)
                    >> (host(n.cidr)::inet - host(block)::inet)::int)
    END)::text
FROM unnest(%(nets)s::cidr[], %(departments)s::jsonb[]) AS n(cidr, codes)
CROSS JOIN LATERAL (
    SELECT block, members FROM ipam.rollup
    WHERE generation=%(generation)s AND vrf=%(vrf)s
      AND block BETWEEN network(set_masklen(n.cidr::inet, 24))
                    AND network(set_masklen(broadcast(n.cidr), 24))
      AND allocation='FREE' AND activity='QUIET'
      AND (n.codes IS NULL OR n.codes ? department_code)
    OFFSET 0
) r
GROUP BY block ORDER BY block
"""


def spans(db, vrf, parts, generation):
    """Return the longest visible FREE+QUIET run per /24 in a scoped /16."""
    rows = db.execute(_MASKS, {'vrf': vrf, 'generation': generation, **parameters(parts)})
    result = []
    for block, bits in rows:
        longest = max(map(len, bits.split('0')))
        if longest:
            result.append({'block': str(block), 'longest': longest})
    return result