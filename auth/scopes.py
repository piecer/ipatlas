"""Disjoint address scopes for validated grants of one VRF and action."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Network, summarize_address_range


# Cache only CIDR parsing, never grant membership or a user's scope.
_parse_network = lru_cache(maxsize=512)(IPv4Network)


def partition(
    rules: Iterable[tuple[str, str | None]],
    requested: IPv4Network | None = None,
) -> tuple[tuple[IPv4Network, frozenset[str] | None], ...]:
    """Return maximal CIDRs in address order within the optional requested network.

    Sweep only grant boundaries. A run ends when its effective departments
    change, so redundant grants never split a CIDR or bridge a gap.
    """
    changes: dict[int, Counter[str | None]] = defaultdict(Counter)
    for cidr, code in rules:
        net = _parse_network(cidr)
        if requested is not None:
            # Overlapping CIDRs are nested, so the narrower one is the intersection.
            if not net.overlaps(requested):
                continue
            if requested.prefixlen > net.prefixlen:
                net = requested
        changes[int(net.network_address)][code] += 1
        changes[int(net.broadcast_address) + 1][code] -= 1

    # Count overlapping grants separately; Counter += drops zero counts.
    active: Counter[str | None] = Counter()
    previous: frozenset[str] | None = frozenset()
    start = 0
    result = []
    for boundary in sorted(changes):
        active += changes[boundary]
        # None grants all departments (including unassigned); an empty set grants none.
        current = None if None in active else frozenset(code for code in active if code is not None)
        if current == previous:
            continue
        if previous is None or previous:
            for block in summarize_address_range(IPv4Address(start), IPv4Address(boundary - 1)):
                result.append((block, previous))
        start, previous = boundary, current
    return tuple(result)
