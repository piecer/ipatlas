"""Pure IPv4 pool operations on (network, state, department_code) leaves."""

from ipaddress import IPv4Address, IPv4Network, summarize_address_range

DEPARTMENT_ACTIONS = ("POOL_ALLOCATE", "POOL_TRANSFER", "POOL_RECLAIM", "POOL_MOVE")
MAX_ENROLLMENT = 65536
MAX_DEMAND = MAX_ENROLLMENT - 2


def _gap(start, stop):
    if start < stop:
        for net in summarize_address_range(IPv4Address(start), IPv4Address(stop - 1)):
            yield net, "FREE", None


def _block(net):
    if isinstance(net, IPv4Network):
        return net
    raise ValueError("expected an IPv4 block")


def partition(root, occupied):
    """Summarize only free gaps; adjacent legacy networks remain distinct."""
    leaves = []
    cursor = int(_block(root).network_address)
    for net in sorted(map(_block, occupied)):
        start = int(net.network_address)
        if start < cursor or not net.subnet_of(root):
            raise ValueError("overlapping or out-of-pool legacy block")
        leaves.extend(_gap(cursor, start))
        leaves.append((net, "LEGACY", None))
        cursor = start + net.num_addresses
    leaves.extend(_gap(cursor, int(root.broadcast_address) + 1))
    return leaves


def _take(result, target, expected):
    for i, (net, state, owner) in enumerate(result):
        if net == target and state == expected:
            result.pop(i)
            return owner
    raise ValueError(f"expected an exact {expected} leaf")


def _carve(result, target):
    for i, (net, state, _) in enumerate(result):
        if state == "FREE" and target.subnet_of(net):
            result.pop(i)
            result.extend((part, "FREE", None) for part in net.address_exclude(target))
            return
    raise ValueError("target must fit in one free leaf")


def mutate(leaves, action, target, department=None, destination=None):
    """Apply one transition to a copy of a valid, single-root partition."""
    _block(target)
    if action in DEPARTMENT_ACTIONS and target.num_addresses > MAX_ENROLLMENT:
        raise ValueError("department blocks must be /16 or narrower")
    if action in ("POOL_ALLOCATE", "POOL_TRANSFER"):
        if not isinstance(department, str) or not department.strip():
            raise ValueError("department required")
    elif department is not None:
        raise ValueError("unexpected department")
    if action == "POOL_MOVE":
        if _block(destination).prefixlen != target.prefixlen:
            raise ValueError("move must preserve block size")
    elif destination is not None:
        raise ValueError("unexpected destination")

    result = list(leaves)
    if action == "POOL_SPLIT" and target.prefixlen < 32:
        _take(result, target, "FREE")
        result.extend((net, "FREE", None) for net in target.subnets())
    elif action == "POOL_MERGE" and target.prefixlen < 32:
        for child in target.subnets():
            _take(result, child, "FREE")
        result.append((target, "FREE", None))
    elif action in ("POOL_HOLD", "POOL_ALLOCATE"):
        _carve(result, target)
        state = "HELD" if action == "POOL_HOLD" else "DELEGATED"
        result.append((target, state, department))
    elif action == "POOL_UNHOLD":
        _take(result, target, "HELD")
        result.append((target, "FREE", None))
    elif action in ("POOL_TRANSFER", "POOL_RECLAIM", "POOL_MOVE"):
        owner = _take(result, target, "DELEGATED")
        if action == "POOL_TRANSFER":
            if owner == department:
                raise ValueError("transfer must change the owner")
            result.append((target, "DELEGATED", department))
        else:
            if action == "POOL_MOVE":
                _carve(result, destination)
                result.append((destination, "DELEGATED", owner))
            result.append((target, "FREE", None))
    else:
        raise ValueError("invalid pool transition")
    result.sort()
    return result


def usable(net):
    return net.num_addresses if net.prefixlen >= 31 else net.num_addresses - 2


def recommend(leaves, demand):
    """Return the first aligned subnet of the smallest fitting free leaf."""
    if type(demand) is not int or not 1 <= demand <= MAX_DEMAND:
        raise ValueError(f"demand must be an integer from 1 to {MAX_DEMAND}")
    fits = (net for net, state, _ in leaves if state == "FREE" and usable(net) >= demand)
    best = min(fits, key=lambda net: (-net.prefixlen, net.network_address), default=None)
    if best is None:
        return None
    needed = demand if demand <= 2 else demand + 2
    return IPv4Network((best.network_address, 32 - (needed - 1).bit_length()))
