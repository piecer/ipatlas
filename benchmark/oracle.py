"""Deterministic source intervals and a plain Python reference ledger for G01."""

import json
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from random import Random
from typing import Generic, TypeVar

SEED = 20261216
FULL = IPv4Network('10.84.0.0/24')
SPARSE = IPv4Network('10.84.1.0/24')
START = datetime(2024, 1, 1, tzinfo=UTC)
MOVE = START + timedelta(days=30)
RENAME = START + timedelta(days=60)
EXPIRE = START + timedelta(days=90)
INSTANTS = tuple(t for edge in (START, MOVE, RENAME, EXPIRE)
                 for t in (edge - timedelta(microseconds=1), edge))
T = TypeVar('T', covariant=True)


@dataclass(frozen=True)
class Period(Generic[T]):
    value: T
    start: datetime = START
    end: datetime | None = None

    def includes(self, at):
        return self.start <= at and (self.end is None or at < self.end)


def active(periods, at):
    return next((p for p in periods if p.includes(at)), None)


@dataclass(frozen=True)
class Host:
    vrf: str
    ip: IPv4Address
    version: int
    lifecycle: tuple[Period[bool], ...]
    allocations: tuple[Period[tuple[str, str | None, str]], ...]


@dataclass
class Fixture:
    vrfs: tuple[str, ...]
    hosts: list[Host]
    names: dict[str, tuple[Period[str], ...]]
    policies: dict[str, tuple[Period[int], ...]]
    prefixes: dict[str, tuple[Period[tuple[IPv4Network, str]], ...]]

    def ledger(self, vrf, cidr, at):
        names = {code: p.value for code, periods in self.names.items()
                 if (p := active(periods, at))}
        policy = active(self.policies[vrf], at)
        networks = {p.value[0]: p.value[1] for p in self.prefixes[vrf] if p.includes(at)}
        for host in self.hosts:
            if host.vrf != vrf or host.ip not in cidr:
                continue
            prefix = max((net for net in networks if host.ip in net),
                         key=lambda net: net.prefixlen, default=None)
            manager = networks.get(prefix)
            lease = active(host.allocations, at)
            state, override, purpose = lease.value if lease else ('FREE', None, None)
            owner = override or manager
            user = owner if state == 'ASSIGNED' else None
            complete = (active(host.lifecycle, at) is not None and policy is not None
                        and all(code is None or code in names for code in (manager, owner)))
            yield dict(vrf=vrf, ip=host.ip, address_version=host.version,
                       policy_version=policy.value if policy else None,
                       managing_department_code=manager, managing_department_name=names.get(manager),
                       using_department_code=user, using_department_name=names.get(user),
                       department_code=owner, department=names.get(owner),
                       origin='override' if override else 'prefix' if manager else None,
                       matched_prefix=prefix, allocation=state, purpose=purpose,
                       valid_from=lease.start if lease else None, valid_to=lease.end if lease else None,
                       history_complete=complete)


def _full_hosts(rng, vrf, n, namespace):
    use = f'{namespace}USE{n}'
    # Keep hand-checkable witnesses fixed while shuffling the remaining slots.
    anchors = {
        0: (Period(('BLOCKED', None, 'network')),),
        1: (Period(('ASSIGNED', None, 'inherit')),),
        2: (Period(('ASSIGNED', use, 'initial'), START, MOVE),
            Period(('ASSIGNED', f'{namespace}NEXT{n}', 'transfer'), MOVE, RENAME),
            Period(('RESERVED', use, 'hold'), RENAME, EXPIRE)),
        3: (),
        4: (Period(('ASSIGNED', namespace + 'GAP', 'override')),),
        5: (Period(('ASSIGNED', use, 'override')),),
        128: (Period(('ASSIGNED', None, 'inherit')),),
        255: (Period(('BLOCKED', None, 'broadcast')),),
    }
    assigned = (180, 128, 64, 220)[n]
    states = ['ASSIGNED'] * (assigned - 5) + ['RESERVED'] * 12 + ['FREE'] * (241 - assigned)
    rng.shuffle(states)
    for offset, ip in enumerate(FULL):
        if offset in anchors:
            leases = anchors[offset]
        else:
            state = states.pop()
            code = rng.choice((None, use))
            leases = () if state == 'FREE' else (Period((state, code, 'pool')),)
        yield Host(vrf, ip, rng.randrange(10), (Period(True),), leases)


def _sparse_hosts(rng, vrf, n, namespace):
    use = f'{namespace}USE{n}'
    offsets = [0, 1, 2, 3, 4, *sorted(rng.sample(range(6, 128), 24 + n * 4)), 128, 130]
    life = {
        0: (),
        1: (Period(True, START, MOVE), Period(True, RENAME)),
        2: (Period(True, MOVE),),
        3: (Period(True, START, RENAME),),
    }
    leases = {
        1: (Period(('ASSIGNED', use, 'original'), START, MOVE),
            Period(('ASSIGNED', None, 'rejoined'), RENAME)),
        2: (Period(('RESERVED', use, 'new'), MOVE, RENAME),),
        3: (Period(('BLOCKED', None, 'retiring'), START, RENAME),),
        130: (Period(('ASSIGNED', use, 'no prefix')),),
    }
    for i in offsets:
        yield Host(vrf, SPARSE[i], 0, life.get(i, (Period(True),)), leases.get(i, ()))


def fixture(namespace='oracle'):
    rng = Random(SEED)
    vrfs = tuple(f'{namespace}{n}' for n in range(4))
    data = Fixture(vrfs, [], {}, {}, {})
    data.names[namespace + 'GAP'] = (Period('before', START, MOVE), Period('after', RENAME))
    for n, vrf in enumerate(vrfs):
        for label in ('NET', 'SUB', 'USE', 'NEXT'):
            name = f'{label}{n}'
            data.names[namespace + name] = (Period(name + ':old', START, RENAME),
                                            Period(name + ':new', RENAME))
        data.policies[vrf] = (Period(10 * n + 1, START, MOVE), Period(10 * n + 2, MOVE))
        if n == 3:
            data.policies[vrf] = (Period(31, START, MOVE), Period(32, MOVE, RENAME),
                                  Period(33, EXPIRE))
        data.prefixes[vrf] = (
            Period((FULL, f'{namespace}NET{n}'), START, MOVE),
            Period((FULL, f'{namespace}NET{(n + 1) % 4}'), MOVE),
            Period((IPv4Network('10.84.0.128/25'), f'{namespace}SUB{n}')),
            Period((IPv4Network('10.84.0.5/32'), namespace + 'GAP')),
            Period((IPv4Network('10.84.1.0/25'), f'{namespace}NET{n}')),
        )
        data.hosts.extend(_full_hosts(rng, vrf, n, namespace))
        data.hosts.extend(_sparse_hosts(rng, vrf, n, namespace))
    return data


def main():
    data = fixture()
    for vrf in data.vrfs:
        for cidr in (FULL, SPARSE):
            for at in INSTANTS:
                counts = Counter(r['allocation'] if r['history_complete'] else 'HISTORY_INCOMPLETE'
                                 for r in data.ledger(vrf, cidr, at))
                print(json.dumps(dict(seed=SEED, vrf=vrf, cidr=str(cidr), at=at.isoformat(),
                                      counts=counts), sort_keys=True))


if __name__ == '__main__':
    main()
