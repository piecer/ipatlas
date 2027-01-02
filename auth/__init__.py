"""Immutable authorization snapshots. Demo claims identify a subject, not a role."""

import re
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network

IDENTIFIER = re.compile('[a-z][a-z0-9_-]{0,31}')
ADMIN_GROUP = 'access-admin'
INVENTORY = '10.10.0.0/16'  # Disposable demo seed only; never a policy fallback.
DATA_ACTIONS = frozenset(('read', 'history', 'request', 'approve', 'audit', 'export', 'manage_probes'))


def management_scope(db, vrf: str) -> IPv4Network | None:
    """Read this VRF's current management network; a missing row confers no scope."""
    from psycopg.rows import tuple_row

    with db.cursor(row_factory=tuple_row) as cur:
        row = cur.execute('SELECT management_cidr FROM ipam.vrf WHERE vrf=%s AND deleted_at IS NULL', (vrf,)).fetchone()
    return row[0] if row and isinstance(row[0], IPv4Network) else None


@dataclass(frozen=True, slots=True)
class Group:
    id: str
    name: str
    parent_id: str | None = None


@dataclass(frozen=True, slots=True)
class Grant:
    group_id: str
    group_name: str
    vrf: str
    cidr: str
    department_code: str | None
    actions: frozenset[str]


def ancestors(groups, direct):
    """All sources, once each, including direct groups. Reject corrupt hierarchies."""
    result = set()
    for current in direct:
        seen = set()
        while current is not None:
            if current in seen or current not in groups or len(seen) >= 8:
                raise ValueError('invalid group hierarchy')
            seen.add(current)
            current = groups[current].parent_id
        result.update(seen)
    return result


@dataclass(frozen=True, slots=True)
class Principal:
    """Summaries are for discovery. Authorization uses complete matching rules."""

    subject: str
    name: str
    groups: tuple[Group, ...]
    grants: tuple[Grant, ...]
    revision: int
    vrf_scopes: tuple[tuple[str, str], ...] = ()
    actions: frozenset[str] = field(init=False)
    vrfs: tuple[str, ...] = field(init=False)

    def __post_init__(self):
        # Expanding a VRF preserves its stored rules, but a formerly whole-VRF
        # delegation no longer grants Probe management, even on the old subnet.
        if any('manage_probes' in g.actions for g in self.grants):
            scopes = dict(self.vrf_scopes)
            effective = tuple(
                replace(g, actions=g.actions - {'manage_probes'})
                if 'manage_probes' in g.actions and (g.department_code is not None or
                    'read' not in g.actions or g.cidr != scopes.get(g.vrf)) else g
                for g in self.grants)
            object.__setattr__(self, 'grants', effective)
        actions = frozenset(action for grant in self.grants for action in grant.actions)
        if any(g.id == ADMIN_GROUP for g in self.groups):
            actions = frozenset({'manage_access'})
        object.__setattr__(self, 'actions', actions)
        object.__setattr__(self, 'vrfs', tuple(sorted({g.vrf for g in self.grants})))

    def management_scope(self, vrf: str) -> IPv4Network | None:
        if type(vrf) is not str or vrf not in self.vrfs:
            return None
        for name, cidr in self.vrf_scopes:
            if name == vrf:
                return IPv4Network(cidr)
        return None

    def matching(self, vrf, action):
        if type(vrf) is not str or type(action) is not str:
            return ()
        return tuple(g for g in self.grants if g.vrf == vrf and action in g.actions)

    @staticmethod
    def lookup(db, subject):
        """Resolve another party to a pending change in the same locked policy."""
        from .policy import resolve
        return resolve(db, subject)

    def networks(self, vrf: str, action='read') -> tuple[IPv4Network, ...]:
        # Never share a mutable IPv4Network between callers.
        return tuple(IPv4Network(net) for net in sorted({g.cidr for g in self.matching(vrf, action)}))

    def departments(self, vrf: str) -> frozenset[str] | None:
        """Legacy single-network summary; never combine departments across networks."""
        if len(self.networks(vrf)) != 1:
            return frozenset()
        codes = frozenset(g.department_code for g in self.matching(vrf, 'read'))
        return None if None in codes else codes

    def allows(self, action: str, vrf: str, ip: str | IPv4Address,
               department_code: str | None) -> bool:
        """Check the effective department from the ledger, not a search filter."""

        if department_code is not None and (
            type(department_code) is not str or not department_code
            or not department_code.isprintable() or department_code != department_code.strip()
        ):
            return False

        if type(ip) is str:
            try:
                ip = IPv4Address(ip)
            except ValueError:
                return False
        elif type(ip) is not IPv4Address:  # Do not accept an IPv4Interface as a host.
            return False
        return any((g.department_code is None or g.department_code == department_code)
                   and ip in IPv4Network(g.cidr) for g in self.matching(vrf, action))


def demo_subject(header):
    if type(header) is str and header.startswith('Bearer demo-'):
        subject = header[len('Bearer demo-'):]
        if IDENTIFIER.fullmatch(subject):
            return subject
    return None


def authenticate(authorization: str | None, *, integrated=False) -> Principal | None:
    """Offline seed reference for stdlib checks only. The API always resolves from PostgreSQL."""
    from .defaults import reference
    return reference(demo_subject(authorization), integrated is True)
