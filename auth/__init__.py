"""Fixed synthetic identities for the explicitly enabled local v2 demo only."""

from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv4Network
from types import MappingProxyType

__all__ = ("Principal", "authenticate")


@dataclass(frozen=True, slots=True)
class Principal:
    """A single demo grant, identical in each explicitly listed VRF."""

    subject: str
    actions: frozenset[str]
    vrfs: tuple[str, ...]
    _cidr: str
    _department_codes: frozenset[str] | None

    def networks(self, vrf: str) -> tuple[IPv4Network, ...]:
        # Never share a mutable IPv4Network between callers.
        if type(vrf) is not str or vrf not in self.vrfs:
            return ()
        return (IPv4Network(self._cidr),)

    def departments(self, vrf: str) -> frozenset[str] | None:
        """None includes unassigned addresses; an empty set grants nothing."""
        if type(vrf) is not str or vrf not in self.vrfs:
            return frozenset()
        return self._department_codes

    def allows(self, action: str, vrf: str, ip: str | IPv4Address,
               department_code: str | None) -> bool:
        """Check the effective department from the ledger, not a search filter."""
        if type(action) is not str or action not in self.actions:
            return False
        if department_code is not None and (
            type(department_code) is not str or not department_code
            or not department_code.isprintable() or department_code != department_code.strip()
        ):
            return False
        departments = self.departments(vrf)
        if departments is not None and department_code not in departments:
            return False
        if type(ip) is str:
            try:
                ip = IPv4Address(ip)
            except ValueError:
                return False
        elif type(ip) is not IPv4Address:  # Do not accept an IPv4Interface as a host.
            return False
        return any(ip in network for network in self.networks(vrf))


_READ_HISTORY = frozenset({"read", "history"})
_INVENTORY = "10.10.0.0/16"
_CLAIMS = MappingProxyType({
    "Bearer demo-manager": Principal(
        "manager", _READ_HISTORY | {"request", "approve"}, ("core", "lab"), _INVENTORY, None
    ),
    "Bearer demo-approver": Principal(
        "approver", _READ_HISTORY | {"approve"}, ("core", "lab"), _INVENTORY, None
    ),
    "Bearer demo-security": Principal(
        "security", _READ_HISTORY, ("core",), "10.10.10.0/24", frozenset({"SEC"})
    ),
    "Bearer demo-soc": Principal("soc", _READ_HISTORY, ("core",), _INVENTORY, None),
    "Bearer demo-viewer": Principal(
        "viewer", frozenset({"read"}), ("lab",), "10.10.10.128/25", None
    ),
})


def authenticate(authorization: str | None, *, integrated=False) -> Principal | None:
    principal = _CLAIMS.get(authorization) if type(authorization) is str else None
    if integrated is True and principal and principal.subject in ('manager', 'approver'):
        return replace(principal, vrfs=(*principal.vrfs, 'edge', 'dr'))
    return principal
