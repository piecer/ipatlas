import unittest
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Address
from itertools import product

from auth import Principal, authenticate


# Subject -> actions, VRFs, address range, effective departments (None = all).
ROLES = {
    "manager": ({"read", "history", "request", "approve", "export"}, {"core", "lab"}, "10.10.0.0/16", None),
    "auditor": ({"read", "audit"}, {"core", "lab"}, "10.10.0.0/16", None),
    "approver": ({"read", "history", "approve"}, {"core", "lab"}, "10.10.0.0/16", None),
    "security": ({"read", "history"}, {"core"}, "10.10.10.0/24", {"SEC"}),
    "soc": ({"read", "history"}, {"core"}, "10.10.0.0/16", None),
    "viewer": ({"read"}, {"lab"}, "10.10.10.128/25", None),
}


class SyntheticAuthTests(unittest.TestCase):
    def test_action_vrf_address_and_effective_department_must_all_match(self):
        actions = ("read", "history", "request", "approve", "export", "audit")
        codes = ("SEC", "DEV", "sec", "D0001", None)
        for subject, (granted, vrfs, cidr, departments) in ROLES.items():
            actor = authenticate(f"Bearer demo-{subject}")
            network = IPv4Network(cidr)
            first, last = network.network_address, network.broadcast_address
            addresses = (first - 1, first, IPv4Address("10.10.10.2"), last, last + 1)
            for action, vrf, address, code in product(actions, ("core", "lab", "other"), addresses, codes):
                expected = (
                    action in granted and vrf in vrfs and first <= address <= last
                    and (departments is None or code in departments)
                )
                with self.subTest(subject=subject, action=action, vrf=vrf, ip=address, code=code):
                    self.assertIs(actor.allows(action, vrf, str(address), code), expected)
                    self.assertIs(actor.allows(action, vrf, address, code), expected)

    def test_malformed_targets_fail_closed_even_for_manager(self):
        actor = authenticate("Bearer demo-manager")
        address = IPv4Address("10.10.10.2")
        for ip in (
            IPv4Interface("10.10.10.2/24"), IPv4Network("10.10.10.2/32"),
            int(address), address.packed, True, None, [], "", "10.10.10.2/32",
            "10.10.10.2 ", "10.10.010.2", "10.10.10.256", "10.10.2", "not-an-ip",
            "::ffff:10.10.10.2", IPv6Address("::ffff:10.10.10.2"),
        ):
            with self.subTest(ip=ip):
                self.assertIs(actor.allows("read", "core", ip, "SEC"), False)
        for action in ("READ", "read ", "*", "", None, ["read"]):
            with self.subTest(action=action):
                self.assertIs(actor.allows(action, "core", address, "SEC"), False)
        for vrf in ("Core", "core ", "*", "", None, ["core"]):
            with self.subTest(vrf=vrf):
                self.assertIs(actor.allows("read", vrf, address, "SEC"), False)
        for code in ("", " ", " SEC", "SEC\n", "S\x00EC", 1, ["SEC"]):
            with self.subTest(code=code):
                self.assertIs(actor.allows("read", "core", address, code), False)

    def test_query_scopes_are_empty_outside_authorized_vrfs(self):
        for subject, (_, vrfs, cidr, departments) in ROLES.items():
            actor = authenticate(f"Bearer demo-{subject}")
            for vrf in ("core", "lab", "other", "Core", "lab ", "", None, []):
                with self.subTest(subject=subject, vrf=vrf):
                    in_scope = isinstance(vrf, str) and vrf in vrfs
                    expected = [IPv4Network(cidr)] if in_scope else []
                    self.assertCountEqual(actor.networks(vrf), expected)
                    allowed = actor.departments(vrf)
                    self.assertEqual(allowed, departments if in_scope else set())
                    if allowed is not None:
                        self.assertIsInstance(allowed, frozenset)

    def test_mutation_cannot_elevate_this_or_later_sessions(self):
        actor = authenticate("Bearer demo-security")
        with self.assertRaises(AttributeError):
            actor.subject = "manager"
        with self.assertRaises(AttributeError):
            actor.actions |= {"approve"}
        with self.assertRaises(AttributeError):
            actor.vrfs += ("lab",)
        with self.assertRaises(AttributeError):
            actor.departments("core").add("DEV")

        # IPv4Network itself is mutable, even in a frozen container.
        network, = actor.networks("core")
        network.network_address = IPv4Network("0.0.0.0/0").network_address
        for principal in (actor, authenticate("Bearer demo-security")):
            self.assertEqual(principal.subject, "security")
            self.assertEqual(principal.actions, {"read", "history"})
            self.assertCountEqual(principal.vrfs, ["core"])
            self.assertEqual(principal.departments("core"), {"SEC"})
            self.assertCountEqual(principal.networks("core"), [IPv4Network("10.10.10.0/24")])

    def test_bearer_claims_and_actions(self):
        for subject, (actions, vrfs, _, _) in ROLES.items():
            with self.subTest(subject=subject):
                actor = authenticate(f"Bearer demo-{subject}")
                self.assertIsInstance(actor, Principal)
                self.assertEqual(actor.subject, subject)
                self.assertIsInstance(actor.actions, frozenset)
                self.assertEqual(actor.actions, actions)
                self.assertCountEqual(actor.vrfs, vrfs)

    def test_only_exact_synthetic_authorization_values_authenticate(self):
        for header in (
            None, "", "Bearer", "Bearer ", "demo-manager", "Basic demo-manager",
            "Bearer manager", "Bearer demo-admin", "Bearer demo-MANAGER",
            " Bearer demo-manager", "Bearer  demo-manager", "Bearer\tdemo-manager",
            "Bearer demo-manager ", "Bearer demo-manager\n", "Bearer demo-manager\x00",
            "Bearer demo-viewer, Bearer demo-manager", "Bearer demo-viewer demo-manager",
            "Bearer demo-viewer\r\nX-Group: manager", "X-User: manager",
            b"Bearer demo-manager", ["Bearer demo-manager"],
            {"X-User": "manager", "X-Group": "manager"},
        ):
            with self.subTest(header=header):
                self.assertIsNone(authenticate(header))
