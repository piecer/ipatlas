import random
import unittest
from ipaddress import IPv4Network, collapse_addresses
from itertools import chain, pairwise

from auth.scopes import partition


class PartitionTests(unittest.TestCase):
    def test_custom_network_last_host_does_not_extend_to_a_neighbor(self):
        rules = [('255.255.0.0/16', 'OPS'), ('255.255.255.255/32', 'SEC'), ('255.254.255.255/32', None)]
        self.assertEqual(partition(rules, IPv4Network('255.255.255.254/31')), (
            (IPv4Network('255.255.255.254/32'), frozenset({'OPS'})),
            (IPv4Network('255.255.255.255/32'), frozenset({'OPS', 'SEC'})),
        ))
        self.assertEqual(partition(rules, IPv4Network('10.10.0.0/16')), ())

    def test_overlaps_keep_departments_local_and_merge_identical_siblings(self):
        rules = [
            ("10.10.0.64/26", "OPS"),
            ("10.10.0.0/24", "SEC"),
            ("10.10.0.128/26", "DEV"),
            ("10.10.0.192/26", "DEV"),
            ("10.10.0.64/27", "SEC"),
        ]
        expected = (
            (IPv4Network("10.10.0.0/26"), frozenset({"SEC"})),
            (IPv4Network("10.10.0.64/26"), frozenset({"SEC", "OPS"})),
            (IPv4Network("10.10.0.128/25"), frozenset({"SEC", "DEV"})),
        )
        self.assertEqual(partition(iter(rules)), expected)
        self.assertEqual(partition(reversed(rules)), expected)

    def test_wildcard_includes_unassigned_and_expires_at_its_own_boundary(self):
        rules = [
            ("10.10.1.0/29", "SEC"),
            ("10.10.1.0/30", None),
            ("10.10.1.0/31", None),
            ("10.10.1.3/32", "DEV"),
            ("10.10.1.6/31", None),
            ("10.10.1.6/31", "OPS"),
        ]
        self.assertEqual(partition(rules), (
            (IPv4Network("10.10.1.0/30"), None),
            (IPv4Network("10.10.1.4/31"), frozenset({"SEC"})),
            (IPv4Network("10.10.1.6/31"), None),
        ))

    def test_clip_preserves_holes_and_never_expands_a_grant(self):
        rules = [("10.10.2.0/31", "OPS"), ("10.10.2.3/32", "OPS"), ("10.10.2.4/30", None)]
        self.assertEqual(partition([], IPv4Network("10.10.0.0/16")), ())
        self.assertEqual(partition(rules, IPv4Network("192.0.2.0/24")), ())
        self.assertEqual(partition(rules, IPv4Network("10.10.2.2/32")), ())
        self.assertEqual(partition(rules, IPv4Network("10.10.2.0/30")), (
            (IPv4Network("10.10.2.0/31"), frozenset({"OPS"})),
            (IPv4Network("10.10.2.3/32"), frozenset({"OPS"})),
        ))
        single = IPv4Network("10.10.2.7/32")
        self.assertEqual(partition(rules, requested=single), ((single, None),))

    def test_full_depth_nested_grants_expire_one_department_at_a_time(self):
        rules = [(f"10.10.0.0/{prefix}", f"D{prefix}") for prefix in range(16, 33)]
        blocks = partition(rules)
        self.assertEqual(len(blocks), len(rules))
        for index, (net, codes) in enumerate(blocks):
            self.assertEqual(codes, frozenset(code for _, code in rules[:len(rules) - index]))
            self.assertEqual(net.broadcast_address, IPv4Network(rules[-1 - index][0]).broadcast_address)

    def test_maximum_rules_sparse_hosts_over_full_inventory(self):
        inventory = IPv4Network("10.10.0.0/16")
        hosts = [IPv4Network(f"10.10.{i}.255/32") for i in range(3, 256, 2)]
        rules = [(str(inventory), "SEC")] + [(str(host), "OPS") for host in hosts]
        self.assertEqual(len(rules), 128)
        blocks = partition(rules)
        self.assertEqual(sum(net.num_addresses for net, _ in blocks), inventory.num_addresses)
        self.assertEqual(list(collapse_addresses(net for net, _ in blocks)), [inventory])
        self.assertEqual([(net, codes) for net, codes in blocks if codes != {"SEC"}],
                         [(host, frozenset({"SEC", "OPS"})) for host in hosts])

    def test_randomized_against_direct_membership_at_every_change_point(self):
        rng = random.Random(731)
        inventory = IPv4Network("10.10.0.0/16")

        def random_net():
            address = inventory.network_address + rng.randrange(inventory.num_addresses)
            return IPv4Network((address, rng.randint(16, 32)), strict=False)

        for trial in range(100):
            rules = [(random_net(), rng.choice(("SEC", "OPS", "DEV", None)))
                     for _ in range(rng.randrange(1, 40))]
            requested = random_net() if trial % 2 else None
            with self.subTest(trial=trial):
                blocks = partition(((str(net), code) for net, code in rules), requested)
                self.assertIsInstance(blocks, tuple)
                for (left, a), (right, b) in pairwise(blocks):
                    self.assertLess(left.broadcast_address, right.network_address)
                    if a == b and left.prefixlen == right.prefixlen:
                        self.assertNotEqual(left.supernet(), right.supernet())

                # Both functions are constant between consecutive input or output edges.
                scope = requested or inventory
                edges = {scope.network_address, scope.broadcast_address + 1}
                for net, codes in blocks:
                    self.assertIsInstance(net, IPv4Network)
                    if codes is not None:
                        self.assertIsInstance(codes, frozenset)
                        self.assertTrue(codes)
                for net, _ in chain(rules, blocks):
                    edges.update((net.network_address, net.broadcast_address + 1))
                for address in sorted(edges):
                    granted = {code for net, code in rules if address in net}
                    if requested is not None and address not in requested:
                        granted.clear()
                    expected = None if None in granted else frozenset(granted)
                    actual = next((codes for net, codes in blocks if address in net), frozenset())
                    self.assertEqual(actual, expected, address)
