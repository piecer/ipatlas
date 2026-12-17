"""Pure IPv4 pool layout and transition tests."""

import unittest
from ipaddress import IPv4Network, IPv6Network

from workflow import space

ROOT = IPv4Network("10.0.0.0/24")
LEFT, RIGHT = ROOT.subnets()
A, B, C, D = ROOT.subnets(prefixlen_diff=2)


def free(*nets):
    return [(net, "FREE", None) for net in nets]


class Partition(unittest.TestCase):
    def test_minimal_gaps_preserve_adjacent_legacy_blocks(self):
        self.assertEqual(space.partition(ROOT, iter([D, C])), [
            (LEFT, "FREE", None), (C, "LEGACY", None), (D, "LEGACY", None),
        ])
        self.assertEqual(space.partition(ROOT, [B]), [
            (A, "FREE", None), (B, "LEGACY", None), (RIGHT, "FREE", None),
        ])
        self.assertEqual(space.partition(ROOT, []), free(ROOT))
        last = IPv4Network("255.255.255.255/32")
        self.assertEqual(space.partition(last, [last]), [(last, "LEGACY", None)])

    def test_rejects_overlap_out_of_root_and_malformed_networks(self):
        for blocks in ([A, A], [A, LEFT], [B, ROOT], [ROOT.supernet()],
                       [IPv4Network("10.0.1.0/24")], [A, IPv6Network("::/128")], [str(A)]):
            with self.subTest(blocks=blocks), self.assertRaises(ValueError):
                space.partition(ROOT, blocks)
        for root in (IPv4Network("10.0.0.0/15"), IPv6Network("::/128"), str(ROOT)):
            with self.subTest(root=root), self.assertRaises(ValueError):
                space.partition(root, [])


class Mutations(unittest.TestCase):
    def test_split_and_merge_only_exact_free_siblings(self):
        leaves = free(ROOT)
        halves = space.mutate(leaves, "POOL_SPLIT", ROOT)
        self.assertEqual(leaves, free(ROOT))
        self.assertEqual(halves, free(LEFT, RIGHT))
        parts = space.mutate(halves, "POOL_SPLIT", LEFT)
        self.assertEqual(parts, free(A, B, RIGHT))
        self.assertEqual(space.mutate(parts, "POOL_MERGE", LEFT), halves)
        self.assertEqual(space.mutate(halves, "POOL_MERGE", ROOT), leaves)
        self.assertEqual(parts, free(A, B, RIGHT))

        host = IPv4Network("10.0.0.0/32")
        for rows, action, net in (
            (leaves, "POOL_SPLIT", LEFT), (parts, "POOL_MERGE", ROOT),
            (leaves, "POOL_MERGE", ROOT),
            (free(host), "POOL_SPLIT", host), (free(host), "POOL_MERGE", host),
            (space.partition(ROOT, [RIGHT]), "POOL_MERGE", ROOT),
            ([(ROOT, "HELD", None)], "POOL_SPLIT", ROOT),
        ):
            with self.subTest(action=action, net=net), self.assertRaises(ValueError):
                space.mutate(rows, action, net)

    def test_hold_carves_one_leaf_unhold_does_not_coalesce(self):
        held = space.mutate(free(ROOT), "POOL_HOLD", B)
        self.assertEqual(held, [(A, "FREE", None), (B, "HELD", None), (RIGHT, "FREE", None)])
        parts = space.mutate(held, "POOL_UNHOLD", B)
        self.assertEqual(parts, free(A, B, RIGHT))
        self.assertEqual(space.mutate(parts, "POOL_HOLD", B), held)
        for rows, action, net in (
            (parts, "POOL_HOLD", LEFT), (parts, "POOL_UNHOLD", B),
            (held, "POOL_HOLD", B), (held, "POOL_UNHOLD", next(B.subnets())),
            (held, "POOL_MERGE", LEFT),
        ):
            with self.subTest(action=action, net=net), self.assertRaises(ValueError):
                space.mutate(rows, action, net)

    def test_delegate_transfer_and_reclaim_exact_block(self):
        legacy = (B, "LEGACY", None)
        rows = space.partition(ROOT, [B])
        given = space.mutate(rows, "POOL_ALLOCATE", C, "IDC")
        self.assertEqual(given, [(A, "FREE", None), legacy,
                                 (C, "DELEGATED", "IDC"), (D, "FREE", None)])
        new = space.mutate(given, "POOL_TRANSFER", C, "BIZ")
        self.assertEqual(new[2], (C, "DELEGATED", "BIZ"))
        self.assertEqual(given[2], (C, "DELEGATED", "IDC"))
        reclaimed = space.mutate(new, "POOL_RECLAIM", C)
        self.assertEqual(reclaimed, [(A, "FREE", None), legacy, *free(C, D)])
        self.assertEqual(space.mutate(reclaimed, "POOL_ALLOCATE", C, "IDC"), given)
        for action, net, dept in (
            ("POOL_TRANSFER", C, "IDC"), ("POOL_TRANSFER", A, "BIZ"),
            ("POOL_RECLAIM", next(C.subnets()), None), ("POOL_RECLAIM", D, None),
            ("POOL_UNHOLD", C, None), ("POOL_ALLOCATE", C, "BIZ"),
            ("POOL_ALLOCATE", RIGHT, "IDC"),
        ):
            with self.subTest(action=action, net=net), self.assertRaises(ValueError):
                space.mutate(given, action, net, dept)

    def test_target_cannot_span_two_adjacent_roots(self):
        crossing = ROOT.supernet()
        for root in crossing.subnets():
            rows = space.partition(root, [])
            for action, dept in (("POOL_HOLD", None), ("POOL_ALLOCATE", "IDC"), ("POOL_MERGE", None)):
                with self.subTest(root=root, action=action), self.assertRaises(ValueError):
                    space.mutate(rows, action, crossing, dept)
            self.assertEqual(rows, free(root))

    def test_move_uses_original_owner_and_another_free_leaf(self):
        given = space.mutate(free(ROOT), "POOL_ALLOCATE", D, "IDC")
        before = given.copy()
        moved = space.mutate(given, "POOL_MOVE", D, destination=B)
        self.assertEqual(moved, [*free(A), (B, "DELEGATED", "IDC"), *free(C, D)])
        back = space.mutate(moved, "POOL_MOVE", B, destination=D)
        self.assertEqual(back, [*free(A, B, C), (D, "DELEGATED", "IDC")])
        for source, dest in ((D, D), (D, LEFT), (D, next(A.subnets())), (C, A),
                             (next(D.subnets()), next(C.subnets())),
                             (D, IPv4Network("10.0.1.0/26"))):
            with self.subTest(source=source, dest=dest), self.assertRaises(ValueError):
                space.mutate(given, "POOL_MOVE", source, destination=dest)
        self.assertEqual(given, before)

    def test_legacy_is_never_a_source_or_destination(self):
        rows = space.mutate(space.partition(ROOT, [A]), "POOL_ALLOCATE", B, "IDC")
        for action, dept, dest in (
            ("POOL_SPLIT", None, None), ("POOL_HOLD", None, None),
            ("POOL_UNHOLD", None, None), ("POOL_ALLOCATE", "BIZ", None),
            ("POOL_TRANSFER", "BIZ", None), ("POOL_RECLAIM", None, None),
            ("POOL_MOVE", None, D),
        ):
            with self.subTest(action=action), self.assertRaises(ValueError):
                space.mutate(rows, action, A, dept, dest)
        with self.assertRaises(ValueError):
            space.mutate(rows, "POOL_MOVE", B, destination=A)

    def test_missing_malformed_and_unrelated_arguments(self):
        rows = [(A, "DELEGATED", "IDC"), (B, "HELD", None), *free(C, D)]
        for action, target, dept, dest in (
            ("POOL_REGISTER", C, None, None), (None, C, None, None),
            ("POOL_SPLIT", C, "IDC", None), ("POOL_MERGE", RIGHT, None, A),
            ("POOL_HOLD", C, "", None), ("POOL_UNHOLD", B, None, C),
            ("POOL_ALLOCATE", C, None, None), ("POOL_ALLOCATE", C, " ", None),
            ("POOL_ALLOCATE", C, "IDC", D), ("POOL_TRANSFER", A, None, None),
            ("POOL_TRANSFER", A, 1, None), ("POOL_RECLAIM", A, "BIZ", None),
            ("POOL_MOVE", A, "BIZ", D), ("POOL_MOVE", A, None, None),
            ("POOL_MOVE", A, None, str(D)), ("POOL_MOVE", A, None, IPv6Network("::/26")),
            ("POOL_HOLD", str(D), None, None), ("POOL_SPLIT", None, None, None),
        ):
            with self.subTest(action=action, dept=dept, dest=dest), self.assertRaises(ValueError):
                space.mutate(rows, action, target, dept, dest)


class Recommendation(unittest.TestCase):
    def test_usable_count_includes_both_ends_of_point_to_point_link(self):
        for prefix, hosts in ((16, 65534), (23, 510), (29, 6), (30, 2), (31, 2), (32, 1)):
            with self.subTest(prefix=prefix):
                self.assertEqual(space.usable(IPv4Network(f"10.0.0.0/{prefix}")), hosts)

    def test_smallest_satisfying_aligned_subnet(self):
        rows = free(IPv4Network("10.0.0.0/16"))
        for demand, prefix in ((1, 32), (2, 31), (3, 29), (6, 29), (7, 28), (254, 24),
                               (255, 23), (500, 23), (510, 23), (511, 22), (65534, 16)):
            with self.subTest(demand=demand):
                self.assertEqual(space.recommend(rows, demand), IPv4Network(f"10.0.0.0/{prefix}"))

    def test_best_fit_then_lowest_ip_without_joining_free_leaves(self):
        rows = free(LEFT, D, C)
        self.assertEqual(space.recommend(rows, 30), IPv4Network("10.0.0.128/27"))
        self.assertEqual(space.recommend(rows, 63), LEFT)
        self.assertIsNone(space.recommend(rows, 127))
        parts = [(A, "LEGACY", None), (B, "HELD", None), (C, "DELEGATED", "IDC"), *free(D)]
        self.assertEqual(space.recommend(parts, 1), IPv4Network("10.0.0.192/32"))
        self.assertIsNone(space.recommend(parts[:-1], 1))
        link = IPv4Network("10.0.0.4/31")
        self.assertEqual(space.recommend(free(IPv4Network("10.0.0.0/30"), link), 2), link)

    def test_demand_must_be_a_bounded_integer_even_without_free_space(self):
        for demand in (0, -1, 65535, True, False, 1.0, "500", None):
            with self.subTest(demand=demand), self.assertRaises(ValueError):
                space.recommend([], demand)
