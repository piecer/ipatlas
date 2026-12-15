"""Run from ipam/ via python3 -m unittest discover -s benchmark."""

import csv
import hashlib
import io
import subprocess
import sys
import unittest
from collections import Counter
from ipaddress import IPv4Address
from pathlib import Path

if __package__:
    from .generate import SPACE, chunks
else:
    from generate import SPACE, chunks


def fixture(n=1024, vrfs=4):
    stream = b"".join(chunks(n, vrfs)).decode("ascii")
    return list(csv.DictReader(io.StringIO(stream)))


class InventoryTest(unittest.TestCase):
    def test_cli_reference(self):
        command = [sys.executable, str(Path(__file__).with_name("generate.py"))]
        csv_bytes = subprocess.check_output(command)
        self.assertEqual(csv_bytes, b"".join(chunks(1024, 4)))
        self.assertEqual(hashlib.sha256(csv_bytes).hexdigest(),
                         "1d7250d011906478efc9397b122d6a6c398352d772a1f246b0901309a35596b7")

    def test_status_and_owner(self):
        rows = fixture()
        self.assertEqual(Counter(r["allocation"] for r in rows),
                         {"BLOCKED": 8, "ASSIGNED": 720, "FREE": 248, "RESERVED": 48})
        for row in rows:
            if row["allocation"] in ("FREE", "BLOCKED"):
                self.assertEqual(row["department_code"], "")
            else:
                self.assertRegex(row["department_code"], r"^D\d{4}$")
                self.assertIn(int(row["department_code"][1:]), range(1, 65))

    def test_overlap_without_duplicate_key(self):
        rows = fixture(1027, 4)
        self.assertEqual(len({(r["vrf"], r["ip"]) for r in rows}), 1027)
        self.assertEqual(len({r["ip"] for r in rows}), 257)
        self.assertEqual(Counter(r["vrf"] for r in rows),
                         {"b000": 257, "b001": 257, "b002": 257, "b003": 256})
        self.assertEqual(rows[1]["ip"], rows[258]["ip"])
        self.assertNotEqual(rows[1]["department_code"], rows[258]["department_code"])

    def test_boundaries(self):
        for rows, vrfs in [(0, 1), (-1, 4), (10, 0), (1, 65), (SPACE + 1, 1)]:
            with self.assertRaises(ValueError):
                next(chunks(rows, vrfs))
        self.assertEqual(len(fixture(2, 4)), 2)
        blocks = chunks(SPACE, 1)
        self.assertEqual(next(blocks), b"vrf,ip,allocation,department_code\n")
        last = None
        for block in blocks:
            last = block
        self.assertEqual(last.splitlines()[-1], b"b000,10.255.255.255,BLOCKED,")

    def test_cross_16(self):
        block = fixture(65537, 1)
        self.assertEqual(IPv4Address(block[-1]["ip"]), IPv4Address("10.1.0.0"))


if __name__ == "__main__":
    unittest.main()
