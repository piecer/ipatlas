from collections import Counter
import unittest
from urllib.parse import urlencode
from api.server import query


def get(path, **kwargs):
    status, body = query("/api/v1/" + path, urlencode(kwargs))
    assert status == 200, body
    return body


class ApiTest(unittest.TestCase):
    def test_map_consistency(self):
        for vrf in ("core", "lab"):
            items = get("map", vrf=vrf, prefix="10.10.10.0/24")["items"]
            self.assertEqual([i["ip"] for i in items], [f"10.10.10.{n}" for n in range(256)])
            self.assertTrue(all(i["vrf"] == vrf for i in items))
            for item in items:
                self.assertEqual(item, get("address", vrf=vrf, ip=item["ip"])["item"])
            groups = get("summary", vrf=vrf)
            self.assertEqual(groups["total"], 256)
            self.assertEqual(Counter((i['department'], i['allocation'], i['activity']) for i in items),
                             {(i['department'], i['allocation'], i['activity']): i['count'] for i in groups['groups']})

    def test_lpm_override_and_isolation(self):
        def lookup(n, vrf="core"):
            return get("address", vrf=vrf, ip=f"10.10.10.{n}")["item"]
        self.assertEqual(lookup(1)["owner_origin"], "10.10.10.0/24")
        self.assertEqual(lookup(2)["department"], "보안팀")
        self.assertEqual(lookup(2)["owner_origin"], "override")
        self.assertEqual(lookup(2, "lab")["department"], "플랫폼개발팀")
        self.assertEqual(lookup(128)["department"], "기업망팀")
        self.assertIsNone(lookup(201, "lab")["department"])
        self.assertEqual(lookup(3)["activity"], "QUIET")
        self.assertEqual(lookup(3)["allocation"], "ASSIGNED")
        self.assertEqual(lookup(4)["allocation"], "FREE")
        self.assertEqual(lookup(4)["activity"], "SEEN")
        self.assertEqual(lookup(112)["activity"], "UNKNOWN")

    def test_invalid_queries(self):
        for raw in ("vrf=core", "vrf=&ip=10.10.10.2", "vrf=core&ip=::1", "vrf=core&vrf=lab&ip=10.10.10.2"):
            self.assertEqual(query("/api/v1/address", raw)[0], 400)
        self.assertEqual(query("/api/v1/map", "vrf=core&prefix=10.10.0.0/16")[0], 400)
        self.assertEqual(query("/api/v1/address", "vrf=core&ip=10.11.1.1")[0], 404)
        self.assertEqual(query("/api/v1/summary", "vrf=other")[0], 404)

    def test_reassignment_impact(self):
        from unittest.mock import patch
        from api.sample import snapshot, PREFIXES
        initial = snapshot()
        with patch.dict(PREFIXES["core"], {"10.10.10.0/24": "신규운영팀"}):
            revised = snapshot()
        changed = {ip for ip, row in initial["core"].items()
                   if row["department"] != revised["core"][ip]["department"]}
        self.assertEqual(changed, {f"10.10.10.{n}" for n in range(128) if n not in (2,3)})
        self.assertEqual(len(changed), 126)
        self.assertEqual(initial["lab"], revised["lab"])
