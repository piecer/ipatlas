"""Compare the entire /24 result with candidate reuse, alternating order."""
from ipaddress import IPv4Address, IPv4Network
from time import perf_counter_ns
from random import Random
from math import ceil
from pathlib import Path
import psycopg

rng = Random(20261216)
queries = [
    "SELECT * FROM ipam.current_address WHERE vrf=%s AND ip BETWEEN %s AND %s ORDER BY ip",
    (Path(__file__).resolve().parents[1] / "db/map.sql").read_text(),
]
times = [[], []]
with psycopg.connect(autocommit=True) as db:
    db.execute("SET statement_timeout = 5000")
    assert db.execute("SELECT count(*) FROM ipam.prefix").fetchone()[0] == 78132
    for i in range(125):
        vrf = f"b{rng.randrange(4):03d}"
        ip = IPv4Address("10.0.0.0") + 256 * rng.randrange(5_000_000 // 256)
        params = [(vrf, ip, ip + 255), (vrf, IPv4Network((ip,24)))]
        rows = [None, None]
        for j in ((0,1) if i % 2 else (1,0)):
            start = perf_counter_ns()
            rows[j] = db.execute(queries[j], params[j], prepare=False).fetchall()
            elapsed = (perf_counter_ns() - start) / 1e6
            if i >= 25:
                times[j].append(elapsed)
        assert len(rows[0]) == 256 and rows[0] == rows[1], (vrf, ip)
for name, samples in zip(("view","candidates"), times):
    samples.sort()
    print(name, "n =", len(samples), "ms", {p: round(samples[ceil(len(samples)*p/100)-1], 3) for p in (50,95,99)})
