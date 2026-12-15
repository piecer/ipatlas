"""Single-client local microbenchmark. Requires psycopg 3 and scale/inventory.sql."""
from ipaddress import IPv4Address
from time import perf_counter_ns
from random import Random
from math import ceil
import psycopg
import argparse

parser = argparse.ArgumentParser()
parser.add_argument('--mixed', action='store_true', help='after scale/mixed.sql')
mixed = parser.parse_args().mixed

def valid(row, vrf, ip):
    offset = int(ip) - int(IPv4Address("10.0.0.0"))
    assigned = mixed and offset % 100 == 0
    state = {0: "BLOCKED", 100: "RESERVED"}.get(offset % 1000, "ASSIGNED") if assigned else "FREE"
    dept = "SEC" if assigned else ("NET" if mixed else "OPS")
    return (row[1] == vrf and row[2] == ip and row[4] == state and row[7] == dept
            and (row[-1] is not None) == (mixed and offset % 50 == 0))

rng = Random(20261216)
with psycopg.connect(autocommit=True) as db:
    assert db.execute("SELECT count(*) FROM ipam.address").fetchone()[0] == 20_000_000
    for count in (1, 256):
        times = []
        for i in range(525):
            vrf = f"b{rng.randrange(4):03d}"
            ip = IPv4Address("10.0.0.0") + count * rng.randrange(5_000_000 // count)
            start = perf_counter_ns()
            if count == 1:
                rows = db.execute("SELECT * FROM ipam.current_address WHERE vrf=%s AND ip=%s", (vrf, ip)).fetchall()
            else:
                rows = db.execute("SELECT * FROM ipam.current_address WHERE vrf=%s AND ip BETWEEN %s AND %s ORDER BY ip",
                                  (vrf, ip, ip + 255)).fetchall()
            elapsed = (perf_counter_ns() - start) / 1e6
            assert len(rows) == count and all(valid(r, vrf, ip + j) for j, r in enumerate(rows))
            if i >= 25:
                times.append(elapsed)
        times.sort()
        print(count, "rows, n =", len(times), "ms", {p: round(times[ceil(len(times)*p/100)-1], 3) for p in (50,95,99)})
