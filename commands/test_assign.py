"""On a disposable local PG only. Fixtures persist for inspection. Use libpq env."""
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4
import psycopg

if os.environ.get("IPAM_DISPOSABLE") != "yes":
    raise SystemExit("Use IPAM_DISPOSABLE=yes only on a disposable test database")
vrf = "test-" + uuid4().hex
dept = "D-" + uuid4().hex


def assign(ip, key, version=0, purpose="test", barrier=None):
    with psycopg.connect() as db:
        if barrier:
            barrier.wait(timeout=10)
        try:
            return db.execute(
                "SELECT ipam.assign_free(%s, %s::inet, %s, %s, %s, 'tester','ticket', %s)",
                (vrf, ip, version, dept, purpose, key)).fetchone()[0]
        except psycopg.Error as exc:
            db.rollback()
            if exc.sqlstate not in {"P1001", "P1002", "P1003", "P1004", "P1005"}:
                raise
            return exc.sqlstate


with psycopg.connect() as db:
    db.execute("INSERT INTO ipam.vrf VALUES (%s)", (vrf,))
    db.execute("INSERT INTO ipam.department VALUES (%s, 'Test')", (dept,))
    db.execute("""INSERT INTO ipam.address (vrf, ip)
                  SELECT %s, '192.0.2.0'::inet + n FROM generate_series(1,4) AS n""", (vrf,))
    db.execute("""INSERT INTO ipam.allocation(address_id, state, valid_from)
                  SELECT id,'RESERVED',now()+interval '1 day'
                  FROM ipam.address WHERE vrf=%s AND ip='192.0.2.3'""", (vrf,))
    db.execute("""INSERT INTO ipam.last_observation(address_id, source, seen_at)
                  SELECT id, 'test', now() FROM ipam.address WHERE vrf=%s AND ip='192.0.2.4'""", (vrf,))

ip = "192.0.2.1"
keys = [uuid4() for _ in range(8)]
with ThreadPoolExecutor(max_workers=8) as pool:
    gate = Barrier(8)
    results = list(pool.map(lambda k: assign(ip, k, barrier=gate), keys))
    assert results.count("P1003") == 7, results
    idx = next(i for i, result in enumerate(results) if isinstance(result, int))
    assert assign(ip, keys[idx]) == results[idx]
    assert assign(ip, keys[idx], purpose="different") == "P1001"
    assert assign(ip, uuid4(), version=1) == "P1004"
    assert assign("192.0.2.3", uuid4()) == "P1004"
    assert assign("192.0.2.4", uuid4()) == "P1005"
    assert assign("192.0.2.5", uuid4()) == "P1002"
    gate = Barrier(8)
    key = uuid4()
    same = list(pool.map(lambda _: assign("192.0.2.2", key, barrier=gate), range(8)))
    assert len(set(same)) == 1 and isinstance(same[0], int), same

with psycopg.connect() as db:
    assert db.execute("""SELECT count(*) FROM ipam.address a JOIN ipam.audit b ON a.id=b.address_id
            JOIN ipam.outbox o ON o.audit_id=b.id JOIN ipam.command_receipt c ON c.audit_id=b.id
            JOIN ipam.allocation l ON l.address_id=a.id AND l.state='ASSIGNED'
            WHERE a.vrf=%s AND a.version=1 AND b.version=1""", (vrf,)).fetchone() == (2,)
    assert db.execute("SELECT count(*) FROM ipam.command_receipt WHERE payload->>'vrf'=%s",
                      (vrf,)).fetchone() == (2,)
print("PASS: 8 writers, 8 replays, conflicts, future reservation, recent evidence, audit/outbox")
