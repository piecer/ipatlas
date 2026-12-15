"""Optional PostgreSQL round trip for the fixed demo dataset only."""
import os
from datetime import UTC
from ipaddress import IPv4Address
import psycopg
from psycopg.rows import dict_row
from .sample import AS_OF, NETWORK, PREFIXES, VRFS, snapshot
from observation import evaluate


def seed():
    if os.getenv("IPAM_DISPOSABLE") != "yes":
        raise SystemExit("IPAM_DISPOSABLE=yes required for an empty disposable database")
    data = snapshot()
    with psycopg.connect() as db:
        if db.execute("SELECT EXISTS(SELECT FROM ipam.vrf) OR EXISTS(SELECT FROM ipam.department)").fetchone()[0]:
            raise SystemExit("Expected a fresh test database after 001_init.sql")
        # Fixture-only metadata. Never define these tables in a live database.
        db.execute("CREATE SCHEMA ipam_demo")
        db.execute("""CREATE TABLE ipam_demo.coverage (
            address_id bigint PRIMARY KEY REFERENCES ipam.address, covered boolean NOT NULL,
            sample_stamp timestamptz NOT NULL)""")
        names = {name for prefixes in PREFIXES.values() for name in prefixes.values()}
        names |= {row["department"] for rows in data.values() for row in rows.values() if row["department"]}
        codes = {name: f"D{idx}" for idx, name in enumerate(sorted(names))}
        for name, code in codes.items():
            db.execute("INSERT INTO ipam.department VALUES (%s,%s)", (code, name))
        for vrf in VRFS:
            db.execute("INSERT INTO ipam.vrf VALUES (%s)", (vrf,))
            for prefix, name in PREFIXES[vrf].items():
                db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                            VALUES (%s,%s,%s,'2020-01-01Z')""", (vrf, prefix, codes[name]))
            for ip, row in data[vrf].items():
                key = db.execute("INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s) RETURNING id",
                                 (vrf, ip)).fetchone()[0]
                db.execute("INSERT INTO ipam_demo.coverage VALUES (%s,%s,%s)",
                           (key, (int(IPv4Address(ip)) & 255) not in range(112,128), AS_OF))
                if row['allocation'] != 'FREE':
                    override = codes[row['department']] if row['owner_origin'] == 'override' else None
                    db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
                               VALUES (%s,%s,%s,%s,'2020-01-01Z')""",
                               (key, row['allocation'], override, row['purpose'] or ""))
                if row['last_seen']:
                    db.execute("INSERT INTO ipam.last_observation VALUES (%s,%s,%s)",
                               (key, row['source'], row['last_seen']))


def read_sample():
    data = {vrf: {} for vrf in VRFS}
    with psycopg.connect(row_factory=dict_row) as db:
        db.execute("SET TRANSACTION READ ONLY")
        for vrf in VRFS:
            result = db.execute("""
                SELECT a.vrf,host(a.ip) AS ip,a.allocation,d.name AS department,
                       CASE WHEN a.override_code IS NOT NULL THEN 'override'
                            ELSE a.matched_prefix::text END AS owner_origin,
                       nullif(a.purpose,'') AS purpose, c.covered, o.source, o.seen_at
                FROM ipam.current_address a
                JOIN ipam_demo.coverage c ON c.address_id=a.id AND c.sample_stamp=%s
                LEFT JOIN ipam.department d ON d.code=a.department_code
                LEFT JOIN LATERAL (
                    SELECT source,seen_at FROM ipam.last_observation WHERE address_id=a.id
                    ORDER BY seen_at DESC, source COLLATE "C" DESC LIMIT 1
                ) o ON true
                WHERE a.vrf=%s AND a.ip BETWEEN %s AND %s ORDER BY a.ip""",
                (AS_OF, vrf, NETWORK.network_address, NETWORK.broadcast_address))
            for item in result:
                source = item.pop("source")
                ts = item.pop("seen_at")
                events = [] if not ts else [dict(vrf=vrf, ip=item["ip"], source=source,
                    observed_at=ts.astimezone(UTC).isoformat(), event_id="sample")]
                state = evaluate(events, vrf=vrf, ip=item['ip'], as_of=AS_OF, covered=item.pop("covered"))
                data[vrf][item['ip']] = {**item, **state}
    if data != snapshot():
        raise ValueError("PostgreSQL fixture differs from the 512 expected sample records")
    return data


if __name__ == "__main__":
    seed()
    read_sample()
    print("PASS: 512 synthetic records, PostgreSQL and memory snapshots agree")
