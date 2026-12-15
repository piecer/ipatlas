"""Check nested delegations and partial inventory with a rollback-only fixture."""
from ipaddress import IPv4Network
from pathlib import Path
from uuid import uuid4
import os
import psycopg

if os.environ.get("IPAM_DISPOSABLE") != "yes":
    raise SystemExit("IPAM_DISPOSABLE=yes required on a disposable test database")
sql = (Path(__file__).resolve().parents[1] / "db/map.sql").read_text()
vrf = uuid4().hex
with psycopg.connect() as db:
    db.execute("INSERT INTO ipam.vrf VALUES (%s)", (vrf,))
    db.execute("INSERT INTO ipam.address(vrf, ip) SELECT %s, '192.0.2.0'::inet+n FROM generate_series(10,230)n", (vrf,))
    for i, cidr in enumerate(('192.0.0.0/16','192.0.2.0/24','192.0.2.128/25','192.0.2.129/32')):
        dept = f"{vrf}-{i}"
        db.execute("INSERT INTO ipam.department VALUES (%s,%s)", (dept,dept))
        db.execute("INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) VALUES (%s,%s,%s,'2020-01-01Z')",
                   (vrf,cidr,dept))
    rows = db.execute(sql, (vrf,IPv4Network('192.0.2.0/24')),prepare=False).fetchall()
    control = db.execute("SELECT * FROM ipam.current_address WHERE vrf=%s ORDER BY ip", (vrf,)).fetchall()
    assert len(rows) == 221 and rows == control
    assert [rows[n-10][7] for n in (127,128,129,130)] == [f"{vrf}-{i}" for i in (1,2,3,2)]
    assert not db.execute(sql, (vrf, IPv4Network('192.0.0.0/16')),prepare=False).fetchall()
    db.rollback()
print("PASS: 221 managed hosts, /16 to /32 inheritance, rejected broad input")
