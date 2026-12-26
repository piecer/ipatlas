"""S4 high-occupancy synthetic loader. Never run on a caller-supplied DSN."""
import os
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network
from time import monotonic

from auth.policy import seed_access
from benchmark.generate import _rows_per_block
from ops.recovery import _docker, _private_container

VRFS = ('core', 'lab', 'edge', 'dr')
FIRST = IPv4Address('10.10.0.0')
BATCH = 16384


def validate(rows):
    if type(rows) is not int or not 16_384 <= rows <= 20_000_000 or rows % len(VRFS):
        raise ValueError('expected 16,384..20,000,000 rows spread evenly across four VRFs')
    return rows // len(VRFS)


def connect(config):
    import psycopg
    if any(os.getenv(k) for k in ('PGHOSTADDR', 'PGSERVICE')):
        raise RuntimeError('unexpected PostgreSQL routing override')
    return psycopg.connect(host=config['PGHOST'], dbname=config['PGDATABASE'], port=config['PGPORT'],
                           user=config['PGUSER'], connect_timeout=5,
                           options='-c timezone=UTC -c lock_timeout=10000 -c statement_timeout=600000')


def expected_states(size):
    # The reference CSV generator uses a 64-block cycle. Aggregate each
    # distinct suffix list once rather than materializing 20M expected rows.
    counts = Counter()
    full, tail = divmod(size, 256)
    for v in range(len(VRFS)):
        for i in range(min(64, full)):
            cycles = 1 + (full - i - 1) // 64
            for row in _rows_per_block((i + 17 * v) % 64):
                counts[row.split(b',')[1].decode()] += cycles
        for row in _rows_per_block((full + 17 * v) % 64)[:tail]:
            counts[row.split(b',')[1].decode()] += 1
    return dict(counts)


def _bootstrap(db, size):
    from ops.seed import CODES
    if db.execute('''SELECT current_database()='ipatlas' AND inet_server_addr() IS NULL
                     AND NOT EXISTS(SELECT FROM ipam.vrf) AND NOT EXISTS(SELECT FROM ipam.department)
                     AND to_regnamespace('ipam_demo') IS NULL''').fetchone() != (True,):
        raise RuntimeError('requires a freshly migrated, empty synthetic cluster')
    db.execute('CREATE SCHEMA ipam_demo')
    db.execute('CREATE TABLE ipam_demo.capacity(size integer PRIMARY KEY, loaded_at timestamptz)')
    db.execute('INSERT INTO ipam_demo.capacity VALUES (%s,NULL)', (size,))
    db.execute("""INSERT INTO ipam.department SELECT 'D'||lpad(i::text,4,'0'),'시험부서 '||i
                  FROM generate_series(1,64) i""")
    for name, code in CODES.items():
        db.execute('INSERT INTO ipam.department VALUES (%s,%s)', (code, name))
    db.execute("INSERT INTO ipam.department_history(code,name,valid_from) SELECT code,name,'2019-01-01Z' FROM ipam.department")
    for v, vrf in enumerate(VRFS):
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,1,'2019-01-01Z')", (vrf,))
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                      VALUES (%s,'10.0.0.0/8','NET','2019-01-01Z'),(%s,'10.10.0.0/16',%s,'2019-01-01Z')""",
                   (vrf, vrf, ('IDC', 'LAB', 'BIZ', 'QA')[v]))
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                      VALUES (%s,'S4-FLOW',%s,'10.0.0.0/8',300)""", ('s4:' + vrf, vrf))
    seed_access(db, vrfs=VRFS)
    tail = IPv4Network((FIRST + (size - 1), 16), strict=False)
    if tail.network_address != FIRST:
        for vrf in VRFS:
            db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                          VALUES ('managers',%s,%s,ARRAY['read','history'])""", (vrf, tail))


def _band(config, size, v, begin, end):
    # Disjoint explicit IDs keep the IP and its history together. All FKs,
    # overlap exclusions, triggers, WAL and synchronous commits stay enabled.
    with connect(config) as db:
        for start in range(begin, end, BATCH):
            args = {'v': v, 'vrf': VRFS[v], 'base': v * size + 1, 'start': start, 'last': min(end, start + BATCH) - 1}
            with db.transaction():
                db.execute('''INSERT INTO ipam.address(id,vrf,ip) OVERRIDING SYSTEM VALUE
                              SELECT %(base)s+i,%(vrf)s,'10.10.0.0'::inet+i
                              FROM generate_series(%(start)s::int,%(last)s::int) i''', args)
                db.execute('''INSERT INTO ipam.address_lifecycle(address_id,valid_from)
                              SELECT %(base)s+i,'2019-01-01Z' FROM generate_series(%(start)s::int,%(last)s::int) i''', args)
                db.execute('''WITH hosts AS (
                          SELECT i, i%%256 AS h, (i/256+17*%(v)s)%%64 AS shift
                          FROM generate_series(%(start)s::int,%(last)s::int) i
                      ), states AS (
                          SELECT *, ((h-1)*73+shift)%%254 AS bucket FROM hosts
                      ) INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
                      SELECT %(base)s+i, CASE WHEN h IN (0,255) THEN 'BLOCKED'
                             WHEN bucket<180 THEN 'ASSIGNED' ELSE 'RESERVED' END,
                          CASE WHEN h NOT IN (0,255) THEN 'D'||lpad(((shift+(h%%16=0)::int)%%64+1)::text,4,'0') END,
                          '2021-01-01Z' FROM states WHERE h IN (0,255) OR bucket<192''', args)
                db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,valid_from,valid_to)
                              SELECT %(base)s+i,'ASSIGNED','DEV','2020-01-01Z','2020-10-01Z'
                              FROM generate_series(%(start)s::int,%(last)s::int) i WHERE i%%64=1''', args)
                db.execute('''INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                              SELECT %(base)s+i,'S4-FLOW','initial:'||(%(base)s+i),now()-interval '1 day',
                                     's4:'||%(vrf)s::text
                              FROM generate_series(%(start)s::int,%(last)s::int) i WHERE i%%64=2''', args)


def cover(db, start, end):
    db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                  SELECT scope_id,%s,%s,clock_timestamp(),'COMPLETE','OK' FROM ipam.observation_scope
                  WHERE source='S4-FLOW'""", (start, end))


def populate(config, rows):
    size = validate(rows)
    cid = _private_container(config)
    available = int(_docker('exec', cid, 'df', '-kP', '/var/lib/postgresql/data').splitlines()[-1].split()[3]) * 1024
    if available < (2 << 30) + rows * 2560:
        raise RuntimeError('insufficient space for the disposable ledger, WAL, indexes and scratch')
    started = monotonic()
    with connect(config) as db:
        lsn, = db.execute('SELECT pg_current_wal_insert_lsn()').fetchone()
        _bootstrap(db, size)
    width = max(BATCH, (size + 2) // 3)
    with ThreadPoolExecutor(max_workers=12) as pool:
        work = [pool.submit(_band, config, size, v, i, min(size, i + width))
                for v in range(len(VRFS)) for i in range(0, size, width)]
        for task in work:
            task.result()
    with connect(config) as db:
        db.execute("SELECT setval(pg_get_serial_sequence('ipam.address','id'),%s)", (rows,))
        db.execute('''ANALYZE ipam.address,ipam.address_lifecycle,ipam.allocation,ipam.prefix,
                      ipam.department_history,ipam.policy_history,ipam.last_observation,
                      ipam.observation_event,ipam.observation_scope''')
        addresses, lifecycle, history, observations = db.execute('''SELECT
            (SELECT count(*) FROM ipam.address), (SELECT count(*) FROM ipam.address_lifecycle),
            (SELECT count(*) FROM ipam.allocation WHERE valid_to IS NOT NULL),
            (SELECT count(*) FROM ipam.observation_event)''').fetchone()
        counts = dict(db.execute('SELECT state,count(*) FROM ipam.allocation WHERE valid_to IS NULL GROUP BY state'))
        counts['FREE'] = addresses - sum(counts.values())
        if (addresses != rows or lifecycle != rows or counts != expected_states(size)
                or history != 4 * len(range(1, size, 64)) or observations != 4 * len(range(2, size, 64))):
            raise RuntimeError('ledger count mismatch')
        start, end = db.execute("SELECT now()-interval '120 days',clock_timestamp()").fetchone()
        cover(db, start, end)
        db.execute('UPDATE ipam_demo.capacity SET loaded_at=%s', (end,))
        # A partial or failed seed must never satisfy the server's readiness gate.
        db.execute('CREATE TABLE ipam_demo.v2_marker AS SELECT true AS synthetic')
        wal, disk = db.execute('''SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),%s)::bigint,
                                  pg_database_size(current_database())''', (lsn,)).fetchone()
    return {'addresses': rows, 'states': counts, 'history': history, 'observations': observations,
            'load_seconds': round(monotonic() - started, 3), 'wal_bytes': wal, 'database_bytes': disk,
            'available_before': available, 'loaders': len(work)}
