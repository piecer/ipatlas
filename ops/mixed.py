"""Deterministic, opt-in synthetic inventory. Never connect to an external source."""
import csv
import io
import json
import os
import tempfile
from collections import Counter
from datetime import timedelta
from pathlib import Path

from auth.policy import seed_grants
from benchmark.generate import chunks
from connectors.ingest import ingest_file
from importers.ledger import import_csv
from ops import followup_seed
from projections.worker import refresh

VRFS = ('core', 'lab', 'edge', 'dr')
OWNERS = ('IDC', 'LAB', 'BIZ', 'NET')
DEPARTMENTS = ('NET', 'IDC', 'BIZ', 'DEV', 'QA', 'LAB', 'SEC')
# These addresses illustrate distinct investigation and approval outcomes.
EXAMPLES = {3: ('FREE', ''), 4: ('RESERVED', 'QA'), 5: ('FREE', ''), 8: ('FREE', ''),
            9: ('FREE', ''), 112: ('FREE', '')}


def inventory_csv():
    """Remap the existing high-occupancy generator to authorized demo VRFs."""
    stream = io.StringIO()
    out = csv.writer(stream, lineterminator='\n')
    out.writerow(['vrf', 'ip', 'allocation', 'department_code'])
    raw = b''.join(chunks(len(VRFS) * (9 * 256 + 37), len(VRFS))).decode('ascii')
    rows = csv.reader(io.StringIO(raw))
    next(rows)
    for name, ip, state, code in rows:
        index = int(name[1:])
        vrf = VRFS[index]
        block, host = map(int, ip.split('.')[-2:])
        if not block and vrf in ('core', 'lab'):
            continue  # The 512 familiar addresses are seeded by ops.seed.
        if code:
            code = DEPARTMENTS[(int(code[1:]) + host) % len(DEPARTMENTS)]
        if not block and host == 2:
            state, code = 'ASSIGNED', OWNERS[index]
        if vrf == 'edge' and block == 1 and host in EXAMPLES:
            state, code = EXAMPLES[host]
        out.writerow((vrf, f'10.10.{10 + block}.{host}', state, code))
    # Intentional source defects; neither instance of a duplicate is authoritative.
    for _ in range(2):
        out.writerow(('dr', '10.10.19.39', 'FREE', ''))
    out.writerow(('', '10.10.19.40', 'FREE', ''))
    out.writerow(('lab', '10.10.19.41', 'ASSIGNED', 'MISSING'))
    return stream.getvalue().encode('ascii')


def replay(db, scope, kind, rows):
    """Use the connector's real JSONL boundary and checks, not direct SQL events."""
    with tempfile.TemporaryDirectory(prefix='atlas-feed-') as directory:
        path = Path(directory) / 'batch.jsonl'
        with path.open('x', encoding='utf-8') as stream:
            for row in rows:
                print(json.dumps(row, separators=(',', ':')), file=stream)
        return ingest_file(db, path, scope_id=scope, kind=kind)


def coverage(db, vrf, start, end, *, quality='COMPLETE'):
    done, = db.execute('SELECT clock_timestamp()').fetchone()
    result = replay(db, 'mixed:' + vrf, 'coverage', [{
        'start_at': start.isoformat(), 'end_at': end.isoformat(), 'completed_at': done.isoformat(),
        'quality': quality, 'reason': 'OK' if quality == 'COMPLETE' else 'SYNTHETIC_GAP',
    }])
    if result['accepted'] != 1:
        raise RuntimeError('coverage was not accepted')


def _departments(db, start, pivot):
    db.execute("""UPDATE ipam.department_history SET valid_to=%s, name='기업지원팀'
                  WHERE code='BIZ' AND valid_to IS NULL""", (pivot,))
    db.execute("""INSERT INTO ipam.department_history(code,name,parent_code,valid_from)
                  SELECT code,name,'NET',%s FROM ipam.department WHERE code='BIZ'""", (pivot,))
    for vrf, owner in zip(VRFS, OWNERS, strict=True):
        if vrf in ('edge', 'dr'):
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
            db.execute('''INSERT INTO ipam.policy_history(vrf,version,valid_from,valid_to)
                          VALUES (%s,1,%s,%s), (%s,2,%s,NULL)''', (vrf, start, pivot, vrf, pivot))
        for block in range(11 if vrf in ('core', 'lab') else 10, 20):
            change = vrf == 'edge' and block == 11
            net = f'10.10.{block}.0/24'
            if change:
                db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from,valid_to)
                              VALUES ('edge',%s,'IDC',%s,%s)""", (net, start, pivot))
            db.execute('''INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES (%s,%s,%s,%s)''', (vrf, net, owner, pivot if change else start))
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                      VALUES (%s,'10.10.11.128/25','QA',%s),(%s,'10.10.11.129/32','SEC',%s)""",
                   (vrf, start, vrf, start))
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                      VALUES (%s,'SYNTH-FLOW',%s,'10.10.0.0/16',300)""", ('mixed:' + vrf, vrf))
    db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                  VALUES ('edge-silent','SYNTH-LINK','edge','10.10.11.112/28')""")


def _enroll(db, start):
    payload = inventory_csv()
    preview, applied, retry = [import_csv(db, io.BytesIO(payload), as_of=start, apply=apply)
                               for apply in (False, True, True)]
    rejected = Counter(item['reason'] for item in applied['quarantine'])
    if (preview['would_insert'] != 8852 or applied['inserted'] != 8852 or retry['unchanged'] != 8852
            or retry['inserted'] or applied['differences'] or retry['differences']
            or preview['quarantine'] != applied['quarantine'] or retry['quarantine'] != applied['quarantine']
            or rejected != {'MISSING_VRF': 1, 'DUPLICATE_KEY': 2, 'UNKNOWN_DEPARTMENT': 1}):
        raise RuntimeError('unexpected synthetic import result')
    return {**{key: applied[key] for key in ('source_sha256', 'rows', 'inserted', 'quarantined', 'differences')},
            'quarantine_reasons': dict(rejected), 'retry_unchanged': retry['unchanged']}


def _feed(db, vrf, now):
    events = []
    rows = db.execute("""SELECT host(a.ip) FROM ipam.address a JOIN ipam.allocation l ON a.id=l.address_id
                         WHERE a.version=1 AND a.vrf=%s AND l.state='ASSIGNED' AND l.valid_to IS NULL
                         ORDER BY a.ip""", (vrf,))
    for index, (ip,) in enumerate(rows):
        if index % 5:
            age = timedelta(minutes=10 + index % 720)
            events.append({'vrf': vrf, 'ip': ip, 'observed_at': (now - age).isoformat(),
                           'source': 'SYNTH-FLOW', 'event_id': f'{vrf}:{ip}'})
    if vrf == 'edge':
        for host, age in ((3, 6), (4, 3), (5, 1), (5, 7)):
            events.append({'vrf': vrf, 'ip': f'10.10.11.{host}', 'source': 'SYNTH-FLOW',
                           'event_id': f'edge:example:{host}:{age}', 'observed_at': (now - timedelta(days=age)).isoformat()})
    outcome = replay(db, 'mixed:' + vrf, 'events', [*events, events[0]])
    if outcome != {'accepted': len(events), 'duplicate': 1, 'quarantined': 0}:
        raise RuntimeError('unexpected observation import result')
    coverage(db, vrf, now - timedelta(days=120), now)
    return outcome


def populate(db):
    """Call in the same transaction as the baseline seed. No partial profile on failure."""
    if os.environ.get('IPAM_DISPOSABLE') != 'yes' or db.execute(
            'SELECT synthetic FROM ipam_demo.v2_marker').fetchall() != [(True,)]:
        raise RuntimeError('synthetic DB required')
    now, = db.execute('SELECT clock_timestamp()').fetchone()
    start, pivot = now - timedelta(days=120), now - timedelta(days=10)
    _departments(db, start, pivot)
    seed_grants(db, ('edge', 'dr'))
    imported = _enroll(db, start)
    db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from,valid_to)
                  SELECT id,'ASSIGNED','DEV','반납 이전 사용',%s,%s FROM ipam.address
                  WHERE vrf='edge' AND ip='10.10.11.3'""", (now - timedelta(days=14), now - timedelta(days=4)))
    db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from,valid_to)
                  SELECT id,'RESERVED','QA','점검 예정',%s,%s FROM ipam.address
                  WHERE vrf='edge' AND ip='10.10.11.9'""", (now + timedelta(days=7), now + timedelta(days=9)))
    db.execute('ANALYZE ipam.address, ipam.allocation, ipam.address_lifecycle, ipam.prefix')
    feeds = {vrf: _feed(db, vrf, now) for vrf in VRFS}
    db.execute('ANALYZE ipam.observation_event, ipam.last_observation, ipam.coverage_interval, ipam.observation_scope')
    db.execute('CREATE TABLE ipam_demo.mixed (seeded_at timestamptz PRIMARY KEY)')
    db.execute('INSERT INTO ipam_demo.mixed VALUES (%s)', (now,))
    followup_seed.install(db, now)
    return {'import': imported, 'feeds': feeds, 'seeded_at': now.isoformat()}


def drain(db):
    """Publish all initial outbox batches without changing the worker's 1024-row limit."""
    for _ in range(12):
        with db.transaction():
            stamp, = db.execute('SELECT clock_timestamp()').fetchone()
            generation = refresh(db, stamp)
            if db.execute('SELECT 1 FROM ipam.outbox WHERE published_at IS NULL LIMIT 1').fetchone() is None:
                return generation
    raise RuntimeError('initial outbox did not drain')


if __name__ == '__main__':
    import psycopg

    from ops.seed import seed
    with psycopg.connect() as connection:
        seed(connection)
        report = populate(connection)
    with psycopg.connect() as connection:
        report['generation'] = drain(connection)
    print(json.dumps(report, sort_keys=True))
