"""Run the S4 dense synthetic HTTP campaign in a new, private PostgreSQL container."""
import argparse
import asyncio
import json
import os
import signal
from collections import Counter
from ipaddress import IPv4Network
from threading import Event
from time import monotonic
from urllib.parse import urlsplit
from uuid import uuid4

from benchmark.dense_oracle import expected
from benchmark.endurance import run_matrix
from ops import capacity, local
from ops.recovery import _private_container
from projections.worker import refresh


def options(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--rows', type=int, default=100_000)
    parser.add_argument('--workers', type=int, default=8, choices=range(1, 9))
    parser.add_argument('--peak', type=int, help='baseline committed observations/s (1..100; smoke default 25)')
    parser.add_argument('--release', action='store_true', help='27 timed trials; at least 9 hours')
    args = parser.parse_args(argv)
    try:
        capacity.validate(args.rows)
    except ValueError as exc:
        parser.error(str(exc))
    if args.release and (args.rows != 20_000_000 or args.peak is None):
        parser.error('timed trials require --rows 20000000 and an explicit --peak')
    if args.peak is None:
        args.peak = 25
    if not 1 <= args.peak <= 100 or not __debug__ or os.getenv('PYTHONOPTIMIZE'):
        parser.error('expected 1..100 updates/s with Python assertions enabled')
    return args


def _fixture(db):
    rows = db.execute('''SELECT size FROM ipam_demo.capacity CROSS JOIN ipam_demo.v2_marker
                         WHERE synthetic AND loaded_at IS NOT NULL AND inet_server_addr() IS NULL
                         AND current_database()='ipatlas' AND current_setting('listen_addresses')='' ''').fetchall()
    if len(rows) != 1:
        raise RuntimeError('expected dense synthetic fixture')
    return capacity.validate(rows[0][0] * 4)


def prepare(config, rows):
    from tests.test_dense_reads import assert_bounded

    _private_container(config)
    with capacity.connect(config) as db:
        size = _fixture(db)
        if size != capacity.validate(rows):
            raise RuntimeError('fixture size mismatch')
        # Cover all of core for total/department queries. Keep other VRFs
        # restricted to first/last regions; no broadening of write permissions.
        db.execute('''INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                      SELECT 'managers','core',network(inet '10.10.0.0/16'+i*65536),ARRAY['read','history']
                      FROM generate_series(1,%s::int) i ON CONFLICT DO NOTHING''', ((size - 1) // 65536,))
        db.execute('ANALYZE ipam.access_grant')
        return assert_bounded(db)


def publish(config):
    started = monotonic()
    with capacity.connect(config) as db:
        _fixture(db)
        db.execute("SET LOCAL work_mem='128MB'")
        db.execute('SET LOCAL jit=off')
        # This generator is the sole source, not a collector heartbeat. Do
        # not declare an outage repaired or paper over a missing scope.
        reports = db.execute('''SELECT scope_id,max(end_at),bool_and(quality='COMPLETE')
                                FROM ipam.coverage_interval GROUP BY scope_id''').fetchall()
        if (len(reports) != 4 or not all(ok for _, _, ok in reports)
                or len({stamp for _, stamp, _ in reports}) != 1
                or {key for key, _, _ in reports} != {'s4:' + v for v in capacity.VRFS}):
            raise RuntimeError('unexpected coverage history')
        at, = db.execute('SELECT clock_timestamp()').fetchone()
        capacity.cover(db, reports[0][1], at)
        generation = refresh(db, at, bulk=True)
    with capacity.connect(config) as db:
        db.execute('ANALYZE ipam.rollup, ipam.rollup_region')
    return {'generation': generation, 'as_of': at.isoformat(), 'seconds': round(monotonic() - started, 3)}


def write_batch(config, offset, n):
    """One new, committed event per selected host, rotating through the hot map."""
    if not 1 <= n <= 200:
        raise ValueError('invalid update dose')
    with capacity.connect(config) as db:
        db.execute('SET LOCAL statement_timeout=800')
        _fixture(db)
        count = db.execute('''INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                              SELECT a.id,'S4-FLOW',%s||':'||i,clock_timestamp(),'s4:core'
                              FROM generate_series(0,%s::int-1) i JOIN ipam.address a
                                ON a.vrf='core' AND a.ip=inet '10.10.10.0'+((%s::int+i+2)%%256)''',
                           (uuid4().hex, n, offset)).rowcount
        if count != n:
            raise RuntimeError('short update')
    return count


def reconcile(config, rows, generation, updates):
    with capacity.connect(config) as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        size = _fixture(db)
        if size != capacity.validate(rows) or db.execute('SELECT generation FROM ipam.rollup_head').fetchall() != [(generation,)]:
            raise RuntimeError('wrong ledger or publication generation')
        want = expected(size, updates)
        for table in ('rollup', 'rollup_region'):
            got = {tuple(key): n for *key, n in db.execute(f'''SELECT vrf,managing_department_code,using_department_code,
                     department_code,allocation,activity,sum(count)::bigint FROM ipam.{table}
                     WHERE generation=%s GROUP BY 1,2,3,4,5,6''', (generation,))}
            if got != want or sum(got.values()) != rows:
                raise RuntimeError(f'{table} differs from independent synthetic counts')
        events, = db.execute('SELECT count(*) FROM ipam.observation_event').fetchone()
        if events != 4 * len(range(2, size, 64)) + updates:
            raise RuntimeError('committed event count mismatch')
        pending, = db.execute('SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL').fetchone()
        if pending:
            raise RuntimeError('pending ledger changes')
        disk, = db.execute('SELECT pg_database_size(current_database())').fetchone()
    return {'addresses': rows, 'groups': len(want), 'generation': generation, 'updates': updates,
            'events': events, 'database_bytes': disk, 'pending': pending,
            'seen': sum(v for k, v in want.items() if k[-1] == 'SEEN')}


def verify_http(base, size, generation, updates):
    from tests.test_live_read import Client

    client = Client()
    client.url = base
    # Unpaged reads alone cannot prove the independent cursor owner is healthy.
    query = {'vrf': 'core', 'cidr': '10.10.10.0/24', 'limit': '128'}
    first = client.call('addresses', query)
    if not first['next_cursor']:
        raise RuntimeError('missing continuation')
    second = client.call('addresses', {**query, 'cursor': first['next_cursor']})
    if (first['as_of'] != second['as_of'] or second['next_cursor'] is not None
            or len(first['items']) != 128 or len(second['items']) != 128
            or [r['ip'] for r in first['items'] + second['items']] != [f'10.10.10.{i}' for i in range(256)]):
        raise RuntimeError('incomplete cursor round-trip')
    summary = expected(size, updates)
    for group, column in [('department', 3), ('using', 2), ('managing', 1), ('total', None)]:
        result = client.call('rollups', {'vrf': 'core', 'group_by': group})
        counts = Counter()
        for key, value in summary.items():
            if key[0] == 'core':
                counts[key[column] if column else None, *key[-2:]] += value
        actual = {(g['key'], g['allocation'], g['activity']): g['count'] for g in result['groups']}
        if (result['generation'] != generation or result['total'] != size
                or len(actual) != len(result['groups']) or actual != counts):
            raise RuntimeError('incorrect HTTP grouping')
    viewer = client.call('rollups', {'vrf': 'lab'}, role='viewer')
    client.call('addresses', {'vrf': 'core', 'ip': '10.10.10.2'}, role='viewer', status=404)
    if viewer['generation'] != generation or viewer['total'] != 128:
        raise RuntimeError('partial permission leaked')
    tail = IPv4Network((capacity.FIRST + (size - 1), 24), strict=False)
    for vrf in capacity.VRFS:
        page = client.call('addresses', {'vrf': vrf, 'cidr': str(tail)})
        if len(page['items']) != (size - 1) % 256 + 1 or page['items'][-1]['ip'] != str(capacity.FIRST + (size - 1)):
            raise RuntimeError('wrong terminal map')
    point = client.call('addresses', {'vrf': 'core', 'ip': '10.10.10.2'})['items'][0]
    if point['activity'] != 'SEEN' or not point['covered']:
        raise RuntimeError('live evidence not covered')
    return point['last_seen']


def periodic(config, generations, done, last_start):
    # Freshness is measured from the *previous start* through commit of the
    # replacement. A final successful rebuild cannot excuse an earlier gap.
    while not done.wait(max(0, last_start + 120 - monotonic())):
        started = monotonic()
        result = publish(config)
        if monotonic() - last_start > 300:
            raise RuntimeError('coverage expired during publication')
        generations.append(result)
        last_start = started
    if monotonic() - last_start > 300:
        raise RuntimeError('coverage expired during load')


def campaign(config, args):
    from api.readers import serving

    scans = prepare(config, args.rows)
    updates = 0
    started = monotonic()
    generations = [publish(config)]
    initial = reconcile(config, args.rows, generations[0]['generation'], updates)
    done = Event()

    def commit(n):
        nonlocal updates
        count = write_batch(config, updates, n)
        updates += count
        return count

    async def measure(port):
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(asyncio.to_thread(periodic, config, generations, done, started))
            try:
                return await run_matrix(port, peak=args.peak, update=commit,
                                        release=args.release, dense_size=args.rows // 4)
            finally:
                done.set()

    with serving(0, args.workers) as base:
        before = verify_http(base, args.rows // 4, initial['generation'], 0)
        matrix = asyncio.run(measure(urlsplit(base).port))
        generations.append(publish(config))
        generation = generations[-1]['generation']
        final = reconcile(config, args.rows, generation, updates)
        after = verify_http(base, args.rows // 4, generation, updates)
        if updates and after == before:
            raise RuntimeError('update missing from HTTP readback')
    return {'profile': 'synthetic', 'workers': args.workers, 'plans': scans, 'initial': initial, 'final': final,
            'core_http_addresses': args.rows // 4, 'publications': generations, 'matrix': matrix}


def main():
    args = options()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with local.private_engine(), local.private_postgres() as config:
        _private_container(config)
        local.install(config)
        os.environ.update(config)
        load = capacity.populate(config, args.rows)
        report = campaign(config, args)
    print(json.dumps({'load': load, **report}, sort_keys=True, allow_nan=False))
    matrix = report['matrix']
    return int(not matrix['complete'] or matrix['errors'] != 0 or (args.release and not matrix['passed']))


if __name__ == '__main__':
    raise SystemExit(main())
