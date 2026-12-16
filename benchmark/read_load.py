"""Bounded mixed GETs against the synthetic IPAtlas v2 service on 127.0.0.1."""

import argparse
import asyncio
import json
from collections import Counter
from datetime import datetime
from math import ceil, isfinite
from random import Random

SEED = 20261216
READS = {
    'single': (10, '/api/v2/addresses?vrf=core&ip=10.10.10.2'),
    'map': (6, '/api/v2/addresses?vrf=core&cidr=10.10.10.0/24'),
    'block': (2, '/api/v2/rollups?vrf=core&cidr=10.10.0.0/16&group_by=block'),
    'total': (1, '/api/v2/rollups?vrf=core&group_by=total'),
    'department': (1, '/api/v2/rollups?vrf=core&group_by=department'),
}
BATCH = tuple(kind for kind, (n, _) in READS.items() for _ in range(n))
MAP_IPS = {f'10.10.10.{h}' for h in range(256)}
BLOCKS = {f'10.10.{h}.0/24' for h in range(256)}


def schedule(batches):
    rng = Random(SEED)
    for _ in range(batches):
        batch = list(BATCH)
        rng.shuffle(batch)
        yield from batch


def summarize(latencies_ms, failures, elapsed):
    samples = sorted(latencies_ms)
    count = len(samples)
    errors = sum(failures.values())
    attempts = count + errors
    result = dict(attempts=attempts, successes=count, errors=errors, error_types=dict(failures),
                  error_rate=errors / attempts if attempts else None, success_rps=count / elapsed)
    for p in (50, 95, 99):
        result[f'p{p}_ms'] = samples[ceil(count * p / 100) - 1] if count else None
    return result


def valid(kind, body, *, dense_size=None):
    """Smoke checks on the demo scope, not a replacement for schema validation."""
    try:
        if body['vrf'] != 'core' or not body['as_of'].endswith('Z'):
            return False
        datetime.fromisoformat(body['as_of'])
        if kind in ('single', 'map'):
            items = body['items']
            if not isinstance(items, list) or len(items) > 256 or body['next_cursor'] is not None:
                return False
            ips = {r['ip'] for r in items if r['vrf'] == 'core'}
            if dense_size is not None and ((kind == 'map' and ips != MAP_IPS)
                    or any(row['covered'] is not True or row['activity'] not in ('SEEN', 'QUIET')
                           or row['allocation'] not in ('FREE', 'ASSIGNED', 'RESERVED', 'BLOCKED')
                           for row in items)):
                return False
            return (len(items) == len(ips) and '10.10.10.2' in ips and ips <= MAP_IPS
                    and (kind == 'map' or len(items) == 1))

        groups = body['groups']
        if (body['group_by'] != kind or type(body['generation']) is not int
                or type(body['total']) is not int or not isinstance(groups, list)
                or not isfinite(body['lag_seconds']) or body['lag_seconds'] < 0):
            return False
        total = 0
        blocks = Counter()
        keys = set()
        for group in groups:
            key, count = group['key'], group['count']
            if (type(count) is not int or count < 1 or (kind == 'block' and key not in BLOCKS)
                    or (kind == 'total' and key is not None)
                    or (kind == 'department' and key is not None and not isinstance(key, str))):
                return False
            if dense_size is not None:
                signature = (key, group['allocation'], group['activity'])
                if (signature in keys or group['activity'] not in ('SEEN', 'QUIET') or
                        group['allocation'] not in ('FREE', 'ASSIGNED', 'RESERVED', 'BLOCKED')):
                    return False
                keys.add(signature)
                if kind == 'block':
                    blocks[key] += count
            total += count
        if dense_size is not None:
            if body['lag_seconds'] > 300 or body['generation'] < 1:
                return False
            if kind == 'block':
                if blocks != {f'10.10.{i // 256}.0/24': min(256, dense_size - i)
                              for i in range(0, min(dense_size, 65536), 256)}:
                    return False
            elif total != dense_size:
                return False
        return 0 < total == body['total']
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return False


async def request(port, kind, *, dense_size=None):
    reader, writer = await asyncio.open_connection('127.0.0.1', port, limit=16384)
    try:
        writer.write((f'GET {READS[kind][1]} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
                      'Authorization: Bearer demo-manager\r\nAccept: application/json\r\n'
                      'Connection: close\r\n\r\n').encode('ascii'))
        await writer.drain()
        header = await reader.readuntil(b'\r\n\r\n')
        status, *lines = header.lower().split(b'\r\n')
        protocol, code, *_ = status.split()
        if protocol not in (b'http/1.0', b'http/1.1') or len(code) != 3 or not code.isdigit():
            return 'invalid_response'
        if code != b'200':
            return 'http_' + code.decode('ascii')
        if any(line.startswith(b'transfer-encoding:') for line in lines):
            return 'invalid_response'
        size, = [int(line.split(b':', 1)[1]) for line in lines if line.startswith(b'content-length:')]
        if not 0 < size <= 1_048_576:
            return 'invalid_response'
        if not valid(kind, json.loads(await reader.readexactly(size)), dense_size=dense_size):
            return 'invalid_response'
    finally:
        writer.close()


async def phase(args, batches):
    loop = asyncio.get_running_loop()
    work = schedule(batches)
    latencies = {k: [] for k in READS}
    failures = {k: Counter() for k in READS}
    start = loop.time()
    end = start + args.max_seconds

    async def worker():
        while loop.time() < end:
            kind = next(work, None)
            if kind is None:
                break
            before = loop.time()
            deadline = min(end, before + args.timeout)
            try:
                async with asyncio.timeout_at(deadline):
                    error = await request(args.port, kind)
            except TimeoutError:
                error = 'timeout'
            except (OSError, asyncio.IncompleteReadError):
                error = 'transport'
            except (ValueError, IndexError, RecursionError, asyncio.LimitOverrunError):
                error = 'invalid_response'
            after = loop.time()
            if after >= deadline:
                error = 'timeout'
            if error:
                failures[kind][error] += 1
            else:
                latencies[kind].append((after - before) * 1000)

    await asyncio.gather(*(worker() for _ in range(args.users)))
    elapsed = loop.time() - start
    endpoints = {k: summarize(latencies[k], failures[k], elapsed) for k in READS}
    attempts = sum(s['attempts'] for s in endpoints.values())
    errors = sum(s['errors'] for s in endpoints.values())
    planned = batches * len(BATCH)
    return dict(planned=planned, attempts=attempts, errors=errors, elapsed_seconds=elapsed,
                error_rate=errors / attempts if attempts else None,
                success_rps=(attempts - errors) / elapsed,
                complete=attempts == planned, endpoints=endpoints)


async def run(args):
    warmup = await phase(args, args.warmup_batches) if args.warmup_batches else None
    report = await phase(args, args.batches)
    report.update(seed=SEED, users=args.users, warmup=warmup,
                  timeout=args.timeout, max_seconds=args.max_seconds)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--port', required=True, type=int)
    parser.add_argument('--users', type=int, default=1, help='concurrent users (1..50)')
    parser.add_argument('--batches', type=int, default=1, help='20 reads per batch (1..5000)')
    parser.add_argument('--warmup-batches', type=int, default=0, help='excluded batches (0..1000)')
    parser.add_argument('--timeout', type=float, default=5, help='request seconds (0.05..10)')
    parser.add_argument('--max-seconds', type=float, default=60, help='per phase (0.1..1800)')
    args = parser.parse_args()
    if not (1 <= args.port <= 65535 and 1 <= args.users <= 50
            and 0.05 <= args.timeout <= 10 and 0.1 <= args.max_seconds <= 1800
            and 1 <= args.batches <= 5000 and 0 <= args.warmup_batches <= 1000):
        parser.error('invalid load limits')
    report = asyncio.run(run(args))
    print(json.dumps(report, sort_keys=True))
    return int(any(not r['complete'] or r['errors'] for r in (report, report['warmup']) if r))


if __name__ == '__main__':
    raise SystemExit(main())
