"""Read-only, independent cross-check of the expanded synthetic v2 inventory."""
import json
import re
import socket
from collections import Counter
from contextlib import closing, suppress
from datetime import datetime
from http.client import HTTPConnection
from threading import Timer
from time import monotonic
from urllib.parse import urlencode

VRFS = ('core', 'lab', 'edge', 'dr')
DIMENSIONS = ('total', 'block', 'department', 'managing', 'using')
INVENTORY = [f'10.10.{block}.{host}' for block in range(10, 20)
             for host in range(37 if block == 19 else 256)]
MAX_BYTES = 1_048_576
TIMEOUT = 10


def _remaining(deadline):
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError('reconciliation deadline')
    return seconds


def _interrupt(sock):
    # A socket idle timeout alone would allow a trickling HTTP response forever.
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def _get(port, deadline, role, route, params, *, raw=False):
    deadline = min(deadline, monotonic() + TIMEOUT)
    with closing(HTTPConnection('127.0.0.1', port, timeout=_remaining(deadline))) as conn:
        conn.connect()
        timer = Timer(_remaining(deadline), _interrupt, (conn.sock,))
        timer.start()
        try:
            conn.request('GET', '/api/v2/' + route + '?' + urlencode(params), headers={
                'Authorization': 'Bearer demo-' + role, 'Connection': 'close'})
            with conn.getresponse() as response:
                if response.status != 200:
                    raise ValueError(f'{role} {params["vrf"]} {route}: HTTP {response.status}')
                length = response.getheader('Content-Length', '')
                if (response.getheader('Transfer-Encoding') or response.getheader('Content-Encoding')
                        or not length.isdecimal() or not 0 < int(length) <= MAX_BYTES):
                    raise ValueError('invalid response size or encoding')
                payload = response.read()
                data = payload if raw else json.loads(payload)
        finally:
            timer.cancel()
            timer.join()
            _remaining(deadline)
    return data


def _pages(get, role, query, stamp):
    params = dict(query, limit=500)
    if role != 'viewer':
        params['as_of'] = stamp
    rows, seen = [], set()
    vrf = query['vrf']
    for page in range(1, 6):  # the expanded inventory fits in five pages per VRF
        body = get(role, 'addresses', params)
        if role == 'viewer' and page == 1:
            stamp = _timestamp(body)
        items = body['items']
        if (body['vrf'] != vrf or body['as_of'] != stamp or not isinstance(items, list)
                or not 1 <= len(items) <= 500 or any(r['vrf'] != vrf for r in items)):
            raise ValueError(f'{role} {vrf} invalid page {page}')
        rows.extend(items)
        cursor = body['next_cursor']
        if cursor is None:
            if role == 'manager' and [r['ip'] for r in rows] != INVENTORY:
                raise ValueError(f'{vrf} inventory mismatch')
            return rows, page
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= 128 or cursor in seen:
            raise ValueError(f'{role} {vrf} invalid or repeated cursor')
        seen.add(cursor)
        params['cursor'] = cursor
    raise ValueError(f'{role} {vrf} too many pages')


def _timestamp(body):
    stamp = body['as_of']
    if not isinstance(stamp, str) or not stamp.endswith('Z') or 'T' not in stamp:
        raise ValueError('invalid snapshot time')
    datetime.fromisoformat(stamp)
    return stamp


def _security(rows):
    result = []
    for row in rows[:256]:  # verified 10.10.10.0/24, not other SEC assignments
        if row['department_code'] == 'SEC':
            visible = row.copy()
            for field in ('managing_department', 'using_department'):
                if row[field + '_code'] != 'SEC':
                    visible[field + '_code'] = visible[field + '_name'] = None
            result.append(visible)
    return result


def _check_groups(body, dim, rows):
    def key(row):
        if dim == 'total':
            return None
        if dim == 'block':
            return row['ip'].rsplit('.', 1)[0] + '.0/24'
        field = 'department_code' if dim == 'department' else dim + '_department_code'
        return row[field]

    expected = Counter((key(r), r['allocation'], r['activity']) for r in rows)
    actual = {(g['key'], g['allocation'], g['activity']): g['count'] for g in body['groups']}
    if (body['group_by'] != dim or type(body['total']) is not int or body['total'] != len(rows)
            or len(actual) != len(body['groups']) or any(type(n) is not int for n in actual.values())
            or actual != expected):
        raise ValueError(f'{body["vrf"]} {dim} groups mismatch')


def reconcile(base: str) -> dict:
    """Raise on a discrepancy; report manager totals separately from scoped reads."""
    match = re.fullmatch(r'http://127\.0\.0\.1:([1-9][0-9]{0,4})', base)
    if not match or int(match[1]) > 65535:
        raise ValueError('expected http://127.0.0.1:port')
    port = int(match[1])
    deadline = monotonic() + 120

    def get(role, route, params):
        return _get(port, deadline, role, route, params)

    scopes = [('manager', v) for v in VRFS] + [('viewer', 'lab'), ('security', 'core')]
    result = {'addresses': 0, 'vrfs': 0, 'pages': 0, 'rollups': 0, 'unassigned': 0}
    snapshot = None
    expected = {}
    for role, vrf in scopes:
        query = {'vrf': vrf, 'cidr': '10.10.0.0/16'}
        rows = None
        for dim in DIMENSIONS:
            body = get(role, 'rollups', dict(query, group_by=dim))
            generation, stamp = body['generation'], _timestamp(body)
            if snapshot is None:
                snapshot = generation, stamp
                result['generation'] = generation
            if (body['vrf'] != vrf or type(generation) is not int or generation < 1
                    or snapshot != (generation, stamp)):
                raise ValueError(f'{role} {vrf} {dim} rollup snapshot mismatch')
            if rows is None:
                rows, pages = _pages(get, role, query, stamp)
                result['pages'] += pages
            _check_groups(body, dim, rows)
            result['rollups'] += 1

        # Scoped endpoints must agree with the manager projection, not just each other.
        if role != 'manager':
            if rows != expected[role]:
                raise ValueError(f'{role} {vrf} scope or masking mismatch')
            result[role] = len(rows)
            continue
        result['addresses'] += len(rows)
        result['vrfs'] += 1
        result['unassigned'] += sum(r['department_code'] is None for r in rows)
        if vrf == 'lab':
            expected['viewer'] = rows[128:256]  # 10.10.10.128/25
        elif vrf == 'core':
            expected['security'] = _security(rows)
    _remaining(deadline)
    return result
