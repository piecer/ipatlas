"""One authorized /16, two rollup axes and spatial evidence in one snapshot."""
import re
from collections import Counter
from datetime import timedelta
from ipaddress import IPv4Network

from projections.verification import compare_block

from .inputs import Problem, check_keys, host, network
from .inventory import HISTORY_TIMES, rollups, scope, utc
from .spacing import spans


def _counts(rows):
    totals = Counter()
    for row in rows:
        totals[row['allocation'], row['activity']] += row['count']
    return totals


def _possible_span(count, longest):
    # Even with partial grants, the other 256 - count positions can separate at most 257 - count runs.
    return 1 <= longest <= count and longest * (257 - count) >= count


def report(db, actor, params):
    check_keys(params, ('vrf', 'cidr'))
    vrf, cidr = params['vrf'], params['cidr']
    window = network(cidr)
    if window.prefixlen != 16:
        raise Problem()
    parts = scope(actor, vrf, window)
    blocks = rollups(db, actor, {**params, 'group_by': 'block'})
    departments = rollups(db, actor, {**params, 'group_by': 'department', 'names': 'true'})
    meta = {key: blocks[key] for key in ('as_of', 'generation', 'lag_seconds', 'vrf', 'total')}
    if (any(departments[key] != value for key, value in meta.items()) or
            _counts(blocks['groups']) != _counts(departments['groups'])):
        raise Problem(503, 'ROLLUP_NOT_READY')

    # A missing bitmap is not evidence of fragmentation or zero availability.
    quiet = {r['key']: r['count'] for r in blocks['groups'] if r['allocation'] == 'FREE' and r['activity'] == 'QUIET'}
    runs = spans(db, vrf, parts, meta['generation'])
    if (len(runs) != len(quiet) or {r['block'] for r in runs} != quiet.keys() or
            any(not _possible_span(quiet[r['block']], r['longest']) for r in runs)):
        raise Problem(503, 'ROLLUP_NOT_READY')
    return {**meta, 'cidr': cidr, 'blocks': blocks['groups'], 'departments': departments['groups'],
            'department_names': departments['department_names'], 'spans': runs}


def _pinned_head(db, actor, vrf, net, pin):
    if net.prefixlen < 24 or not re.fullmatch('[1-9][0-9]{0,15}', pin) or int(pin) > 2**53 - 1:
        raise Problem()
    # A missing host has no department to authorize. Never infer permission
    # from visible rows or combine a wider read grant with narrower history.
    if not any(g.department_code is None and 'read' in g.actions and net.subnet_of(IPv4Network(g.cidr))
               for g in actor.matching(vrf, 'history')):
        raise Problem(404, 'NOT_FOUND')
    head = db.execute('''SELECT generation, CASE WHEN as_of BETWEEN
        timestamptz '0001-01-01 00:00:00+00' + interval '720 hours' AND statement_timestamp()
        THEN as_of END, statement_timestamp() FROM ipam.rollup_head''').fetchone()
    if not head or head[0] != int(pin):
        raise Problem(409, 'GENERATION_MISMATCH')
    if head[1] is None:
        raise Problem(503, 'ROLLUP_NOT_READY')
    return head


def _ledger_at(db, vrf, net, instant):
    row = db.execute('''SELECT history_complete, managing_department_code, using_department_code,
        department_code, allocation, activity FROM ipam.inventory_at(%s, %s, %s)''', (vrf, net, instant)).fetchone()
    if row is None:
        raise Problem(404, 'NOT_FOUND')
    if not row[0]:
        raise Problem(409, 'HISTORY_INCOMPLETE')
    return _ledger_values(row)


def _ledger_values(row):
    if any(code is not None and (not 1 <= len(code) <= 128 or not code.isprintable() or code != code.strip())
           for code in row[1:4]):
        raise Problem(503, 'ROLLUP_NOT_READY')
    return {'managing_department_code': row[1], 'using_department_code': row[2], 'department_code': row[3],
            'allocation': row[4], 'activity': row[5]}


def _timeline(db, vrf, net, published, now, prior, current):
    if now - published > timedelta(days=366):
        return {'status': 'RANGE_TOO_LONG'}
    # History uses [start, end). Include the last database tick of this pair.
    params = {'vrf': vrf, 'ip': net.network_address, 'start': published, 'end': now + timedelta(microseconds=1)}
    times = [ts for ts, in db.execute(HISTORY_TIMES + 'SELECT ts FROM times ORDER BY ts', params)]
    # Bound the number of point evaluations before joining the inventory.
    if len(times) > 500:
        return {'status': 'RANGE_TOO_DENSE'}
    if not times or times[0] != published:
        raise Problem(503, 'ROLLUP_NOT_READY')
    steps = times[1:]
    changes = []
    if steps:
        rows = db.execute('''SELECT t.ts, r.history_complete, r.managing_department_code, r.using_department_code,
                r.department_code, r.allocation, r.activity
            FROM unnest(%s::timestamptz[]) t(ts)
            CROSS JOIN LATERAL ipam.inventory_at(%s, %s, t.ts) r ORDER BY t.ts''', (steps, vrf, net)).fetchall()
        if [row[0] for row in rows] != steps or not all(row[1] for row in rows):
            return {'status': 'HISTORY_INCOMPLETE'}
        for ts, *row in rows:
            values = _ledger_values(row)
            if values != prior:
                changes.append({'at': utc(ts), 'values': values})
                prior = values
    if prior != current:
        raise Problem(503, 'ROLLUP_NOT_READY')
    return {'status': 'COMPLETE', 'changes': changes}


def ledger_pair(db, actor, params):
    """Reconstruct both instants in this read snapshot; never return stored rollup values."""
    check_keys(params, ('vrf', 'ip', 'generation'), ('include_timeline',))
    if 'include_timeline' in params and params['include_timeline'] != 'true':
        raise Problem()
    vrf, net = params['vrf'], IPv4Network(host(params['ip']))
    generation, published, now = _pinned_head(db, actor, vrf, net, params['generation'])
    prior = _ledger_at(db, vrf, net, published)
    current = _ledger_at(db, vrf, net, now)
    result = {'vrf': vrf, 'ip': str(net.network_address), 'generation': generation,
              'published_at': utc(published), 'as_of': utc(now), 'at_publication': prior, 'current': current}
    if 'include_timeline' in params:
        result['timeline'] = _timeline(db, vrf, net, published, now, prior, current)
    return result


def verification(db, actor, params):
    """Check only the displayed generation, inside the caller's policy snapshot."""
    check_keys(params, ('vrf', 'cidr', 'generation'), ('include_matches',))
    include_matches = 'include_matches' in params
    if include_matches and params['include_matches'] != 'true':
        raise Problem()
    vrf, net = params['vrf'], network(params['cidr'])
    generation, instant, _ = _pinned_head(db, actor, vrf, net, params['generation'])
    try:
        counts = compare_block(db, vrf, net, generation, instant, details=True, include_matches=include_matches)
    except ValueError as exc:
        raise Problem(503, 'ROLLUP_NOT_READY') from exc
    fields = ('ip', 'reason', 'ledger_status', 'published_memberships', 'changed_fields')
    result = {'vrf': vrf, 'cidr': str(net), 'generation': generation, 'as_of': utc(instant),
              'matched_count': counts['matched_count'], 'difference_count': counts['difference_count'],
              'history_incomplete_count': counts['history_incomplete_count'],
              'details': [{key: item[key] for key in fields} for item in counts['details']]}
    if include_matches:
        result['matched_ips'] = counts['matched_ips']
    return result
