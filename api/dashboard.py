"""One authorized /16, two rollup axes and spatial evidence in one snapshot."""
import re
from collections import Counter
from ipaddress import IPv4Network

from projections.verification import compare_block

from .inputs import Problem, check_keys, network
from .inventory import rollups, scope, utc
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
    parts = scope(actor, vrf, network(cidr, 16))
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


def verification(db, actor, params):
    """Check only the displayed generation, inside the caller's policy snapshot."""
    check_keys(params, ('vrf', 'cidr', 'generation'), ('include_matches',))
    include_matches = 'include_matches' in params
    if include_matches and params['include_matches'] != 'true':
        raise Problem()
    vrf, net, pin = params['vrf'], network(params['cidr']), params['generation']
    if net.prefixlen < 24 or not re.fullmatch('[1-9][0-9]{0,15}', pin) or int(pin) > 2**53 - 1:
        raise Problem()
    # A missing host has no department to authorize. Never infer permission
    # from visible rows or combine a wider read grant with narrower history.
    if not any(g.department_code is None and 'read' in g.actions and net.subnet_of(IPv4Network(g.cidr))
               for g in actor.matching(vrf, 'history')):
        raise Problem(404, 'NOT_FOUND')
    head = db.execute('''SELECT generation, CASE WHEN as_of BETWEEN
        timestamptz '0001-01-01 00:00:00+00' + interval '720 hours' AND statement_timestamp()
        THEN as_of END FROM ipam.rollup_head''').fetchone()
    if not head or head[0] != int(pin):
        raise Problem(409, 'GENERATION_MISMATCH')
    generation, instant = head
    if instant is None:
        raise Problem(503, 'ROLLUP_NOT_READY')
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
