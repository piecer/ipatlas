"""One authorized /16, two rollup axes and spatial evidence in one snapshot."""
from collections import Counter

from .inputs import Problem, check_keys, network
from .inventory import rollups, scope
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
