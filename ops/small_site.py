"""Validate a small-site plan on stdin. Never provision accounts or apply changes."""
import json
import os
import re
import sys
from datetime import datetime
from ipaddress import IPv4Network

from auth import ADMIN_GROUP, IDENTIFIER, Group, ancestors
from ops.pilot_scope import _network, _unique

MAX_BYTES = 8192
MAX_BLOCKS = 10
MAX_ACCOUNTS = 10


def _require(ok):
    if not ok:
        raise ValueError('INVALID_INPUT')


def load(stream):
    raw = stream.read(MAX_BYTES + 1)
    _require(len(raw) <= MAX_BYTES)
    plan = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    _require(type(plan) is dict and plan.keys() == {
        'vrf', 'management_cidr', 'blocks', 'requester', 'approver', 'readers'})
    management = _network(plan['management_cidr'])
    _require(16 <= management.prefixlen <= 24)
    blocks, readers = plan['blocks'], plan['readers']
    _require(type(blocks) is dict and 1 <= len(blocks) <= MAX_BLOCKS)
    for text, code in blocks.items():
        block = _network(text)
        _require(block.prefixlen == 24 and block.subnet_of(management))
        _require(type(code) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,31}', code))
    _require(type(readers) is dict and len(readers) + 3 <= MAX_ACCOUNTS)
    users = ['access', plan['requester'], plan['approver'], *readers]
    _require(all(type(name) is str and IDENTIFIER.fullmatch(name) for name in [plan['vrf'], *users]))
    _require(len(set(users)) == len(users))
    for scopes in readers.values():
        _require(type(scopes) is list and scopes and all(type(net) is str and net in blocks for net in scopes))
        _require(len(scopes) == len(set(scopes)))
    return plan


def summary(plan):
    size = len(plan['blocks'])
    return {'status': 'PLAN_OK', 'mode': 'offline', 'blocks': size, 'addresses': size * 256,
            'pool_boundaries': size * 2, 'accounts': 3 + len(plan['readers']),
            'unlisted_in_management': IPv4Network(plan['management_cidr']).num_addresses - size * 256,
            'field_acceptance': 'NOT_CHECKED'}


def _accounts(db, plan):
    # Read only the directory and initial password-change flag, never verifiers or sessions.
    users = db.execute('''SELECT u.subject, l.must_change,
        ARRAY(SELECT group_id FROM ipam.access_member WHERE subject=u.subject LIMIT 9)
        FROM ipam.access_user u LEFT JOIN ipam.login_user l USING(subject)
        WHERE u.enabled AND u.deleted_at IS NULL ORDER BY u.subject LIMIT 129''').fetchall()
    groups = {row[0]: Group(*row) for row in db.execute('SELECT id,name,parent_id FROM ipam.access_group LIMIT 65')}
    grants = db.execute('''SELECT group_id,vrf,cidr::text,department_code,actions
        FROM ipam.access_grant LIMIT 129''').fetchall()
    _require(len(groups) <= 64 and len(grants) <= 128 and len(users) <= 128)
    if db.execute('SELECT revision FROM ipam.access_state').fetchone() is None:
        return len(users), 0
    vrf, scope = plan['vrf'], plan['management_cidr']
    expected = {'access': set(), plan['requester']: {(vrf, scope, None, ('read', 'request'))},
                plan['approver']: {(vrf, scope, None, ('approve', 'read'))}}
    for name, blocks in plan['readers'].items():
        expected[name] = {(vrf, cidr, None, ('read',)) for cidr in blocks}
    matches = 0
    for name, temporary, direct in users:
        if name not in expected or temporary is not False or not 1 <= len(direct) <= 8:
            continue
        sources = ancestors(groups, direct)
        if (ADMIN_GROUP in sources) != (name == 'access'):
            continue
        actual = {(v, cidr, code, tuple(sorted(actions))) for group, v, cidr, code, actions in grants
                  if group in sources}
        matches += actual == expected[name]
    return len(users), matches


def _inventory(db, plan, at):
    vrf, blocks = plan['vrf'], plan['blocks']
    roots = db.execute('SELECT cidr::text FROM ipam.pool WHERE vrf=%s LIMIT 11', (vrf,)).fetchall()
    if {cidr for cidr, in roots} != blocks.keys():
        return {'issues': ['POOL_MISMATCH']}
    delegated = db.execute('''SELECT l.cidr::text, l.department_code FROM ipam.pool_leaf l
        JOIN ipam.department d ON d.code=l.department_code AND d.deleted_at IS NULL
        WHERE l.vrf=%s AND l.root=l.cidr AND l.state='DELEGATED' LIMIT 11''', (vrf,)).fetchall()
    if dict(delegated) != blocks:
        return {'issues': ['DELEGATION_MISMATCH']}
    # Recheck the actual hosts, not only leaf counts. An extra address outside
    # the list must not be offset by a missing one inside the approved slice.
    issues = []
    matched = gaps = edges = unallocated_seen = 0
    for text, owner in blocks.items():
        net = IPv4Network(text)
        (count, healthy, missing, seen, boundaries, correct_edges), = db.execute('''
            SELECT count(*), count(*) FILTER (WHERE i.history_complete AND i.matched_prefix=%(net)s
                AND i.managing_department_code=%(owner)s AND a.pool_root=%(net)s),
                count(*) FILTER (WHERE i.covered IS NOT TRUE),
                count(*) FILTER (WHERE i.allocation='FREE' AND i.activity='SEEN'),
                coalesce(sum(b.n),0)::bigint,
                count(*) FILTER (WHERE i.ip IN (%(lo)s, %(hi)s) AND i.allocation='BLOCKED' AND b.active)
            FROM ipam.inventory_at(%(vrf)s, %(net)s, %(at)s) i JOIN ipam.address a ON i.id=a.id
            CROSS JOIN LATERAL (
                SELECT count(*) AS n, bool_or(valid_from<=%(at)s AND valid_to IS NULL) AS active
                FROM ipam.allocation WHERE address_id=a.id AND pool_boundary
                    AND (valid_to IS NULL OR valid_to>%(at)s)) b''',
            {'vrf': vrf, 'net': net, 'at': at, 'owner': owner,
             'lo': net.network_address, 'hi': net.broadcast_address}).fetchall()
        if healthy != 256 or count != 256:
            issues.append('INVENTORY_MISMATCH')
        if boundaries != 2 or correct_edges != 2:
            issues.append('BOUNDARY_MISMATCH')
        matched += healthy
        edges += boundaries
        gaps += missing
        unallocated_seen += seen
    (total,), = db.execute('''SELECT count(*) FROM (SELECT FROM ipam.address a
        JOIN ipam.address_lifecycle c ON c.address_id=a.id WHERE a.vrf=%s
        AND tstzrange(c.valid_from,c.valid_to,'[)') @> %s LIMIT %s) hosts''',
                           (vrf, at, len(blocks) * 256 + 1)).fetchall()
    if total != len(blocks) * 256:
        issues.append('INVENTORY_MISMATCH')

    if unallocated_seen:
        issues.append('UNALLOCATED_SEEN')
    if gaps:
        issues.append('COVERAGE_GAP')
    return {'matched_addresses': matched, 'boundary_count': edges, 'coverage_gaps': gaps,
            'unallocated_seen': unallocated_seen, 'issues': issues}


def _publication_matches(db, plan, generation):
    # A per-block comparison cannot detect a stray /24 or a stale /16 summary.
    (different,), = db.execute('''
        WITH expected AS (SELECT * FROM ipam.region_counts WHERE generation=%(gen)s),
             actual AS (SELECT * FROM ipam.rollup_region WHERE generation=%(gen)s)
        SELECT EXISTS (SELECT FROM ipam.rollup WHERE generation=%(gen)s
                       AND (vrf<>%(vrf)s OR NOT (block=ANY(%(blocks)s::cidr[]))))
            OR EXISTS (TABLE expected EXCEPT ALL TABLE actual)
            OR EXISTS (TABLE actual EXCEPT ALL TABLE expected)''',
        {'gen': generation, 'vrf': plan['vrf'], 'blocks': list(plan['blocks'])}).fetchall()
    return not different


def inspect(db, plan, *, handover=False, source=None):
    from ops import observations, preflight
    from projections.verification import compare_block

    _require(source is None or handover)
    report = summary(plan) | {'mode': 'read_only', 'status': 'REVIEW'}
    if source is not None:
        report['ledger'] = None
    with preflight.snapshot(db, 'observations', pin_time=handover) as schema:
        if schema['status'] != 'CURRENT':
            return report | {'issues': [schema['status']], 'next_step': schema['next_step']}
        scopes = db.execute('SELECT vrf,management_cidr::text FROM ipam.vrf WHERE deleted_at IS NULL LIMIT 2').fetchall()
        if scopes != [(plan['vrf'], plan['management_cidr'])]:
            return report | {'issues': ['VRF_MISMATCH']}
        enabled, matched = _accounts(db, plan)
        state = observations._status(db, diagnose=True)
        if handover:
            checked = schema['checked_at']
            published = datetime.fromisoformat(state['as_of']) if state['as_of'] else None
            state.update(checked_at=checked.isoformat(),
                         publication=observations._publication_state(checked, published))
        else:
            checked = datetime.fromisoformat(state['checked_at'])
        report.update(enabled_accounts=enabled, matched_accounts=matched, generation=state['generation'],
                      checked_at=state['checked_at'], publication=state['publication'], backlog=state['backlog'])
        report.update(_inventory(db, plan, checked))
        issues = report['issues']
        if handover:
            from ops.site_handover import inspect_changes

            report['handover'] = inspect_changes(db, checked, issues)
            report['as_of'] = state['as_of'].replace('+00:00', 'Z') if state['as_of'] else None
            if source is not None:
                from ops.site_ledger import compare_snapshot

                report['ledger'] = compare_snapshot(db, plan, state, source, issues)
        if matched != enabled or matched != report['accounts']:
            issues.append('ACCOUNT_MISMATCH')
        # A scope without its registration receipt cannot accept new evidence.
        if db.execute('''SELECT FROM ipam.observation_scope s WHERE NOT EXISTS (
                SELECT FROM ipam.observation_audit a WHERE a.operation='register' AND a.scope_id=s.scope_id)
                UNION ALL SELECT FROM ipam.rollup_head h WHERE NOT EXISTS (
                SELECT FROM ipam.observation_audit a WHERE a.operation='publish'
                    AND a.generation=h.generation AND a.as_of=h.as_of) LIMIT 1''').fetchone() is not None:
            issues.append('OBSERVATION_AUDIT_MISMATCH')
        if state['backlog'] != 'EMPTY':
            issues.append(state['backlog'])
        if state['publication'] != 'CURRENT':
            issues.append(state['publication'])
        elif 'matched_addresses' in report:
            at = datetime.fromisoformat(state['as_of'])
            report['matched_blocks'] = sum(
                compare_block(db, plan['vrf'], IPv4Network(cidr), state['generation'], at)['matched_count'] == 256
                for cidr in plan['blocks'])
            if report['matched_blocks'] != report['blocks'] or not _publication_matches(db, plan, state['generation']):
                issues.append('PUBLICATION_MISMATCH')
        report['issues'] = sorted(set(issues))
        if not issues:
            report['status'] = 'SNAPSHOT_MATCH'
        return report


def main():
    args = sys.argv[1:]
    if args in (['--help'], ['-h']):
        print(__doc__, 'Offline by default. See docs/Small-Site.md.\n'
              '  --check-db [--handover]\n'
              '  --manifest-only --as-of UTC --expect-generation N CSV...\n'
              '  --check-db --handover --as-of UTC --expect-generation N --expect-batch SHA256 CSV...')
        return 0
    offline = args[:1] == ['--manifest-only']
    handover = args[:2] == ['--check-db', '--handover']
    source = None
    try:
        _require((args in ([], ['--check-db']) or offline or handover) and sys.stdin is not None)
        plan = load(sys.stdin.buffer)
        if args and not offline and os.getenv('IPAM_DISPOSABLE') == 'yes':
            print('PROFILE_REQUIRED', file=sys.stderr)
            return 1
        if offline or (handover and len(args) > 2):
            from ops.site_ledger import prepare

            source = prepare(plan, args[1:] if offline else args[2:], offline=offline)
    except (OSError, ValueError, RecursionError) as exc:
        print('BATCH_MISMATCH' if str(exc) == 'BATCH_MISMATCH' else 'INVALID_INPUT', file=sys.stderr)
        return 1
    report = source.manifest if offline and source is not None else summary(plan)
    if args and not offline:
        try:
            import psycopg
        except ImportError:
            print('CHECK_FAILED', file=sys.stderr)
            return 1

        try:
            with psycopg.connect(autocommit=True, connect_timeout=5) as db:
                report = inspect(db, plan, handover=handover, source=source)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, psycopg.Error):
            print('CHECK_FAILED', file=sys.stderr)
            return 1
    print(json.dumps(report, sort_keys=True))
    return 2 if report['status'] == 'REVIEW' else 0


if __name__ == '__main__':
    raise SystemExit(main())
