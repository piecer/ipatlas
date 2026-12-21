"""Predict normalized observation intake against one caller-owned, read-only database snapshot."""
from collections import Counter

from connectors.ingest import (
    Rejected,
    Scope,
    _checked_batch,
    _coverage_values,
    _decode,
    _event_values,
    _lines,
    _replay,
)


def _scope(db, data, scope_id):
    _checked_batch(data)
    registered = db.execute('''SELECT scope_id,source,vrf,evidence_type,network,clock_timestamp()
                            FROM ipam.observation_scope WHERE scope_id=%s''', (scope_id,)).fetchone()
    if not registered:
        raise ValueError('UNKNOWN_SCOPE')
    return Scope(*registered)


def _reject(issues, number, reason):
    issue = issues.setdefault(reason, {'count': 0, 'first_line': number})
    issue['count'] += 1


def _summary(scope, issues, new, duplicate):
    rejected = sum(item['count'] for item in issues.values())
    return {'source': scope.source, 'vrf': scope.vrf, 'evidence_type': scope.evidence_type, 'cidr': str(scope.network),
            'rows': new + duplicate + rejected, 'would_accept': new, 'would_duplicate': duplicate,
            'would_quarantine': rejected, 'issues': issues}


def inspect_events(db, data: bytes, *, scope_id: str):
    """No speculative writes, even rolled-back ones. Return no record values or foreign scope IDs."""
    return _events(db, data, _scope(db, data, scope_id))


def _events(db, data, scope):
    issues = {}
    # Keep only validated key material, bounded by the same byte and row limits as the writer.
    candidates = []
    for number, raw in _lines(data):
        try:
            row = _decode(raw)
            ip, observed = _event_values(scope, row)
        except Rejected as error:
            _reject(issues, number, str(error))
        else:
            candidates.append((number, row['event_id'], ip, observed))

    # Two set lookups, not a pair of DB round trips per input row. One source and VRF per file.
    addresses = dict(db.execute('''SELECT ip,id FROM ipam.address WHERE vrf=%s AND ip=ANY(%s::inet[])''',
                                (scope.vrf, list({ip for _, _, ip, _ in candidates}))))
    owners = {key: record for key, *record in db.execute('''
        SELECT event_id,address_id,observed_at,scope_id,evidence_type FROM ipam.observation_event
        WHERE source=%s AND event_id=ANY(%s::text[])''', (scope.source, list({key for _, key, _, _ in candidates})))}
    new = duplicate = 0
    for number, key, ip, observed in candidates:
        address = addresses.get(ip)
        if address is None:
            _reject(issues, number, 'UNKNOWN_ADDRESS')
        elif key not in owners:
            # Only a successful insertion binds an ID. Later rows see the first winner, even on conflict.
            owners[key] = [address, observed, scope.scope_id, scope.evidence_type]
            new += 1
        else:
            try:
                _replay(scope, owners[key], address, observed)
            except Rejected as error:
                _reject(issues, number, str(error))
            else:
                duplicate += 1
    return _summary(scope, issues, new, duplicate)


def inspect_coverage(db, data: bytes, *, scope_id: str):
    """Count valid input qualities, not effective coverage or assignment eligibility."""
    return _coverage(db, data, _scope(db, data, scope_id))


def inspect_coverage_candidates(db, data: bytes, *, scope_id: str, faults=False):
    """Keep receipt counts exact and project the facts needed for the requested view."""
    summary, keys = _coverage_keys(db, data, _scope(db, data, scope_id))
    if summary['would_quarantine'] or not summary['would_accept']:
        return summary, set()
    # A later COMPLETE on an identical span repairs at least as much. A newer
    # fault dominates only for the primary verdict, not for a list of reports.
    facts = set()
    latest = {}
    for start, end, done, quality, _ in keys:
        if faults and quality != 'COMPLETE':
            facts.add((start, end, done, quality))
            continue
        key = start, end, quality
        latest[key] = max(done, latest.get(key, done))
    facts.update((start, end, done, quality) for (start, end, quality), done in latest.items())
    return summary, facts


def inspect_sample(db, data: bytes, *, scope: Scope, kind: str):
    """Check a proposed scope supplied by the operator, never inferred from a sample row."""
    _checked_batch(data)
    inspect = {'events': _events, 'coverage': _coverage}.get(kind)
    if inspect is None:
        raise ValueError('INVALID_KIND')
    return inspect(db, data, scope)


def _coverage(db, data, scope):
    summary, _ = _coverage_keys(db, data, scope)
    return summary


def _coverage_keys(db, data, scope):
    issues = {}
    qualities = Counter()
    keys = set()
    for number, raw in _lines(data):
        try:
            key = _coverage_values(scope, _decode(raw), bound=True)
        except Rejected as error:
            _reject(issues, number, str(error))
        else:
            qualities[key[3]] += 1
            keys.add(key)

    # Match distinct, normalized primary keys in one lookup. Keep the fields paired:
    # a later completion or a different quality/reason is an independent report.
    existing = 0
    if keys:
        columns = [list(column) for column in zip(*keys)]
        (existing,) = db.execute('''SELECT count(*) FROM ipam.coverage_interval c
            JOIN unnest(%s::timestamptz[], %s::timestamptz[], %s::timestamptz[], %s::text[], %s::text[])
                AS batch(start_at,end_at,completed_at,quality,reason)
                USING (start_at,end_at,completed_at,quality,reason)
            WHERE c.scope_id=%s''', (*columns, scope.scope_id)).fetchone()
    new = len(keys) - existing
    return {**_summary(scope, issues, new, qualities.total() - new), 'quality_counts': dict(qualities)}, keys
