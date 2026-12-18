"""Predict normalized event intake against one caller-owned, read-only database snapshot."""
from connectors.ingest import (
    Rejected,
    Scope,
    _checked_batch,
    _decode,
    _event_values,
    _lines,
    _replay,
)


def inspect_events(db, data: bytes, *, scope_id: str):
    """No speculative writes, even rolled-back ones. Return no record values or foreign scope IDs."""
    _checked_batch(data)
    registered = db.execute('''SELECT scope_id,source,vrf,evidence_type,network,clock_timestamp()
                            FROM ipam.observation_scope WHERE scope_id=%s''', (scope_id,)).fetchone()
    if not registered:
        raise ValueError('UNKNOWN_SCOPE')
    scope = Scope(*registered)
    issues = {}

    def reject(number, reason):
        issue = issues.setdefault(reason, {'count': 0, 'first_line': number})
        issue['count'] += 1

    # Keep only validated key material, bounded by the same byte and row limits as the writer.
    candidates = []
    for number, raw in _lines(data):
        try:
            row = _decode(raw)
            ip, observed = _event_values(scope, row)
        except Rejected as error:
            reject(number, str(error))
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
            reject(number, 'UNKNOWN_ADDRESS')
        elif key not in owners:
            # Only a successful insertion binds an ID. Later rows see the first winner, even on conflict.
            owners[key] = [address, observed, scope.scope_id, scope.evidence_type]
            new += 1
        else:
            try:
                _replay(scope, owners[key], address, observed)
            except Rejected as error:
                reject(number, str(error))
            else:
                duplicate += 1
    rejected = sum(item['count'] for item in issues.values())
    return {'source': scope.source, 'vrf': scope.vrf, 'evidence_type': scope.evidence_type, 'cidr': str(scope.network),
            'rows': new + duplicate + rejected, 'would_accept': new, 'would_duplicate': duplicate,
            'would_quarantine': rejected, 'issues': issues}
