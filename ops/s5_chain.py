"""Read-only rollback evidence for the sealed, seeded S5 lab."""
import json
from datetime import UTC, datetime
from hashlib import sha256

from workflow import APPROVAL_HOURS


def _require(condition):
    if not condition:
        raise RuntimeError('Inconsistent S5 approval evidence')


def _stamp(value):
    return value.astimezone(UTC).isoformat().replace('+00:00', 'Z')


def _canonical(value):
    # Compare exact JSON types (in particular, true is not version 1).
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def _verify(row):
    ip, trace = row['ip'], str(row['change_id'])
    assignment = {'department_code': row['department_code'], 'purpose': row['purpose']}
    ticket = row['payload'].get('ticket')
    for text in (ticket, row['reason'], *assignment.values()):
        _require(isinstance(text, str) and text.strip() and len(text) <= 4096)
    payload = dict(action='ASSIGN', vrf='lab', ip=ip, address_version=0, policy_version=1,
                   ticket=ticket, reason=row['reason'], **assignment)
    _require(_canonical(row['payload']) == _canonical(payload))

    # Reconstruct the original plan, not a preview of the now-assigned address.
    # Comparing only the two stored hashes would miss coordinated payload drift.
    free = {'ip': ip, 'allocation': 'FREE', 'department_code': 'QA', 'origin': 'prefix',
            'purpose': None, 'valid_from': None, 'valid_to': None}
    snapshot = dict(id=row['address_id'], address_version=0, policy_version=1,
                    managing_department_code='QA', matched_prefix='10.10.10.128/26',
                    history_complete=True, covered=True, activity='QUIET', future_reserved=False, **free)
    plan = _canonical(['manager', payload, [snapshot], None, 1])
    _require(row['diff_hash'] == sha256(plan.encode()).hexdigest())
    _require(_canonical(row['before_data']) == _canonical(dict(version=0, **free)))
    effective = _stamp(row['valid_from'])
    after = dict(allocation='ASSIGNED', valid_from=effective, valid_to=None, version=1, ip=ip,
                 requester='manager', requested_at=_stamp(row['requested_at']), approver='approver',
                 ticket=ticket, vrf='lab', action='ASSIGN', expected_policy_version=1,
                 diff_hash=row['diff_hash'], affected_count=1, change_id=trace, result='APPLIED', **assignment)
    _require(_canonical(row['after_data']) == _canonical(after))

    # recorded_at is sampled separately after the audit insert, not changed_at.
    event = row['event']
    _require(isinstance(event, dict) and isinstance(event.get('recorded_at'), str))
    try:
        recorded = datetime.fromisoformat(event['recorded_at'])
    except ValueError:
        raise RuntimeError('Invalid S5 recording time') from None
    _require(recorded.tzinfo is not None and row['valid_from'] <= recorded < row['expires_at']
             and recorded <= row['recording_limit'])
    expected = {'event_id': row['audit_id'], 'schema_version': 1, 'subject_type': 'address',
                'subject_id': row['address_id'], 'version': 1, 'vrf': 'lab', 'affected_cidr': ip + '/32',
                'effective_at': effective, 'recorded_at': _stamp(recorded), 'trace_id': trace}
    _require(_canonical(event) == _canonical(expected))


def verify_receipts(db, receipts):
    """A completely missing chain is detectable only via the independent HTTP responses."""
    _require(isinstance(receipts, list) and len(receipts) <= 16)
    rows = db.execute('''SELECT audit_id,change_id,diff_hash,payload,requester,affected_count,approved_at,expires_at
                         FROM ipam.change_request WHERE audit_id IS NOT NULL''')
    expected = [{'audit_id': audit, 'change_id': str(change), 'diff_hash': digest, 'payload': payload,
                 'requester': requester, 'affected_count': count, 'status': 'APPLIED',
                 'as_of': _stamp(applied), 'expires_at': _stamp(expiry)}
                for audit, change, digest, payload, requester, count, applied, expiry in rows]
    _require(sorted(map(_canonical, receipts)) == sorted(map(_canonical, expected)))


def approved(db) -> list[dict]:
    """Return applied assignments in audit order inside the caller's transaction."""
    _require(not db.autocommit)
    # Count each ledger independently: a join alone would hide missing links.
    # Only the forward legacy delta at .129 can lack a workflow receipt.
    applied, audits, events, addresses, orphan = db.execute('''
        SELECT (SELECT count(*) FROM ipam.change_request WHERE audit_id IS NOT NULL),
               (SELECT count(*) FROM ipam.audit), (SELECT count(*) FROM ipam.outbox),
               (SELECT count(*) FROM ipam.address),
               EXISTS (SELECT FROM ipam.address s
                       WHERE s.vrf = 'lab' AND s.ip <<= '10.10.10.128/28'::cidr
                         AND s.ip <> '10.10.10.129'::inet AND s.version > 0
                         AND NOT EXISTS (SELECT FROM ipam.audit a WHERE a.address_id = s.id))
    ''').fetchone()
    _require(not orphan and addresses == 512 and applied == audits == events <= 16)
    cursor = db.execute('''
        SELECT a.id AS audit_id, c.change_id, host(s.ip) AS ip, s.version,
               s.override_code AS department_code, s.purpose, s.valid_from,
               a.address_id, a.reason, a.before_data, a.after_data, c.payload,
               c.diff_hash, c.requested_at, c.expires_at, o.event,
               coalesce(o.published_at, statement_timestamp()) AS recording_limit
        FROM ipam.change_request c
        JOIN ipam.audit a ON a.id = c.audit_id
        JOIN ipam.outbox o ON o.audit_id = a.id
        JOIN ipam.current_address s ON s.id = a.address_id
        WHERE c.requester = 'manager' AND c.approver = 'approver' AND a.actor = c.approver
          AND c.original_departments = ARRAY['QA'] AND c.affected_count = 1
          AND c.requested_at >= '2020-01-01Z'::timestamptz
          AND c.expires_at - c.requested_at = %s * interval '1 hour'
          AND c.approved_at = a.changed_at AND a.changed_at = s.valid_from
          AND (o.published_at IS NULL OR o.published_at BETWEEN a.changed_at AND statement_timestamp())
          AND a.policy_vrf IS NULL AND a.version = 1 AND s.version = a.version
          AND s.vrf = 'lab' AND s.ip <<= '10.10.10.128/28'::cidr
          AND s.prefix_code = 'QA' AND s.matched_prefix = '10.10.10.128/26'::cidr
          AND s.allocation = 'ASSIGNED' AND s.override_code IS NOT NULL AND s.valid_to IS NULL
        ORDER BY a.id
        LIMIT 17
    ''', (APPROVAL_HOURS,))
    names = [col.name for col in cursor.description]
    rows = [dict(zip(names, row)) for row in cursor]
    _require(len(rows) == applied == len({row['ip'] for row in rows}))
    for row in rows:
        _verify(row)
    fields = ('audit_id', 'change_id', 'ip', 'version', 'department_code', 'purpose', 'valid_from')
    return [{key: row[key] for key in fields} for row in rows]
