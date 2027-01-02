"""Bounded inventory snapshots shared by preview, submission and approval."""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network

MANUAL_GAPS = ('NO_SCOPE', 'COVERAGE_GAP', 'STALE', 'OUTAGE', 'DELAYED', 'SAMPLED')


class ChangeError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(code)


def stamp(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None


def require(condition, status=422, code="INVALID_INPUT"):
    if not condition:
        raise ChangeError(status, code)


def force_fields(body, target):
    """A distinct, target-bound manual attestation, never a generic force flag."""
    if 'force' not in body:
        return set()
    require(body.get('action') in ('RELEASE', 'FINALIZE', 'POOL_RECLAIM')
            and body['force'] == 'MANUAL_UNUSED' and body.get('checks') == 'ASSET_DNS_SECURITY'
            and body.get('confirm_target') == f"{body.get('vrf')}/{body.get(target)}")
    reason = body.get('reason')
    require(isinstance(reason, str) and 0 < len(reason) <= 500 and reason.isprintable() and reason == reason.strip())
    return {'force', 'confirm_target', 'checks'}


def validate(payload):
    require(isinstance(payload, dict))
    op = payload.get("action")
    if isinstance(op, str) and op.startswith('POOL_'):
        from . import pools
        return pools.validate(payload)
    require(op in ("ASSIGN", "RELEASE", "RESERVE", "DELEGATE", "FINALIZE", "COMPENSATE"))
    fields = {"action", "vrf", "policy_version", "reason", "ticket"}
    fields.update(force_fields(payload, 'ip'))
    if op == "DELEGATE":
        fields.update(("cidr", "department_code"))
    else:
        fields.update(("ip", "address_version"))
        if op in ("ASSIGN", "RESERVE"):
            fields.update(("department_code", "purpose"))
            if op == "RESERVE" or "valid_to" in payload:
                fields.add("valid_to")
        if op == 'RESERVE' and 'valid_from' in payload:
            fields.add('valid_from')
        if op in ('FINALIZE', 'COMPENSATE'):
            fields.add('release_id')
        if op in ('RELEASE', 'FINALIZE'):
            fields.add('checks')
            require(payload.get('checks') == 'ASSET_DNS_SECURITY')
    require(payload.keys() == fields)
    for field, value in payload.items():
        if field.endswith("_version"):
            require(type(value) is int and 0 <= value < 2**63)
        else:
            require(isinstance(value, str) and len(value) <= 4096 and value.strip()
                    and "\x00" not in value and not any(0xd800 <= ord(c) <= 0xdfff for c in value))
    try:
        if 'release_id' in payload:
            require(re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', payload['release_id']))
        for key in ('valid_from', 'valid_to'):
            if key not in payload:
                continue
            require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z",
                                 payload[key]))
            datetime.fromisoformat(payload[key])
        if op != "DELEGATE":
            return IPv4Network(IPv4Address(payload["ip"]))
        block = IPv4Network(payload["cidr"])
    except ValueError:
        raise ChangeError(422, "INVALID_INPUT") from None
    require(str(block) == payload["cidr"] and block.prefixlen >= 24)
    return block


def authorize(actor, action, payload, block, original=()):
    require(action in actor.actions, 403, "FORBIDDEN")
    vrf = payload["vrf"]
    if payload['action'].startswith('POOL_') or 'force' in payload:
        from . import pools
        targets = [block]
        if 'destination' in payload:
            targets.append(IPv4Network(payload['destination']))
        require(pools.permitted(actor, vrf, action, *targets), 404, 'NOT_FOUND')
        if payload['action'].startswith('POOL_'):
            return
    networks = tuple(actor.networks(vrf, action))
    require(all(any(ip in network for network in networks) for ip in block), 404, "NOT_FOUND")
    codes = set(original)
    if "department_code" in payload:
        codes.add(payload["department_code"])
    for code in codes:
        require(all(actor.allows(action, vrf, ip, code) for ip in block), 404, "NOT_FOUND")


@dataclass
class Snapshot:
    at: datetime
    block: IPv4Network
    rows: list[dict]
    departments: set[str | None]
    prefix: tuple | None
    pool: object | None = None


def snapshot(db, actor, action, payload, original=()):
    block = validate(payload)
    authorize(actor, action, payload, block, original)
    if 'force' in payload:
        from .pools import require_full_ledger
        require_full_ledger(db)
    at, = db.execute("SELECT clock_timestamp()").fetchone()
    # Same-zone datetime ordering ignores the fold of a repeated local hour.
    # Compare every ledger boundary against an unambiguous snapshot instant.
    at = at.astimezone(UTC)
    if payload['action'].startswith('POOL_'):
        return Snapshot(at, block, [], set(), None)
    cursor = db.execute("""
        WITH inventory AS MATERIALIZED (SELECT * FROM ipam.inventory_at(%s, %s, %s))
        SELECT a.id, host(a.ip) AS ip, i.address_version, i.policy_version,
               i.department_code, i.managing_department_code, i.origin, i.matched_prefix::text,
               i.allocation, i.purpose, i.valid_from, i.valid_to, i.history_complete,
               i.covered, i.activity, i.future_reserved, i.coverage_reason
        FROM ipam.address a LEFT JOIN inventory i ON i.id = a.id
        WHERE a.vrf = %s AND a.ip BETWEEN %s AND %s ORDER BY a.ip
    """, (payload["vrf"], block, at, payload["vrf"], block.network_address, block.broadcast_address))
    names = [col.name for col in cursor.description]
    rows = [dict(zip(names, row)) for row in cursor]
    require(rows, 404, "NOT_FOUND")
    departments = set()
    for row in rows:
        # Keep non-forced hashes stable for pending approvals across upgrades.
        if 'force' not in payload:
            del row['coverage_reason']
        for code in (row["department_code"], row["managing_department_code"]):
            require(actor.allows(action, payload["vrf"], IPv4Address(row["ip"]), code),
                    404, "NOT_FOUND")
            departments.add(code)
        row["valid_from"] = stamp(row["valid_from"])
        row["valid_to"] = stamp(row["valid_to"])
    require(all(r["history_complete"] for r in rows), 409, "HISTORY_INCOMPLETE")
    if 'release_id' in payload:
        # Scope the original change to this address before consulting any of
        # its values, including on review and post-approval receipt replay.
        linked = db.execute('''SELECT c.original_departments FROM ipam.release_hold h
                               JOIN ipam.change_request c ON c.change_id=h.release_id
                               WHERE h.address_id=%s AND h.release_id=%s''',
                            (rows[0]['id'], payload['release_id'])).fetchone()
        if linked:
            departments.update(linked[0])
            authorize(actor, action, payload, block, departments)
    # LPM may hide the exact delegation behind more-specific children.
    prefix = None
    if payload["action"] == "DELEGATE":
        prefix = db.execute("""
            SELECT department_code, valid_from, valid_to FROM ipam.prefix
            WHERE vrf = %s AND network = %s AND (valid_to IS NULL OR valid_to > %s)
            ORDER BY valid_from LIMIT 1
        """, (payload["vrf"], block, at)).fetchone()
        if prefix and prefix[1] <= at:
            departments.add(prefix[0])
        # The receipt records all original departments, not a per-IP mapping.
        # Require the same full-block coverage on preview as on review and replay.
        authorize(actor, action, payload, block, departments)
    return Snapshot(at, block, rows, departments, prefix)


def _check_hold(db, body, row, at):
    require(row['allocation'] == 'BLOCKED' and row['valid_to'] is None, 409, 'HOLD_MISMATCH')
    hold = db.execute('''SELECT h.eligible_at, a.before_data,
                                (c.payload->>'policy_version')::bigint
                         FROM ipam.release_hold h JOIN ipam.change_request c ON c.change_id=h.release_id
                         JOIN ipam.audit a ON a.id=c.audit_id AND a.address_id=h.address_id
                         WHERE h.release_id=%s AND h.address_id=%s AND h.released_at=%s
                           AND c.payload->>'action'='RELEASE' AND a.version=%s''',
                      (body['release_id'], row['id'], row['valid_from'], row['address_version'])).fetchone()
    require(hold, 409, 'HOLD_MISMATCH')
    eligible, previous, policy = hold
    require(previous['department_code'] == row['department_code'], 409, 'HOLD_MISMATCH')
    if body['action'] == 'FINALIZE':
        require(at >= eligible, 409, 'RELEASE_GRACE')
    else:
        # A compensation restores only the exact prior assignment. Never
        # transpose an inherited owner onto a later policy or extend its term.
        require(policy == row['policy_version'] and previous['allocation'] in ('ASSIGNED', 'RESERVED'),
                409, 'HOLD_MISMATCH')
        # A scheduled more-specific prefix can become effective without
        # another policy write. The hold itself pins the former owner.
        if previous['origin'] != 'override':
            require(previous['department_code'] == row['managing_department_code'], 409, 'HOLD_MISMATCH')
        require(not previous['valid_to'] or datetime.fromisoformat(previous['valid_to']) > at,
                409, 'ORIGINAL_EXPIRED')
    row['previous'] = previous
    row['eligible_at'] = stamp(eligible)


def approval_boundary(payload, current):
    """Earlier effective-time boundary, independent of the submission time limit."""
    if payload['action'] == 'COMPENSATE':
        return current.rows[0]['previous']['valid_to']
    if payload['action'] == 'RELEASE':
        return current.rows[0]['valid_to']
    return payload.get('valid_from', payload.get('valid_to'))


def _check_address(db, body, row, at):
    require(row["address_version"] == body["address_version"], 409, "VERSION_CONFLICT")
    if "valid_to" in body:
        require(datetime.fromisoformat(body["valid_to"]) > at)
    if 'valid_from' in body:
        require(at < datetime.fromisoformat(body['valid_from']) < datetime.fromisoformat(body['valid_to']))
    if body['action'] in ('RELEASE', 'FINALIZE', 'COMPENSATE'):
        if body['action'] == 'RELEASE':
            require(row['allocation'] in ('ASSIGNED', 'RESERVED'), 409, 'NOT_RELEASABLE')
        else:
            _check_hold(db, body, row, at)
        require(db.execute('SELECT FROM ipam.allocation WHERE address_id=%s AND valid_from > %s LIMIT 1',
                           (row['id'], at)).fetchone() is None, 409, 'NOT_RELEASABLE')
    else:
        require(row["allocation"] == "FREE" and row["future_reserved"] is False, 409, "NOT_FREE")
        require(db.execute("""
            SELECT FROM ipam.allocation WHERE address_id = %s AND valid_from > %s LIMIT 1
        """, (row["id"], at)).fetchone() is None, 409, "NOT_FREE")
    require(db.execute('SELECT 1 FROM ipam.release_blocker WHERE address_id=%s LIMIT 1',
                       (row['id'],)).fetchone() is None, 409, 'DEPENDENCY_BLOCKED')
    require(row["activity"] != "SEEN", 409, "RECENT_EVIDENCE")
    if 'force' in body:
        require(row['covered'] is False and row['activity'] == 'UNKNOWN', 409, 'FORCE_NOT_NEEDED')
        require(row['coverage_reason'] in MANUAL_GAPS, 409, 'COVERAGE_GAP')
    else:
        require(row["covered"] is True and row["activity"] == "QUIET", 409, "COVERAGE_GAP")


def _check_manual_coverage(db, vrf, block, at):
    # A map summarizes overlapping scopes and scope_issue returns only one
    # fault. A newer outage must not hide an older, unrepaired invalid report.
    # Replay just the blocking faults and their repairs, within each mandatory
    # source's actual window (optional handoffs can shorten or retire it).
    managed, = db.execute("SELECT to_regclass('ipam.scope_replacement') IS NOT NULL").fetchone()
    window = ("ipam.scope_window(s.scope_id, %(at)s)" if managed else
              "tstzrange(%(at)s - interval '720 hours', %(at)s, '[]')")
    unresolved = db.execute(f'''
        WITH windows AS MATERIALIZED (
            SELECT s.scope_id, {window} AS part FROM ipam.observation_scope s
            WHERE s.vrf=%(vrf)s AND s.mandatory AND s.network::inet && %(block)s::cidr
              AND EXISTS (SELECT FROM ipam.coverage_interval c WHERE c.scope_id=s.scope_id
                          AND c.quality='INVALID' AND c.end_at >= %(at)s - interval '720 hours'
                          AND c.start_at <= %(at)s)
        )
        SELECT FROM windows w CROSS JOIN LATERAL ipam.replay_faults(ARRAY(
            SELECT (c.quality,c.start_at,c.end_at,c.completed_at)::ipam.replay_fact
            FROM ipam.coverage_interval c WHERE c.scope_id=w.scope_id
              AND c.quality IN ('INVALID','COMPLETE') AND c.end_at >= lower(w.part)
              AND c.start_at <= upper(w.part) AND (upper_inc(w.part) OR c.start_at < upper(w.part))
        ), lower(w.part), upper(w.part), 1) f LIMIT 1
    ''', {'vrf': vrf, 'block': block, 'at': at}).fetchone()
    require(unresolved is None, 409, 'COVERAGE_GAP')


def plan(db, requester, payload, current):
    at, block, rows = current.at, current.block, current.rows
    require(payload.get("address_version", payload["policy_version"]) < 2**63 - 1,
            409, "VERSION_CONFLICT")
    require(all(r["policy_version"] == payload["policy_version"] for r in rows),
            409, "VERSION_CONFLICT")
    # A move reissues the same delegation at another address. Revalidate
    # its recipient too, without preventing recovery from a retired owner.
    recipient = payload['from_department'] if payload['action'] == 'POOL_MOVE' else payload.get('department_code')
    if recipient is not None:
        require(db.execute("""
            SELECT FROM ipam.department_history
            WHERE code = %s AND tstzrange(valid_from, valid_to, '[)') @> %s
        """, (recipient, at)).fetchone() is not None, 404, "NOT_FOUND")
    exact = None
    if payload['action'] in ('ASSIGN', 'RESERVE', 'DELEGATE'):
        from . import pools
        pools.check_owner(db, payload, block, at)
    if payload['action'].startswith('POOL_'):
        from . import pools
        current.pool = pools.prepare(db, payload, block, at)
        exact = current.pool.evidence()
        affected = block.num_addresses
    elif payload["action"] == "DELEGATE":
        # Replacing scheduled intervals would alter an unreviewed future plan.
        if current.prefix:
            code, start, end = current.prefix
            require(start < at and end is None, 409, "VERSION_CONFLICT")
            exact = [code, stamp(start)]
        require(db.execute("""
            SELECT FROM ipam.policy_history WHERE vrf = %s AND version = %s
              AND valid_from < %s AND valid_to IS NULL
        """, (payload["vrf"], payload["policy_version"], at)).fetchone() is not None,
                409, "VERSION_CONFLICT")
        affected = sum(
            row["origin"] != "override" and row["department_code"] != payload["department_code"]
            and (not row["matched_prefix"]
                 or IPv4Network(row["matched_prefix"]).prefixlen <= block.prefixlen)
            for row in rows
        )
    else:
        _check_address(db, payload, rows[0], at)
        affected = 1
    if 'force' in payload:
        _check_manual_coverage(db, payload['vrf'], block, at)
    canonical = json.dumps([requester, payload, rows, exact, affected], sort_keys=True, separators=(",", ":"))
    return {
        "as_of": stamp(at),
        "status": "PREVIEW",
        "change_id": None,
        "expires_at": None,
        "audit_id": None,
        "payload": payload,
        "requester": requester,
        "diff_hash": sha256(canonical.encode()).hexdigest(),
        "affected_count": affected,
    }
