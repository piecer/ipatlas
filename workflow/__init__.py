"""Request and approve IPAM changes inside a caller-owned transaction."""

import json
import re
from datetime import UTC
from uuid import UUID

from ._apply import apply, lock_sources
from ._plan import ChangeError, approval_boundary, authorize, plan, require, snapshot, stamp, validate

# A decision marker, not a person. It cannot be a directory login ID.
DIRECT = 'single:direct'
APPROVAL_HOURS = 24


def _uuid(value):
    require(isinstance(value, str) and len(value) == 36)
    try:
        parsed = UUID(value)
    except ValueError:
        raise ChangeError(422, "INVALID_INPUT") from None
    require(str(parsed) == value.lower())
    return parsed


def _record(cursor):
    row = cursor.fetchone()
    return dict(zip((col.name for col in cursor.description), row)) if row else None


def _result(change):
    return {
        "as_of": stamp(change["approved_at"] or change["requested_at"]),
        "change_id": str(change["change_id"]),
        "expires_at": stamp(change["expires_at"]),
        "status": "APPLIED" if change["audit_id"] is not None else "PENDING",
        "payload": change["payload"],
        "requester": change["requester"],
        "diff_hash": change["diff_hash"],
        "affected_count": change["affected_count"],
        "audit_id": change["audit_id"],
    }


def preview(db, actor, payload):
    current = snapshot(db, actor, "request", payload)
    return plan(db, actor.subject, payload, current)


def submit(db, actor, payload, key, *, replay_approver=None):
    key = _uuid(key)
    authorize(actor, "request", payload, validate(payload))
    # Serialize only concurrent submissions of the same key. In READ COMMITTED
    # the following SELECT sees the winner even if approval already ran.
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
               (json.dumps([actor.subject, str(key)]),))
    previous = _record(db.execute("""
        SELECT * FROM ipam.change_request WHERE requester = %s AND request_key = %s
    """, (actor.subject, key)))
    if previous:
        snapshot(db, actor, "request", previous["payload"], previous["original_departments"])
        # A one-step retry can only replay its own completed receipt, never
        # turn a separately submitted request into an approval.
        if replay_approver is not None:
            require(previous['approver'] == replay_approver, 409, 'IDEMPOTENCY_CONFLICT')
        if previous["payload"] != payload:
            snapshot(db, actor, "request", payload)
            raise ChangeError(409, "IDEMPOTENCY_CONFLICT")
        return _result(previous)

    current = snapshot(db, actor, "request", payload)
    proposed = plan(db, actor.subject, payload, current)
    return _result(_record(db.execute("""
        INSERT INTO ipam.change_request(requester, request_key, payload, original_departments,
                                        diff_hash, affected_count, requested_at, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s,
                least(%s + %s * interval '1 hour', %s::timestamptz)) RETURNING *
    """, (actor.subject, key, json.dumps(payload), list(current.departments), proposed["diff_hash"],
          proposed["affected_count"], current.at, current.at, APPROVAL_HOURS, approval_boundary(payload, current)))))


def get_change(db, actor, change_id):
    require(actor.actions.intersection({"request", "approve"}), 403, "FORBIDDEN")
    change = _record(db.execute("SELECT * FROM ipam.change_request WHERE change_id = %s",
                                (_uuid(change_id),)))
    require(change, 404, "NOT_FOUND")
    payload = change["payload"]
    action = "request" if actor.subject == change["requester"] else "approve"
    op = payload.get("action")
    if action == "request" and isinstance(op, str) and op.startswith("POOL_"):
        from .pools import permitted
        # Pool reviewers can also see their own history after a scope change.
        if permitted(actor, payload.get("vrf"), "approve"):
            action = "approve"
    require(action in actor.actions, 404, "NOT_FOUND")
    snapshot(db, actor, action, payload, change["original_departments"])
    return _result(change)


def _require_writer(db, diff_hash):
    require(isinstance(diff_hash, str) and re.fullmatch("[0-9a-f]{64}", diff_hash))
    # A transaction snapshot taken before the locks cannot see a collector
    # that commits while we wait. Autocommit would release the request lock.
    require(not db.autocommit and db.execute('SHOW transaction_isolation').fetchone() == ('read committed',),
            503, 'UNSAFE_TRANSACTION')


def _commit(db, change, actor, current, decision):
    # Rechecking a recipient before the request existed could misreport a
    # freshly created department as missing. Never move the ledger clock up.
    require(current.at >= change['requested_at'].astimezone(UTC), 503, 'CLOCK_SKEW')
    proposed = plan(db, change['requester'], change['payload'], current)
    require(proposed['diff_hash'] == change['diff_hash'], 409, 'DIFF_MISMATCH')
    audit_id, recorded_at = apply(db, change, actor, current, decision)
    # Use the same final DB instant for expiry and ordering. Both callers hold
    # the request lock and roll back the entire write on a failed check.
    applied = _record(db.execute('''
        WITH tick AS MATERIALIZED (SELECT clock_timestamp() AS checked_at)
        UPDATE ipam.change_request c SET approver = %s, approved_at = %s, audit_id = %s
        FROM tick
        WHERE change_id = %s AND audit_id IS NULL
          AND least(expires_at, %s::timestamptz) > tick.checked_at
        RETURNING c.*, tick.checked_at
    ''', (decision, current.at, audit_id, change['change_id'], approval_boundary(change['payload'], current))))
    require(applied, 409, 'APPROVAL_EXPIRED')
    require(recorded_at <= applied['checked_at'].astimezone(UTC), 503, 'CLOCK_SKEW')
    require(applied['approver'] == decision and applied['audit_id'] == audit_id, 503, 'WRITE_FAILED')
    return _result(applied)


def apply_direct(db, actor, payload, key, diff_hash):
    """Only a fresh owner change or an exact replay, never a pending request by ID."""
    from psycopg.errors import ExclusionViolation, UniqueViolation

    from auth.single_operator import SOURCE

    require(actor.subject == 'access' and actor.grants and all(g.group_id == SOURCE for g in actor.grants),
            403, 'FORBIDDEN')
    _require_writer(db, diff_hash)
    try:
        with db.transaction():
            # submit serializes this owner/key. Existing pending rows and receipts
            # from any other decision path are rejected, even on an exact match.
            receipt = submit(db, actor, payload, key, replay_approver=DIRECT)
            require(receipt['diff_hash'] == diff_hash, 409, 'DIFF_MISMATCH')
            if receipt['status'] == 'APPLIED':
                return receipt
            change = _record(db.execute('''SELECT * FROM ipam.change_request WHERE change_id=%s
                AND requester=%s AND request_key=%s AND audit_id IS NULL FOR UPDATE''',
                (receipt['change_id'], actor.subject, key)))
            require(change and change['payload'] == payload and change['diff_hash'] == diff_hash, 503, 'WRITE_FAILED')
            lock_sources(db, payload)
            current = snapshot(db, actor, 'request', payload, change['original_departments'])
            require(current.at < change['expires_at'], 409, 'APPROVAL_EXPIRED')
            return _commit(db, change, actor, current, DIRECT)
    except (ExclusionViolation, UniqueViolation) as exc:
        raise ChangeError(409, 'VERSION_CONFLICT') from exc


def approve(db, actor, change_id, diff_hash, *, force=None):
    from psycopg.errors import ExclusionViolation, UniqueViolation

    require("approve" in actor.actions, 403, "FORBIDDEN")
    _require_writer(db, diff_hash)
    change = _record(db.execute("""
        SELECT * FROM ipam.change_request WHERE change_id = %s FOR UPDATE
    """, (_uuid(change_id),)))
    require(change, 404, "NOT_FOUND")
    payload = change["payload"]
    original = change["original_departments"]
    authorize(actor, "approve", payload, validate(payload), original)
    # An older client must never approve a manual exception as an ordinary return.
    require(force == payload.get('force'))
    if change["audit_id"] is not None or change["requester"] == actor.subject or change["diff_hash"] != diff_hash:
        snapshot(db, actor, "approve", payload, original)
        require(change["requester"] != actor.subject, 403, "SELF_APPROVAL")
        require(change["diff_hash"] == diff_hash, 409, "DIFF_MISMATCH")
        return _result(change)

    # The SELECT above is already in the caller's transaction. A savepoint
    # keeps late failure atomic even if the caller handles the domain error.
    try:
        with db.transaction():
            lock_sources(db, payload)
            current = snapshot(db, actor, "approve", payload, original)
            at = current.at
            require(at < change["expires_at"], 409, "APPROVAL_EXPIRED")
            requester = actor.lookup(db, change['requester'])
            require(requester is not None, 409, 'REQUESTER_REVOKED')
            try:
                authorize(requester, 'request', payload, current.block, set(original) | current.departments)
            except ChangeError as exc:
                raise ChangeError(409, 'REQUESTER_REVOKED') from exc
            return _commit(db, change, actor, current, actor.subject)
    except (ExclusionViolation, UniqueViolation) as exc:
        raise ChangeError(409, "VERSION_CONFLICT") from exc
