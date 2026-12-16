"""Short, serialized approval-time writes. No commit in this module."""

import json

from ._plan import require, stamp


def lock_sources(db, payload):
    # Join the collector's lock order before taking a row lock. A collector
    # may still need last_observation and the address FK's KEY SHARE lock.
    db.execute("LOCK TABLE ipam.observation_event IN SHARE MODE")
    if "ip" in payload:
        db.execute("SELECT id FROM ipam.address WHERE vrf = %s AND ip = %s FOR NO KEY UPDATE",
                   (payload["vrf"], payload["ip"]))
    # Take writer locks up front, not SHARE followed by competing upgrades.
    # Table locks cover absent rows (new reservations, evidence, scope gaps).
    db.execute("""
        LOCK TABLE ipam.address, ipam.allocation, ipam.prefix, ipam.policy_history
            IN SHARE ROW EXCLUSIVE MODE
    """)
    db.execute("""
        LOCK TABLE ipam.address_lifecycle, ipam.department, ipam.department_history,
                   ipam.last_observation, ipam.observation_legacy,
                   ipam.observation_scope, ipam.coverage_interval IN SHARE MODE
    """)


def _insert(db, query, params):
    cursor = db.execute(query, params)
    require(cursor.rowcount == 1, 503, "WRITE_FAILED")
    return cursor


def _delegate(db, body, at, block):
    vrf = body["vrf"]
    version = body["policy_version"]
    closed = db.execute("""
        UPDATE ipam.policy_history SET valid_to = %s
        WHERE vrf = %s AND version = %s AND valid_from < %s AND valid_to IS NULL
    """, (at, vrf, version, at))
    require(closed.rowcount == 1, 409, "VERSION_CONFLICT")
    _insert(db, """
        INSERT INTO ipam.policy_history(vrf, version, valid_from) VALUES (%s, %s, %s)
    """, (vrf, version + 1, at))
    old = db.execute("""
        UPDATE ipam.prefix SET valid_to = %s
        WHERE vrf = %s AND network = %s AND valid_from < %s AND valid_to IS NULL
        RETURNING department_code, valid_from
    """, (at, vrf, block, at)).fetchone()
    _insert(db, """
        INSERT INTO ipam.prefix(vrf, network, department_code, valid_from)
        VALUES (%s, %s, %s, %s)
    """, (vrf, block, body["department_code"], at))
    before = {
        "version": version,
        "department_code": old[0] if old else None,
        "valid_from": stamp(old[1]) if old else None,
        "cidr": str(block),
    }
    after = {
        "version": version + 1,
        "department_code": body["department_code"],
        "valid_from": stamp(at),
        "cidr": str(block),
    }
    return None, vrf, before, after


def _address(db, body, at, row):
    address_id = row["id"]
    version = row["address_version"]
    updated = db.execute("""
        UPDATE ipam.address SET version = version + 1
        WHERE id = %s AND version = %s
    """, (address_id, version))
    require(updated.rowcount == 1, 409, "VERSION_CONFLICT")
    before = {
        "version": version,
        "ip": row["ip"],
        "allocation": row["allocation"],
        "department_code": row["department_code"],
        "origin": row["origin"],
        "purpose": row["purpose"],
        "valid_from": row["valid_from"],
        "valid_to": row["valid_to"],
    }
    if body["action"] == "RELEASE":
        closed = db.execute("""
            UPDATE ipam.allocation SET valid_to = %s
            WHERE address_id = %s AND state IN ('ASSIGNED', 'RESERVED')
              AND valid_from < %s AND (valid_to IS NULL OR valid_to > %s)
        """, (at, address_id, at, at))
        require(closed.rowcount == 1, 409, "NOT_RELEASABLE")
        after = {
            "allocation": "FREE",
            "department_code": row["managing_department_code"],
            "purpose": None,
            "valid_from": None,
            "valid_to": None,
        }
    else:
        state = "ASSIGNED" if body["action"] == "ASSIGN" else "RESERVED"
        _insert(db, """
            INSERT INTO ipam.allocation(address_id, state, department_code, purpose, valid_from, valid_to)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (address_id, state, body["department_code"], body["purpose"], at, body.get("valid_to")))
        after = {
            "allocation": state,
            "department_code": body["department_code"],
            "purpose": body["purpose"],
            "valid_from": stamp(at),
            "valid_to": body.get("valid_to"),
        }
    after.update(version=version + 1, ip=row["ip"])
    return address_id, None, before, after


def apply(db, change, actor, current):
    at, block, rows = current.at, current.block, current.rows
    body = change["payload"]
    if body["action"] == "DELEGATE":
        address_id, policy_vrf, before, after = _delegate(db, body, at, block)
    else:
        address_id, policy_vrf, before, after = _address(db, body, at, rows[0])
    trace = str(change["change_id"])
    after.update(requester=change["requester"], requested_at=stamp(change["requested_at"]),
                 approver=actor.subject, ticket=body["ticket"], vrf=body["vrf"],
                 action=body["action"], expected_policy_version=body["policy_version"],
                 diff_hash=change["diff_hash"], affected_count=change["affected_count"],
                 change_id=trace, result="APPLIED")
    audit_id, recorded = _insert(db, """
        INSERT INTO ipam.audit(address_id, policy_vrf, version, actor, reason, changed_at,
                               before_data, after_data)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id, clock_timestamp()
    """, (address_id, policy_vrf, after["version"], actor.subject, body["reason"], at,
          json.dumps(before), json.dumps(after))).fetchone()
    event = {
        "event_id": audit_id,
        "schema_version": 1,
        "subject_type": "address" if address_id else "policy",
        "subject_id": address_id or policy_vrf,
        "version": after["version"],
        "vrf": body["vrf"],
        "affected_cidr": str(block),
        "effective_at": stamp(at),
        "recorded_at": stamp(recorded),
        "trace_id": trace,
    }
    _insert(db, "INSERT INTO ipam.outbox(audit_id, event) VALUES (%s, %s)",
            (audit_id, json.dumps(event)))
    return audit_id
