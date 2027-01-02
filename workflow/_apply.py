"""Short, serialized ledger writes. No commit in this module."""

import json
from datetime import UTC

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
                   ipam.observation_scope, ipam.coverage_interval, ipam.release_blocker IN SHARE MODE
    """)
    if payload['action'].startswith('POOL_'):
        db.execute('LOCK TABLE ipam.pool, ipam.pool_leaf, ipam.address_lifecycle IN SHARE ROW EXCLUSIVE MODE')


def _insert(db, query, params):
    cursor = db.execute(query, params)
    require(cursor.rowcount == 1, 503, "WRITE_FAILED")
    return cursor


def _advance_policy(db, body, at):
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


def _delegate(db, body, at, block):
    vrf, version = body['vrf'], body['policy_version']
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


def _address(db, body, at, row, change_id):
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
    if body['action'] in ('FINALIZE', 'COMPENSATE'):
        closed = db.execute('''UPDATE ipam.allocation SET valid_to=%s
                               WHERE address_id=%s AND state='BLOCKED' AND valid_from=%s AND valid_to IS NULL''',
                            (at, address_id, row['valid_from']))
        require(closed.rowcount == 1, 409, 'HOLD_MISMATCH')
        if body['action'] == 'FINALIZE':
            after = dict(allocation='FREE', department_code=row['managing_department_code'], purpose=None,
                         valid_from=None, valid_to=None, checks=body['checks'])
        else:
            previous = row['previous']
            override = previous['department_code'] if previous['origin'] == 'override' else None
            _insert(db, '''INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from,valid_to)
                           VALUES (%s,%s,%s,%s,%s,%s)''',
                    (address_id, previous['allocation'], override, previous['purpose'] or '', at, previous['valid_to']))
            after = dict(previous, valid_from=stamp(at))
        after['release_id'] = body['release_id']
    elif body['action'] == 'RELEASE':
        closed = db.execute("""
            UPDATE ipam.allocation SET valid_to = %s
            WHERE address_id = %s AND state IN ('ASSIGNED', 'RESERVED')
              AND valid_from < %s AND (valid_to IS NULL OR valid_to > %s)
        """, (at, address_id, at, at))
        require(closed.rowcount == 1, 409, "NOT_RELEASABLE")
        _insert(db, '''INSERT INTO ipam.allocation(address_id, state, department_code, purpose, valid_from)
                       VALUES (%s, 'BLOCKED', %s, '반납 유예', %s)''', (address_id, row['department_code'], at))
        eligible, = _insert(db, '''INSERT INTO ipam.release_hold(release_id,address_id,released_at,eligible_at)
                                   VALUES (%s,%s,%s,%s + interval '24 hours') RETURNING eligible_at''',
                            (change_id, address_id, at, at)).fetchone()
        after = dict(allocation='BLOCKED', department_code=row['department_code'], purpose='반납 유예',
                     valid_from=stamp(at), valid_to=None, eligible_at=stamp(eligible),
                     release_id=str(change_id), checks=body['checks'])
    else:
        state = "ASSIGNED" if body["action"] == "ASSIGN" else "RESERVED"
        _insert(db, """
            INSERT INTO ipam.allocation(address_id, state, department_code, purpose, valid_from, valid_to)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (address_id, state, body["department_code"], body["purpose"], body.get('valid_from', at), body.get("valid_to")))
        after = {
            "allocation": state,
            "department_code": body["department_code"],
            "purpose": body["purpose"],
            "valid_from": body.get('valid_from', stamp(at)),
            "valid_to": body.get("valid_to"),
        }
    after.update(version=version + 1, ip=row["ip"])
    return address_id, None, before, after


def expand_vrf(db, actor, request_id, body, scope):
    """Grow only the management ceiling. Never alter grants, pools or addresses."""
    from . import pools

    require(actor.subject == 'access' and 'manage_access' in actor.actions, 403, 'FORBIDDEN')
    vrf, version = body['vrf'], body['policy_version']
    require(type(version) is int and 0 <= version < 2**53 - 1)
    require(not db.autocommit and db.execute('SHOW transaction_isolation').fetchone() == ('read committed',),
            503, 'UNSAFE_TRANSACTION')
    db.execute('SET LOCAL row_security = off')
    # Stabilize imports, independent delegations and pool leaves in the same
    # lock order as registration before checking the proposed boundaries.
    lock_sources(db, {'action': 'POOL_REGISTER'})
    row = db.execute('''SELECT management_cidr FROM ipam.vrf WHERE vrf=%s AND deleted_at IS NULL
                        FOR NO KEY UPDATE''', (vrf,)).fetchone()
    require(row and row[0] != scope and row[0].subnet_of(scope))
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    _advance_policy(db, body, at)
    db.execute("SET LOCAL ipam.expand_vrf = 'yes'")
    updated = db.execute('''UPDATE ipam.vrf SET management_cidr=%s WHERE vrf=%s AND management_cidr=%s
                            RETURNING vrf, management_cidr''', (scope, vrf, row[0])).fetchone()
    db.execute("SET LOCAL ipam.expand_vrf = 'no'")
    require(updated == (vrf, scope), 503, 'WRITE_FAILED')
    pools.check_expansion(db, vrf, at)
    before = {'vrf': vrf, 'scope': str(row[0]), 'policy_version': version}
    after = {'vrf': vrf, 'scope': str(scope), 'policy_version': version + 1}
    audit = dict(after, version=version + 1, action='EXPAND_VRF', mode='ADMIN_DIRECT', request_id=request_id,
                 expected_policy_version=version, result='APPLIED')
    _record_event(db, actor, body, at, scope, None, vrf, dict(before, version=version), audit, request_id)
    return before, after


def register_pool(db, actor, request_id, *, vrf, cidr, name, ticket, reason, version):
    """Account setup only. Never accept an operation or a pending change ID here."""
    from auth import management_scope

    from . import pools
    from ._plan import Snapshot

    require(actor.subject == 'access' and 'manage_access' in actor.actions, 403, 'FORBIDDEN')
    body = {'action': 'POOL_REGISTER', 'vrf': vrf, 'cidr': cidr, 'name': name,
            'ticket': ticket, 'reason': reason, 'policy_version': version}
    block = pools.validate(body)
    require(not db.autocommit and db.execute('SHOW transaction_isolation').fetchone() == ('read committed',),
            503, 'UNSAFE_TRANSACTION')
    # A filtered address or prefix must never be mistaken for free space.
    db.execute('SET LOCAL row_security = off')
    scope = management_scope(db, vrf)
    require(scope and block.subnet_of(scope))
    lock_sources(db, body)
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    current = Snapshot(at, block, [], set(), None, pools.prepare(db, body, block, at))
    _advance_policy(db, body, at)
    address_id, policy_vrf, before, after = pools.apply(db, body, current)
    after.update(action=body['action'], vrf=vrf, ticket=ticket, expected_policy_version=version,
                 affected_count=block.num_addresses, request_id=request_id, result='APPLIED', mode='ADMIN_DIRECT')
    _record_event(db, actor, body, at, block, address_id, policy_vrf, before, after, request_id)
    return {'vrf': vrf, 'cidr': cidr, 'name': name, 'ticket': ticket, 'policy_version': after['version']}


def apply(db, change, actor, current, decision):
    """Write the change and return the audit ID and event recording instant."""
    at, block, rows = current.at, current.block, current.rows
    body = change["payload"]
    if body['action'].startswith('POOL_') or body['action'] == 'DELEGATE':
        _advance_policy(db, body, at)
    if body['action'].startswith('POOL_'):
        from . import pools
        address_id, policy_vrf, before, after = pools.apply(db, body, current)
        if body['action'] == 'POOL_MOVE':
            block = current.pool.root
    elif body["action"] == "DELEGATE":
        address_id, policy_vrf, before, after = _delegate(db, body, at, block)
    else:
        address_id, policy_vrf, before, after = _address(db, body, at, rows[0], change['change_id'])
    trace = str(change["change_id"])
    if 'force' in body:
        after.update(force=body['force'], confirm_target=body['confirm_target'], checks=body['checks'])
        if rows:
            after['coverage_reason'] = rows[0]['coverage_reason']
        else:
            after['gap_digest'] = current.pool.gap_digest
    after.update(requester=change["requester"], requested_at=stamp(change["requested_at"]),
                 approver=decision, ticket=body["ticket"], vrf=body["vrf"],
                 action=body["action"], expected_policy_version=body["policy_version"],
                 diff_hash=change["diff_hash"], affected_count=change["affected_count"],
                 change_id=trace, result="APPLIED")
    return _record_event(db, actor, body, at, block, address_id, policy_vrf, before, after, trace)


def _record_event(db, actor, body, at, block, address_id, policy_vrf, before, after, trace):
    audit_id, recorded = _insert(db, """
        INSERT INTO ipam.audit(address_id, policy_vrf, version, actor, reason, changed_at,
                               before_data, after_data)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id, clock_timestamp()
    """, (address_id, policy_vrf, after["version"], actor.subject, body["reason"], at,
          json.dumps(before), json.dumps(after))).fetchone()
    recorded = recorded.astimezone(UTC)
    require(recorded >= at.astimezone(UTC), 503, 'CLOCK_SKEW')
    event = {
        "event_id": audit_id,
        "schema_version": 1,
        "subject_type": "address" if address_id else "policy",
        "subject_id": address_id or policy_vrf,
        "version": after["version"],
        "vrf": body["vrf"],
        "affected_cidr": str(block),
        "effective_at": body.get('valid_from', stamp(at)),
        "recorded_at": stamp(recorded),
        "trace_id": trace,
    }
    _insert(db, "INSERT INTO ipam.outbox(audit_id, event) VALUES (%s, %s)",
            (audit_id, json.dumps(event)))
    return audit_id, recorded
