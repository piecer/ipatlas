"""Retire an empty VRF under the directory writer's access_state lock."""
from .inputs import Problem


def _in_use(db, vrf, at):
    # Even historical prefixes and completed exports keep this domain in use.
    # A completed change itself is history, not a pending resource reservation.
    return db.execute('''
        SELECT EXISTS (SELECT FROM ipam.access_grant WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.probe WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.pool WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.address WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.prefix WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.observation_scope WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.export_job WHERE vrf=%(vrf)s)
            OR EXISTS (SELECT FROM ipam.change_request WHERE audit_id IS NULL
                       AND expires_at>%(at)s AND payload->>'vrf'=%(vrf)s)
    ''', {'vrf': vrf, 'at': at}).fetchone()[0]


def retire(db, vrf, scope, version):
    if db.autocommit or db.execute('SHOW transaction_isolation').fetchone() != ('read committed',):
        raise Problem(503, 'UNSAFE_TRANSACTION')
    # Match the ledger import order. The emptiness check needs a fresh snapshot
    # after waiting, including sources with no rows to lock yet.
    db.execute('LOCK TABLE ipam.address, ipam.prefix IN SHARE MODE')
    db.execute('LOCK TABLE ipam.policy_history IN SHARE ROW EXCLUSIVE MODE')
    db.execute('''LOCK TABLE ipam.observation_scope, ipam.pool, ipam.change_request,
                  ipam.access_grant, ipam.export_job IN SHARE MODE''')
    row = db.execute('''SELECT management_cidr FROM ipam.vrf WHERE vrf=%s
                        AND deleted_at IS NULL FOR UPDATE''', (vrf,)).fetchone()
    if row is None:
        raise Problem(404, 'NOT_FOUND')
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    current = db.execute('''SELECT version,valid_from FROM ipam.policy_history
                            WHERE vrf=%s AND valid_to IS NULL AND valid_from<%s''', (vrf, at)).fetchone()
    if current is None:
        raise Problem(409, 'HISTORY_INCOMPLETE')
    if row[0] != scope or current[0] != version:
        raise Problem(409, 'VERSION_CONFLICT')
    if _in_use(db, vrf, at):
        raise Problem(409, 'VRF_IN_USE')

    closed = db.execute('''UPDATE ipam.policy_history SET valid_to=%s
                           WHERE vrf=%s AND version=%s AND valid_to IS NULL''', (at, vrf, version))
    saved = db.execute('UPDATE ipam.vrf SET deleted_at=%s WHERE vrf=%s AND deleted_at IS NULL', (at, vrf))
    actual = db.execute('SELECT management_cidr,deleted_at FROM ipam.vrf WHERE vrf=%s', (vrf,)).fetchone()
    history = db.execute('''SELECT version,valid_from,valid_to FROM ipam.policy_history
                            WHERE vrf=%s AND valid_from>=%s ORDER BY valid_from LIMIT 2''', (vrf, current[1])).fetchall()
    if (closed.rowcount != 1 or saved.rowcount != 1 or actual != (scope, at)
            or history != [(*current, at)] or _in_use(db, vrf, at)):
        raise Problem(503, 'WRITE_FAILED')
    return {'vrf': vrf, 'scope': str(scope), 'policy_version': version}
