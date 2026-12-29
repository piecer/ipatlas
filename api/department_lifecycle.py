"""Immediate department edits under the caller's exclusive access_state lock."""
from psycopg.errors import InsufficientPrivilege

from .inputs import Problem


def _in_use(db, code, at):
    # Half-open intervals ending at the edit instant are already historical.
    # Do not filter by valid_from: scheduled delegations must remain resolvable.
    return db.execute('''
        SELECT EXISTS (SELECT FROM ipam.access_grant WHERE department_code=%(code)s)
            OR EXISTS (SELECT FROM ipam.department_history WHERE parent_code=%(code)s
                       AND (valid_to IS NULL OR valid_to>%(at)s))
            OR EXISTS (SELECT FROM ipam.pool_leaf WHERE department_code=%(code)s)
            OR EXISTS (SELECT FROM ipam.prefix WHERE department_code=%(code)s
                       AND (valid_to IS NULL OR valid_to>%(at)s))
            OR EXISTS (SELECT FROM ipam.allocation WHERE department_code=%(code)s
                       AND (valid_to IS NULL OR valid_to>%(at)s))
            OR EXISTS (SELECT FROM ipam.change_request
                       WHERE audit_id IS NULL AND expires_at>%(at)s
                         AND (payload->>'department_code'=%(code)s OR payload->>'from_department'=%(code)s
                              OR %(code)s=ANY(original_departments)))
            -- An applied release still supplies the authorization scope and
            -- previous owner for compensation until its exact hold closes.
            OR EXISTS (SELECT FROM ipam.release_hold h
                       JOIN ipam.allocation l ON l.address_id=h.address_id AND l.valid_from=h.released_at
                       JOIN ipam.change_request c ON c.change_id=h.release_id
                       LEFT JOIN ipam.audit a ON a.id=c.audit_id
                       WHERE l.state='BLOCKED' AND (l.valid_to IS NULL OR l.valid_to>%(at)s)
                         AND (%(code)s=ANY(c.original_departments) OR a.before_data->>'department_code'=%(code)s))
    ''', {'code': code, 'at': at}).fetchone()[0]


def change(db, payload, before):
    """Return the post-edit audit snapshot, or None for a retired department."""
    if payload.get('op') not in ('update_department', 'delete_department'):
        raise Problem()
    deleting = payload['op'] == 'delete_department'
    # Start the caller's transaction before opening the savepoint. A pinned
    # snapshot could miss a reference committed while waiting for our locks.
    if db.autocommit or db.execute('SHOW transaction_isolation').fetchone() != ('read committed',):
        raise Problem(503, 'UNSAFE_TRANSACTION')
    try:
        with db.transaction():
            # Make PostgreSQL reject filtered reads, not bypass any policies.
            db.execute('SET LOCAL row_security = off')
            # Match the resource writer's order. Lock even empty sources: a
            # row lock cannot exclude a new reservation or pending request.
            if deleting:
                db.execute('LOCK TABLE ipam.allocation, ipam.prefix IN SHARE MODE')
            db.execute('LOCK TABLE ipam.department, ipam.department_history IN SHARE ROW EXCLUSIVE MODE')
            if deleting:
                db.execute('''LOCK TABLE ipam.pool_leaf, ipam.release_hold, ipam.audit,
                              ipam.change_request, ipam.access_grant IN SHARE MODE''')
            return _apply(db, payload, before, deleting)
    except InsufficientPrivilege as exc:
        raise Problem(503, 'UNAVAILABLE') from exc


def _apply(db, payload, before, deleting):
    code = payload['code']
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    # A finite end or a scheduled successor must not be overwritten. The
    # exclusion constraint allows at most one open interval for this code.
    row = db.execute('''SELECT d.name,h.name,h.parent_code,h.valid_from
                        FROM ipam.department d LEFT JOIN ipam.department_history h
                          ON h.code=d.code AND h.valid_to IS NULL AND h.valid_from<%s
                        WHERE d.code=%s AND d.deleted_at IS NULL''', (at, code)).fetchone()
    if not row:
        raise Problem(404, 'NOT_FOUND')
    old, history_name, parent, start = row
    if before != {'code': code, 'name': old}:
        raise Problem(409, 'POLICY_STALE')
    if history_name != old:
        raise Problem(409, 'HISTORY_INCOMPLETE')
    if not deleting and payload['name'] == old:
        raise Problem(409, 'NO_CHANGE')
    if deleting and _in_use(db, code, at):
        raise Problem(409, 'DEPARTMENT_IN_USE')

    closed = db.execute('''UPDATE ipam.department_history SET valid_to=%s
                           WHERE code=%s AND valid_from=%s AND valid_to IS NULL
                           RETURNING valid_to''', (at, code, start)).fetchone()
    if closed != (at,):
        raise Problem(503, 'WRITE_FAILED')
    expected = [(old, parent, start, at)]
    if deleting:
        name, deleted_at = old, at
        saved = db.execute('UPDATE ipam.department SET deleted_at=%s WHERE code=%s', (at, code))
    else:
        name, deleted_at = payload['name'], None
        saved = db.execute('UPDATE ipam.department SET name=%s WHERE code=%s', (name, code))
        opened = db.execute('''INSERT INTO ipam.department_history(code,name,parent_code,valid_from)
                               VALUES (%s,%s,%s,%s)''', (code, name, parent, at))
        if opened.rowcount != 1:
            raise Problem(503, 'WRITE_FAILED')
        expected.append((name, parent, at, None))

    # RETURNING alone cannot see a subsequent AFTER trigger's changes.
    actual = db.execute('SELECT name,deleted_at FROM ipam.department WHERE code=%s', (code,)).fetchone()
    history = db.execute('''SELECT name,parent_code,valid_from,valid_to FROM ipam.department_history
                            WHERE code=%s AND valid_from>=%s ORDER BY valid_from LIMIT 3''', (code, start)).fetchall()
    if saved.rowcount != 1 or actual != (name, deleted_at) or history != expected:
        raise Problem(503, 'WRITE_FAILED')
    return None if deleting else {'code': code, 'name': name}
