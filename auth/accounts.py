"""Opaque sessions attached to the existing group directory, never to client roles."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID

from api.inputs import Problem
from auth import IDENTIFIER
from auth.policy import resolve

IDLE = timedelta(minutes=30)
ABSOLUTE = timedelta(hours=12)
MAX_SESSIONS = 10


def audit(db, request_id, action, actor=None, target=None, outcome='success'):
    receipt = db.execute('''INSERT INTO ipam.login_audit(request_id,action,actor,target,outcome)
                            VALUES (%s,%s,%s,%s,%s) RETURNING id''', (request_id, action, actor, target, outcome))
    if receipt.fetchone() is None:
        raise RuntimeError('missing account audit receipt')


def _digest(token):
    return sha256(token.encode('ascii')).digest()


def _now(db):
    (instant,), = db.execute('SELECT clock_timestamp()').fetchall()
    return instant


@dataclass(frozen=True)
class Session:
    id: UUID
    subject: str
    must_change: bool
    idle_at: datetime
    expires_at: datetime


def identify(db, token, *, lock=False):
    if not token:
        raise Problem(401, 'UNAUTHENTICATED')
    sql = '''SELECT s.id,s.subject,u.must_change,s.idle_at,s.expires_at
             FROM ipam.login_session s JOIN ipam.login_user u USING(subject)
             JOIN ipam.access_user a USING(subject) WHERE s.digest=%s AND a.enabled'''
    if lock:
        sql += ' FOR SHARE OF s,u'
    row = db.execute(sql, (_digest(token),)).fetchone()
    if row is None or min(row[3:]) <= _now(db):
        raise Problem(401, 'UNAUTHENTICATED')
    return Session(*row)


def locked(db, token, subject, *, edit=False, limited=False):
    # Serialize directory/credential edits before locking the session. In
    # particular, a password reset cannot race a previously authorized write.
    actor = resolve(db, subject, edit=edit)
    session = identify(db, token, lock=True)
    if not actor or actor.subject != session.subject:
        raise Problem(401, 'UNAUTHENTICATED')
    if session.must_change and not limited:
        raise Problem(403, 'PASSWORD_CHANGE_REQUIRED')
    return actor, session


def _credential(db, subject):
    return db.execute('''SELECT l.verifier,l.revision FROM ipam.login_user l
                         JOIN ipam.access_user a USING(subject) WHERE a.subject=%s AND a.enabled''',
                      (subject,)).fetchone()


def _issue(db, subject):
    now = _now(db)
    db.execute('DELETE FROM ipam.login_session WHERE expires_at<=%s OR idle_at<=%s', (now, now))
    db.execute('''DELETE FROM ipam.login_session WHERE id IN (SELECT id FROM ipam.login_session
                  WHERE subject=%s ORDER BY issued_at DESC,id DESC OFFSET %s)''', (subject, MAX_SESSIONS - 1))
    token = token_urlsafe(32)
    inserted = db.execute('''INSERT INTO ipam.login_session(subject,digest,issued_at,last_seen,idle_at,expires_at)
                             VALUES (%s,%s,%s,%s,%s,%s)''',
                          (subject, _digest(token), now, now, now + IDLE, now + ABSOLUTE))
    if inserted.rowcount != 1:
        raise RuntimeError('session creation failed')
    return token


def login(pool, username, password, source, request_id):
    from . import attempts, passwords

    # Commit a reservation and release the pool connection before expensive
    # work. Failed attempts survive the subsequent HTTP refusal.
    subject = username if IDENTIFIER.fullmatch(username) else None
    with pool.connection() as db:
        attempt = attempts.reserve(db, username, source)
        if attempt is None:
            audit(db, request_id, 'login', outcome='limited')
        original = _credential(db, subject) if attempt else None
    if attempt is None:
        raise Problem(429, 'RATE_LIMITED')
    try:
        valid = passwords.verify(original[0] if original else None, password)
    except Problem:
        with pool.connection() as db:
            attempts.finish(db, attempt, False)
            audit(db, request_id, 'login', outcome='limited')
        raise
    with pool.connection() as db:
        actor = resolve(db, subject, edit=True) if subject else None
        accepted = bool(actor and valid and original and _credential(db, subject) == original)
        if attempts.finish(db, attempt, accepted) and accepted:
            token = _issue(db, subject)
            audit(db, request_id, 'login', subject)
            return token, actor, identify(db, token)
        audit(db, request_id, 'login', target=subject if actor else None, outcome='denied')
    raise Problem(401, 'INVALID_CREDENTIALS')


def replace_password(db, subject, verifier, *, temporary):
    result = db.execute('''INSERT INTO ipam.login_user(subject,verifier,must_change) VALUES (%s,%s,%s)
                           ON CONFLICT (subject) DO UPDATE SET verifier=excluded.verifier,
                           must_change=excluded.must_change,revision=ipam.login_user.revision+1''',
                        (subject, verifier, temporary))
    if result.rowcount != 1:
        raise RuntimeError('credential change failed')
    _drop_sessions(db, [subject])


def _drop_sessions(db, subjects):
    db.execute('DELETE FROM ipam.login_session WHERE subject=ANY(%s)', (subjects,))
    if db.execute('SELECT 1 FROM ipam.login_session WHERE subject=ANY(%s) LIMIT 1', (subjects,)).fetchone():
        raise RuntimeError('session revocation failed')


def revoke_all(db, subjects):
    # Fence logins which are still checking a password outside the transaction.
    db.execute('UPDATE ipam.login_user SET revision=revision+1 WHERE subject=ANY(%s)', (subjects,))
    _drop_sessions(db, subjects)


def change(pool, token, subject, current, new, source, request_id):
    from . import attempts, passwords

    if current == new:
        raise Problem(422, 'PASSWORD_POLICY')
    passwords.validate(new)
    with pool.connection() as db:
        locked(db, token, subject, limited=True)
        original = _credential(db, subject)
        attempt = attempts.reserve(db, subject, source)
        if attempt is None:
            audit(db, request_id, 'password', subject, outcome='limited')
    if attempt is None:
        raise Problem(429, 'RATE_LIMITED')
    try:
        valid = passwords.verify(original[0], current)
        verifier = passwords.encode(new) if valid else None
    except Problem:
        with pool.connection() as db:
            attempts.finish(db, attempt, False)
            audit(db, request_id, 'password', subject, outcome='limited')
        raise
    with pool.connection() as db:
        locked(db, token, subject, edit=True, limited=True)
        valid = bool(valid and _credential(db, subject) == original)
        if attempts.finish(db, attempt, valid) and valid:
            replace_password(db, subject, verifier, temporary=False)
            audit(db, request_id, 'password', subject)
            return
        audit(db, request_id, 'password', subject, outcome='denied')
    raise Problem(403, 'WRONG_PASSWORD')


def touch(db, session):
    now = _now(db)
    result = db.execute('''UPDATE ipam.login_session SET last_seen=%s,idle_at=least(expires_at,%s)
                           WHERE id=%s AND idle_at>%s AND expires_at>%s''',
                        (now, now + IDLE, session.id, now, now))
    if result.rowcount != 1:
        raise Problem(401, 'UNAUTHENTICATED')


def invalidate(db, payload, request_id, actor):
    """Called under the policy writer after an accepted access edit."""
    op = payload['op']
    target = payload.get('subject')
    if op == 'delete_user':
        _drop_sessions(db, [target])
        db.execute('DELETE FROM ipam.login_user WHERE subject=%s', (target,))
        if db.execute('SELECT 1 FROM ipam.login_user WHERE subject=%s', (target,)).fetchone():
            raise RuntimeError('credential retirement failed')
    elif op == 'update_user':
        revoke_all(db, [target])
    elif op == 'dissolve_group':
        # The removed edges exist only on this transaction's policy receipt.
        (saved,), = db.execute('''SELECT before_data FROM ipam.access_audit
                                  WHERE request_id=%s AND op='dissolve_group' AND target=%s''',
                               (request_id, payload['id'])).fetchall()
        rows = db.execute('''WITH RECURSIVE affected(id) AS (
                                SELECT unnest(%s::text[])
                                UNION SELECT g.id FROM ipam.access_group g JOIN affected a ON a.id=g.parent_id)
                             SELECT subject FROM ipam.access_member WHERE group_id IN (SELECT id FROM affected)
                             UNION SELECT unnest(%s::text[])''', (saved['children'], saved['members']))
        revoke_all(db, [subject for subject, in rows])
    elif op in ('update_group', 'add_grant', 'revoke_grant', 'update_grant'):
        # Edits and revocations use the saved owner, never a caller-supplied group.
        if op in ('revoke_grant', 'update_grant'):
            group, = db.execute("SELECT before_data->>'group_id' FROM ipam.access_audit WHERE request_id=%s",
                                (request_id,)).fetchone()
        else:
            group = payload['id'] if op == 'update_group' else payload['group_id']
        if not group:
            raise RuntimeError('missing affected group')
        rows = db.execute('''WITH RECURSIVE affected(id) AS (
                                SELECT id FROM ipam.access_group WHERE id=%s
                                UNION SELECT g.id FROM ipam.access_group g JOIN affected a ON a.id=g.parent_id)
                             SELECT DISTINCT subject FROM ipam.access_member WHERE group_id IN (SELECT id FROM affected)''',
                          (group,))
        revoke_all(db, [subject for subject, in rows])
    audit(db, request_id, 'access', actor.subject, target)
