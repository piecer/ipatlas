"""One explicit origin, cookie identity and bounded account routes for the portal."""
import hmac
import re
from datetime import UTC, datetime
from secrets import token_bytes, token_urlsafe
from time import time
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from auth import IDENTIFIER, accounts
from auth.policy import resolve

from .inputs import Problem
from .inventory import utc

PREFIX = '/api/v2/auth/'
PUBLIC = frozenset(('/login.css', '/login.js', PREFIX + 'csrf', PREFIX + 'login'))
LIMITED = frozenset((PREFIX + 'me', PREFIX + 'logout', PREFIX + 'password'))
TOKEN = re.compile('[A-Za-z0-9_-]{43}')


def _forbid(condition, code='FORBIDDEN'):
    if condition:
        raise Problem(403, code)


def _cookie(request, name):
    values = [k.partition('=')[2] for header in request.headers.getlist('cookie') for raw in header.split(';')
              if (k := raw.strip()).partition('=')[0].strip() == name]
    _forbid(len(values) > 1)
    return values[0] if values else ''


def _proof(token):
    # An independent domain, not the SHA-256 digest in the session table.
    return hmac.digest(token.encode('ascii'), b'IPAtlas csrf v1', 'sha256').hex()


def _matches(headers, proof):
    return len(headers) == 1 and headers[0].isascii() and hmac.compare_digest(headers[0], proof)


def portal(folder, local):
    html = (folder / 'live.html').read_text(encoding='utf-8')
    badge = '<span class="demo">합성 데이터</span>' if local else ''
    controls = badge + '<span id="access"></span><div id="account-menu"></div>'
    for group, replacement in [('demo-account', controls), ('pilot-panel', '')]:
        start, end = f'<!-- {group}:start -->', f'<!-- {group}:end -->'
        if html.count(start) != 1 or html.count(end) != 1:
            raise RuntimeError('incompatible portal template')
        html = html[:html.index(start)] + replacement + html[html.index(end) + len(end):]
    return html.replace('<body>', '<body data-accounts="true">', 1).replace(
        '</head>', '<link rel="stylesheet" href="/account.css"></head>', 1)


def _source(request):
    if request.client is None:
        raise Problem(403, 'FORBIDDEN')
    return request.client.host


class Origin:
    def __init__(self, value, *, local=False):
        parts = urlsplit(value)
        name = parts.hostname or ''
        self.port = parts.port if parts.port is not None else 443
        self.local = local
        self.host = name if self.port == 443 and not local else f'{name}:{self.port}'
        self.scheme = 'http' if local else 'https'
        self.value = f'{self.scheme}://{self.host}'
        if (self.value != value or not 1 <= self.port <= 65535 or len(name) > 253
                or not all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in name.split('.'))
                or (local and name != '127.0.0.1')):
            raise ValueError('Use the exact public HTTPS origin or explicit local test profile')
        self.cookie = f'ipatlas_{self.port}' if local else '__Host-ipatlas'
        self.pre = self.cookie + '_pre'
        self._key = token_bytes(32)

    def set_cookie(self, response, name, value, seconds):
        response.set_cookie(name, value, max_age=seconds, path='/', secure=not self.local,
                            httponly=True, samesite='strict')

    def _signed_nonce(self, nonce):
        return nonce + '.' + hmac.digest(self._key, nonce.encode('ascii'), 'sha256').hex()

    def _challenge_cookie(self, request, lifetime):
        cookie = _cookie(request, self.pre)
        if not re.fullmatch(r'[0-9]{1,12}\.[A-Za-z0-9_-]{43}\.[a-f0-9]{64}', cookie):
            return ''
        age = time() - int(cookie.partition('.')[0])
        if not 0 <= age < lifetime or not hmac.compare_digest(cookie, self._signed_nonce(cookie.rsplit('.', 1)[0])):
            return ''
        return cookie

    def challenge(self, request):
        # Tabs share a cookie jar. Reuse a recent signed nonce without extending
        # its life, but give an almost-expired form a fresh five-minute window.
        current = self._challenge_cookie(request, 240)
        if current:
            return _json(csrf_token=_proof(current))
        nonce = str(int(time())) + '.' + token_urlsafe(32)
        cookie = self._signed_nonce(nonce)
        response = _json(csrf_token=_proof(cookie))
        self.set_cookie(response, self.pre, cookie, 300)
        return response

    def _prelogin(self, request, headers):
        cookie = self._challenge_cookie(request, 300)
        _forbid(not cookie or not _matches(headers, _proof(cookie)), 'INVALID_CSRF')

    async def admit(self, request, pool):
        path, method = request.scope['path'], request.method
        origins = request.headers.getlist('origin')
        _forbid(request.headers.getlist('host') != [self.host] or request.scope['scheme'] != self.scheme
                or bool(request.headers.getlist('authorization')) or method not in ('GET', 'POST')
                or (method == 'POST' or origins) and origins != [self.value])
        if path.startswith(PREFIX) and request.scope['query_string']:
            raise Problem()
        proof = request.headers.getlist('x-csrf-token')
        if path in PUBLIC:
            if path == PREFIX + 'login' and method == 'POST':
                self._prelogin(request, proof)
            elif method != 'GET':
                raise Problem(404, 'NOT_FOUND')
            return
        token = _cookie(request, self.cookie)
        if not TOKEN.fullmatch(token):
            token = ''
        try:
            session = await run_in_threadpool(_identify, pool, token)
        except Problem as exc:
            if exc.status == 401 and path == '/':
                return
            raise
        request.state.subject = session.subject
        request.state.token = token
        request.state.limited = session.must_change
        _forbid(session.must_change and path != '/' and path not in LIMITED, 'PASSWORD_CHANGE_REQUIRED')
        if method == 'POST' or proof:
            _forbid(not _matches(proof, _proof(token)), 'INVALID_CSRF')


def _identify(pool, token):
    if not token:
        raise Problem(401, 'UNAUTHENTICATED')
    with pool.connection() as db:
        return accounts.identify(db, token)


def _json(**fields):
    return JSONResponse({'as_of': utc(datetime.now(UTC)), **fields})


def _me(token, actor, session):
    return _json(subject=actor.subject, name=actor.name, admin='manage_access' in actor.actions,
                 csrf_token=_proof(token), must_change=session.must_change,
                 idle_at=utc(session.idle_at), expires_at=utc(session.expires_at))


def denied(pool, request):
    with pool.connection() as db:
        accounts.audit(db, request.state.request_id, 'denied', getattr(request.state, 'subject', None), outcome='denied')


def routes(app, pool, origin, writes, body):
    def fields(request, *names):
        data = body(request)
        if data.keys() != set(names) or not all(isinstance(v, str) for v in data.values()):
            raise Problem()
        return (data[n] for n in names)

    def check(db, request, *, edit=False, limited=False):
        state = request.state
        return accounts.locked(db, state.token, state.subject, edit=edit, limited=limited)

    @app.get(PREFIX + 'csrf')
    def challenge(request: Request):
        return origin.challenge(request)

    @app.post(PREFIX + 'login')
    def login(request: Request):
        username, password = fields(request, 'username', 'password')
        if not 1 <= len(username) <= 128 or not username.isprintable():
            raise Problem()
        old = _cookie(request, origin.cookie)
        if TOKEN.fullmatch(old):
            try:
                _identify(pool, old)
            except Problem as exc:
                if exc.status != 401:
                    raise
            else:
                raise Problem(409, 'ALREADY_SIGNED_IN')
        token, actor, session = accounts.login(pool, username, password, _source(request), request.state.request_id)
        response = _me(token, actor, session)
        origin.set_cookie(response, origin.cookie, token, int(accounts.ABSOLUTE.total_seconds()))
        origin.set_cookie(response, origin.pre, '', 0)
        return response

    @app.get(PREFIX + 'me')
    def me(request: Request):
        with pool.connection() as db:
            actor, session = check(db, request, limited=True)
            return _me(request.state.token, actor, session)

    @app.post(PREFIX + 'touch')
    def touch(request: Request):
        fields(request)
        with pool.connection() as db:
            _, session = check(db, request, edit=True)
            accounts.touch(db, session)
            actor, session = check(db, request)
            return _me(request.state.token, actor, session)

    @app.post(PREFIX + 'password')
    def change_password(request: Request):
        current, new = fields(request, 'current_password', 'new_password')
        accounts.change(pool, request.state.token, request.state.subject, current, new,
                        _source(request), request.state.request_id)
        response = _json(ok=True)
        origin.set_cookie(response, origin.cookie, '', 0)
        return response

    @app.get(PREFIX + 'sessions')
    def sessions(request: Request):
        with pool.connection() as db:
            actor, session = check(db, request)
            rows = db.execute('''SELECT id,issued_at,last_seen,idle_at,expires_at FROM ipam.login_session
                                 WHERE subject=%s AND idle_at>clock_timestamp() AND expires_at>clock_timestamp()
                                 ORDER BY issued_at DESC,id DESC LIMIT %s''', (actor.subject, accounts.MAX_SESSIONS))
            return _json(sessions=[{'session_id': str(key), 'current': key == session.id, 'issued_at': utc(start),
                                    'last_seen': utc(last), 'idle_at': utc(idle), 'expires_at': utc(end)}
                                   for key, start, last, idle, end in rows])

    @app.post(PREFIX + 'logout')
    @app.post(PREFIX + 'revoke')
    def revoke(request: Request):
        logout = request.scope['path'] == PREFIX + 'logout'
        if logout:
            fields(request)
        else:
            value, = fields(request, 'session_id')
            try:
                key = UUID(value)
            except ValueError as exc:
                raise Problem() from exc
        with pool.connection() as db:
            actor, session = check(db, request, edit=True, limited=logout)
            if logout:
                key = session.id
            removed = db.execute('DELETE FROM ipam.login_session WHERE subject=%s AND id=%s', (actor.subject, key))
            if removed.rowcount != 1:
                raise Problem(404, 'NOT_FOUND')
            accounts.audit(db, request.state.request_id, 'logout' if logout else 'revoke', actor.subject)
        response = _json(ok=True)
        if key == session.id:
            origin.set_cookie(response, origin.cookie, '', 0)
        return response

    @app.post(PREFIX + 'admin/reset')
    @app.post(PREFIX + 'admin/revoke')
    def manage(request: Request):
        from auth.passwords import encode

        reset = request.scope['path'] == PREFIX + 'admin/reset'
        with pool.connection() as db:
            actor, _ = check(db, request)
            _forbid(not writes or 'manage_access' not in actor.actions)
        if reset:
            subject, password = fields(request, 'subject', 'password')
        else:
            subject, = fields(request, 'subject')
        if not IDENTIFIER.fullmatch(subject):
            raise Problem()
        _forbid(subject == actor.subject)
        verifier = encode(password) if reset else None
        with pool.connection() as db:
            actor, _ = check(db, request, edit=True)
            _forbid('manage_access' not in actor.actions)
            if reset:
                if not resolve(db, subject):
                    raise Problem(404, 'NOT_FOUND')
                accounts.replace_password(db, subject, verifier, temporary=True)
            else:
                if not db.execute('SELECT 1 FROM ipam.access_user WHERE subject=%s AND deleted_at IS NULL',
                                  (subject,)).fetchone():
                    raise Problem(404, 'NOT_FOUND')
                accounts.revoke_all(db, [subject])
            accounts.audit(db, request.state.request_id, 'reset' if reset else 'revoke_all', actor.subject, subject)
        return _json(ok=True)

    @app.get(PREFIX + 'activity')
    def activity(request: Request):
        with pool.connection() as db:
            actor, _ = check(db, request)
            rows = db.execute('''SELECT at,actor,target,action,outcome,request_id FROM ipam.login_audit
                                 WHERE %s OR actor=%s OR target=%s ORDER BY id DESC LIMIT 50''',
                              ('manage_access' in actor.actions, actor.subject, actor.subject))
            return _json(events=[{'at': utc(at), 'actor': who, 'target': target, 'action': action,
                                  'outcome': outcome, 'request_id': str(key)}
                                 for at, who, target, action, outcome, key in rows])
