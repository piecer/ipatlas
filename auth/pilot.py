"""Local synthetic SSO simulator, not an IdP or a production authentication flow.

Anyone able to issue tickets can act as the selected synthetic user. Keep one
broker in one process; restarts lose all state. Resolve the subject in the DB
and restrict the resulting principal on every request. Never log either token.
"""

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import replace
from ipaddress import IPv4Network
from threading import Lock
from types import MappingProxyType
from typing import NamedTuple

from . import ADMIN_GROUP, Principal

_EXTERNAL = MappingProxyType({'soc': 'synthetic-01', 'security': 'synthetic-02'})
_ISSUER = 'ipatlas-simulator'
_AUDIENCE = 'ipatlas-read-pilot'
_CAPACITY = 256  # One shared slot follows each assertion into its session.
_ASSERTION_TTL = 60
_SESSION_TTL = 900
_NONCE = re.compile('[0-9a-f]{64}')
_BEARER = re.compile('Bearer ([0-9a-f]{64})')


def _valid_nonce(value: str) -> bool:
    return type(value) is str and _NONCE.fullmatch(value) is not None


def _digest(session: str) -> bytes:
    return hashlib.sha256(session.encode('ascii')).digest()


def _session_id(authorization: str | None) -> bytes | None:
    if type(authorization) is not str:
        return None
    match = _BEARER.fullmatch(authorization)
    return _digest(match[1]) if match else None


class _Start(NamedTuple):
    wall: float
    tick: float

    def live(self, now: '_Start', ttl: int) -> bool:
        # A clock adjustment must not extend an absolute lifetime.
        return 0 <= now.wall - self.wall < ttl and 0 <= now.tick - self.tick < ttl


class Broker:
    """The local identity is configured by the server, never by a claim."""

    __slots__ = ('_lock', '_pending', '_sessions', '__signer', '__subject')

    def __init__(self, subject: str):
        if type(subject) is not str or subject not in _EXTERNAL:
            raise ValueError('unsupported pilot subject')
        self.__subject = subject
        self.__signer: hmac.HMAC | None = hmac.new(secrets.token_bytes(32), digestmod='sha256')
        self._lock = Lock()
        self._pending: dict[str, _Start] = {}
        self._sessions: dict[bytes, _Start] = {}

    def __ticket(self, jti: str, iat: int, nonce: str) -> str:
        if self.__signer is None:
            raise RuntimeError('pilot broker closed')
        external = _EXTERNAL[self.__subject]
        claims = f'{jti}.{_ISSUER}.{_AUDIENCE}.{external}.{iat}.{iat + _ASSERTION_TTL}.{nonce}'
        signer = self.__signer.copy()
        signer.update(claims.encode('ascii'))
        return f'{claims}.{signer.hexdigest()}'

    def issue(self, nonce: str) -> str:
        if not _valid_nonce(nonce):
            raise ValueError('invalid pilot nonce')
        with self._lock:
            now = _Start(time.time(), time.monotonic())
            if len(self._pending) + len(self._sessions) >= _CAPACITY:
                self._pending = {k: t for k, t in self._pending.items() if t.live(now, _ASSERTION_TTL)}
                self._sessions = {k: t for k, t in self._sessions.items() if t.live(now, _SESSION_TTL)}
                if len(self._pending) + len(self._sessions) >= _CAPACITY:
                    raise RuntimeError('pilot broker full')
            jti = secrets.token_hex(16)
            if jti in self._pending:
                raise RuntimeError('duplicate pilot assertion id')
            iat = int(now.wall)
            ticket = self.__ticket(jti, iat, nonce)
            self._pending[jti] = _Start(iat, now.tick)
            return ticket

    def exchange(self, ticket: str, nonce: str) -> str | None:
        if not _valid_nonce(nonce) or type(ticket) is not str or len(ticket) > 256 or not ticket.isascii():
            return None
        # Only use the leading jti for lookup. Rebuild every claim and the MAC
        # from trusted state and the expected nonce, rejecting alternate encodings.
        jti = ticket[:32]
        with self._lock:
            issued = self._pending.get(jti)
            if issued is None:
                return None
            if not hmac.compare_digest(ticket, self.__ticket(jti, int(issued.wall), nonce)):
                return None
            session = secrets.token_hex(32)
            key = _digest(session)
            now = _Start(time.time(), time.monotonic())
            del self._pending[jti]
            if not issued.live(now, _ASSERTION_TTL) or key in self._sessions:
                return None
            self._sessions[key] = now
            return session

    def _active(self, authorization: str | None, *, revoke: bool) -> bool:
        key = _session_id(authorization)
        if key is None:
            return False
        with self._lock:
            start = self._sessions.get(key)
            if start is None:
                return False
            live = start.live(_Start(time.time(), time.monotonic()), _SESSION_TTL)
            if revoke or not live:
                del self._sessions[key]
            return live

    def subject(self, authorization: str | None) -> str | None:
        return self.__subject if self._active(authorization, revoke=False) else None

    def revoke(self, authorization: str | None) -> bool:
        return self._active(authorization, revoke=True)

    def close(self) -> None:
        with self._lock:
            self.__signer = None
            self._pending.clear()
            self._sessions.clear()


def restrict(actor: Principal) -> Principal:
    """Intersect a freshly resolved policy; never infer rights from a session."""
    if (type(actor) is not Principal or type(actor.subject) is not str
            or actor.subject not in _EXTERNAL or 'manage_access' in actor.actions
            or any(g.group_id == ADMIN_GROUP for g in actor.grants)):
        raise ValueError('invalid pilot principal')

    scope = IPv4Network('10.10.10.0/24')
    grants = []
    for grant in actor.grants:
        actions = grant.actions & {'read', 'history'}
        if grant.vrf != 'core' or not actions:
            continue
        network = IPv4Network(grant.cidr)
        if network.overlaps(scope):
            # Overlapping IPv4 CIDRs are nested. Preserve each rule's department.
            clipped = network if network.subnet_of(scope) else scope
            grants.append(replace(grant, cidr=str(clipped), actions=actions))
    return replace(actor, grants=tuple(grants))
