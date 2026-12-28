"""Strict v2 inputs and short-lived, opaque, single-server continuation tokens."""
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
import re
from secrets import token_urlsafe
from threading import Lock
from time import monotonic

from observation import _time


class Problem(Exception):
    def __init__(self, status=422, code='INVALID_INPUT'):
        super().__init__(code)
        self.status = status
        self.code = code


def check_keys(params, required, optional=()):
    if not set(required) <= params.keys() <= (set(required) | set(optional)):
        raise Problem()
    for value in params.values():
        if not 0 < len(value) <= 128 or not value.isprintable() or value != value.strip():
            raise Problem()


def timestamp(text):
    try:
        return _time(text)
    except ValueError as exc:
        raise Problem() from exc


def host(text):
    try:
        return IPv4Address(text)
    except ValueError as exc:
        raise Problem() from exc


def network(text, max_prefix=32):
    if not isinstance(text, str):
        raise Problem()
    try:
        net = IPv4Network(text)
    except ValueError as exc:
        raise Problem() from exc
    if str(net) != text or net.prefixlen > max_prefix:
        raise Problem()
    return net


@dataclass(frozen=True)
class AddressQuery:
    vrf: str
    network: IPv4Network
    single: bool
    as_of: datetime | None
    department_code: str | None
    allocation: str | None
    activity: str | None
    limit: int

    @classmethod
    def parse(cls, params):
        single = 'ip' in params
        check_keys(params, ('vrf', 'ip' if single else 'cidr'),
                   ('as_of', 'department_code', 'allocation', 'activity', 'limit'))
        net = IPv4Network(host(params['ip'])) if single else network(params['cidr'])
        limit = params.get('limit', '500')
        allocation, activity = params.get('allocation'), params.get('activity')
        if (not re.fullmatch('[1-9][0-9]{0,2}', limit) or int(limit) > 500
                or allocation not in (None, 'ASSIGNED', 'FREE', 'BLOCKED', 'RESERVED')
                or activity not in (None, 'SEEN', 'QUIET', 'UNKNOWN')):
            raise Problem()
        return cls(params['vrf'], net, single, timestamp(params['as_of']) if 'as_of' in params else None,
                   params.get('department_code'), allocation, activity, int(limit))


class Cursors:
    """Keep context off the wire. Never hold a connection between HTTP requests."""
    def __init__(self, size=2048, ttl=120, clock=monotonic):
        self._items = OrderedDict()
        self._lock = Lock()
        self._size = size
        self._ttl = ttl
        self._clock = clock

    def issue(self, scope, query, revision, instant, last_ip):
        token = token_urlsafe(32)
        with self._lock:
            self._items[token] = (self._clock() + self._ttl, (scope, query, revision), instant, last_ip)
            if len(self._items) > self._size:
                self._items.popitem(last=False)
        return token

    def position(self, token, scope, query):
        with self._lock:
            saved = self._items.get(token)
            if not saved or saved[0] <= self._clock() or saved[1][:2] != (scope, query):
                raise Problem(409, 'CURSOR_STALE')
            return saved[2], saved[3]

    def resume(self, token, scope, query, revision):
        with self._lock:
            saved = self._items.get(token)
            if not saved or saved[0] <= self._clock() or saved[1] != (scope, query, revision):
                raise Problem(409, 'CURSOR_STALE')
            return saved[2], saved[3]
