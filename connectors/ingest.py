"""Load one local, operator-bound observation file into PostgreSQL."""

import argparse
import hashlib
import io
import json
import os
import re
import sys
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from stat import S_ISREG
from typing import NamedTuple

from observation import _text, _time

MAX_BYTES = 8 * 1024 * 1024
MAX_LINES = 10_000
MAX_LINE = 4096


class Scope(NamedTuple):
    scope_id: str
    source: str
    vrf: str
    evidence_type: str
    network: IPv4Network
    received_at: datetime


class Rejected(ValueError):
    """A row error, as opposed to a file/transaction failure."""

    def __init__(self, reason: str, related_scope=None, earliest=None):
        super().__init__(reason)
        self.related_scope = related_scope
        self.earliest = earliest


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("repeated key")
    return result


def _decode(raw: bytes) -> dict:
    if len(raw) > MAX_LINE:
        raise Rejected("LINE_TOO_LONG")
    try:
        row = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(row, dict):
            raise TypeError("object required")
        for field, value in row.items():
            if field == "schema_version":
                if type(value) is not int or value != 1:
                    raise ValueError("invalid schema version")
                continue
            if "\x00" in _text(value, field) or len(value.encode()) > 256:
                raise ValueError("invalid text")
        return row
    except (TypeError, ValueError, RecursionError) as exc:
        raise Rejected("INVALID_ROW") from exc


def _event_values(scope: Scope, row: dict):
    fields = {"vrf", "source", "event_id", "ip", "observed_at"}
    if row.keys() - {"evidence_type", "schema_version", "scope_id"} != fields:
        raise Rejected("INVALID_ROW")
    if (row["vrf"] != scope.vrf or row["source"] != scope.source
            or row.get("scope_id", scope.scope_id) != scope.scope_id
            or row.get("evidence_type", scope.evidence_type) != scope.evidence_type):
        raise Rejected("OUT_OF_SCOPE")
    try:
        ip = IPv4Address(row["ip"])
        observed = _time(row["observed_at"])
    except ValueError as exc:
        raise Rejected("INVALID_ROW") from exc
    if observed > scope.received_at:
        raise Rejected("FUTURE")
    if ip not in scope.network:
        raise Rejected("OUT_OF_SCOPE")
    return ip, observed


def _event(db, scope: Scope, row: dict):
    ip, observed = _event_values(scope, row)
    addr = db.execute(
        "SELECT id FROM ipam.address WHERE vrf=%s AND ip=%s", (scope.vrf, ip)
    ).fetchone()
    if not addr:
        raise Rejected("UNKNOWN_ADDRESS")
    inserted = db.execute(
        """INSERT INTO ipam.observation_event
           (address_id,source,event_id,observed_at,scope_id,evidence_type,received_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (source,event_id) DO NOTHING RETURNING address_id""",
        (addr[0], scope.source, row["event_id"], observed, scope.scope_id,
         scope.evidence_type, scope.received_at),
    ).fetchone()
    if inserted:
        return "accepted"
    # New statement: READ COMMITTED can now see the concurrent key owner.
    old = db.execute(
        """SELECT address_id, observed_at, scope_id, evidence_type
           FROM ipam.observation_event WHERE source=%s AND event_id=%s""",
        (scope.source, row["event_id"]),
    ).fetchone()
    if not old:
        raise RuntimeError("MISSING_KEY_OWNER")
    return _replay(scope, old, addr[0], observed)


def _replay(scope, old, address_id, observed):
    old_observed = old[1].astimezone(UTC)
    if (old[0] != address_id or old_observed != observed
            or old[2] != scope.scope_id or old[3] != scope.evidence_type):
        raise Rejected("KEY_CONFLICT", old[2], min(observed, old_observed))
    return "duplicate"


def _coverage_values(scope: Scope, row: dict, *, bound: bool):
    fields = {"start_at", "end_at", "completed_at", "quality", "reason"}
    if bound:
        if row.get("scope_id") != scope.scope_id:
            raise Rejected("OUT_OF_SCOPE")
        fields.add("scope_id")
    if row.keys() != fields:
        raise Rejected("INVALID_ROW")
    try:
        start, end, done = (_time(row[key]) for key in ("start_at", "end_at", "completed_at"))
    except ValueError as exc:
        raise Rejected("INVALID_ROW") from exc
    if not start <= end <= done:
        raise Rejected("INVALID_INTERVAL")
    if done > scope.received_at:
        raise Rejected("FUTURE")
    quality, reason = row["quality"], row["reason"]
    if (quality not in {"COMPLETE", "OUTAGE", "SAMPLED", "DELAYED", "INVALID"}
            or (quality == "COMPLETE") != (reason == "OK")
            or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", reason)):
        raise Rejected("INVALID_QUALITY")
    return start, end, done, quality, reason


def _coverage(db, scope: Scope, row: dict, *, bound: bool = False):
    key = _coverage_values(scope, row, bound=bound)
    inserted = db.execute(
        """INSERT INTO ipam.coverage_interval
           (scope_id,start_at,end_at,completed_at,quality,reason,received_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING scope_id""",
        (scope.scope_id, *key, scope.received_at),
    ).fetchone()
    return "accepted" if inserted else "duplicate"


def _bound_coverage(db, scope: Scope, row: dict):
    return _coverage(db, scope, row, bound=True)


def _quarantine(db, scope: Scope, error: Rejected, number: int, raw: bytes):
    # A damaged row may belong anywhere in the current evidence window. Keep
    # the original alert timestamp on retry. Do not persist the raw line.
    fingerprint = hashlib.sha256(raw).digest()
    scopes = {scope.scope_id}
    if error.related_scope is not None:
        scopes.add(error.related_scope)
    for affected in sorted(scopes):
        db.execute(
            """WITH fault AS (
                   INSERT INTO ipam.observation_quarantine
                       (scope_id,reason,fingerprint,line_no,received_at)
                   VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING
                   RETURNING scope_id,reason,received_at
               )
               INSERT INTO ipam.coverage_interval
                   (scope_id,start_at,end_at,completed_at,quality,reason,received_at)
               SELECT scope_id, least(received_at - interval '720 hours', %s::timestamptz),
                      received_at, received_at, 'INVALID', reason, received_at
               FROM fault ON CONFLICT DO NOTHING""",
            (affected, str(error), fingerprint, number, scope.received_at, error.earliest),
        )


def _checked_batch(data: bytes) -> bytes:
    if type(data) is not bytes:
        raise ValueError("INVALID_BATCH")
    if len(data) > MAX_BYTES or data.count(b"\n") + int(not data.endswith(b"\n")) > MAX_LINES:
        raise ValueError("FILE_TOO_LARGE")
    return data


def _open_batch(path, flags):
    # A FIFO substituted after lstat must not wait for a writer while the DB is open.
    return os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY)


def _file_version(info):
    if not S_ISREG(info.st_mode):
        raise OSError("expected a regular file")
    # Ignore access time: reading the file can change it.
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_batch(path) -> bytes:
    """Read a regular local file once, without decoding or normalizing its rows."""
    path = Path(path)
    expected = _file_version(path.lstat())
    with open(path, "rb", buffering=0, opener=_open_batch) as stream:
        opened = os.fstat(stream.fileno())
        if _file_version(opened) != expected:
            raise OSError("input changed before reading")
        data = stream.read(min(opened.st_size, MAX_BYTES) + 1)
        if (_file_version(os.fstat(stream.fileno())) != expected or _file_version(path.lstat()) != expected
                or data is None or len(data) != min(opened.st_size, MAX_BYTES + 1)):
            raise OSError("input changed or incomplete read")
    return _checked_batch(data)


def _handler(kind: str, *, bound_coverage: bool = False):
    coverage = _bound_coverage if bound_coverage else _coverage
    handler = {"events": _event, "coverage": coverage}.get(kind)
    if handler is None:
        raise ValueError("INVALID_KIND")
    return handler


def ingest_file(db, path, *, scope_id: str, kind: str = "events") -> dict[str, int]:
    """Atomic file or savepoint. Use a READ COMMITTED tuple-row connection."""
    handler = _handler(kind)
    return _ingest(db, read_batch(path), scope_id, handler)


def ingest_batch(db, data: bytes, *, scope_id: str, kind: str = "events",
                 bound_coverage: bool = False) -> dict[str, int]:
    """Atomic batch or savepoint on a READ COMMITTED tuple-row connection.

    With bound_coverage, each coverage row must name the registered scope.
    """
    handler = _handler(kind, bound_coverage=bound_coverage)
    return _ingest(db, _checked_batch(data), scope_id, handler)


def _lines(data: bytes):
    for number, line in enumerate(io.BytesIO(data), 1):
        yield number, line.removesuffix(b"\n").removesuffix(b"\r")


def _ingest(db, data: bytes, scope_id: str, handler) -> dict[str, int]:
    counts = {"accepted": 0, "duplicate": 0, "quarantined": 0}
    with db.transaction():
        # Acquire before scope/quality locks, including when the first row is
        # quarantined. Approval takes SHARE here before locking its target.
        db.execute("LOCK TABLE ipam.observation_event IN ROW EXCLUSIVE MODE")
        registered = db.execute(
            """SELECT scope_id,source,vrf,evidence_type,network,clock_timestamp()
               FROM ipam.observation_scope WHERE scope_id=%s FOR SHARE""",
            (scope_id,),
        ).fetchone()
        if not registered:
            raise ValueError("UNKNOWN_SCOPE")
        scope = Scope(*registered)
        for number, raw in _lines(data):
            try:
                status = handler(db, scope, _decode(raw))
            except Rejected as error:
                _quarantine(db, scope, error, number, raw)
                status = "quarantined"
            counts[status] += 1
    return counts


def main() -> int:
    import psycopg

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--kind", choices=("events", "coverage"), default="events")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if os.getenv("IPAM_DISPOSABLE") != "yes":
        parser.error("IPAM_DISPOSABLE=yes required for synthetic imports")
    try:
        with psycopg.connect() as db:
            # The disposable flag alone must not authorize unbound coverage
            # against a dedicated account database, even before migration 017.
            (audited, accounts), = db.execute("""SELECT to_regclass('ipam.observation_audit') IS NOT NULL,
                    to_regclass('ipam.login_profile') IS NOT NULL""").fetchall()
            if audited or (accounts and db.execute('SELECT local_only FROM ipam.login_profile').fetchall() != [(True,)]):
                parser.error('Use ops.observations for dedicated account databases')
            result = ingest_file(db, args.path, scope_id=args.scope, kind=args.kind)
    except (OSError, ValueError, RuntimeError, psycopg.Error) as exc:
        code = str(exc) if str(exc) in {"FILE_TOO_LARGE", "UNKNOWN_SCOPE"} else "IMPORT_FAILED"
        print(code, file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result["quarantined"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
