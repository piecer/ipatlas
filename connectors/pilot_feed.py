"""Read a bounded, append-only local SQLite snapshot into the synthetic pilot."""

import sqlite3
from contextlib import closing
from hashlib import sha256
from ipaddress import IPv4Network
from itertools import count
from pathlib import Path
from stat import S_ISREG

from connectors.ingest import (
    MAX_BYTES, MAX_LINE, MAX_LINES, Rejected, Scope, _coverage, _decode, _event, _quarantine,
)

SOURCE_DDL = "CREATE TABLE feed(seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL)"
PILOT = ('pilot:core', 'PILOT-IPFIX', 'core', 'FLOW_SRC', IPv4Network('10.10.10.0/24'))
HANDLERS = {'events': _event, 'coverage': _coverage}


def _snapshot(path):
    # Require a closed, standalone file, not a live WAL database. as_uri quotes
    # filenames containing '?' or '#' rather than accepting caller URI options.
    path = Path(path).resolve(strict=True)
    info = path.stat()
    if not S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        raise ValueError('INVALID_SNAPSHOT')
    with path.open('rb') as stream:
        header = stream.read(20)
    if (header[18:20] != b'\x01\x01'
            or any(Path(str(path) + suffix).exists() for suffix in ('-wal', '-journal'))):
        raise ValueError('INVALID_SNAPSHOT')
    try:
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=1)) as source:
            source.execute('PRAGMA query_only=ON')
            source.execute('PRAGMA trusted_schema=OFF')
            # Bound even malformed SQLite records before materializing them in Python.
            source.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_LINE + 128)
            ticks = count()
            source.set_progress_handler(lambda: next(ticks) >= 2000, 1000)
            source.execute('BEGIN')
            ddl = source.execute("SELECT sql FROM sqlite_schema WHERE type='table' AND name='feed'").fetchone()
            if (not ddl or ''.join(ddl[0].lower().split()) != ''.join(SOURCE_DDL.lower().split())
                    or source.execute('PRAGMA quick_check(1)').fetchone() != ('ok',)):
                raise ValueError('INVALID_SNAPSHOT')
            rows = []
            digest = sha256()
            for seq, kind, payload in source.execute(
                    'SELECT seq,kind,payload FROM feed ORDER BY seq LIMIT ?', (MAX_LINES + 1,)):
                if seq != len(rows) + 1:
                    raise ValueError('INVALID_SEQUENCE')
                if seq > MAX_LINES or kind not in HANDLERS or not isinstance(payload, str):
                    raise ValueError('INVALID_SNAPSHOT')
                raw = payload.encode()
                if len(raw) > MAX_LINE:
                    raise ValueError('INVALID_SNAPSHOT')
                # Sequence is implicit; kind is one of two fixed tags. Frame
                # the original bytes so JSON-equivalent edits aren't invisible.
                digest.update(kind.encode() + len(raw).to_bytes(4, 'big') + raw)
                rows.append((kind, raw, digest.digest()))
            return rows
    except sqlite3.Error as exc:
        raise ValueError('INVALID_SNAPSHOT') from exc


def _apply(db, scope, rows, last, tainted):
    counts = dict(checkpoint=len(rows), accepted=0, duplicate=0, quarantined=0)
    for seq, (kind, raw, _) in enumerate(rows[last:], last + 1):
        try:
            row = _decode(raw)
            if tainted and kind == 'coverage' and row.get('quality') == 'COMPLETE':
                raise Rejected('FEED_TAINTED')
            status = HANDLERS[kind](db, scope, row)
        except Rejected as error:
            if not tainted:
                raise
            _quarantine(db, scope, error, seq, raw)
            status = 'quarantined'
        counts[status] += 1
    return counts


def consume(db, path) -> dict[str, int]:
    """Atomic batch or caller savepoint; use a READ COMMITTED tuple-row connection."""
    rows = _snapshot(path)
    with db.transaction():
        # Same lock order as ingest_file. The scope serializes even the first poll.
        db.execute('LOCK TABLE ipam.observation_event IN ROW EXCLUSIVE MODE')
        registered = db.execute('''SELECT scope_id,source,vrf,evidence_type,network,clock_timestamp()
                                   FROM ipam.observation_scope WHERE scope_id=%s FOR NO KEY UPDATE''',
                                (PILOT[0],)).fetchone()
        if not registered or registered[:5] != PILOT:
            raise ValueError('INVALID_PILOT_SCOPE')
        scope = Scope(*registered)
        saved = db.execute('''SELECT last_seq,prefix_sha256,tainted FROM ipam.feed_checkpoint
                              WHERE scope_id=%s''', (scope.scope_id,)).fetchone()
        last, prefix, tainted = saved or (0, None, False)
        if last and (last > len(rows) or rows[last - 1][2] != prefix):
            raise ValueError('CHANGED_PREFIX')
        if last == len(rows):
            return dict(checkpoint=last, accepted=0, duplicate=0, quarantined=0)

        # A bad row can follow a completion. Undo the whole suffix on the first
        # rejection, then replay it once with all completions fenced, forever
        # for this prefix. Retain positive evidence and explicit outage reports.
        if not tainted:
            try:
                with db.transaction():
                    counts = _apply(db, scope, rows, last, False)
            except Rejected:
                tainted = True
        if tainted:
            counts = _apply(db, scope, rows, last, True)
        db.execute('''INSERT INTO ipam.feed_checkpoint(scope_id,last_seq,prefix_sha256,tainted)
                      VALUES (%s,%s,%s,%s) ON CONFLICT (scope_id) DO UPDATE SET
                      last_seq=excluded.last_seq, prefix_sha256=excluded.prefix_sha256,
                      tainted=excluded.tainted''', (scope.scope_id, len(rows), rows[-1][2], tainted))
    return counts
