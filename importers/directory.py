"""Apply a complete synthetic organization snapshot without committing the caller's work."""
import csv
import os
import unicodedata
from datetime import UTC, datetime
from typing import BinaryIO

from importers.ledger import IDENTIFIER, MAX_LINE_BYTES


HEADER = ['code', 'name', 'parent_code']
MAX_ROWS = 256


def _read(source: BinaryIO):
    rows = {}
    line = 0
    while raw := source.readline(MAX_LINE_BYTES + 1):
        line += 1
        if len(raw) > MAX_LINE_BYTES or line > MAX_ROWS + 1:
            raise ValueError('DIRECTORY_LIMIT')
        if not isinstance(raw, bytes) or b'\r' in raw.removesuffix(b'\r\n'):
            raise ValueError('INVALID_CSV')
        try:
            fields = next(csv.reader([raw.decode('utf-8')], strict=True))
        except (UnicodeDecodeError, csv.Error):
            raise ValueError('INVALID_CSV') from None
        if line == 1:
            if fields != HEADER:
                raise ValueError('INVALID_HEADER')
            continue
        if len(fields) != len(HEADER):
            raise ValueError('INVALID_CSV')
        code, name, parent = fields
        if not IDENTIFIER.fullmatch(code) or (parent and not IDENTIFIER.fullmatch(parent)):
            raise ValueError('INVALID_DEPARTMENT')
        if code in rows:
            raise ValueError('DUPLICATE_DEPARTMENT')
        display = unicodedata.normalize('NFKC', name)
        if (not 1 <= len(name) <= 128 or not name.isprintable() or name.strip() != name
                or display.lstrip().startswith(('=', '+', '-', '@')) or any(c in display for c in '<>"')):
            raise ValueError('INVALID_NAME')
        rows[code] = (name, parent or None)
    if not rows:
        raise ValueError('EMPTY_INPUT')
    # Allow forward references, but every chain must end at a root in this file.
    checked = set()
    for code in rows:
        path = set()
        node = code
        while node is not None and node not in checked:
            if node not in rows:
                raise ValueError('MISSING_PARENT')
            if node in path:
                raise ValueError('DEPARTMENT_CYCLE')
            path.add(node)
            node = rows[node][1]
        checked.update(path)
    return rows


def _current(cur):
    # The exclusion constraint admits at most one open interval per code.
    current = {}
    for code, name, history_name, parent, start in cur.execute('''
            SELECT d.code, d.name, h.name, h.parent_code, h.valid_from
            FROM ipam.department d LEFT JOIN ipam.department_history h
              ON d.code = h.code AND h.valid_to IS NULL
            WHERE d.deleted_at IS NULL LIMIT %s''', (MAX_ROWS + 1,)):
        if name != history_name:
            raise ValueError('INCONSISTENT_HISTORY')
        current[code] = (name, parent, start)
    return current


def _apply(cur, rows, at):
    cur.execute('LOCK TABLE ipam.department, ipam.department_history IN SHARE ROW EXCLUSIVE MODE')
    current = _current(cur)
    if current.keys() - rows.keys():
        raise ValueError('INCOMPLETE_DIRECTORY')
    new = [code for code in rows if code not in current]
    # Deletion closes an interval without opening a successor, but still
    # advances the revision of the entire directory.
    latest_open = max((value[2] for value in current.values()), default=None)
    latest, reused = cur.execute('''SELECT greatest(max(deleted_at), %s::timestamptz), bool_or(code=ANY(%s))
                                    FROM ipam.department WHERE deleted_at IS NOT NULL''',
                                 (latest_open, new)).fetchone()
    if reused:
        raise ValueError('RETIRED_DEPARTMENT')
    changed = [code for code in current if rows[code] != current[code][:2]]
    if latest is not None and (at < latest or (at == latest and (changed or new))):
        raise ValueError('STALE_DIRECTORY')

    # Create all referenced keys before opening any history interval.
    if new:
        cur.executemany('INSERT INTO ipam.department(code, name) VALUES (%s, %s)',
                        [(code, rows[code][0]) for code in new])
    if changed:
        cur.execute('UPDATE ipam.department_history SET valid_to=%s WHERE code=ANY(%s) AND valid_to IS NULL',
                    (at, changed))
        if cur.rowcount != len(changed):
            raise RuntimeError('HISTORY_CLOSE_MISMATCH')
        cur.executemany('UPDATE ipam.department SET name=%s WHERE code=%s',
                        [(rows[code][0], code) for code in changed if rows[code][0] != current[code][0]])
    if new or changed:
        versions = [(code, *rows[code], at) for code in new + changed]
        cur.executemany('''INSERT INTO ipam.department_history(code, name, parent_code, valid_from)
                           VALUES (%s, %s, %s, %s)''', versions)
        current.update((code, (name, parent, start)) for code, name, parent, start in versions)
        if _current(cur) != current:
            raise RuntimeError('DIRECTORY_MISMATCH')
    return dict(inserted=len(new), changed=len(changed), unchanged=len(rows) - len(new) - len(changed),
                rows=len(rows))


def sync_directory(db, source: BinaryIO, effective_at: datetime) -> dict[str, int]:
    """Apply 1–256 UTF-8 rows to a disposable ledger; the caller owns commit.

    Replays at the latest change instant must agree exactly. A later identical
    snapshot is a no-op and does not create an artificial history boundary.
    """
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise ValueError('IPAM_DISPOSABLE=yes required')
    if not isinstance(effective_at, datetime) or effective_at.utcoffset() is None:
        raise ValueError('INVALID_EFFECTIVE_AT')
    try:
        at = effective_at.astimezone(UTC)
    except OverflowError:
        raise ValueError('INVALID_EFFECTIVE_AT') from None
    rows = _read(source)

    from psycopg.pq import TransactionStatus
    from psycopg.rows import tuple_row

    if db.autocommit and db.info.transaction_status == TransactionStatus.IDLE:
        raise ValueError('CALLER_TRANSACTION_REQUIRED')
    with db.cursor(row_factory=tuple_row) as cur:
        # Start the caller's implicit transaction if idle. transaction() below
        # must be a savepoint even on a freshly opened connection.
        now, isolation = cur.execute("SELECT clock_timestamp(), current_setting('transaction_isolation')").fetchone()
        if at > now:
            raise ValueError('FUTURE_DIRECTORY')
        # At stronger isolation an older caller snapshot can miss a writer
        # that committed while this transaction waited for the table locks.
        if isolation != 'read committed':
            raise ValueError('READ_COMMITTED_REQUIRED')
        with db.transaction():
            return _apply(cur, rows, at)
