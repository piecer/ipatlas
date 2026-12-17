"""Login attempt ledger. Transactions belong to the caller, not the verifier."""
from datetime import timedelta
from hashlib import sha256
from ipaddress import IPv6Address, ip_address
from unicodedata import normalize
from uuid import UUID, uuid4

from psycopg.pq import TransactionStatus

from api.inputs import Problem

_PENDING = timedelta(seconds=60)
_WINDOW = timedelta(seconds=900)


def _transaction(db):
    # A pinned snapshot can miss the previous lock holder's committed reservation.
    if (db.execute('SHOW transaction_isolation').fetchone() != ('read committed',)
            or db.info.transaction_status != TransactionStatus.INTRANS):
        raise Problem(429, 'AUTH_BUSY')


def _now(db):
    return db.execute('SELECT clock_timestamp()').fetchone()[0]


def reserve(db, username: str, source: str) -> UUID | None:
    """Commit this short transaction before running any password work."""
    attempt_id = uuid4()
    name = normalize('NFKC', username).strip().casefold()
    name_hash = sha256(b'user:' + name.encode('utf-8', 'replace')).digest()
    address = ip_address(source)
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    source_hash = sha256(b'ip:' + address.packed).digest()
    _transaction(db)
    # Serialize admission across all buckets, including the last global slot.
    # EXCLUSIVE also waits for finalizers' row locks but allows plain readers.
    db.execute('LOCK TABLE ipam.login_attempt IN EXCLUSIVE MODE')
    now = _now(db)
    db.execute('''DELETE FROM ipam.login_attempt
                  WHERE reserved_at <= %s OR (pending AND reserved_at <= %s)''',
               (now - _WINDOW, now - _PENDING))
    inserted = db.execute('''
        INSERT INTO ipam.login_attempt(attempt_id, username_hash, source_hash, reserved_at)
        SELECT %s, %s, %s, %s FROM ipam.login_attempt
        HAVING count(*) < 10000
           AND count(*) FILTER (WHERE username_hash = %s) < 10
           AND count(*) FILTER (WHERE source_hash = %s) < 50
    ''', (attempt_id, name_hash, source_hash, now, name_hash, source_hash))
    return attempt_id if inserted.rowcount == 1 else None


def finish(db, attempt_id: UUID, success: bool) -> bool:
    """Only a live, single-use reservation can authorize session issuance."""
    _transaction(db)
    # Sample the wall clock only after waiting for any competing writer.
    db.execute('SELECT 1 FROM ipam.login_attempt WHERE attempt_id = %s FOR UPDATE', (attempt_id,))
    change = ('DELETE FROM ipam.login_attempt' if success else
              'UPDATE ipam.login_attempt SET pending = false')
    changed = db.execute(change + ' WHERE attempt_id = %s AND pending AND reserved_at > %s',
                         (attempt_id, _now(db) - _PENDING))
    return changed.rowcount == 1
