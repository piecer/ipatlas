"""Argon2id passwords; never normalize, trim or truncate submitted text."""
import re
from threading import BoundedSemaphore

from argon2 import PasswordHasher
from argon2.exceptions import HashingError, InvalidHashError, VerificationError
from argon2.profiles import RFC_9106_LOW_MEMORY

from api.inputs import Problem

_HASHER = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)
_SLOTS = BoundedSemaphore(2)
# Argon2 takes its work factors from the record, not from the verifier. Accept
# only our exact profile, with canonical unpadded base64 for 16 and 32 bytes.
_PREFIX = '$argon2id$v=19$m=65536,t=3,p=4$'
_RECORD = re.compile(re.escape(_PREFIX) + r'[A-Za-z0-9+/]{21}[AQgw]\$[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]')
_DUMMY = _PREFIX + 'A' * 22 + '$' + 'A' * 43  # public zero salt and digest


def _work(operation, *args):
    if not _SLOTS.acquire(blocking=False):
        raise Problem(429, 'AUTH_BUSY')
    try:
        return operation(*args)
    except (HashingError, MemoryError, OSError):
        pass  # Raise outside the handler to discard native exception details.
    finally:
        _SLOTS.release()
    raise Problem(429, 'AUTH_BUSY')


def _validated(password: str) -> bytes | None:
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        return None
    if '\0' in password or password.isspace():
        return None
    try:
        data = password.encode('utf-8')
    except UnicodeEncodeError:
        return None
    return data if len(data) <= 512 else None


def validate(password: str) -> bytes:
    data = _validated(password)
    if data is None:
        raise Problem(422, 'PASSWORD_POLICY')
    return data


def encode(password: str) -> str:
    return _work(_HASHER.hash, validate(password))


def verify(encoded_or_None: str | None, password: str) -> bool:
    data = _validated(password)
    eligible = (data is not None and isinstance(encoded_or_None, str)
                and _RECORD.fullmatch(encoded_or_None) is not None)
    try:
        matched = _work(_HASHER.verify, encoded_or_None if eligible else _DUMMY, data or b'')
    except (InvalidHashError, VerificationError):
        return False
    return eligible and matched
