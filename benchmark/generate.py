"""Stream a deterministic synthetic IPv4 inventory CSV on stdout."""

import argparse
import sys
from collections.abc import Iterator
from functools import lru_cache

HEADER = b"vrf,ip,allocation,department_code\n"
SPACE = 1 << 24  # 10.0.0.0/8 per VRF


@lru_cache(maxsize=64)
def _rows_per_block(offset: int) -> tuple[bytes, ...]:
    """Cache only the 64 possible sets of host and attribute suffixes."""
    rows = [b"0,BLOCKED,\n"]
    for host in range(1, 255):
        # 73 and 254 are coprime, so every bucket occurs exactly once.
        bucket = ((host - 1) * 73 + offset) % 254
        owner = (offset + (host % 16 == 0)) % 64 + 1
        if bucket < 180:
            attr = f"ASSIGNED,D{owner:04d}"
        elif bucket < 192:
            attr = f"RESERVED,D{owner:04d}"
        else:
            attr = "FREE,"
        rows.append(f"{host},{attr}\n".encode("ascii"))
    rows.append(b"255,BLOCKED,\n")
    return tuple(rows)


def chunks(rows: int, vrfs: int) -> Iterator[bytes]:
    """Distribute rows as evenly as possible, then emit up to 256 rows per chunk."""
    if not 1 <= vrfs <= 64:
        raise ValueError("vrfs must be in 1..64")
    if not 1 <= rows <= vrfs * SPACE:
        raise ValueError(f"rows must be in 1..{vrfs * SPACE} for {vrfs} VRFs")
    yield HEADER
    base, extra = divmod(rows, vrfs)
    for vrf in range(vrfs):
        size = base + (vrf < extra)
        for first in range(0, size, 256):
            prefix = f"b{vrf:03d},10.{first >> 16}.{(first >> 8) & 255}.".encode("ascii")
            suffixes = _rows_per_block(((first >> 8) + 17 * vrf) % 64)
            yield prefix + prefix.join(suffixes[:size - first])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=1024, help="total rows (default 1024)")
    parser.add_argument("--vrfs", type=int, default=4, help="VRFs to distribute across (default 4)")
    args = parser.parse_args()
    try:
        for chunk in chunks(args.rows, args.vrfs):
            sys.stdout.buffer.write(chunk)
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
