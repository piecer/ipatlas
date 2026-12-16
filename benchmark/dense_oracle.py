"""Independent counts for every S4 VRF, department and state, including the short tail."""
from collections import Counter
from functools import lru_cache

from benchmark.generate import _rows_per_block


@lru_cache(maxsize=512)
def _block(offset, owner, length, updates):
    result = Counter()
    for i, raw in enumerate(_rows_per_block(offset)[:length]):
        host, state, code = raw.decode('ascii').strip().split(',')
        department = code or owner
        using = department if state == 'ASSIGNED' else None
        # Initial events are every 64th host starting at .2. Updates rotate
        # through the measured /24 starting at .2; later cycles change time only.
        activity = 'SEEN' if int(host) % 64 == 2 or (i - 2) % 256 < updates else 'QUIET'
        result[owner, using, department, state, activity] += 1
    return tuple(result.items())


def expected(size, updates):
    totals = Counter()
    for v, (vrf, first_owner) in enumerate(zip(('core', 'lab', 'edge', 'dr'), ('IDC', 'LAB', 'BIZ', 'QA'), strict=True)):
        for block, start in enumerate(range(0, size, 256)):
            owner = first_owner if start < 65536 else 'NET'
            written = min(updates, 256) if vrf == 'core' and block == 10 else 0
            for key, count in _block((block + 17 * v) % 64, owner, min(size - start, 256), written):
                totals[vrf, *key] += count
    return totals
