"""Read-only reconciliation of the pilot legacy extract against effective ledger ownership."""
import csv
from collections import Counter
from io import BytesIO
from ipaddress import IPv4Address, IPv4Network

NETWORK = IPv4Network('10.10.10.0/24')
HEADER = ['vrf', 'ip', 'allocation', 'department_code']
STATES = {'A': 'ASSIGNED', 'R': 'RESERVED', 'X': 'BLOCKED', 'F': 'FREE'}
# Frozen synthetic source. No calls to the ledger or the seed's state/ownership functions.
LEGACY = (
    'XAAAFRAAFARAAFAA' 'FAAAARAAFAAFARAA' 'FAAFARAAFAAFAAAA' 'RAAFAAFARAAFAAFA'
    'AAAFAAFAAAARAAFA' 'AFARAAFAAFAAAAFA' 'AFAAAARAAFAAFARA' 'AFAAFAAAARAAFAAF'
    'ARAAFAAFARAAFAAF' 'AAAARAAFAAFARAAF' 'AAFAAAAFAAFAAAAR' 'AAFAAFARAAFAAFAA'
    'AAFAAFAAAARAAFAA' 'FARAAFAAFAAAARAA' 'FAAFARAAFAAFARAA' 'FAAFAAAARAAFAAFX'
)


def legacy_snapshot():
    """Two discrepant values, a conflicting key and a foreign VRF are deliberate."""
    lines = [','.join(HEADER)]
    for index, state in enumerate(LEGACY):
        code = {2: 'SEC', 3: 'DEV', 10: 'NET'}.get(index, 'IDC' if index < 128 else 'BIZ')
        allocation = 'RESERVED' if index == 8 else STATES[state]
        lines.append(f'core,{NETWORK[index]},{allocation},{code}')
    lines.extend(('core,10.10.10.12,FREE,IDC', 'lab,10.10.10.2,ASSIGNED,LAB'))
    return BytesIO(('\n'.join(lines) + '\n').encode('ascii'))


def _read(source):
    lines = []
    for number in range(514):
        raw = source.readline(513)
        if not raw:
            break
        if len(raw) > 512 or number > 512:
            raise ValueError('snapshot limit')
        try:
            row = next(csv.reader([raw.decode('utf-8')], strict=True))
        except (csv.Error, UnicodeError) as exc:
            raise ValueError('invalid snapshot') from exc
        if len(row) != len(HEADER) or (not number and row != HEADER):
            raise ValueError('invalid snapshot')
        if number:
            lines.append(row)
    if not lines:
        raise ValueError('empty snapshot')
    return lines


def compare(source, rows, departments):
    """Require one complete block's authority before calling. Never trust the CSV as a grant."""
    local = {}
    for row in rows:
        ip = IPv4Address(row['ip'])
        if row['vrf'] != 'core' or ip not in NETWORK or ip in local:
            raise ValueError('unexpected ledger key')
        local[ip] = (row['allocation'], row['department_code'])
    lines = _read(source)
    counts = Counter((v, ip) for v, ip, _, _ in lines)
    incoming = {}
    rejected = Counter()
    for vrf, address, state, code in lines:
        try:
            ip = IPv4Address(address)
        except ValueError:
            rejected['INVALID_IP'] += 1
            continue
        if vrf != 'core' or ip not in NETWORK:
            rejected['OUT_OF_SCOPE'] += 1
        elif counts[vrf, address] != 1:
            rejected['DUPLICATE_KEY'] += 1
        elif state not in STATES.values():
            rejected['INVALID_ALLOCATION'] += 1
        elif not code and state in ('ASSIGNED', 'RESERVED'):
            rejected['MISSING_DEPARTMENT'] += 1
        elif code and code not in departments:
            rejected['UNKNOWN_DEPARTMENT'] += 1
        else:
            incoming[ip] = (state, code or None)
    issues = []
    matched = 0
    for ip in sorted(local.keys() | incoming.keys()):
        if ip not in local:
            reason = 'ONLY_SOURCE'
        elif ip not in incoming:
            reason = 'ONLY_LEDGER'
        else:
            state, code = incoming[ip]
            actual, owner = local[ip]
            if state == actual and code == owner:
                matched += 1
                continue
            reason = ('ALLOCATION_AND_DEPARTMENT' if state != actual and code != owner else
                      'ALLOCATION' if state != actual else 'DEPARTMENT')
        issues.append(dict(ip=str(ip), reason=reason))
    return dict(source_rows=len(lines), ledger_rows=len(local), matched=matched,
                rejected=sum(rejected.values()), quarantine=dict(rejected), issues=issues,
                differences=dict(Counter(r['reason'] for r in issues)))
