"""Compare anonymized R1 planning inputs offline. No data access or authorization."""
import json
import sys
from ipaddress import IPv4Network

from workflow import pools, space

# Global AccessState counts include the protected group and administrator.
# The last three limits apply only to the one VRF under consideration.
LIMITS = {'vrfs': 128, 'groups': 64, 'users': 128, 'departments': 256, 'grants': 128,
          'management_networks': 1, 'roots': pools.ROOT_LIMIT, 'leaves': pools.LIMIT}
COUNTS = LIMITS.keys() | {'expected_keys'}
NETWORKS = ('management_cidr', 'read_cidr', 'delegation_cidr', 'source_cidr', 'verify_cidr')
MAX_BYTES = 4096


def _network(text):
    if type(text) is not str:
        raise ValueError('expected IPv4 CIDR')
    net = IPv4Network(text)
    if str(net) != text:
        raise ValueError('noncanonical CIDR')
    return net


def _capacity(plan, managed, read, delegation):
    remaining = {key: limit - plan[key] for key, limit in LIMITS.items()}
    issues = [key.upper() + '_LIMIT' for key, left in remaining.items() if left < 0]
    # Necessary conditions for an account reader and a delegated source, not
    # proof of membership, an actual grant or a particular pool partition.
    for key, minimum, reason in (
        ('vrfs', 1, 'NO_VRF'), ('management_networks', 1, 'NO_MANAGEMENT_NETWORK'),
        ('users', 2, 'NO_DATA_USER'), ('groups', 2, 'NO_DATA_GROUP'), ('grants', 1, 'NO_GRANT'),
        ('departments', 1, 'NO_DEPARTMENT'), ('roots', 1, 'NO_ROOT'), ('expected_keys', 1, 'EMPTY_SAMPLE'),
    ):
        if plan[key] < minimum:
            issues.append(reason)
    if plan['expected_keys'] > read.num_addresses:
        issues.append('KEYS_EXCEED_READ')
    if plan['leaves'] < plan['roots']:
        issues.append('FEWER_LEAVES_THAN_ROOTS')
    # One exact delegated leaf; the rest each need at least one other address.
    if delegation.subnet_of(managed) and plan['leaves'] - 1 > managed.num_addresses - delegation.num_addresses:
        issues.append('LEAVES_EXCEED_SPACE')
    return remaining, issues


def assess(plan):
    if type(plan) is not dict or plan.keys() != COUNTS.union(NETWORKS):
        raise ValueError('expected one complete plan')
    if any(type(plan[k]) is not int or not 0 <= plan[k] <= 2**32 for k in COUNTS):
        raise ValueError('invalid count')
    managed, read, delegation, source, verify = (_network(plan[k]) for k in NETWORKS)
    remaining, issues = _capacity(plan, managed, read, delegation)
    if not read.subnet_of(managed):
        issues.append('READ_OUTSIDE_MANAGEMENT')
    if not delegation.subnet_of(managed):
        issues.append('DELEGATION_OUTSIDE_MANAGEMENT')
    if delegation.num_addresses > space.MAX_ENROLLMENT:
        issues.append('DELEGATION_TOO_WIDE')
    if not source.subnet_of(delegation):
        issues.append('SOURCE_OUTSIDE_DELEGATION')
    # inspect-source reads every host in each intersecting /24, even for a /32.
    window = source.supernet(new_prefix=24) if source.prefixlen > 24 else source
    if not window.subnet_of(read):
        issues.append('D1_WINDOW_OUTSIDE_READ')
    if verify.prefixlen < 24:
        issues.append('O1_BLOCK_TOO_WIDE')
    if not verify.subnet_of(read):
        issues.append('O1_OUTSIDE_READ')
    # This rehearsal compares one common slice, not unrelated source and rollup results.
    if not verify.subnet_of(source):
        issues.append('O1_OUTSIDE_SOURCE')
    return {'mode': 'offline', 'field_acceptance': 'NOT_CHECKED',
            'status': 'REVIEW' if issues else 'WITHIN_LIMITS', 'issues': issues,
            'remaining': remaining, 'd1_blocks': window.num_addresses // 256}


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError('duplicate field')
    return data


def read_plan(stream):
    """Read and assess exactly one bounded scope document before any sample files."""
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('plan too large')
    plan = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    return plan, assess(plan)


def main():
    if sys.argv[1:] in (['--help'], ['-h']):
        print(__doc__, 'Read one UTF-8 JSON object from stdin; see docs/R1-Read-Pilot.md.')
        return 0
    try:
        if len(sys.argv) != 1 or sys.stdin is None:
            raise ValueError('stdin only')
        _, report = read_plan(sys.stdin.buffer)
    except (OSError, ValueError, RecursionError):
        # Never echo input fields, invalid arguments or operator paths.
        print('INVALID_INPUT', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 2 if report['issues'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
