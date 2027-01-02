"""Check one R1 CSV sample offline against the scope JSON on stdin. No DB or import."""
import json
import re
import sys
from ipaddress import IPv4Network
from pathlib import Path

from auth import IDENTIFIER
from importers import reconcile
from importers.ledger import MAX_ROWS, _timestamp
from ops.pilot_scope import read_plan


def _report(args, stream):
    plan, scope = read_plan(stream)
    issues = list(scope['issues'])
    read = IPv4Network(plan['read_cidr'])
    expected = plan['expected_keys']
    if read.num_addresses > reconcile.MAX_ADDRESSES:
        issues.append('M2_SCOPE_LIMIT')
    if expected > MAX_ROWS:
        issues.append('M2_ROW_LIMIT')
    # Never open sample files if the planned read or its footprint is unsuitable.
    sample = None
    if not issues:
        sample = reconcile.inspect_sample(
            args.files, vrf=args.vrf[0], management=IPv4Network(plan['management_cidr']),
            read=read, verify=IPv4Network(plan['verify_cidr']), as_of=args.as_of[0],
            expect_batch=next(iter(args.expect_batch), None), reference=args.reference,
            expect_reference=next(iter(args.expect_reference), None))
        if sample['in_scope_keys'] != expected:
            issues.append('KEY_COUNT_MISMATCH')
        if sample['quarantined']:
            issues.append('QUARANTINE')
        if not sample['verify_keys']:
            issues.append('NO_VERIFY_KEY')
    report = {'mode': 'offline', 'field_acceptance': 'NOT_CHECKED', 'ledger_comparison': 'NOT_CHECKED',
              'issues': issues, 'expected_keys': expected, 'sample': sample}
    if sample is not None and args.reference:
        comparison = report['comparison'] = sample.pop('comparison')
        if comparison['new'] or comparison['changed'] or comparison['reference_only']:
            issues.append('SNAPSHOT_DIFFERENCE')
    report['status'] = 'REVIEW' if issues else 'SNAPSHOTS_MATCH' if args.reference else 'INPUT_OK'
    return report


def main():
    parser = reconcile.BatchParser(description=__doc__, allow_abbrev=False, add_help=False)
    parser.add_argument('--vrf', action='append', required=True, help='one pseudonymous account VRF')
    parser.add_argument('--as-of', type=_timestamp, action='append', required=True, metavar='UTC',
                        help='snapshot time in UTC ending in Z')
    parser.add_argument('--expect-batch', action='append', default=[], metavar='SHA256',
                        help='require the previous M2 batch digest')
    parser.add_argument('--reference', action='append', type=Path, default=[], metavar='CSV',
                        help='compare with a separate reference snapshot; repeat for each file')
    parser.add_argument('--expect-reference', action='append', default=[], metavar='SHA256',
                        help='pin the reference together with --expect-batch')
    parser.add_argument('files', type=Path, nargs='+', metavar='CSV', help='ordered four-column extracts')
    if sys.argv[1:] in (['--help'], ['-h']):
        parser.print_help()
        return 0
    try:
        args = parser.parse_args()
        if (len(args.vrf) != 1 or not IDENTIFIER.fullmatch(args.vrf[0]) or len(args.as_of) != 1
                or max(len(args.files), len(args.reference)) > reconcile.MAX_FILES or sys.stdin is None
                or len(args.expect_batch) > 1 or len(args.expect_reference) != (len(args.expect_batch) if args.reference else 0)
                or any(not re.fullmatch('[0-9a-f]{64}', pin) for pin in args.expect_batch + args.expect_reference)):
            raise ValueError('INVALID_ARGUMENT')
        report = _report(args, sys.stdin.buffer)
    except (ValueError, OSError, RecursionError) as exc:
        print('BATCH_MISMATCH' if str(exc) == 'BATCH_MISMATCH' else 'INVALID_INPUT', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 2 if report['issues'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
