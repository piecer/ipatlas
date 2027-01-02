"""Compare small CSV extracts with a synthetic ledger. No import or repair path."""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from importers.ledger import IDENTIFIER, MAX_ROWS, _invalid, _read_rows, _timestamp

MAX_FILES = 16
MAX_SCOPES = 32
MAX_ADDRESSES = 65_536
MAX_EXAMPLES = 32


def _targets(scopes):
    targets = defaultdict(list)
    size = 0
    if not 1 <= len(scopes) <= MAX_SCOPES:
        raise ValueError('INVALID_SCOPE')
    for item in scopes:
        if not isinstance(item, str) or len(item) > 83:
            raise ValueError('INVALID_SCOPE')
        vrf, _, cidr = item.partition('=')
        try:
            net = IPv4Network(cidr)
        except ValueError:
            raise ValueError('INVALID_SCOPE') from None
        size += net.num_addresses
        if (not IDENTIFIER.fullmatch(vrf) or str(net) != cidr
                or size > MAX_ADDRESSES or any(net.overlaps(other) for other in targets[vrf])):
            raise ValueError('INVALID_SCOPE')
        targets[vrf].append(net)
    return targets


def _batch(sources, scopes, as_of, expect_batch):
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        raise ValueError('INVALID_AS_OF')
    when = as_of.astimezone(UTC)
    targets = _targets(scopes)
    selected = sorted(f'{vrf}={net}' for vrf, nets in targets.items() for net in nets)
    files, rows = [], []
    for number, stream in enumerate(sources, 1):
        if number > MAX_FILES:
            raise ValueError('FILE_LIMIT')
        digest, part = _read_rows(stream, MAX_ROWS - len(rows))
        files.append({'file': number, 'sha256': digest, 'rows': len(part)})
        for row in part:
            row['file'] = number
        rows.extend(part)
    if not files:
        raise ValueError('FILE_LIMIT')
    meta = {'as_of': when.isoformat().replace('+00:00', 'Z'), 'scopes': selected, 'files': files}
    meta['batch_sha256'] = hashlib.sha256(json.dumps(meta, sort_keys=True).encode()).hexdigest()
    if expect_batch is not None and expect_batch != meta['batch_sha256']:
        raise ValueError('BATCH_MISMATCH')
    return targets, when, rows, meta


def _inventory(cur, targets, when, rows):
    # Every scope comes from the explicit selection, never the CSV. A missing
    # policy at the chosen instant makes the entire comparison ambiguous.
    roots = dict(cur.execute('''SELECT v.vrf, v.management_cidr FROM ipam.vrf v
        JOIN ipam.policy_history h ON h.vrf=v.vrf
        WHERE v.vrf=ANY(%s) AND v.deleted_at IS NULL AND tstzrange(h.valid_from,h.valid_to,'[)') @> %s''',
        (list(targets), when)).fetchall())
    pairs = [(vrf, net) for vrf, nets in targets.items() for net in nets]
    for vrf, net in pairs:
        root = roots.get(vrf)
        if not isinstance(root, IPv4Network) or not net.subnet_of(root):
            raise ValueError('INVALID_SCOPE')
    codes = {r['department_code'] for r in rows if r['department_code'] and IDENTIFIER.fullmatch(r['department_code'])}
    departments = {code for code, in cur.execute('''SELECT code FROM ipam.department_history
        WHERE code=ANY(%s) AND tstzrange(valid_from,valid_to,'[)') @> %s''', (list(codes), when))}
    # Keep a missing lifecycle distinct from an absent key. CSV department
    # codes describe explicit overrides, not the inherited prefix owner.
    local = {}
    for vrf, ip, complete, allocation, code in cur.execute('''
        SELECT s.vrf, host(l.ip), l.history_complete, l.allocation,
               CASE WHEN l.origin='override' THEN l.department_code END
        FROM unnest(%s::text[],%s::cidr[]) AS s(vrf,net)
        CROSS JOIN LATERAL ipam.ledger_at(s.vrf,s.net,%s) l
        ORDER BY s.vrf,l.ip LIMIT %s''', ([v for v, _ in pairs], [n for _, n in pairs], when, MAX_ADDRESSES + 1)):
        key = vrf, ip
        if key in local or len(local) >= MAX_ADDRESSES:
            raise RuntimeError('LEDGER_MISMATCH')
        local[key] = (allocation, code) if complete else None
    return roots, departments, local


def _input_issue(row, counts, targets, roots):
    """Checks shared by offline samples and the synthetic ledger comparison."""
    reason = _invalid(row, counts)
    if reason == 'INVALID_ALLOCATION' and row['allocation'] == 'DELETE':
        return 'DELETE_REVIEW'
    if reason:
        return reason
    vrf, host = row['vrf'], IPv4Address(row['ip'])
    if vrf not in targets:
        return 'OUT_OF_SCOPE'
    if host not in roots[vrf]:
        return 'OUTSIDE_MANAGEMENT'
    if not any(host in net for net in targets[vrf]):
        return 'OUT_OF_SCOPE'
    return None


def _differences(candidates, local):
    """Compare explicit assignments; the caller handles quarantined and missing history."""
    for key, row in candidates.items():
        if key not in local:
            yield row, 'NEW'
            continue
        state, code = local[key]
        allocation = state != row['allocation']
        department = code != row['department_code']
        if allocation or department:
            yield row, ('ALLOCATION_AND_DEPARTMENT' if allocation and department else
                        'ALLOCATION' if allocation else 'DEPARTMENT')


def _classify(cur, targets, when, rows, meta):
    roots, departments, local = _inventory(cur, targets, when, rows)
    counts = Counter((r['vrf'], r['ip']) for r in rows)
    rejected, changes = Counter(), Counter()
    candidates, issues = {}, []

    def issue(row, reason):
        issues.append({'file': row['file'], 'line': row['line_no'], 'reason': reason})

    for row in rows:
        key = row['vrf'], row['ip']
        reason = _input_issue(row, counts, targets, roots)
        if not reason:
            if row['department_code'] and row['department_code'] not in departments:
                reason = 'UNKNOWN_DEPARTMENT'
            elif key in local and local[key] is None:
                reason = 'INCOMPLETE_HISTORY'
        if reason:
            rejected[reason] += 1
            issue(row, reason)
        else:
            candidates[key] = row

    # Even an unenrolled address can inherit a prefix whose department
    # history has a gap. Check all new keys in one statement before counting.
    missing = candidates.keys() - local.keys()
    if missing:
        for vrf, ip in cur.execute('''SELECT i.vrf,host(i.ip)
                FROM unnest(%s::text[],%s::inet[]) AS i(vrf,ip)
                CROSS JOIN LATERAL ipam.ledger_prefix_at(i.vrf,i.ip,%s) p
                WHERE p.name IS NULL''', ([v for v, _ in missing], [ip for _, ip in missing], when)):
            rejected['INCOMPLETE_HISTORY'] += 1
            issue(candidates.pop((vrf, ip)), 'INCOMPLETE_HISTORY')

    new = 0
    for row, reason in _differences(candidates, local):
        if reason == 'NEW':
            new += 1
        else:
            changes[reason] += 1
        issue(row, reason)
    unchanged = len(candidates) - new - sum(changes.values())

    # Never turn a quarantined input into evidence that the source omitted
    # the corresponding key. These counts concern unique ledger keys, not rows.
    only = incomplete = quarantined_keys = 0
    examples = []
    for key, value in local.items():
        if key in candidates:
            continue
        if key in counts:
            quarantined_keys += 1
            continue
        if value is None:
            incomplete += 1
        else:
            only += 1
        if len(examples) < MAX_EXAMPLES:
            examples.append({'vrf': key[0], 'ip': key[1], 'reason': 'INCOMPLETE_HISTORY' if value is None else 'ONLY_LEDGER'})
    accepted, quarantined, changed = len(candidates), sum(rejected.values()), sum(changes.values())
    if (len(rows) != accepted + quarantined or accepted != new + unchanged + changed
            or len(local) != unchanged + changed + only + incomplete + quarantined_keys):
        raise RuntimeError('LEDGER_MISMATCH')
    issues.sort(key=lambda item: (item['file'], item['line']))
    status = 'REVIEW' if issues or only or incomplete else 'MATCH'
    return dict(meta, mode='compare', status=status, rows=len(rows), accepted=accepted, quarantined=quarantined,
                new=new, unchanged=unchanged, changed=changed, inserted=0, quarantine=dict(rejected),
                change_reasons=dict(changes), ledger_rows=len(local), ledger_only=only,
                ledger_incomplete=incomplete, ledger_quarantined=quarantined_keys,
                issues=issues[:MAX_EXAMPLES], issues_more=max(0, len(issues) - MAX_EXAMPLES),
                ledger_examples=examples, ledger_more=only + incomplete - len(examples))


def _compare(db, batch):
    from psycopg.pq import TransactionStatus
    from psycopg.rows import tuple_row

    if os.environ.get('IPAM_DISPOSABLE') != 'yes':
        raise RuntimeError('SYNTHETIC_REQUIRED')
    if db.info.transaction_status != TransactionStatus.IDLE:
        raise RuntimeError('IDLE_REQUIRED')
    with db.transaction(), db.cursor(row_factory=tuple_row) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        cur.execute('SET LOCAL search_path = pg_catalog')
        cur.execute("SET LOCAL statement_timeout = '30s'")
        cur.execute("SET LOCAL lock_timeout = '5s'")
        # PostgreSQL rejects queries subject to row filtering, rather than
        # silently counting hidden ledger rows as NEW or ONLY_LEDGER.
        cur.execute('SET LOCAL row_security = off')
        if cur.execute('''SELECT synthetic, to_regclass('ipam.login_profile') IS NULL,
                to_regclass('ipam_demo.read_pilot') IS NULL FROM ipam_demo.v2_marker''').fetchall() != [(True, True, True)]:
            raise RuntimeError('SYNTHETIC_REQUIRED')
        return _classify(cur, *batch)


def compare(db, sources, *, scopes, as_of, expect_batch=None):
    """Use an idle synthetic connection and binary streams. Caller owns both."""
    return _compare(db, _batch(sources, scopes, as_of, expect_batch))


def _sources(paths, *, identities=None):
    from connectors.ingest import _file_version, _open_batch

    if not 1 <= len(paths) <= MAX_FILES:
        raise ValueError('FILE_LIMIT')
    for path in paths:
        version = _file_version(path.lstat())
        with open(path, 'rb', opener=_open_batch) as stream:
            info = os.fstat(stream.fileno())
            if _file_version(info) != version:
                raise OSError('INPUT_CHANGED')
            if identities is not None:
                identities.add((info.st_dev, info.st_ino))
            yield stream
            if (stream.tell() != info.st_size or _file_version(os.fstat(stream.fileno())) != version
                    or _file_version(path.lstat()) != version):
                raise OSError('INPUT_CHANGED')


def inspect_sample(paths, *, vrf, management, read, verify, as_of, expect_batch=None,
                   reference=(), expect_reference=None):
    """Inspect one batch and optionally compare with an independent four-column snapshot."""
    scopes = [f'{vrf}={read}']
    inputs, references = set(), set()
    targets, _, rows, meta = _batch(_sources(paths, identities=inputs), scopes, as_of, expect_batch)
    counts = Counter((r['vrf'], r['ip']) for r in rows)
    rejected = Counter()
    roots = {vrf: management}
    candidates = {}
    keys = set()
    verify_keys = 0
    for row in rows:
        reason = _input_issue(row, counts, targets, roots)
        if reason:
            rejected[reason] += 1
        else:
            candidates[row['vrf'], row['ip']] = row
        # Count a syntactically valid key once, even when its rows are quarantined.
        if row['vrf'] == vrf and reason != 'INVALID_IP':
            host = IPv4Address(row['ip'])
            if host in read:
                keys.add(host)
            if not reason and host in verify:
                verify_keys += 1
    sample = {'files': len(meta['files']), 'batch_sha256': meta['batch_sha256'], 'rows': len(rows),
              'in_scope_keys': len(keys), 'candidates': len(candidates), 'verify_keys': verify_keys,
              'quarantined': sum(rejected.values()), 'quarantine': dict(rejected)}
    if not reference:
        return sample

    _, _, baseline, pin = _batch(_sources(reference, identities=references), scopes, as_of, expect_reference)
    if inputs & references:
        raise ValueError('SELF_COMPARISON')
    frequencies = Counter((r['vrf'], r['ip']) for r in baseline)
    if any(_input_issue(r, frequencies, targets, roots) for r in baseline):
        # A partial reference would turn an invalid row into a false NEW key.
        raise ValueError('INVALID_REFERENCE')
    local = {(r['vrf'], r['ip']): (r['allocation'], r['department_code']) for r in baseline}
    changes = Counter(reason for _, reason in _differences(candidates, local))
    new = changes.pop('NEW', 0)
    unmatched = local.keys() - candidates.keys()
    sample['comparison'] = {
        'reference_batch_sha256': pin['batch_sha256'], 'reference_rows': len(local),
        'reference_only': len(unmatched - counts.keys()), 'reference_quarantined': len(unmatched & counts.keys()),
        'accepted': len(candidates), 'new': new, 'unchanged': len(candidates) - new - sum(changes.values()),
        'changed': sum(changes.values()), 'change_reasons': dict(changes),
    }
    return sample


class BatchParser(argparse.ArgumentParser):
    def error(self, message):
        # Never repeat local paths or malformed values in diagnostics.
        raise ValueError('INVALID_ARGUMENT')


def _demo(batch):
    import psycopg

    from ops import local, recovery
    from ops.seed import seed

    # Provision the reference ledger separately. The comparator neither
    # takes a DSN nor has a path from a CSV value to a write statement.
    with local.private_engine(), local.private_postgres() as config:
        recovery._private_container(config)
        local.install(config)
        os.environ.update(config)
        with psycopg.connect(connect_timeout=5) as setup:
            seed(setup)
        with psycopg.connect(connect_timeout=5) as reader:
            return _compare(reader, batch)


def main(argv=None):
    parser = BatchParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--scope', action='append', required=True, metavar='VRF=CIDR')
    parser.add_argument('--as-of', action='append', required=True, type=_timestamp, metavar='UTC')
    parser.add_argument('--manifest-only', action='store_true', help='pin input files, scopes and instant without a DB')
    parser.add_argument('--expect-batch', action='append', default=[], metavar='SHA256',
                        help='reject a different manifest before starting the comparison')
    parser.add_argument('files', type=Path, nargs='+', metavar='CSV')
    try:
        args = parser.parse_args(argv)
        if len(args.as_of) != 1 or len(args.expect_batch) > 1:
            raise ValueError('INVALID_ARGUMENT')
        batch = _batch(_sources(args.files), args.scope, args.as_of[0], next(iter(args.expect_batch), None))
    except (ValueError, OSError) as exc:
        print('BATCH_MISMATCH' if str(exc) == 'BATCH_MISMATCH' else 'INVALID_INPUT', file=sys.stderr)
        return 2

    if args.manifest_only:
        _, _, _, meta = batch
        print(json.dumps(dict(meta, mode='manifest'), sort_keys=True))
        return 0

    import psycopg

    try:
        report = _demo(batch)
    except ValueError:
        print('INVALID_SCOPE', file=sys.stderr)
        return 2
    except (psycopg.Error, RuntimeError, OSError, subprocess.SubprocessError):
        print('COMPARE_FAILED', file=sys.stderr)
        return 3
    print(json.dumps(report, sort_keys=True))
    return 0 if report['status'] == 'MATCH' else 1


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
