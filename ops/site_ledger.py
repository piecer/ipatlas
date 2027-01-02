"""Pin an external four-column snapshot to the small-site plan and publication."""
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from importers import reconcile
from importers.ledger import _timestamp


@dataclass(frozen=True)
class SiteBatch:
    generation: int
    manifest: dict
    batch: tuple


def _pin(plan, generation, meta):
    binding = ['small-site-v1', plan, generation, meta['batch_sha256']]
    return hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def prepare(plan, argv, *, offline):
    """Read bounded files once. No DB driver or database connection is required."""
    parser = reconcile.BatchParser(allow_abbrev=False, add_help=False)
    parser.add_argument('--as-of', action='append', type=_timestamp, required=True)
    parser.add_argument('--expect-generation', action='append', required=True)
    if not offline:
        parser.add_argument('--expect-batch', action='append', required=True)
    parser.add_argument('files', type=Path, nargs='+')
    args = parser.parse_args(argv)
    if (len(args.as_of) != 1 or len(args.expect_generation) != 1
            or not re.fullmatch('[1-9][0-9]{0,18}', args.expect_generation[0])
            or int(args.expect_generation[0]) > 9223372036854775807
            or (not offline and (len(args.expect_batch) != 1 or not re.fullmatch('[0-9a-f]{64}', args.expect_batch[0])))):
        raise ValueError('INVALID_ARGUMENT')
    generation = int(args.expect_generation[0])
    scopes = [f"{plan['vrf']}={net}" for net in plan['blocks']]
    batch = reconcile._batch(reconcile._sources(args.files), scopes, args.as_of[0], None)
    _, _, rows, meta = batch
    digest = _pin(plan, generation, meta)
    if not offline and digest != args.expect_batch[0]:
        raise ValueError('BATCH_MISMATCH')
    manifest = {'mode': 'offline', 'status': 'MANIFEST_ONLY', 'field_acceptance': 'NOT_CHECKED',
                'generation': generation, 'as_of': meta['as_of'], 'files': len(meta['files']), 'rows': len(rows),
                'batch_sha256': digest}
    return SiteBatch(generation, manifest, batch)


def compare_snapshot(db, plan, state, source, issues):
    """Only inside the same read-only account snapshot as the other site checks."""
    targets, when, rows, meta = source.batch
    if source.manifest['batch_sha256'] != _pin(plan, source.generation, meta):
        raise ValueError('BATCH_MISMATCH')
    if state['generation'] != source.generation or datetime.fromisoformat(state['as_of']) != when:
        issues.append('PUBLICATION_CHANGED')
        return None
    if state['publication'] != 'CURRENT':
        return None
    with db.cursor() as cur:
        result = reconcile._classify(cur, targets, when, rows, meta)
    # An equal but incomplete pair is not a match for the planned inventory.
    if result['status'] != 'MATCH' or result['unchanged'] != 256 * len(plan['blocks']):
        issues.append('LEDGER_MISMATCH')
        result['status'] = 'REVIEW'
    # No paths, identifiers or examples of missing DB addresses in the report.
    fields = ('status', 'rows', 'accepted', 'quarantined', 'new', 'unchanged', 'changed', 'inserted',
              'quarantine', 'change_reasons', 'ledger_rows', 'ledger_only', 'ledger_incomplete',
              'ledger_quarantined', 'issues', 'issues_more')
    return {key: result[key] for key in fields} | {'batch_sha256': source.manifest['batch_sha256']}
