"""Audited observation intake and rollup publication for a dedicated account database."""
import argparse
import json
import os
import re
import signal
import sys
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import timedelta
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
from itertools import pairwise
from pathlib import Path
from time import monotonic, sleep
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg.rows import dict_row, tuple_row

from auth import IDENTIFIER, management_scope
from observation import _time
from ops import accounts
from projections.worker import refresh

MIGRATION = Path(__file__).resolve().parents[1] / 'db' / '017_observation_audit.sql'
LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}')
SCHEDULER_LOCK = (0x4950414D, 17)  # PostgreSQL two-int advisory key: IPAM, audited rollups
LAG_LIMIT_SECONDS = 300
INSPECTIONS = ('inspect-events', 'inspect-coverage')
REPLACEMENT_WRITES = ('request-replacement', 'approve-replacement')
COVERAGE_CHECKS = ('scope-status', 'address-coverage', 'block-coverage')
READ_ONLY = ('status', 'verify-rollup', 'batch-status', 'inspect-source', 'inspect-replay', 'inspect-replacement',
             *COVERAGE_CHECKS, *INSPECTIONS)
MAX_ADDRESS_SCOPES = 32
MAX_BATCH_RECEIPTS = 10
MAX_GAPS = 32
MAX_FAULTS = 32


class Refused(Exception):
    """Only fixed diagnostic codes may cross the CLI boundary."""


def _check_profile(db):
    # Do not require the operator to read password hashes or live session data.
    try:
        accounts._profile(db, False)
    except (RuntimeError, psycopg.errors.UndefinedTable) as exc:
        raise Refused('PROFILE_REQUIRED') from exc
    if not db.execute("SELECT 1 FROM ipam.login_user WHERE subject='access' AND NOT must_change").fetchone():
        raise Refused('PROFILE_REQUIRED')


def _managed_target(db, vrf, net, *, missing):
    if not IDENTIFIER.fullmatch(vrf):
        raise Refused('INVALID_INPUT')
    managed = management_scope(db, vrf)
    if managed is None:
        raise Refused(missing)
    if not net.subnet_of(managed):
        raise Refused('INVALID_INPUT')
    return managed


def _registration_network(db, args, *, lock):
    try:
        net = IPv4Network(args.cidr)
    except ValueError as exc:
        raise Refused('INVALID_INPUT') from exc
    if (not LABEL.fullmatch(args.scope) or not LABEL.fullmatch(args.source)
            or str(net) != args.cidr or not 0 <= args.freshness_seconds <= 300):
        raise Refused('INVALID_INPUT')
    _managed_target(db, args.vrf, net, missing='NOT_DELEGATED')
    # Approval locks observation_scope in SHARE mode before changing pool leaves.
    # Take the conflicting lock *before* taking the delegation snapshot.
    if lock:
        db.execute('LOCK TABLE ipam.observation_scope IN ROW EXCLUSIVE MODE')
    if not db.execute('''SELECT 1 FROM ipam.pool_leaf
            WHERE vrf=%s AND state='DELEGATED' AND cidr >>= %s''', (args.vrf, net)).fetchone():
        raise Refused('NOT_DELEGATED')
    return net


def _register(db, args):
    net = _registration_network(db, args, lock=True)
    # Concurrent identical inserts can collide on the composite source key
    # as well as the scope primary key. Both constraints include scope_id.
    row = db.execute('''INSERT INTO ipam.observation_scope
        (scope_id,source,vrf,network,evidence_type,freshness_seconds,mandatory)
        VALUES (%s,%s,%s,%s,%s,%s,true) ON CONFLICT DO NOTHING RETURNING scope_id''',
                     (args.scope, args.source, args.vrf, net, args.evidence_type, args.freshness_seconds)).fetchone()
    if not row:
        if db.execute('SELECT 1 FROM ipam.observation_scope WHERE scope_id=%s', (args.scope,)).fetchone():
            raise Refused('SCOPE_EXISTS')
        raise Refused('REGISTRATION_FAILED')
    return {'scope_id': args.scope, 'vrf': args.vrf, 'cidr': str(net)}


def _publish(db, bulk):
    db.execute('LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE NOWAIT')
    (at,), = db.execute('SELECT statement_timestamp()').fetchall()
    generation = refresh(db, at, bulk=bulk)
    if db.execute('SELECT generation,as_of FROM ipam.rollup_head').fetchall() != [(generation, at)]:
        raise Refused('PUBLISH_FAILED')
    return {'generation': generation, 'as_of': at.isoformat()}


def _publication_state(checked_at, as_of):
    if as_of is None:
        return 'UNPUBLISHED'
    if as_of > checked_at:
        return 'CLOCK_SKEW'
    if checked_at - as_of > timedelta(seconds=LAG_LIMIT_SECONDS):
        return 'DELAYED'
    return 'CURRENT'


def _generation_arg(values):
    if values is None:
        return None
    if (len(values) != 1 or not re.fullmatch(r'[1-9][0-9]{0,18}', values[0])
            or int(values[0]) > 9223372036854775807):
        raise Refused('INVALID_INPUT')
    return int(values[0])


def _recheck(generation):
    command = ['python', '-m', 'ops.observations', 'status', '--diagnose']
    if generation is not None:
        command.extend(['--after-generation', str(generation)])
    return command


def _export_status(db, checked):
    # A claim is invisible to this snapshot until the artifact and audit commit together.
    queued, oldest, newest, expired = db.execute('''
        SELECT count(*), min(requested_at), max(requested_at), count(*) FILTER (WHERE expires_at <= %s)
        FROM ipam.export_job WHERE status='QUEUED' ''', (checked,)).fetchone()
    ready, failed = db.execute('''
        SELECT max(at) FILTER (WHERE action='READY'), max(at) FILTER (WHERE action='FAILED')
        FROM ipam.export_audit WHERE action IN ('READY','FAILED')''').fetchone()
    wait = (checked - oldest) // timedelta(seconds=1) if oldest and oldest <= checked else None
    return {'queued': queued, 'oldest_wait_seconds': wait, 'expired_queued': expired,
            'last_ready_at': ready.isoformat() if ready else None,
            'last_failed_at': failed.isoformat() if failed else None,
            'clock_skew': any(at > checked for at in (newest, ready, failed) if at is not None)}


def _status(db, *, diagnose=False, after=None, exports=False):
    if diagnose:
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        # PostgreSQL must reject any query subject to row filtering, not report partial totals.
        db.execute('SET LOCAL row_security = off')
    # One snapshot for the committed head and outbox. The lock is a live sample, not a health check.
    checked, generation, at, lag, pending, locked = db.execute('''
        SELECT statement_timestamp(), generation, as_of, floor(extract(epoch FROM statement_timestamp() - as_of))::bigint,
               backlog.n, EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' AND granted
                   AND mode='ExclusiveLock' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                   AND classid=%s AND objid=%s AND objsubid=2)
        FROM (SELECT count(*) AS n FROM (SELECT 1 FROM ipam.outbox
              WHERE published_at IS NULL ORDER BY audit_id LIMIT 1025) pending) backlog
        LEFT JOIN ipam.rollup_head ON true''', SCHEDULER_LOCK).fetchone()
    result = {'generation': generation, 'as_of': at.isoformat() if at else None, 'lag_seconds': lag,
              'pending': min(pending, 1024), 'pending_more': pending > 1024, 'scheduler_locked': locked}
    if not diagnose:
        return result
    reference = generation
    if after is not None:
        if generation is None or generation < after:
            progress = 'MISSING' if generation is None else 'REGRESSED'
            reference = after  # Do not silently lower a previous reading after a failover.
        else:
            progress = 'ADVANCED' if generation > after else 'UNCHANGED'
        result.update(after_generation=after, progress=progress)
    command = _recheck(reference)
    if exports:
        result['exports'] = _export_status(db, checked)
        command.append('--exports')
    return {**result, 'checked_at': checked.isoformat(), 'publication': _publication_state(checked, at),
            'lag_limit_seconds': LAG_LIMIT_SECONDS, 'collection': 'NOT_CHECKED', 'next_command': command,
            'backlog': 'OVER_LIMIT' if pending > 1024 else 'PENDING' if pending else 'EMPTY'}


def _verify_rollup(db, args):
    from projections.verification import compare_block

    net = _block_network(args.cidr)
    expected = _generation_arg(args.expect_generation)
    _managed_target(db, args.vrf, net, missing='INVALID_INPUT')
    db.execute("SET LOCAL TIME ZONE 'UTC'")
    # Re-evaluate the published instant, not the current clock. A later commit
    # can correct historical evidence without adding an outbox entry.
    with db.cursor(row_factory=tuple_row) as cur:
        head = cur.execute('''SELECT generation, CASE WHEN as_of BETWEEN
            timestamptz '0001-01-01 00:00:00+00' + interval '720 hours' AND statement_timestamp()
            THEN as_of END FROM ipam.rollup_head''').fetchone()
    if expected is not None and (not head or head[0] != expected):
        raise Refused('GENERATION_MISMATCH')
    result = {'operation': args.operation, 'vrf': args.vrf, 'cidr': args.cidr}
    if not head:
        return {**result, 'status': 'UNPUBLISHED', 'generation': None, 'as_of': None, 'comparison': None}
    generation, at = head
    if at is None:
        raise Refused('INVALID_ROLLUP_TIME')
    comparison = compare_block(db, args.vrf, net, generation, at, details=getattr(args, 'details', False))
    if comparison['difference_count']:
        status = 'DIFFERENT'
    elif comparison['history_incomplete_count']:
        status = 'HISTORY_INCOMPLETE'
    elif not comparison['ledger_count']:
        status = 'EMPTY'
    else:
        status = 'MATCH'
    return {**result, 'generation': generation, 'as_of': at.isoformat(), 'status': status, 'comparison': comparison}


def _batch_status(db, args):
    """Reconcile committed imports, not attempts. A ticket is not an idempotency key."""
    if (not LABEL.fullmatch(args.scope) or not LABEL.fullmatch(args.ticket)
            or not re.fullmatch(r'[0-9a-f]{64}', args.sha256)):
        raise Refused('INVALID_INPUT')
    db.execute("SET LOCAL TIME ZONE 'UTC'")
    rows = db.execute('''SELECT id,at,accepted,duplicates,quarantined FROM ipam.observation_audit
        WHERE actor=session_user AND ticket=%s AND scope_id=%s AND operation=%s AND sha256=%s
        ORDER BY id DESC LIMIT %s''', (args.ticket, args.scope, args.kind, bytes.fromhex(args.sha256),
                                       MAX_BATCH_RECEIPTS + 1)).fetchall()
    receipts = [{'audit_id': audit_id, 'recorded_at': at.isoformat(), 'accepted': accepted,
                 'duplicate': duplicate, 'quarantined': quarantined}
                for audit_id, at, accepted, duplicate, quarantined in rows[:MAX_BATCH_RECEIPTS]]
    status = 'NO_MATCH' if not rows else 'ONE_MATCH' if len(rows) == 1 else 'MULTIPLE_MATCHES'
    return {'operation': args.operation, 'kind': args.kind, 'scope_id': args.scope, 'sha256': args.sha256,
            'status': status, 'receipts': receipts, 'more': len(rows) > MAX_BATCH_RECEIPTS}


def _gap_window(row):
    """Clip the selected fault or exclude a tolerated delivery tail at the original DB time."""
    lo, hi = row['since'], row['at']
    fault_at = row['completed_at']
    if fault_at is not None:
        lo, hi = max(lo, row['start_at']), min(hi, row['end_at'])
    elif row.get('until_exclusive') is None:
        through = row['through_at']
        if through is not None and hi <= through + timedelta(seconds=row['freshness_seconds']):
            hi = min(hi, through)
    stop = row.get('until_exclusive')
    if stop is not None and stop <= hi:
        return row['scope_id'], lo, stop, fault_at, '[)'
    return row['scope_id'], lo, hi, fault_at, '[]'


def _intervals(proposal):
    """Use the same facts for classification, repair cutoffs and gap subtraction."""
    if proposal is None:
        return sql.SQL(''), sql.SQL('ipam.coverage_interval'), ()
    scope, candidates = proposal
    columns = [list(column) for column in zip(*candidates, strict=True)]
    # An already committed fact cannot change a maximum, range union or first fault.
    # Keep the stored side inline so the scope and time filters can use its indexes.
    extra = sql.SQL('''batch AS MATERIALIZED (
            SELECT %s::text AS scope_id, b.*
            FROM unnest(%s::timestamptz[], %s::timestamptz[], %s::timestamptz[], %s::text[])
                 AS b(start_at, end_at, completed_at, quality)
        ), intervals AS NOT MATERIALIZED (
            SELECT scope_id, start_at, end_at, completed_at, quality FROM ipam.coverage_interval
            UNION ALL SELECT * FROM batch
        ), ''')
    return extra, sql.SQL('intervals'), (scope, *columns)


def _scope_gaps(db, rows, *, proposal=None):
    """Batch by row: two faults can have the same scope and clipped window but different repair cutoffs."""
    windows = [(i, *_gap_window(row)) for i, row in enumerate(rows) if row['issue'] is not None]
    if not windows:
        return {}
    columns = [list(column) for column in zip(*windows, strict=True)]
    # Multirange subtraction retains open boundaries, including sub-tick holes.
    extra, intervals, params = _intervals(proposal)
    query = sql.SQL('''
        WITH {extra} windows AS (
            SELECT * FROM unnest(%s::int[], %s::text[], %s::timestamptz[], %s::timestamptz[], %s::timestamptz[],
                                 %s::text[]) AS w(idx, scope_id, lo, hi, fault_at, bounds)
        )
        SELECT w.idx, ARRAY(SELECT gap FROM unnest(missing.spans) AS gaps(gap) ORDER BY gap LIMIT %s)
        FROM windows w
        CROSS JOIN LATERAL (
            SELECT tstzmultirange(tstzrange(w.lo, w.hi, w.bounds)) -
                   coalesce(range_agg(tstzrange(start_at, end_at, '[]')), '{{}}'::tstzmultirange) AS spans
            FROM {intervals} c
            WHERE c.scope_id=w.scope_id AND quality='COMPLETE' AND start_at<=w.hi AND end_at>=w.lo
              AND (w.fault_at IS NULL OR completed_at>w.fault_at)
        ) missing''').format(extra=extra, intervals=intervals)
    with db.cursor(row_factory=tuple_row) as cur:
        found = cur.execute(query, (*params, *columns, MAX_GAPS + 1)).fetchall()
    by_row = dict(found)
    if any(not by_row.get(i) for i, *_ in windows):
        raise Refused('GAP_CHECK_FAILED')
    return by_row


def _gap_fields(intervals):
    return {'gaps': [{'start_at': gap.lower.isoformat(), 'end_at': gap.upper.isoformat(),
                      'start_inclusive': gap.lower_inc, 'end_inclusive': gap.upper_inc}
                     for gap in intervals[:MAX_GAPS]],
            'gaps_more': len(intervals) > MAX_GAPS}


def _coverage_time(db, values):
    if values is None:
        return None
    try:
        value, = values  # Never silently replace a repeated instant.
        at = _time(value)
    except ValueError as exc:
        raise Refused('INVALID_INPUT') from exc
    # Use the DB clock, and keep both UTC window endpoints representable by datetime.
    valid, = db.execute('''SELECT %s::timestamptz BETWEEN
        timestamptz '0001-01-01 00:00:00+00' + interval '720 hours' AND transaction_timestamp()''', (at,)).fetchone()
    if not valid:
        raise Refused('INVALID_INPUT')
    return at


def _fault_times(row):
    return {key: row[key].isoformat() for key in ('start_at', 'end_at', 'completed_at')}


def _mixed_faults(intervals, mode, limit, sweep):
    if sweep:
        # Only facts for this scope/window cross the function boundary. The
        # helper keeps raw report coordinates for the separately capped gaps.
        return sql.SQL('''
            SELECT f.* FROM ipam.replay_faults(ARRAY(
                SELECT (r.quality, r.start_at, r.end_at, r.completed_at)::ipam.replay_fact
                FROM {intervals} r
                WHERE r.scope_id=s.scope_id AND r.start_at<=s.at AND r.end_at>=s.since
            ), s.since, s.at, {limit}) f WHERE replay.mixed''').format(intervals=intervals, limit=sql.Literal(limit))
    # Existing operator databases can still run diagnostics before migration 020.
    return sql.SQL('''
            SELECT {mode} bad.quality, bad.start_at, bad.end_at, bad.completed_at
            FROM {intervals} bad
            WHERE replay.mixed AND bad.scope_id=s.scope_id AND bad.quality<>'COMPLETE'
              AND bad.start_at<=s.at AND bad.end_at>=s.since
              -- Only mixed completion cutoffs without a full replay need another range union.
              AND NOT coalesce(CASE
                  WHEN good.last_done IS NULL OR good.last_done<=bad.completed_at THEN NULL
                  WHEN good.first_done>bad.completed_at OR good.last_full>bad.completed_at THEN good.spans
                  ELSE (
                      SELECT range_agg(tstzrange(r.start_at, r.end_at, '[]'))
                      FROM {intervals} r
                      WHERE r.scope_id=bad.scope_id AND r.quality='COMPLETE' AND r.completed_at>bad.completed_at
                        AND r.start_at<=bad.end_at AND r.end_at>=bad.start_at
                  ) END @> (tstzrange(bad.start_at, bad.end_at, '[]') * tstzrange(s.since, s.at, '[]')), false)
        ''').format(intervals=intervals, mode=mode)


def _legacy_checks(db, scopes, as_of, proposal, faults, limit, sweep):
    """017 through 024 have no effective-time scope policy or shared preview evaluator."""
    extra, intervals, params = _intervals(proposal)
    mode = sql.SQL('DISTINCT') if faults else sql.SQL('ALL')
    # Equal projected faults cannot change the first result. Only the list needs
    # deduplication before LIMIT; otherwise PostgreSQL can keep just the best row.
    query = sql.SQL('''
        WITH {extra} instant AS (
            SELECT coalesce(%s::timestamptz, statement_timestamp()) AS at
        ), basis AS (
            SELECT at, at - interval '720 hours' AS since FROM instant
        ), target AS (
            SELECT s.scope_id, s.source, s.vrf, s.network, s.evidence_type, s.freshness_seconds, b.at, b.since
            FROM ipam.observation_scope s JOIN ipam.observation_audit a USING (scope_id)
            CROSS JOIN basis b
            WHERE s.scope_id=ANY(%s::text[]) AND s.mandatory AND a.operation='register'
        ), checks AS (
        SELECT s.scope_id, s.source, s.vrf, s.network, s.evidence_type, s.freshness_seconds,
               good.through_at, fault.start_at, fault.end_at, fault.completed_at,
               CASE WHEN fault.quality IS NOT NULL THEN fault.quality
                    WHEN good.through_at IS NULL OR NOT (good.spans @>
                         tstzrange(s.since, least(s.at, good.through_at), '[]')) THEN 'COVERAGE_GAP'
                    WHEN s.at > good.through_at + make_interval(secs => s.freshness_seconds) THEN 'STALE'
               END AS issue
        FROM target s
        CROSS JOIN LATERAL (
            SELECT range_agg(tstzrange(c.start_at, c.end_at, '[]')) FILTER (WHERE c.quality='COMPLETE') AS spans,
                   max(c.end_at) FILTER (WHERE c.quality='COMPLETE') AS through_at,
                   min(c.completed_at) FILTER (WHERE c.quality='COMPLETE') AS first_done,
                   max(c.completed_at) FILTER (WHERE c.quality='COMPLETE') AS last_done,
                   max(c.completed_at) FILTER (WHERE c.quality='COMPLETE' AND c.start_at<=s.since
                                               AND c.end_at>=s.at) AS last_full,
                   min(c.completed_at) FILTER (WHERE c.quality<>'COMPLETE') AS first_bad,
                   max(c.completed_at) FILTER (WHERE c.quality<>'COMPLETE') AS last_bad
            FROM {intervals} c
            WHERE c.scope_id=s.scope_id AND c.start_at<=s.at AND c.end_at>=s.since
        ) good
        -- An expanded list needs older faults even if the latest cannot be repaired.
        CROSS JOIN LATERAL (
            SELECT coalesce(good.last_bad >= greatest(good.first_done, good.last_full)
                        AND good.last_done > greatest(good.first_done, good.last_full), false) AS needs_cutoff
        ) cutoff
        CROSS JOIN LATERAL (
            SELECT cutoff.needs_cutoff AND good.first_bad<>good.last_bad AS mixed,
                   CASE WHEN cutoff.needs_cutoff AND good.first_bad=good.last_bad THEN (
                       SELECT range_agg(tstzrange(r.start_at, r.end_at, '[]'))
                       FROM {intervals} r
                       WHERE r.scope_id=s.scope_id AND r.quality='COMPLETE' AND r.completed_at>good.last_bad
                         AND r.start_at<=s.at AND r.end_at>=s.since
                   ) ELSE good.spans END AS spans OFFSET 0
        ) replay
        LEFT JOIN LATERAL (
            SELECT {mode} bad.quality, bad.start_at, bad.end_at, bad.completed_at
            FROM {intervals} bad
            WHERE good.last_bad IS NOT NULL AND NOT replay.mixed
              AND bad.scope_id=s.scope_id AND bad.quality<>'COMPLETE'
              AND bad.start_at<=s.at AND bad.end_at>=s.since
              AND (good.last_done IS NULL OR bad.completed_at>=good.last_done
                   OR NOT (replay.spans @> (tstzrange(bad.start_at, bad.end_at, '[]') * tstzrange(s.since, s.at, '[]'))))
            UNION ALL {mixed}
            ORDER BY completed_at DESC, quality, start_at, end_at LIMIT %s
        ) fault ON true
        )
        SELECT b.at, b.since, min(c.issue) OVER () AS reason, c.*
        FROM basis b LEFT JOIN checks c ON true
        ORDER BY c.scope_id COLLATE "C", c.completed_at DESC, c.issue, c.start_at, c.end_at'''
    ).format(extra=extra, intervals=intervals, mode=mode, mixed=_mixed_faults(intervals, mode, limit, sweep))
    with db.cursor(row_factory=dict_row) as cur:
        return cur.execute(query, (*params, as_of, scopes, limit)).fetchall()


def _policy_checks(db, scopes, as_of, proposal, limit):
    extra, batch, params = sql.SQL(''), sql.SQL('NULL'), ()
    if proposal:
        key, candidates = proposal
        if scopes != [key]:
            raise Refused('INVALID_INPUT')
        params = tuple(list(c) for c in zip(*candidates, strict=True))
        extra = sql.SQL('''batch AS MATERIALIZED (
            SELECT ARRAY(SELECT (quality,lo,hi,done)::ipam.replay_fact FROM unnest(
                %s::timestamptz[], %s::timestamptz[], %s::timestamptz[], %s::text[]) p(lo,hi,done,quality)) AS facts
        ), ''')
        batch = sql.SQL('(SELECT facts FROM batch)')
    query = sql.SQL('''WITH {extra} basis AS (SELECT coalesce(%s::timestamptz, statement_timestamp()) AS at),
        checks AS (
            SELECT s.scope_id,s.source,s.vrf,s.network,s.evidence_type,s.freshness_seconds,
                   c.through_at,c.issue,c.start_at,c.end_at,c.completed_at,
                   CASE WHEN NOT upper_inc(c.required) THEN upper(c.required) END AS until_exclusive,
                   c.required IS NULL AS inactive
            FROM ipam.observation_scope s JOIN ipam.observation_audit a USING (scope_id) CROSS JOIN basis b
            LEFT JOIN LATERAL ipam.scope_assessment(s.scope_id,s.freshness_seconds,b.at,{batch},%s) c ON true
            WHERE s.scope_id=ANY(%s::text[]) AND s.mandatory AND a.operation='register'
        ) SELECT b.at, b.at - interval '720 hours' AS since, min(c.issue) OVER () AS reason, c.*
        FROM basis b LEFT JOIN checks c ON true
        ORDER BY c.scope_id COLLATE "C", c.completed_at DESC,c.issue,c.start_at,c.end_at''').format(extra=extra, batch=batch)
    with db.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(query, (*params, as_of, limit, scopes)).fetchall()
    if any(row['inactive'] for row in rows):
        raise Refused('SCOPE_INACTIVE')
    return rows


def _coverage(db, scopes, *, vrf=None, gaps=False, as_of=None, faults=False, proposal=None):
    """Use current evidence at one effective instant, matching ipam.evidence_at."""
    if faults and len(scopes) != 1:
        raise Refused('INVALID_INPUT')
    with db.cursor(row_factory=tuple_row) as cur:
        (_, sweep, policy), = cur.execute("""SELECT set_config('TimeZone','UTC',true),
            to_regproc('ipam.replay_faults') IS NOT NULL, to_regclass('ipam.scope_replacement') IS NOT NULL""").fetchall()
    limit = MAX_FAULTS + 1 if faults else 1
    rows = (_policy_checks(db, scopes, as_of, proposal, limit) if policy else
            _legacy_checks(db, scopes, as_of, proposal, faults, limit, sweep))
    first = rows[0]
    primary = rows[:1] if faults else rows
    # The left join preserves the basis even when the address has no required scope.
    if scopes and [r['scope_id'] for r in primary] != sorted(scopes):
        # Never silently drop a legacy scope with no registration receipt.
        raise Refused('UNKNOWN_SCOPE')
    # The minimum across scopes must never replace the most recent fault within one scope.
    reason = first['reason'] if scopes else 'NO_SCOPE'
    if faults:
        reason = first['issue']
    summary = {'vrf': vrf or first['vrf'], 'as_of': first['at'].isoformat(), 'window_start': first['since'].isoformat(),
               'covered': reason is None, 'coverage_reason': reason}
    visible = rows[:MAX_FAULTS] if faults else rows
    missing = {}
    if gaps:
        missing = _scope_gaps(db, visible, proposal=proposal) if proposal else _scope_gaps(db, visible)
    if faults:
        summary['faults'] = []
        summary['faults_more'] = len(rows) > MAX_FAULTS
        for i, row in enumerate(visible):
            if row['completed_at'] is not None:
                item = {'quality': row['issue'], **_fault_times(row)}
                if gaps:
                    item.update(_gap_fields(missing[i]))
                summary['faults'].append(item)
    details = []
    for i, row in enumerate(primary):
        if row['scope_id'] is None:
            continue
        through = row['through_at']
        fault = None if row['completed_at'] is None else _fault_times(row)
        details.append({'scope_id': row['scope_id'], 'source': row['source'], 'cidr': str(row['network']),
                        'evidence_type': row['evidence_type'], 'freshness_seconds': row['freshness_seconds'],
                        'last_complete_end': through.isoformat() if through else None,
                        'covered': row['issue'] is None, 'coverage_reason': row['issue'], 'fault': fault})
        if row.get('until_exclusive') is not None:
            details[-1]['required_until_exclusive'] = row['until_exclusive'].isoformat()
        if gaps:
            details[-1].update(_gap_fields(missing.get(i, [])))
    return summary, details


def _scope_ids(matches):
    if len(matches) > MAX_ADDRESS_SCOPES:
        raise Refused('TOO_MANY_SCOPES')
    if any(not key or not LABEL.fullmatch(key) for key, in matches):
        raise Refused('UNKNOWN_SCOPE')
    return [key for key, in matches]


def _address_coverage(db, vrf, ip, *, gaps=False, as_of=None):
    try:
        host = IPv4Address(ip)
    except ValueError as exc:
        raise Refused('INVALID_INPUT') from exc
    if str(host) != ip:
        raise Refused('INVALID_INPUT')
    net = IPv4Network(host)
    managed = _managed_target(db, vrf, net, missing='UNKNOWN_ADDRESS')
    if not db.execute('SELECT 1 FROM ipam.address WHERE vrf=%s AND ip=%s', (vrf, host)).fetchone():
        raise Refused('UNKNOWN_ADDRESS')
    ids, at = _matching_scopes(db, vrf, managed, net, [host], as_of)
    summary, details = _coverage(db, ids, vrf=vrf, gaps=gaps, as_of=at)
    return {'operation': 'address-coverage', 'ip': ip, **summary, 'scopes': details}


def _block_impact(groups: Counter[tuple[str, ...]]):
    """Each IP contributes to one blocker set, but can affect several scope totals."""
    affected: Counter[str] = Counter()
    for keys, count in groups.items():
        for key in keys:
            affected[key] += count
    ranked = sorted(affected, key=lambda key: (-groups[(key,)], -affected[key], key))
    shared = sorted((keys for keys in groups if len(keys) > 1), key=lambda keys: (-groups[keys], keys))
    return {'single_scope_count': sum(groups[(key,)] for key in ranked),
            'multi_scope_count': sum(groups[keys] for keys in shared),
            'by_scope': [{'scope_id': key, 'affected_count': affected[key], 'sole_count': groups[(key,)]}
                         for key in ranked],
            'shared_groups': [{'scope_ids': list(keys), 'address_count': groups[keys]} for keys in shared]}


def _recovery_preview(report, plan):
    """Project the existing snapshot; a range clears only at its last missing requirement."""
    failed = {s['scope_id'] for s in report['scopes'] if not s['covered']}
    order = {key: i for i, key in enumerate(plan)}
    if not failed.issuperset(order):
        raise Refused('NOT_A_BLOCKER')
    gains = Counter()
    cleared = {key: [] for key in plan}
    residual: Counter[tuple[str, ...]] = Counter()
    for span in report['ranges']:
        if span['status'] != 'INCOMPLETE':  # Neither COVERED nor NO_SCOPE can benefit.
            continue
        first, last = span['first_ip'], span['last_ip']
        count = int(IPv4Address(last)) - int(IPv4Address(first)) + 1
        blockers = [key for key in span['scope_ids'] if key in failed]
        missing = tuple(key for key in blockers if key not in order)
        if missing:
            residual[missing] += count
        else:
            key = max(blockers, key=order.__getitem__)
            gains[key] += count
            cleared[key].append({'first_ip': first, 'last_ip': last})
    remaining = report['incomplete_count']
    steps = []
    for key in plan:
        remaining -= gains[key]
        steps.append({'scope_id': key, 'newly_covered_count': gains[key], 'newly_covered_ranges': cleared[key],
                      'remaining_incomplete_count': remaining})
    return {'steps': steps, 'newly_covered_count': sum(gains.values()), 'remaining_incomplete_count': remaining,
            'remaining_impact': _block_impact(residual)}


def _recovery_choices(groups: Counter[tuple[str, ...]], networks, limit: int):
    """Best gain per repair count among plans that include every failed ancestor."""
    # Overlapping IPv4 CIDRs are nested. Every host through a failed scope has
    # the same failed ancestors; equal CIDRs form one chain in ID order.
    prefixes = {s['scope_id']: network.prefixlen for network, s in networks}
    children: dict[str | None, set[str]] = {}
    direct: Counter[str] = Counter()
    for keys, count in groups.items():
        chain = sorted(keys, key=lambda k: (prefixes[k], k))
        children.setdefault(None, set()).add(chain[0])
        for parent, child in pairwise(chain):
            children.setdefault(parent, set()).add(child)
        direct[chain[-1]] += count

    def plans(root: str | None) -> dict[int, tuple[int, tuple[str, ...]]]:
        # One best choice per exact cost. A child can only help after its
        # parent is repaired. Skipping a child skips its whole subtree.
        best: dict[int, tuple[int, tuple[str, ...]]] = {0: (0, ())} if root is None else {1: (direct[root], (root,))}
        for child in children.get(root, ()):
            choices = plans(child)
            combined = best.copy()
            for cost, (gain, ids) in best.items():
                for extra, (added, more) in choices.items():
                    total = cost + extra
                    if total > limit:
                        continue
                    candidate = gain + added, tuple(sorted(ids + more))
                    if total not in combined or _repair_rank(candidate) < _repair_rank(combined[total]):
                        combined[total] = candidate
            best = combined
        return best

    return plans(None)


def _repair_rank(option):
    gain, ids = option
    return -gain, len(ids), ids


def _recovery_plan(choices, budget: int, incomplete: int):
    gain, ids = min((option for cost, option in choices.items() if cost <= budget), key=_repair_rank)
    return {'budget': budget, 'scope_ids': list(ids), 'newly_covered_count': gain,
            'remaining_incomplete_count': incomplete - gain}


def _recovery_target(choices, target: int, current: int):
    """Count already-covered inventory once. An unreachable target has no proposed repair."""
    maximum = current + max(gain for gain, _ in choices.values())
    cost = min((n for n, (gain, _) in choices.items() if current + gain >= target), default=None)
    if cost is None:
        status, ids, projected = 'UNREACHABLE', (), None
    else:
        gain, ids = choices[cost]
        status = 'ALREADY_MET' if cost == 0 else 'REACHABLE'
        projected = current + gain
    return {'target': target, 'status': status, 'current_covered_count': current, 'maximum_covered_count': maximum,
            'minimum_scope_count': cost, 'scope_ids': list(ids), 'projected_covered_count': projected}


def _block_network(cidr):
    try:
        net = IPv4Network(cidr)
    except ValueError as exc:
        raise Refused('INVALID_INPUT') from exc
    if str(net) != cidr or net.prefixlen < 24:
        raise Refused('INVALID_INPUT')
    return net


def _block_checks(db, vrf, ids, at, *, gaps=False, checked_scope=None):
    if checked_scope is None:
        return _coverage(db, ids, vrf=vrf, gaps=gaps, as_of=at)
    # The full membership limit was checked before excluding the scoped preview from the peer query.
    if checked_scope['scope_id'] not in ids:
        raise Refused('OUT_OF_SCOPE')
    others = [key for key in ids if key != checked_scope['scope_id']]
    if not others:
        return checked_scope, [checked_scope]
    _, peers = _coverage(db, others, vrf=vrf, gaps=gaps, as_of=at)
    return checked_scope, sorted([checked_scope, *peers], key=lambda s: s['scope_id'])


def _block_coverage(db, vrf, net, *, managed=None, gaps=False, as_of=None, impact=False, assume_recovered=None,
                    repair_budget=None, repair_target=None, checked_scope=None, activity=False):
    """Classify each required scope once, then group adjacent hosts with the same requirements."""
    if assume_recovered is not None and (
            not 1 <= len(assume_recovered) <= MAX_ADDRESS_SCOPES
            or any(not LABEL.fullmatch(key) for key in assume_recovered)
            or len(set(assume_recovered)) != len(assume_recovered)):
        raise Refused('INVALID_INPUT')
    if managed is None:  # File previews already checked the registered VRF and block together.
        managed = _managed_target(db, vrf, net, missing='EMPTY_BLOCK')
    hosts = [ip for ip, in db.execute('''SELECT ip FROM ipam.address
        WHERE vrf=%s AND ip BETWEEN %s AND %s ORDER BY ip''', (vrf, net.network_address, net.broadcast_address))]
    ids, at = _matching_scopes(db, vrf, managed, net, hosts, as_of)
    basis, details = _block_checks(db, vrf, ids, at, gaps=gaps, checked_scope=checked_scope)
    networks = [(IPv4Network(s['cidr']), s) for s in details]
    ranges = []
    blockers: Counter[tuple[str, ...]] = Counter()
    planning = repair_budget is not None or repair_target is not None
    incomplete_hosts = []
    no_scope = 0
    previous = None
    for ip in hosts:
        required = [s for network, s in networks if ip in network]
        keys = [s['scope_id'] for s in required]
        covered = bool(required) and all(s['covered'] for s in required)
        if not covered:
            incomplete_hosts.append(ip)
        no_scope += not required
        if (impact or planning) and required and not covered:
            blockers[tuple(s['scope_id'] for s in required if not s['covered'])] += 1
        if previous is not None and ip == previous + 1 and ranges[-1]['scope_ids'] == keys:
            ranges[-1]['last_ip'] = str(ip)
        else:
            status = 'NO_SCOPE' if not required else 'COVERED' if covered else 'INCOMPLETE'
            ranges.append({'first_ip': str(ip), 'last_ip': str(ip), 'status': status, 'scope_ids': keys})
        previous = ip
    incomplete = len(incomplete_hosts)
    report = {'operation': 'block-coverage', 'vrf': vrf, 'cidr': str(net), 'as_of': basis['as_of'],
              'window_start': basis['window_start'], 'covered': incomplete == 0, 'address_count': len(hosts),
              'not_in_inventory_count': net.num_addresses - len(hosts), 'incomplete_count': incomplete,
              'no_scope_count': no_scope, 'scopes': details, 'ranges': ranges}
    if impact:
        report['impact'] = _block_impact(blockers)
    if assume_recovered is not None:
        report['recovery_preview'] = _recovery_preview(report, assume_recovered)
    if planning:
        # A budget is a separate comparison, not a cap on the minimum-cost target query.
        limit = repair_budget if repair_budget is not None and repair_target is None else MAX_ADDRESS_SCOPES
        choices = _recovery_choices(blockers, networks, limit)
        if repair_budget is not None:
            report['recovery_plan'] = _recovery_plan(choices, repair_budget, incomplete)
        if repair_target is not None:
            report['recovery_target'] = _recovery_target(choices, repair_target, len(hosts) - incomplete)
    if activity:
        from connectors.preview import seen_counts

        # Use the committed verdicts and their DB instant, never a repair plan or a second clock.
        seen, seen_incomplete = seen_counts(db, vrf, hosts, _time(basis['as_of']), incomplete=incomplete_hosts)
        report['activity'] = _activity_totals(len(hosts), incomplete, seen, seen_incomplete)
    return report


def _activity_totals(addresses, incomplete, seen, seen_incomplete):
    unknown = incomplete - seen_incomplete
    return {'seen_count': seen, 'quiet_count': addresses - seen - unknown,
            'unknown_count': unknown, 'seen_incomplete_count': seen_incomplete}


def _required_filter(policy):
    # Installations without 025 have no replacement table or window function.
    return sql.SQL('AND NOT isempty(ipam.scope_window(scope_id,%s))' if policy else '')


def _matching_scopes(db, vrf, managed, net, hosts, as_of):
    if not hosts:
        raise Refused('EMPTY_BLOCK')
    # Freeze membership and assessment at one instant, including T+720h. Neither a
    # retired requirement nor a scope over an inventory hole counts toward the cap.
    at, policy = db.execute('''SELECT coalesce(%s::timestamptz,statement_timestamp()),
        to_regclass('ipam.scope_replacement') IS NOT NULL''', (as_of,)).fetchone()
    # Reject an invalid ancestor through _scope_ids; filtering it out could falsely report full coverage.
    query = sql.SQL('''SELECT CASE WHEN network <<= %s AND octet_length(scope_id)<=64 AND octet_length(source)<=64
                                        THEN scope_id END
        FROM ipam.observation_scope WHERE vrf=%s AND mandatory AND network::inet && %s::inet
          AND network::inet >>= ANY(%s::inet[]) {} LIMIT %s''').format(_required_filter(policy))
    params = (managed, vrf, net, hosts) + ((at,) if policy else ()) + (MAX_ADDRESS_SCOPES + 1,)
    return _scope_ids(db.execute(query, params).fetchall()), at


def _batch(path):
    from connectors.ingest import read_batch

    try:
        raw = read_batch(path)
    except OSError as exc:
        raise Refused('FILE_FAILED') from exc
    except ValueError as exc:
        raise Refused('FILE_TOO_LARGE') from exc
    if not raw:
        raise Refused('EMPTY_BATCH')
    return raw


def _block_limits(block, hosts, weights):
    """Count requirements on real hosts, once per scope in each containing slice."""
    depths = {}
    suggested = None

    def visit(net, inherited, lo, hi):
        nonlocal suggested
        if lo == hi:
            return 0  # Neither this prefix nor its descendants cover any inventory.
        local = weights[net]
        if net.prefixlen == 32:
            depths[hosts[lo]] = inherited + local
        else:
            left, right = net.subnets()
            mid = bisect_left(hosts, right.network_address, lo, hi)
            # Pass ancestors down both paths but add only the disjoint local counts back up.
            children = visit(left, inherited + local, lo, mid) + visit(right, inherited + local, mid, hi)
            local += children
            if inherited + local > MAX_ADDRESS_SCOPES:
                # Every non-empty slice at this common prefix length must fit.
                suggested = max(suggested or 0, net.prefixlen + 1)
        return local

    ancestors = sum(weights[block.supernet(new_prefix=p)] for p in range(block.prefixlen)) if hosts else 0
    distinct = ancestors + visit(block, ancestors, 0, len(hosts))
    excessive = sum(n > MAX_ADDRESS_SCOPES for n in depths.values())
    if not hosts:
        status = 'EMPTY_BLOCK'
    elif excessive:
        status, suggested = 'ADDRESS_LIMIT_EXCEEDED', None
    elif suggested:
        status = 'NARROW_BLOCK'
    else:
        status = 'WITHIN_LIMIT'
    return {'cidr': str(block), 'address_count': len(hosts), 'scope_count': distinct,
            'max_scopes_per_ip': max(depths.values(), default=None), 'over_limit_ip_count': excessive,
            'status': status, 'suggested_prefix': suggested}, depths


def _diagnostic_limits(db, vrf, proposed):
    # Coverage samples historically need no address grant. Never infer a safe
    # count from missing columns or an inventory filtered by row policies.
    unchecked = {'status': 'NOT_CHECKED', 'scope_limit': MAX_ADDRESS_SCOPES}
    visible, policy, at = db.execute('''SELECT has_column_privilege('ipam.address','vrf','SELECT')
        AND has_column_privilege('ipam.address','ip','SELECT')
        AND NOT row_security_active('ipam.address') AND NOT row_security_active('ipam.observation_scope')
        AND (history IS NULL OR (has_column_privilege(history,'old_scope','SELECT')
             AND has_column_privilege(history,'effective_at','SELECT') AND NOT row_security_active(history))),
        history IS NOT NULL, statement_timestamp()
        FROM (SELECT to_regclass('ipam.scope_replacement') AS history) config''').fetchone()
    if not visible:
        return unchecked

    # Even a new /32 can push a /24 over the limit without overlapping another
    # scope. Group equal networks, not sources: every scope ID counts once.
    window = proposed.supernet(new_prefix=24) if proposed.prefixlen > 24 else proposed
    query = sql.SQL('''SELECT network, count(*) FROM ipam.observation_scope
        WHERE vrf=%s AND mandatory AND network::inet && %s::inet {} GROUP BY network''').format(_required_filter(policy))
    weights = Counter(dict(db.execute(query, (vrf, window, at) if policy else (vrf, window))))
    # Recheck with both read locks held. NULL means filtered; an empty array is a real empty ledger.
    (hosts,), = db.execute('''SELECT CASE WHEN NOT row_security_active('ipam.address')
        AND NOT row_security_active('ipam.observation_scope') THEN ARRAY(
            SELECT ip FROM ipam.address WHERE vrf=%s AND ip BETWEEN %s AND %s ORDER BY ip
        ) END''', (vrf, window.network_address, window.broadcast_address)).fetchall()
    if hosts is None:
        return unchecked
    weights[proposed] += 1
    blocks = []
    affected_count, peak = 0, None
    start = 0
    for block in window.subnets(new_prefix=24):
        end = bisect_right(hosts, block.broadcast_address, start)
        report, depths = _block_limits(block, hosts[start:end], weights)
        blocks.append(report)
        for ip, n in depths.items():
            if ip in proposed:
                affected_count += 1
                peak = max(peak or 0, n)
        start = end
    ok = affected_count > 0 and all(b['status'] == 'WITHIN_LIMIT' for b in blocks)
    return {'status': 'WITHIN_LIMIT' if ok else 'REVIEW', 'scope_limit': MAX_ADDRESS_SCOPES,
            'address_count': affected_count, 'max_scopes_per_ip': peak, 'blocks': blocks}


def _inspect_source(db, args):
    from connectors.ingest import Scope
    from connectors.preview import inspect_sample

    net = _registration_network(db, args, lock=False)
    # Even a scope predating the audit ledger is fixed and can block new assignments.
    exists, overlap = db.execute('''SELECT
        EXISTS (SELECT FROM ipam.observation_scope WHERE scope_id=%s),
        EXISTS (SELECT FROM ipam.observation_scope WHERE vrf=%s AND mandatory AND network::inet && %s::inet)''',
        (args.scope, args.vrf, net)).fetchone()
    if exists:
        raise Refused('SCOPE_EXISTS')
    raw = _batch(args.path)
    (at,) = db.execute('SELECT clock_timestamp()').fetchone()
    scope = Scope(args.scope, args.source, args.vrf, args.evidence_type, net, at)
    counts = inspect_sample(db, raw, scope=scope, kind=args.kind)
    return {'operation': args.operation, 'kind': args.kind, 'scope_id': args.scope, 'sha256': sha256(raw).hexdigest(),
            'diagnostic_limits': _diagnostic_limits(db, args.vrf, net),
            'overlaps_mandatory': overlap, 'freshness_seconds': args.freshness_seconds, **counts}


def _file_impact(block, before, after):
    """Only ranges where every other mandatory scope passes can change verdict."""
    scope = before['scope_id']
    other_faults = {s['scope_id'] for s in block['scopes'] if not s['covered']} - {scope}
    changed = []
    count = 0
    if before['covered'] != after['covered']:
        for span in block['ranges']:
            keys = span['scope_ids']
            if scope in keys and other_faults.isdisjoint(keys):
                first, last = span['first_ip'], span['last_ip']
                count += int(IPv4Address(last)) - int(IPv4Address(first)) + 1
                changed.append({'first_ip': first, 'last_ip': last})
    gained, lost = (count, 0) if after['covered'] else (0, count)
    incomplete = block['incomplete_count']
    return {'cidr': block['cidr'], 'address_count': block['address_count'],
            'not_in_inventory_count': block['not_in_inventory_count'], 'no_scope_count': block['no_scope_count'],
            'before_incomplete_count': incomplete, 'after_incomplete_count': incomplete - gained + lost,
            'newly_covered_count': gained, 'newly_incomplete_count': lost,
            'newly_covered_ranges': changed if gained else [], 'newly_incomplete_ranges': changed if lost else []}


def _file_activity(db, vrf, impact, at):
    from connectors.preview import count_seen

    # Only one mandatory scope can flip. The changed ranges are disjoint, all in
    # one direction, and contain at most 256 inventory hosts without holes.
    gained, lost = impact['newly_covered_count'], impact['newly_incomplete_count']
    spans = impact['newly_covered_ranges'] or impact['newly_incomplete_ranges']
    ips = [IPv4Address(n) for span in spans
           for n in range(int(IPv4Address(span['first_ip'])), int(IPv4Address(span['last_ip'])) + 1)]
    seen = count_seen(db, vrf, ips, at)
    return {'unknown_to_quiet_count': gained - seen if gained else 0,
            'quiet_to_unknown_count': lost - seen if lost else 0,
            'seen_newly_covered_count': seen if gained else 0,
            'seen_newly_incomplete_count': seen if lost else 0}


def _scope_status(db, scope, at, *, gaps=True, faults=False, proposal=None):
    summary, (detail,) = _coverage(db, [scope], gaps=gaps, as_of=at, faults=faults, proposal=proposal)
    return {**summary, **detail}


def _replacement_overlap(db, vrf, old, new):
    """Aligned CIDRs are nested or disjoint. Count only ledger IPs in the two networks."""
    if old == new:
        relation, common = 'SAME', old
    elif new.subnet_of(old):
        relation, common = 'NARROWER', new
    elif old.subnet_of(new):
        relation, common = 'WIDER', old
    else:
        relation, common = 'DISJOINT', None
    (old_count, new_count), = db.execute('''
        SELECT count(*) FILTER (WHERE ip <<= %s), count(*) FILTER (WHERE ip <<= %s)
        FROM ipam.address WHERE vrf=%s AND (ip BETWEEN %s AND %s OR ip BETWEEN %s AND %s)''',
        (old, new, vrf, old.network_address, old.broadcast_address, new.network_address, new.broadcast_address)).fetchall()
    shared = min(old_count, new_count) if common else 0
    return {'relation': relation, 'cidr': str(common) if common else None, 'shared_count': shared,
            'old_only_count': old_count - shared, 'new_only_count': new_count - shared}


def _require_replacement_visibility(db):
    # A hidden outage or address would make even a complete-looking comparison unreliable.
    (filtered,), = db.execute('''SELECT row_security_active('ipam.address')
        OR row_security_active('ipam.observation_scope') OR row_security_active('ipam.observation_audit')
        OR row_security_active('ipam.coverage_interval')''').fetchall()
    if filtered:
        raise Refused('OPERATION_FAILED')


def _inspect_replacement(db, args):
    """Compare two still-mandatory scopes. Neither source can repair the other."""
    pair = [args.old_scope, args.new_scope]
    if (not IDENTIFIER.fullmatch(args.vrf) or args.old_scope == args.new_scope
            or not all(LABEL.fullmatch(key) for key in pair)):
        raise Refused('INVALID_INPUT')
    at = _coverage_time(db, args.as_of)
    _require_replacement_visibility(db)
    managed = management_scope(db, args.vrf)
    if managed is None:
        raise Refused('UNKNOWN_SCOPE')
    # Validate both targets before reading history, including older manually installed rows.
    scopes = db.execute('''SELECT scope_id, source FROM ipam.observation_scope
        JOIN ipam.observation_audit USING (scope_id)
        WHERE scope_id=ANY(%s::text[]) AND vrf=%s AND mandatory AND operation='register'
          AND network <<= %s::cidr AND octet_length(source)<=64''', (pair, args.vrf, managed)).fetchall()
    if len(scopes) != 2 or any(not LABEL.fullmatch(source) for _, source in scopes):
        _require_replacement_visibility(db)
        raise Refused('UNKNOWN_SCOPE')

    old = _scope_status(db, args.old_scope, at, faults=True)
    # In current mode the first coverage statement sets the instant for both sides.
    new = _scope_status(db, args.new_scope, _time(old['as_of']), faults=True)
    if 'required_until_exclusive' in old or 'required_until_exclusive' in new:
        raise Refused('SCOPE_INACTIVE')
    overlap = _replacement_overlap(db, args.vrf, IPv4Network(old['cidr']), IPv4Network(new['cidr']))
    # Policies could change after the preflight, before each SELECT took its relation lock.
    _require_replacement_visibility(db)
    reasons = []
    if overlap['relation'] != 'SAME':
        reasons.append('CIDR_CHANGED')
    if not overlap['shared_count']:
        reasons.append('NO_SHARED_ADDRESS')
    if old['evidence_type'] != new['evidence_type']:
        reasons.append('EVIDENCE_TYPE_CHANGED')
    if old['freshness_seconds'] != new['freshness_seconds']:
        reasons.append('FRESHNESS_CHANGED')
    if not old['covered']:
        reasons.append('OLD_INCOMPLETE')
    if not new['covered']:
        reasons.append('NEW_INCOMPLETE')
    return {'operation': args.operation, 'vrf': args.vrf, 'as_of': old['as_of'], 'window_start': old['window_start'],
            'status': 'REVIEW' if reasons else 'ALIGNED', 'review_reasons': reasons,
            'overlap': overlap, 'old': old, 'new': new}


def _record_replacement(db, args):
    if not IDENTIFIER.fullmatch(args.vrf) or args.old_scope == args.new_scope or not all(
            LABEL.fullmatch(value) for value in (args.old_scope, args.new_scope, args.ticket)):
        raise Refused('INVALID_INPUT')
    # A 025-only trigger still assumes the former fixed network. Do not
    # accept a request or approval in the middle of the optional upgrade.
    if not db.execute("""SELECT to_regclass('ipam.scope_replacement') IS NOT NULL
            AND to_regprocedure('ipam.validate_managed_replacement()') IS NOT NULL""").fetchone()[0]:
        raise Refused('REPLACEMENT_NOT_INSTALLED')
    db.execute("SET LOCAL TIME ZONE 'UTC'")
    db.execute("SET LOCAL statement_timeout='10s'")
    params = (args.vrf, args.old_scope, args.new_scope, args.ticket)
    requesting = args.operation == 'request-replacement'
    try:
        if requesting:
            row = db.execute('''INSERT INTO ipam.scope_replacement_request(vrf,old_scope,new_scope,ticket)
                VALUES (%s,%s,%s,%s) RETURNING request_id,requested_at''', params).fetchone()
        else:
            try:
                request_id = UUID(args.request_id)
            except ValueError as exc:
                raise Refused('INVALID_INPUT') from exc
            if str(request_id) != args.request_id:
                raise Refused('INVALID_INPUT')
            row = db.execute('''INSERT INTO ipam.scope_replacement(vrf,old_scope,new_scope,ticket,request_id)
                VALUES (%s,%s,%s,%s,%s) RETURNING request_id,effective_at''', (*params, request_id)).fetchone()
    except psycopg.Error as exc:
        errors = {'P2501': 'INCOMPATIBLE_SCOPES', 'P2502': 'REPLACEMENT_CONFLICT', '23505': 'REPLACEMENT_CONFLICT',
                  'P2503': 'UNKNOWN_REQUEST', 'P2504': 'SEPARATE_APPROVER_REQUIRED',
                  'P2505': 'REQUEST_EXPIRED_OR_REVOKED', 'P2506': 'SUCCESSOR_INCOMPLETE'}
        raise Refused(errors.get(exc.sqlstate, 'OPERATION_FAILED')) from exc
    if not row:
        raise Refused('AUDIT_UNAVAILABLE')
    return {'operation': args.operation, 'vrf': args.vrf, 'old_scope': args.old_scope, 'new_scope': args.new_scope,
            'request_id': str(row[0]), 'status': 'PENDING' if requesting else 'APPLIED',
            'requested_at' if requesting else 'effective_at': row[1].isoformat()}


def _preview_coverage(db, raw, scope, at, managed, *, net=None, faults=False, activity=False):
    from connectors.preview import inspect_coverage_candidates

    counts, candidates = inspect_coverage_candidates(db, raw, scope_id=scope, faults=faults)
    if net is not None and not net.overlaps(IPv4Network(counts['cidr'])):
        raise Refused('OUT_OF_SCOPE')
    if counts['would_quarantine']:
        # A new rejection can create an INVALID interval at the writer's receipt time.
        return {**counts, 'coverage_preview': None}

    if net is None or faults:
        before = _scope_status(db, scope, at, faults=faults)
        if net is not None:
            block = _block_coverage(db, counts['vrf'], net, managed=managed, as_of=at, checked_scope=before)
    else:
        # Classify all committed scopes once, then overlay the file on its own scope only.
        block = _block_coverage(db, counts['vrf'], net, managed=managed, gaps=True, as_of=at)
        detail = next((s for s in block['scopes'] if s['scope_id'] == scope), None)
        if detail is None:
            raise Refused('SCOPE_INACTIVE' if _retired(db, scope, at) else 'OUT_OF_SCOPE')
        before = {'vrf': block['vrf'], 'as_of': block['as_of'], 'window_start': block['window_start'], **detail}
    after = _scope_status(db, scope, at, faults=faults, proposal=(scope, candidates)) if candidates else before
    preview = {'before': before, 'after': after}
    if net is not None:
        preview['block'] = _file_impact(block, before, after)
        if activity:
            preview['block']['activity'] = _file_activity(db, counts['vrf'], preview['block'], at)
    return {**counts, 'coverage_preview': preview}


def _retired(db, scope, at):
    if not db.execute("SELECT to_regclass('ipam.scope_replacement') IS NOT NULL").fetchone()[0]:
        return False
    return db.execute('SELECT isempty(ipam.scope_window(%s,%s))', (scope, at)).fetchone()[0]


def _activity_block(db, vrf, managed, net, scope, at, *, faults=False):
    hosts = dict(db.execute('''SELECT ip,id FROM ipam.address
        WHERE vrf=%s AND ip BETWEEN %s AND %s''', (vrf, net.network_address, net.broadcast_address)))
    scopes, at = _matching_scopes(db, vrf, managed, net, list(hosts), at)
    # Both callers have checked registration and containment. The old source
    # still provides positive observations even after its last obligation.
    if scope not in scopes and not _retired(db, scope, at):
        raise Refused('OUT_OF_SCOPE')
    selected = _scope_status(db, scope, at, faults=True) if faults else None
    _, details = _block_checks(db, vrf, scopes, at, checked_scope=selected)
    return hosts, details


def _incomplete_ids(hosts, details):
    networks = [(IPv4Network(s['cidr']), s['covered']) for s in details]
    missing = set()
    for ip, key in hosts.items():
        required = [covered for net, covered in networks if ip in net]
        if not required or not all(required):
            missing.add(key)
    return missing


def _preview_event_block(db, raw, scope, at, managed, net):
    from connectors.preview import inspect_event_candidates, project_activity

    if at is None:
        raise Refused('INVALID_INPUT')
    counts, accepted = inspect_event_candidates(db, raw, scope_id=scope)
    if not net.subnet_of(IPv4Network(counts['cidr'])):
        raise Refused('OUT_OF_SCOPE')
    if counts['would_quarantine']:
        return {**counts, 'activity_preview': None}

    hosts, details = _activity_block(db, counts['vrf'], managed, net, scope, at)
    incomplete = _incomplete_ids(hosts, details)
    ids = set(hosts.values())
    activity, before, after = project_activity(db, accepted, at, block_ids=ids)

    def states(seen):
        return _activity_totals(len(ids), len(incomplete), len(seen), len(seen & incomplete))

    gained = after - before
    activity['block'] = {'cidr': str(net), 'address_count': len(ids), 'not_in_inventory_count': net.num_addresses - len(ids),
                         'incomplete_count': len(incomplete), 'before': states(before), 'after': states(after),
                         'newly_seen_count': len(gained), 'from_quiet_count': len(gained - incomplete),
                         'from_unknown_count': len(gained & incomplete)}
    return {**counts, 'activity_preview': activity}


def _require_registration(db, scope, net=None):
    # Neither a file nor a receipt alone establishes the managed network.
    row = db.execute('''SELECT vrf,network FROM ipam.observation_scope JOIN ipam.observation_audit USING (scope_id)
            WHERE operation='register' AND scope_id=%s''', (scope,)).fetchone()
    if not row or not IDENTIFIER.fullmatch(row[0]):
        raise Refused('UNKNOWN_SCOPE')
    managed = management_scope(db, row[0])
    if managed is None or not row[1].subnet_of(managed):
        raise Refused('UNKNOWN_SCOPE')
    if net is not None and not net.subnet_of(managed):
        raise Refused('INVALID_INPUT')
    return managed


def _inspect_replay(db, args):
    from connectors.preview import inspect_replay_candidates, project_activity

    scope = args.scope
    at = _coverage_time(db, args.preview_at)
    if at is None or not LABEL.fullmatch(scope) or args.events == args.coverage:
        raise Refused('INVALID_INPUT')
    net = _block_network(args.cidr)
    managed = _require_registration(db, scope, net)
    events = _batch(args.events)
    coverage = _batch(args.coverage)
    faults = getattr(args, 'faults', False)
    (event_counts, accepted), (interval_counts, intervals) = inspect_replay_candidates(
        db, events, coverage, scope_id=scope, faults=faults)
    if not net.subnet_of(IPv4Network(event_counts['cidr'])):
        raise Refused('OUT_OF_SCOPE')

    def summary(kind, raw, counts):
        return {'operation': 'inspect-' + kind, 'scope_id': scope, 'sha256': sha256(raw).hexdigest(), **counts}

    result = {'operation': args.operation, 'events': summary('events', events, event_counts),
              'coverage': summary('coverage', coverage, interval_counts), 'replay_preview': None}
    if event_counts['would_quarantine'] or interval_counts['would_quarantine']:
        return result  # Either writer can record an INVALID interval on rejection.

    hosts, details = _activity_block(db, event_counts['vrf'], managed, net, scope, at, faults=faults)
    ids = set(hosts.values())
    # Receipts cover both entire files. Only the selected block needs a history probe.
    local = [row for row in accepted if row[0] in ids]
    activity, before, seen = project_activity(db, local, at, block_ids=ids)
    incomplete = _incomplete_ids(hosts, details)
    current = next((s for s in details if s['scope_id'] == scope), None)
    updated = current
    final = incomplete
    if intervals and current is not None:
        updated = _scope_status(db, scope, at, gaps=faults, faults=faults, proposal=(scope, intervals))
        final = _incomplete_ids(hosts, [updated if s['scope_id'] == scope else s for s in details])

    def stage(positives, missing):
        totals = _activity_totals(len(ids), len(missing), len(positives), len(positives & missing))
        return {**totals, 'incomplete_count': len(missing)}

    # Applying coverage to the original positives would incorrectly turn a newly SEEN host into QUIET.
    result['replay_preview'] = {
        'as_of': activity['as_of'], 'window_start': activity['window_start'], 'cidr': str(net),
        'address_count': len(ids), 'not_in_inventory_count': net.num_addresses - len(ids),
        'before': stage(before, incomplete), 'after_events': stage(seen, incomplete), 'after_coverage': stage(seen, final)}
    if faults:
        result['replay_preview']['scope_coverage'] = {'before': current, 'after': updated}
    return result


def _ingest(db, args):
    from connectors.ingest import ingest_batch

    if not LABEL.fullmatch(args.scope):
        raise Refused('INVALID_INPUT')
    activity = getattr(args, 'activity', False)
    if activity and (args.operation != 'inspect-coverage' or getattr(args, 'preview_at', None) is None
                     or getattr(args, 'impact_cidr', None) is None):
        raise Refused('INVALID_INPUT')
    expected = None if args.operation in INSPECTIONS else args.expect_sha256
    if expected is not None and not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise Refused('INVALID_INPUT')
    cidr = getattr(args, 'activity_cidr', None) if args.operation == 'inspect-events' else getattr(args, 'impact_cidr', None)
    net = _block_network(cidr) if cidr is not None else None
    managed = _require_registration(db, args.scope, net)
    raw = _batch(args.path)
    # Hash the bytes actually processed, never reopen a path to audit a different file.
    digest = sha256(raw).hexdigest()
    if expected is not None and digest != expected:
        raise Refused('FILE_CHANGED')
    if args.operation == 'inspect-coverage' and getattr(args, 'preview_at', None) is not None:
        counts = _preview_coverage(db, raw, args.scope, _coverage_time(db, args.preview_at), managed,
                                   net=net, faults=getattr(args, 'faults', False), activity=activity)
    elif args.operation in INSPECTIONS:
        from connectors.preview import inspect_coverage, inspect_events

        if args.operation == 'inspect-events':
            at = _coverage_time(db, getattr(args, 'activity_at', None))
            if net is None:
                counts = inspect_events(db, raw, scope_id=args.scope, activity_at=at)
            else:
                counts = _preview_event_block(db, raw, args.scope, at, managed, net)
        else:
            counts = inspect_coverage(db, raw, scope_id=args.scope)
    else:
        counts = ingest_batch(db, raw, scope_id=args.scope, kind=args.operation, bound_coverage=True)
    return {'scope_id': args.scope, 'sha256': digest, **counts}


def _begin(db, operation):
    if operation in READ_ONLY:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        db.execute("SET LOCAL statement_timeout='10s'")
    else:
        db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
    db.execute("SET LOCAL lock_timeout='5s'")
    _check_profile(db)
    if operation not in READ_ONLY and operation != 'schedule':
        profile = db.execute('SELECT version,local_only FROM ipam.login_profile FOR SHARE').fetchall()
        if profile != [(1, False)]:
            raise Refused('PROFILE_REQUIRED')
    (installed,), = db.execute("SELECT to_regclass('ipam.observation_audit') IS NOT NULL").fetchall()
    if operation == 'install' and installed:
        raise Refused('ALREADY_INSTALLED')
    if operation != 'install' and not installed:
        raise Refused('INSTALL_REQUIRED')


def _execute(db, args):
    _begin(db, args.operation)
    if args.operation == 'install':
        db.execute(MIGRATION.read_text(encoding='utf-8'))
        return {'installed': True}
    if args.operation == 'status':
        if (args.after_generation is not None or args.exports) and not args.diagnose:
            raise Refused('INVALID_INPUT')
        return _status(db, diagnose=args.diagnose, after=_generation_arg(args.after_generation), exports=args.exports)
    if args.operation == 'verify-rollup':
        return _verify_rollup(db, args)
    if args.operation == 'batch-status':
        return _batch_status(db, args)
    if args.operation in COVERAGE_CHECKS:
        as_of = _coverage_time(db, getattr(args, 'as_of', None))
        gaps = getattr(args, 'gaps', False)
        if args.operation == 'address-coverage':
            return _address_coverage(db, args.vrf, args.ip, gaps=gaps, as_of=as_of)
        if args.operation == 'block-coverage':
            return _block_coverage(db, args.vrf, _block_network(args.cidr), gaps=gaps, as_of=as_of,
                                   activity=getattr(args, 'activity', False),
                                   impact=getattr(args, 'impact', False),
                                   assume_recovered=getattr(args, 'assume_recovered', None),
                                   repair_budget=getattr(args, 'repair_budget', None),
                                   repair_target=getattr(args, 'repair_target', None))
        if not LABEL.fullmatch(args.scope):
            raise Refused('INVALID_INPUT')
        _require_registration(db, args.scope)
        status = _scope_status(db, args.scope, as_of, gaps=gaps, faults=getattr(args, 'faults', False))
        return {'operation': args.operation, **status}
    if args.operation == 'inspect-source':
        return _inspect_source(db, args)
    if args.operation == 'inspect-replacement':
        return _inspect_replacement(db, args)
    if args.operation in REPLACEMENT_WRITES:
        return _record_replacement(db, args)
    if args.operation == 'inspect-replay':
        return _inspect_replay(db, args)
    if args.operation in INSPECTIONS:
        return {'operation': args.operation, **_ingest(db, args)}
    if not LABEL.fullmatch(args.ticket):
        raise Refused('INVALID_INPUT')
    if args.operation == 'publish':
        result = _publish(db, args.bulk)
    elif args.operation == 'register':
        result = _register(db, args)
    else:
        result = _ingest(db, args)
    receipt = db.execute('''INSERT INTO ipam.observation_audit
        (ticket,operation,scope_id,generation,as_of,sha256,accepted,duplicates,quarantined)
        VALUES (%s,%s,%s,%s,%s,decode(%s,'hex'),%s,%s,%s) RETURNING id''',
                         (args.ticket, args.operation, result.get('scope_id'), result.get('generation'),
                          result.get('as_of'), result.get('sha256'), result.get('accepted'),
                          result.get('duplicate'), result.get('quarantined'))).fetchone()
    if not receipt:
        raise Refused('AUDIT_UNAVAILABLE')
    return {'operation': args.operation, 'audit_id': receipt[0], **result}


def _schedule(args):
    """One dedicated session owns the lock; each publication owns a fresh transaction."""
    if not LABEL.fullmatch(args.ticket):
        raise Refused('INVALID_INPUT')
    publish = argparse.Namespace(operation='publish', ticket=args.ticket, bulk=args.bulk)
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for sig in previous:
            signal.signal(sig, stop)
        with psycopg.connect(autocommit=True, connect_timeout=5, application_name='ipatlas-rollup-scheduler') as db:
            db.execute("SET statement_timeout='5min'")
            with db.transaction():
                _begin(db, 'schedule')
                if db.execute('SELECT pg_try_advisory_lock(%s,%s)', SCHEDULER_LOCK).fetchone() != (True,):
                    raise Refused('SCHEDULER_ACTIVE')
            busy = 0
            last_success = None
            while not stopped:
                try:
                    with db.transaction():
                        result = _execute(db, publish)
                except psycopg.errors.LockNotAvailable:
                    busy += 1
                    message = 'PUBLISH_BUSY_LIMIT' if busy >= 3 else 'PUBLISH_BUSY'
                    if args.diagnose:
                        generation = last_success['generation'] if last_success else None
                        message = json.dumps({'operation': 'schedule', 'code': message, 'consecutive_busy': busy,
                                              'last_success': last_success, 'next_command': _recheck(generation)},
                                             sort_keys=True)
                    if busy >= 3:
                        return message  # Report the terminal event only after releasing the session.
                    print(message, file=sys.stderr, flush=True)
                else:
                    busy = 0
                    last_success = {'generation': result['generation'], 'as_of': result['as_of']}
                    print(json.dumps(result, sort_keys=True), flush=True)
                # Fixed delay: no backlog of timer ticks and no transaction held during the wait.
                due = monotonic() + args.interval_seconds
                while not stopped and (remaining := due - monotonic()) > 0:
                    sleep(min(remaining, 0.2))
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _planning_count(values, maximum):
    if values is None:
        return None
    if len(values) != 1 or values[0] not in {str(n) for n in range(1, maximum + 1)}:
        raise Refused('INVALID_INPUT')
    return int(values[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('install', help='Install the operator receipt ledger once after account bootstrap')
    status = commands.add_parser('status', allow_abbrev=False,
                                 help='Read the rollup head, scheduler lock and pending outbox count (up to 1024)')
    status.add_argument('--diagnose', action='store_true',
                        help='Classify publication age and backlog independently; does not check collection')
    status.add_argument('--after-generation', action='append', metavar='N',
                        help='With --diagnose, compare the current generation with one earlier reading')
    status.add_argument('--exports', action='store_true',
                        help='With --diagnose, include the CSV queue and last READY and FAILED audit times')
    verify = commands.add_parser('verify-rollup', allow_abbrev=False,
                                 help='Compare published IP membership to the ledger at the generation instant (read only)')
    verify.add_argument('--vrf', required=True, action='append')
    verify.add_argument('--cidr', required=True, action='append', help='One canonical IPv4 CIDR (/24 to /32)')
    verify.add_argument('--expect-generation', action='append', metavar='N',
                        help='Refuse a missing or different generation instead of checking another publication')
    verify.add_argument('--details', action='store_true',
                        help='List differing IPs and incomplete histories with field names, not department values')
    batch = commands.add_parser('batch-status', allow_abbrev=False,
                                help='Find matching file imports for this DB login without replaying the file')
    batch.add_argument('--ticket', required=True)
    batch.add_argument('--scope', required=True)
    batch.add_argument('--kind', choices=['events', 'coverage'], required=True)
    batch.add_argument('--sha256', required=True, help='SHA-256 from the reviewed import file')
    scope_status = commands.add_parser('scope-status', allow_abbrev=False,
                                       help='Check 30-day coverage for one registered scope (exit 2 if incomplete)')
    scope_status.add_argument('--scope', required=True, action='append', help='One registered mandatory scope ID')
    scope_status.add_argument('--faults', action='store_true',
                              help='List up to 32 distinct unresolved faults for this scope, newest completion first')
    replacement = commands.add_parser('inspect-replacement', allow_abbrev=False,
                                      help='Compare two registered mandatory scopes without replacing either',
                                      description='Read-only comparison of ledger overlap and independent 720-hour '
                                      'coverage, faults and gaps. Exit 2 for review. Exit 0 is not cutover approval.')
    request = commands.add_parser('request-replacement', allow_abbrev=False,
                                  help='Request a replacement without changing coverage (optional migration 025)')
    approve = commands.add_parser('approve-replacement', allow_abbrev=False,
                                  help='Apply a pending replacement now as a different DB login (025)')
    for command in (replacement, request, approve):
        command.add_argument('--vrf', required=True, action='append', help='One VRF shared by both scopes')
        command.add_argument('--old-scope', required=True, action='append', help='Existing mandatory scope ID')
        command.add_argument('--new-scope', required=True, action='append', help='Candidate mandatory scope ID')
    for command in (request, approve):
        command.add_argument('--ticket', required=True, action='append')
    approve.add_argument('--request-id', required=True, action='append')
    replacement.add_argument('--as-of', action='append', metavar='TIME',
                             help='Evaluate current evidence at one past instant (ISO timestamp with seconds and Z or offset)')
    address = commands.add_parser('address-coverage', allow_abbrev=False,
                                  help='Check all mandatory scopes for one inventory IPv4 address')
    address.add_argument('--vrf', required=True)
    address.add_argument('--ip', required=True)
    block = commands.add_parser('block-coverage', allow_abbrev=False,
                                help='Group inventory addresses by mandatory coverage in a /24 to /32')
    block.add_argument('--vrf', required=True, action='append')
    block.add_argument('--cidr', required=True, action='append', help='One canonical IPv4 CIDR (/24 to /32)')
    block.add_argument('--activity', action='store_true',
                       help='Count SEEN, QUIET and UNKNOWN at the coverage instant, before any hypothetical repairs')
    block.add_argument('--impact', action='store_true',
                       help='Rank scopes by the IPs that would regain coverage with that scope alone; show shared blockers')
    block.add_argument('--assume-recovered', action='append', metavar='SCOPE',
                       help='Preview full recovery in order (up to 32 distinct incomplete scopes). No writes or verdict changes')
    block.add_argument('--repair-budget', action='append', metavar='N',
                       help='Find up to N scopes (1..32) that restore the most IPs, independently of --assume-recovered')
    block.add_argument('--repair-target', action='append', metavar='N',
                       help='Find the fewest repairs for at least N covered inventory IPs (1..256), including healthy IPs')
    for command in (scope_status, address, block):
        command.add_argument('--gaps', action='store_true',
                             help='Show up to 32 remaining intervals per selected issue or listed fault')
        command.add_argument('--as-of', action='append', metavar='TIME',
                             help='Evaluate current evidence at one past instant (ISO timestamp with seconds and Z or offset)')
    register = commands.add_parser('register', allow_abbrev=False, help='Register a fixed mandatory scope')
    sample = commands.add_parser('inspect-source', allow_abbrev=False,
                                 help='Check a sample and projected IP and /24 diagnostic limits (read only)',
                                 description='Read-only check of a sample and projected mandatory scope counts per IP '
                                 'and across each containing /24. For NARROW_BLOCK use smaller authorized queries at '
                                 'suggested_prefix. ADDRESS_LIMIT_EXCEEDED cannot be fixed by narrowing. '
                                 'Exit 2 with JSON: quarantine expected, mandatory overlap, REVIEW or NOT_CHECKED.')
    sample.add_argument('--kind', choices=['events', 'coverage'], required=True)
    sample.add_argument('path', type=Path)
    for command in (register, sample):
        command.add_argument('--scope', required=True)
        command.add_argument('--vrf', required=True)
        command.add_argument('--cidr', required=True)
        command.add_argument('--source', required=True)
        command.add_argument('--evidence-type', choices=['FLOW_SRC', 'ARP', 'LEASE', 'SESSION'], required=True)
        command.add_argument('--freshness-seconds', type=int, required=True, help='Trailing delivery delay (0..300)')
    publish = commands.add_parser('publish', allow_abbrev=False, help='Publish one generation for all VRFs')
    schedule = commands.add_parser('schedule', allow_abbrev=False, help='Publish periodically in the foreground')
    schedule.add_argument('--interval-seconds', required=True, type=int, help='Delay after each pass (1..86400)')
    schedule.add_argument('--diagnose', action='store_true',
                          help='Report lock contention on stderr as JSON with the last success of this process')
    events = commands.add_parser('events', allow_abbrev=False, help='Import verified positive observations (JSONL)')
    coverage = commands.add_parser('coverage', allow_abbrev=False, help='Import scoped collection intervals (JSONL)')
    for operation in INSPECTIONS:
        inspect = commands.add_parser(operation, allow_abbrev=False, help='Check a scoped JSONL file without writing')
        inspect.add_argument('--scope', required=True, action='append')
        if operation == 'inspect-events':
            inspect.add_argument('--activity-at', action='append', metavar='TIME',
                                 help='Count addresses that would become SEEN at one past instant without listing IPs')
            inspect.add_argument('--activity-cidr', action='append', metavar='CIDR',
                                 help='With --activity-at, compare SEEN, QUIET and UNKNOWN totals in a scoped /24 to /32')
        if operation == 'inspect-coverage':
            inspect.add_argument('--preview-at', action='append', metavar='TIME',
                                 help='Compare scope coverage and gaps before and after this file at one past instant')
            inspect.add_argument('--faults', action='store_true',
                                 help='With --preview-at, list up to 32 unresolved faults and their gaps on each side')
            inspect.add_argument('--impact-cidr', action='append', metavar='CIDR',
                                 help='With --preview-at, show inventory IPs gaining or losing coverage in one /24 to /32')
            inspect.add_argument('--activity', action='store_true',
                                 help='With --preview-at and --impact-cidr, separate QUIET/UNKNOWN changes from SEEN hosts')
        inspect.add_argument('path', type=Path)
    replay = commands.add_parser('inspect-replay', allow_abbrev=False,
                                 help='Preview events then coverage on one contained block without importing either file')
    replay.add_argument('--scope', required=True, action='append', help='One registered mandatory scope for both files')
    replay.add_argument('--cidr', required=True, action='append', help='One canonical IPv4 block (/24 to /32)')
    replay.add_argument('--preview-at', required=True, action='append', metavar='TIME', help='One past ISO timestamp')
    replay.add_argument('--events', required=True, action='append', type=Path, metavar='FILE', help='Event JSONL')
    replay.add_argument('--coverage', required=True, action='append', type=Path, metavar='FILE', help='Interval JSONL')
    replay.add_argument('--faults', action='store_true',
                        help='Show unresolved faults and gaps for the selected scope before and after coverage')
    for command in (register, publish, schedule, events, coverage):
        command.add_argument('--ticket', required=True)
        if command in (publish, schedule):
            command.add_argument('--bulk', action='store_true', help='Use dense inventory aggregation')
        if command in (events, coverage):
            command.add_argument('--scope', required=True)
            command.add_argument('--expect-sha256', help='Require the exact SHA-256 from the reviewed file')
            command.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.operation == 'schedule' and not 1 <= args.interval_seconds <= 86400:
        schedule.error('--interval-seconds must be in 1..86400')
    try:
        if os.getenv('IPAM_DISPOSABLE') == 'yes':
            raise Refused('PROFILE_REQUIRED')
        if args.operation == 'inspect-replay':
            if any(len(values) != 1 for values in (args.scope, args.cidr, args.preview_at, args.events, args.coverage)):
                raise Refused('INVALID_INPUT')
            args.scope, args.cidr = args.scope[0], args.cidr[0]
            args.events, args.coverage = args.events[0], args.coverage[0]
        if args.operation in ('inspect-replacement', *REPLACEMENT_WRITES):
            for name in ('vrf', 'old_scope', 'new_scope', 'ticket', 'request_id'):
                if hasattr(args, name):
                    values = getattr(args, name)
                    if len(values) != 1:
                        raise Refused('INVALID_INPUT')
                    setattr(args, name, values[0])
        if args.operation == 'scope-status':
            if len(args.scope) != 1:
                raise Refused('INVALID_INPUT')
            args.scope = args.scope[0]
        if args.operation == 'inspect-events':
            if args.activity_at is not None and len(args.scope) != 1:
                raise Refused('INVALID_INPUT')
            if args.activity_cidr is not None:
                if args.activity_at is None or len(args.activity_cidr) != 1:
                    raise Refused('INVALID_INPUT')
                args.activity_cidr = args.activity_cidr[0]
            args.scope = args.scope[-1]
        if args.operation == 'inspect-coverage':
            if args.activity and args.impact_cidr is None:
                raise Refused('INVALID_INPUT')
            if args.faults and args.preview_at is None:
                raise Refused('INVALID_INPUT')
            if args.preview_at is not None and len(args.scope) != 1:
                raise Refused('INVALID_INPUT')
            if args.impact_cidr is not None:
                if args.preview_at is None or len(args.impact_cidr) != 1:
                    raise Refused('INVALID_INPUT')
                args.impact_cidr = args.impact_cidr[0]
            args.scope = args.scope[-1]  # Preserve unflagged inspection behavior.
        if args.operation in ('block-coverage', 'verify-rollup'):
            # Never silently switch or widen the requested block by accepting the last value.
            if len(args.vrf) != 1 or len(args.cidr) != 1:
                raise Refused('INVALID_INPUT')
            args.vrf, args.cidr = args.vrf[0], args.cidr[0]
        if args.operation == 'block-coverage':
            args.repair_budget = _planning_count(args.repair_budget, MAX_ADDRESS_SCOPES)
            args.repair_target = _planning_count(args.repair_target, 256)
        if args.operation == 'schedule':
            failure = _schedule(args)
            if failure:
                print(failure, file=sys.stderr)
                return 1
            return 0
        with psycopg.connect() as db:
            result = _execute(db, args)
    except Refused as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, psycopg.Error):
        print('OPERATION_FAILED', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    if args.operation == 'verify-rollup':
        return 0 if result['status'] == 'MATCH' else 2
    if args.operation == 'inspect-replacement':
        return 0 if result['status'] == 'ALIGNED' else 2
    if args.operation == 'batch-status':
        return 0 if result['status'] == 'ONE_MATCH' and not result['receipts'][0]['quarantined'] else 2
    if args.operation in COVERAGE_CHECKS:
        return 0 if result['covered'] else 2
    if args.operation == 'inspect-replay':
        return 2 if result['replay_preview'] is None else 0
    if args.operation == 'inspect-source' and result['diagnostic_limits']['status'] != 'WITHIN_LIMIT':
        return 2
    return 2 if result.get('quarantined') or result.get('would_quarantine') or result.get('overlaps_mandatory') else 0


if __name__ == '__main__':
    raise SystemExit(main())
