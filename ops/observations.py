"""Audited observation intake and rollup publication for a dedicated account database."""
import argparse
import json
import os
import re
import sys
from hashlib import sha256
from ipaddress import IPv4Network
from pathlib import Path

import psycopg

from auth import IDENTIFIER, INVENTORY
from ops import accounts
from projections.worker import refresh

MIGRATION = Path(__file__).resolve().parents[1] / 'db' / '017_observation_audit.sql'
LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}')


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


def _register(db, args):
    try:
        net = IPv4Network(args.cidr)
    except ValueError as exc:
        raise Refused('INVALID_INPUT') from exc
    if (not IDENTIFIER.fullmatch(args.vrf) or not LABEL.fullmatch(args.source)
            or str(net) != args.cidr or not net.subnet_of(IPv4Network(INVENTORY))
            or not 0 <= args.freshness_seconds <= 300):
        raise Refused('INVALID_INPUT')
    # Approval locks observation_scope in SHARE mode before changing pool leaves.
    # Take the conflicting lock *before* taking the delegation snapshot.
    db.execute('LOCK TABLE ipam.observation_scope IN ROW EXCLUSIVE MODE')
    if not db.execute('''SELECT 1 FROM ipam.pool_leaf
            WHERE vrf=%s AND state='DELEGATED' AND cidr >>= %s''', (args.vrf, net)).fetchone():
        raise Refused('NOT_DELEGATED')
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
    (at,), = db.execute('SELECT statement_timestamp()').fetchall()
    generation = refresh(db, at, bulk=bulk)
    if db.execute('SELECT generation,as_of FROM ipam.rollup_head').fetchall() != [(generation, at)]:
        raise Refused('PUBLISH_FAILED')
    return {'generation': generation, 'as_of': at.isoformat()}


def _ingest(db, args):
    from connectors.ingest import ingest_batch, read_batch

    # A legacy or manually inserted scope has no operator registration receipt.
    if not db.execute('''SELECT 1 FROM ipam.observation_audit
            WHERE operation='register' AND scope_id=%s''', (args.scope,)).fetchone():
        raise Refused('UNKNOWN_SCOPE')
    try:
        if not args.path.is_file():
            raise Refused('FILE_FAILED')
        raw = read_batch(args.path)
    except OSError as exc:
        raise Refused('FILE_FAILED') from exc
    except ValueError as exc:
        raise Refused('FILE_TOO_LARGE') from exc
    if not raw:
        raise Refused('EMPTY_BATCH')
    # Hash the bytes actually processed, never reopen a path to audit a different file.
    counts = ingest_batch(db, raw, scope_id=args.scope, kind=args.operation, bound_coverage=True)
    return {'scope_id': args.scope, 'sha256': sha256(raw).hexdigest(), **counts}


def _execute(db, args):
    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
    db.execute("SET LOCAL lock_timeout='5s'")
    _check_profile(db)
    (installed,), = db.execute("SELECT to_regclass('ipam.observation_audit') IS NOT NULL").fetchall()
    if args.operation == 'install':
        if installed:
            raise Refused('ALREADY_INSTALLED')
        db.execute(MIGRATION.read_text(encoding='utf-8'))
        return {'installed': True}
    if not installed:
        raise Refused('INSTALL_REQUIRED')
    if not LABEL.fullmatch(args.ticket) or (args.operation != 'publish' and not LABEL.fullmatch(args.scope)):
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('install', help='Install the operator receipt ledger once after account bootstrap')
    register = commands.add_parser('register', allow_abbrev=False, help='Register a fixed mandatory scope')
    register.add_argument('--vrf', required=True)
    register.add_argument('--cidr', required=True)
    register.add_argument('--source', required=True)
    register.add_argument('--evidence-type', choices=['FLOW_SRC', 'ARP', 'LEASE', 'SESSION'], required=True)
    register.add_argument('--freshness-seconds', type=int, required=True, help='Trailing delivery delay (0..300)')
    publish = commands.add_parser('publish', allow_abbrev=False, help='Publish one generation for all VRFs')
    publish.add_argument('--bulk', action='store_true', help='Use dense inventory aggregation')
    events = commands.add_parser('events', allow_abbrev=False, help='Import verified positive observations (JSONL)')
    coverage = commands.add_parser('coverage', allow_abbrev=False, help='Import scoped collection intervals (JSONL)')
    for command in (register, publish, events, coverage):
        command.add_argument('--ticket', required=True)
        if command is not publish:
            command.add_argument('--scope', required=True)
        if command in (events, coverage):
            command.add_argument('path', type=Path)
    args = parser.parse_args()
    try:
        if os.getenv('IPAM_DISPOSABLE') == 'yes':
            raise Refused('PROFILE_REQUIRED')
        with psycopg.connect() as db:
            result = _execute(db, args)
    except Refused as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, psycopg.Error):
        print('OPERATION_FAILED', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result.get('quarantined') else 0


if __name__ == '__main__':
    raise SystemExit(main())
