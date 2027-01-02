"""Read-only installation check for a dedicated IPAtlas PostgreSQL 17 database."""
import argparse
import hashlib
import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path

import psycopg

from ops.local import MIGRATIONS

REFERENCE = Path(__file__).with_name('preflight_pg17.json')
# A partial or mismatched reference must not look like drift in the target DB.
REFERENCE_SHA256 = 'b69d4cdacd0ded925295a0aea0df399452f5cac2b6e7e2a56279b5d940090c05'
COMMON = MIGRATIONS[MIGRATIONS.index('db/015_pools.sql'):]
PROFILES = {'common': (), 'accounts': ('016',), 'observations': ('016', '017'),
            'replacement': ('016', '017', '025', '027')}

# PG17 pg_dump/pg_restore flattens BETWEEN's nested AND inside the actions
# and wide row-count CHECKs. Accept only these exact whole-table signatures
# from clean round trips, not arbitrary reformatting of constraint text.
RESTORED_PG17 = {
    'table:access_grant': {
        '07dde385d060825c9032920715478d3e72ef321b3dc3278e1fcdce9f5b6efbcb': '015',
        '5771a4e14e81dff997a7a6cfb4dc9448f1fe2c33d12d36aca7742de3c5786e4f': '028',
        '688613daf886a563beddebbacdfbe082b804318648016f1308636665da118c8c': '032',
    },
    'table:export_job': {'80468572f8e98073d992e3d5ac1d417da571eec50f83695c4eda4ea4989bf434': '031'},
    'table:export_audit': {'f8fc1aad393bb64f08071559eecd6c4630576366515a2be26d73cec5f61f0a6b': '031'},
}

# There is no migration ledger. In particular 018, 019 and 021 replace
# functions in place: neither a name nor an OID identifies those steps.
# Compare definitions, not owners, grants, sequence values or user data.
CATALOG = '''
    WITH objects AS (
        SELECT c.oid, c.relname, c.relkind, c.relpersistence
        FROM pg_class c WHERE c.relnamespace = 'ipam'::regnamespace
    ), signatures AS (
        SELECT CASE c.relkind WHEN 'r' THEN 'table:' WHEN 'c' THEN 'type:'
                   WHEN 'v' THEN 'view:' WHEN 'i' THEN 'index:' WHEN 'S' THEN 'sequence:'
                   ELSE 'other:' END || c.relname AS label,
            jsonb_build_array(c.relpersistence, CASE c.relkind
                WHEN 'i' THEN (SELECT jsonb_build_array(i.indisvalid, i.indisready, i.indislive,
                    pg_get_indexdef(i.indexrelid)) FROM pg_index i WHERE i.indexrelid=c.oid)
                WHEN 'v' THEN to_jsonb(pg_get_viewdef(c.oid))
                ELSE jsonb_build_array(
                    (SELECT jsonb_agg(jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod),
                        a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid)) ORDER BY a.attnum)
                     FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
                     WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
                    (SELECT jsonb_agg(jsonb_build_array(k.conname,k.convalidated,pg_get_constraintdef(k.oid))
                                      ORDER BY k.conname COLLATE "C")
                     FROM pg_constraint k WHERE k.conrelid=c.oid)) END) AS definition
        FROM objects c
        UNION ALL
        -- Non-relation types (e.g. an enum occupying a future composite
        -- name) are absent from pg_class. Skip auto-created array types.
        SELECT 'other-type:' || t.typname, to_jsonb(t.typtype)
        FROM pg_type t WHERE t.typnamespace='ipam'::regnamespace AND t.typrelid=0
            AND NOT EXISTS (SELECT FROM pg_type elem WHERE elem.typarray=t.oid)
        UNION ALL
        SELECT 'function:' || p.proname, to_jsonb(pg_get_functiondef(p.oid))
        FROM pg_proc p WHERE p.pronamespace='ipam'::regnamespace
        UNION ALL
        SELECT 'trigger:' || c.relname || '.' || t.tgname, jsonb_build_array(t.tgenabled,pg_get_triggerdef(t.oid))
        FROM objects c JOIN pg_trigger t ON t.tgrelid=c.oid WHERE NOT t.tgisinternal
    ) SELECT label, encode(sha256(convert_to(definition::text, 'UTF8')), 'hex') FROM signatures LIMIT 513
'''


def _catalog(db):
    # SQL_ASCII otherwise returns bytes, not the strings in the reference.
    db.execute("SET LOCAL client_encoding = 'UTF8'")
    db.execute('SET LOCAL quote_all_identifiers = off')
    db.execute("SET LOCAL search_path = pg_catalog")
    db.execute("SET LOCAL TIME ZONE 'UTC'")
    db.execute("SET LOCAL DateStyle = 'ISO, YMD'")
    db.execute("SET LOCAL IntervalStyle = 'postgres'")
    db.execute('SET LOCAL standard_conforming_strings = on')
    rows = db.execute(CATALOG).fetchall()
    if len(rows) > 512 or len(dict(rows)) != len(rows):
        raise ValueError('ambiguous catalog')
    return dict(rows)


def _with_options(base, reference, options):
    expected = base.copy()
    for step in options:
        for key, value in reference[step].items():
            if value is None:  # 027 renames the validator and preserves its OID.
                del expected[key]
            else:
                expected[key] = value
    return expected


def _next(db, index, options, profile):
    bootstrapped = False
    if '016' in options:
        if db.execute('SELECT version,local_only FROM ipam.login_profile').fetchall() != [(1, False)]:
            return 'PROFILE_MISMATCH', None
        bootstrapped, any_user = db.execute('''SELECT
            EXISTS (SELECT FROM ipam.login_user WHERE subject='access' AND NOT must_change),
            EXISTS (SELECT FROM ipam.login_user)''').fetchone()
        if not bootstrapped and (any_user or '017' in options):
            return 'PROFILE_MISMATCH', None
    # Resume common upgrades before adding optional features. An installed
    # replacement must follow the new management network even on a base check.
    if index + 1 < len(COMMON):
        return 'UPGRADE_REQUIRED', COMMON[index + 1]
    if '025' in options and '027' not in options:
        return 'UPGRADE_REQUIRED', 'db/027_replacement_network.sql'
    wanted = PROFILES[profile]
    if '016' in wanted and '016' not in options:
        return 'SETUP_REQUIRED', 'ops.accounts install'
    if '016' in wanted and not bootstrapped:
        return 'SETUP_REQUIRED', 'ops.accounts bootstrap'
    if '017' in wanted and '017' not in options:
        if db.execute('SELECT EXISTS (SELECT FROM ipam.observation_scope)').fetchone()[0]:
            return 'REVIEW_SCOPES', None
        return 'SETUP_REQUIRED', 'ops.observations install'
    if '025' in wanted and '025' not in options:
        return 'SETUP_REQUIRED', 'db/025_scope_replacement.sql'
    return 'CURRENT', None


def _inventory(db, profile):
    major = db.info.server_version // 10000
    report = {'postgres_major': major, 'profile': profile, 'common_version': None, 'options': [], 'next_step': None}
    if major != 17:
        return {**report, 'status': 'UNSUPPORTED_POSTGRES'}
    schema, demo = db.execute("""SELECT to_regnamespace('ipam') IS NOT NULL,
        to_regnamespace('ipam_demo') IS NOT NULL""").fetchone()
    if demo:
        return {**report, 'status': 'PROFILE_MISMATCH'}
    if not schema:
        return {**report, 'status': 'NO_SCHEMA', 'next_step': 'VERIFY_EMPTY_DATABASE'}
    actual = _catalog(db)
    text = REFERENCE.read_text(encoding='utf-8')
    if hashlib.sha256(text.encode('utf-8')).hexdigest() != REFERENCE_SHA256:
        raise ValueError('wrong catalog reference')
    reference = json.loads(text)
    for label, aliases in RESTORED_PG17.items():
        version = aliases.get(actual.get(label))
        if version is not None:
            actual[label] = reference[version][label]
    base = {}
    for index, path in enumerate(COMMON):
        version = path[3:6]
        base.update(reference[version])
        for options in (*PROFILES.values(), ('016', '017', '025')):
            if ('025' in options and version < '024') or ('027' in options and version < '026'):
                continue
            if actual == _with_options(base, reference, options):
                status, step = _next(db, index, options, profile)
                return {**report, 'common_version': version, 'options': list(options),
                        'status': status, 'next_step': step}
    # Differences from the requested target are diagnostic only. Never infer
    # a safe starting file from a partial match or expose unknown object names.
    expected = _with_options(base, reference, PROFILES[profile])
    return {**report, 'status': 'SCHEMA_MISMATCH', 'missing': sorted(expected.keys() - actual.keys()),
            'changed': sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k]),
            'unexpected_count': len(actual.keys() - expected.keys())}


@contextmanager
def snapshot(db, profile, *, pin_time=False):
    """Keep any follow-up inspection in the same read-only catalog snapshot."""
    with db.transaction():
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        db.execute("SET LOCAL statement_timeout='10s'")
        db.execute("SET LOCAL lock_timeout='5s'")
        db.execute('SET LOCAL search_path = pg_catalog')
        db.execute('SET LOCAL row_security = off')
        if pin_time:
            # The first SELECT establishes the snapshot, before even the schema inventory.
            db.execute("SET LOCAL TIME ZONE 'UTC'")
            db.execute("SET LOCAL DateStyle = 'ISO, YMD'")
            checked, = db.execute('SELECT statement_timestamp()').fetchone()
            yield {**_inventory(db, profile), 'checked_at': checked}
        else:
            yield _inventory(db, profile)


def inspect(db, profile):
    with snapshot(db, profile) as report:
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--profile', choices=PROFILES, required=True, action='append',
                        help='Minimum target profile (one only); never applies changes')
    args = parser.parse_args(argv)
    if len(args.profile) != 1:
        parser.error('choose exactly one profile')
    if os.getenv('IPAM_DISPOSABLE') == 'yes':
        print('PROFILE_REQUIRED', file=sys.stderr)
        return 1
    try:
        with psycopg.connect(autocommit=True, connect_timeout=5) as db:
            report = inspect(db, args.profile[0])
    except (OSError, ValueError, KeyError, TypeError, psycopg.Error):
        print('PREFLIGHT_FAILED', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report['status'] == 'CURRENT' else 2


if __name__ == '__main__':
    raise SystemExit(main())
