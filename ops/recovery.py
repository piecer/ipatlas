"""Logical restore drill for the quiescent, disposable ops.local v2 cluster only."""
import json
import os
import re
import subprocess
from hashlib import sha256
from pathlib import Path
from time import monotonic
from uuid import uuid4

from ops.local import IMAGE

SOCKET = '/var/run/postgresql'
# Project only the fields we need, never the container environment.
INSPECT = ('[{{json .Id}},{{json .Config.Image}},{{json .HostConfig.NetworkMode}},'
           '{{json .State.Running}},{{json .Mounts}}]')


def _docker(*args, data=None):
    try:
        result = subprocess.run(['docker', '--host=unix:///var/run/docker.sock', *args],
                                env={'PATH': os.environ['PATH']}, input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True, timeout=180)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('Private restore command failed') from None
    return result.stdout


def _private_container(config):
    cid = config.get('IPATLAS_PRIVATE_CID')
    host = config.get('PGHOST')
    expected = {'PGDATABASE': 'ipatlas', 'PGPORT': '5432', 'PGUSER': 'postgres',
                'IPAM_DISPOSABLE': 'yes'}
    if (not isinstance(cid, str) or not re.fullmatch('[0-9a-f]{64}', cid)
            or any(config.get(k) != v for k, v in expected.items())
            or not isinstance(host, str) or not os.path.isabs(host)):
        raise RuntimeError('Expected a private disposable cluster')
    sock = Path(host)
    if (sock.name != 'pg' or not sock.parent.name.startswith('ipa-')
            or '..' in sock.parts or str(sock) != host or not (sock / '.s.PGSQL.5432').is_socket()):
        raise RuntimeError('Missing private socket')
    parent = sock.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise RuntimeError('Shared socket directory')
    try:
        identity, image, network, running, mounts = json.loads(
            _docker('inspect', '--type=container', '--format', INSPECT, cid))
        binds = [m for m in mounts if m['Type'] == 'bind']
    except (ValueError, KeyError, TypeError):
        raise RuntimeError('Invalid private container metadata') from None
    if (identity != cid or image != IMAGE or network != 'none' or running is not True
            or len(binds) != 1 or binds[0].get('Source') != host
            or binds[0].get('Destination') != SOCKET or binds[0].get('RW') is not True):
        raise RuntimeError('Private container mismatch')
    return cid


# Fixed migration-owned relations, not identifiers supplied by the caller.
TABLES = (
    'vrf', 'department', 'prefix', 'address', 'allocation', 'last_observation', 'audit', 'outbox',
    'command_receipt', 'address_lifecycle', 'department_history', 'policy_history', 'import_quarantine',
    'observation_scope', 'observation_event', 'observation_quarantine', 'observation_legacy',
    'coverage_interval', 'feed_checkpoint', 'rollup_head', 'rollup', 'change_request',
    'access_state', 'access_user', 'access_group', 'access_member', 'access_grant', 'access_audit',
    'release_hold', 'release_blocker', 'export_job', 'export_audit', 'rollup_region', 'pool', 'pool_leaf',
)

# The demo is small. Sort full JSON rows bytewise, preserving duplicates and
# escaping embedded newlines. Only counts and digests leave the SQL session.
_DIGESTS = ' UNION ALL '.join(f"""
    SELECT '{name}' AS name, count(*) AS n,
           encode(sha256(convert_to(coalesce(string_agg(body, E'\\n' ORDER BY body COLLATE "C"), ''),
                                    'UTF8')), 'hex') AS digest
    FROM (SELECT row_to_json(t)::text AS body FROM ipam.{name} AS t) AS contents
""" for name in TABLES)

_FINGERPRINT = f"""
    WITH hashes AS ({_DIGESTS})
    SELECT json_build_object(
        'tables', (SELECT json_object_agg(name, json_build_array(n, digest)) FROM hashes),
        'pending', (SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL),
        'imports', (SELECT count(*) FROM ipam.audit a
                    JOIN ipam.address s ON s.id=a.address_id
                    JOIN ipam.outbox o ON o.audit_id=a.id
                    WHERE a.version=1 AND a.reason='CSV initial inventory'
                      AND a.after_data->>'source_sha256' ~ '^[0-9a-f]{{64}}$'
                      AND a.after_data->>'vrf'=s.vrf AND a.after_data->>'ip'=host(s.ip)
                      AND o.event IS NULL AND NOT EXISTS (
                          SELECT FROM ipam.change_request c WHERE c.audit_id=a.id)),
        'linked', (SELECT count(*) FROM ipam.audit a
                   JOIN ipam.change_request c ON c.audit_id = a.id
                   JOIN ipam.outbox o ON o.audit_id = a.id
                   WHERE a.actor = c.approver
                     AND a.after_data->>'change_id' = c.change_id::text
                     AND a.after_data->>'diff_hash' = c.diff_hash
                     AND o.event->'event_id' = to_jsonb(a.id)
                     AND o.event->'version' = to_jsonb(a.version)
                     AND o.event->>'trace_id' = c.change_id::text))
"""


def _pg(cid, tool, *args, data=None):
    interactive = ('-i',) if data is not None else ()
    return _docker('exec', *interactive, cid, 'env', '-i', 'PATH=/usr/local/bin:/usr/bin:/bin',
                   tool, '-h', SOCKET, '-p', '5432', '-U', 'postgres', '-w', *args, data=data)


def _fingerprint(cid, database):
    args = ('-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c')
    marker = f"""SELECT synthetic AND current_database() = '{database}'
                        AND inet_server_addr() IS NULL
                        AND current_setting('server_version_num')::int / 10000 = 17
                 FROM ipam_demo.v2_marker"""
    if _pg(cid, 'psql', *args, marker) != b't\n':
        raise RuntimeError('Expected a synthetic PostgreSQL 17 database')
    result = json.loads(_pg(cid, 'psql', *args, _FINGERPRINT))
    tables = result['tables']
    if tables.keys() != set(TABLES):
        raise RuntimeError('Incomplete table inventory')
    for name, (count, digest) in tables.items():
        if type(count) is not int or count < 0 or not re.fullmatch('[0-9a-f]{64}', digest):
            raise RuntimeError(f'Invalid fingerprint: {name}')
    # Initial CSV receipts are not interactive approvals. Every audit belongs
    # to exactly one chain; require at least one actual approved change too.
    if not (result['linked'] > 0 and result['imports'] >= 0 and
            result['linked'] + result['imports'] == tables['audit'][0] == tables['outbox'][0]):
        raise RuntimeError('Missing or inconsistent v2 audit/outbox chain')
    return result


def verify_restore(config):
    """Verify a seeded cluster after live approvals. Its owner disposes of both DBs."""
    started = monotonic()
    cid = _private_container(config)
    source = _fingerprint(cid, 'ipatlas')
    dumping = monotonic()
    archive = _pg(cid, 'pg_dump', '--format=custom', '-d', 'ipatlas')
    if not archive.startswith(b'PGDMP'):
        raise RuntimeError('Invalid logical backup')
    restoring = monotonic()
    target = 'ipatlas_restore_' + uuid4().hex
    _pg(cid, 'createdb', '--maintenance-db=ipatlas', '--template=template0', target)
    _pg(cid, 'pg_restore', '--exit-on-error', '--single-transaction', '-d', target, data=archive)
    restored = monotonic()
    copy = _fingerprint(cid, target)
    for name in TABLES:
        if source['tables'][name] != copy['tables'][name]:
            raise RuntimeError(f'Restore mismatch: {name}')
    if source != copy:
        raise RuntimeError('Restore mismatch: audit/outbox counters')
    return {
        'verified': True, 'dump_bytes': len(archive),
        'counts': {name: pair[0] for name, pair in source['tables'].items()},
        'pending_outbox': source['pending'], 'linked_audits': source['linked'],
        'import_audits': source['imports'],
        'fingerprint_sha256': sha256(json.dumps(source, sort_keys=True).encode()).hexdigest(),
        'dump_ms': round((restoring - dumping) * 1000),
        'restore_ms': round((restored - restoring) * 1000),
        'elapsed_ms': round((monotonic() - started) * 1000),
    }
