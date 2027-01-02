"""Physical backup and named WAL recovery on one fresh synthetic PostgreSQL 17."""
import argparse
import json
import re
import signal
import subprocess
import sys
from contextlib import contextmanager
from time import monotonic
from uuid import uuid4

from ops import local, recovery

TARGET = 'ipatlas_after_assignment'
IP = '10.10.10.8'  # FREE, QUIET in the core seed
PRIMARY = '/var/lib/postgresql/data'
WORK = '/var/lib/postgresql/ipatlas-pitr'
BASE, WAL, COPY, SOCKET = (f'{WORK}/{part}' for part in ('base', 'wal', 'restore', 'socket'))
PSQL = ('-p', '5432', '-U', 'postgres', '-w', '-d', 'ipatlas', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-c')

# v2 keeps its idempotent approval receipt in change_request, not the v1
# command_receipt. Independent totals catch extra rows omitted by the joins.
STATE = f"""
    SELECT json_build_object(
        'ip', host(s.ip), 'version', s.version, 'allocation', s.allocation,
        'department', s.department_code,
        'audit', (SELECT count(*) FROM ipam.audit),
        'outbox', (SELECT count(*) FROM ipam.outbox),
        'receipts', (SELECT count(*) FROM ipam.change_request),
        'holds', (SELECT count(*) FROM ipam.release_hold),
        'chain', (SELECT json_agg(json_build_object(
                      'change_id', c.change_id, 'request_key', c.request_key,
                      'action', c.payload->>'action', 'audit_id', a.id, 'diff_hash', c.diff_hash)
                      ORDER BY a.version)
                  FROM ipam.change_request c JOIN ipam.audit a ON a.id=c.audit_id
                  JOIN ipam.outbox o ON o.audit_id=a.id
                  WHERE a.address_id=s.id AND a.actor=c.approver AND c.approver='approver'
                    AND c.requester='manager' AND c.approved_at IS NOT NULL
                    AND c.payload->>'ip'=host(s.ip) AND c.payload->>'vrf'=s.vrf
                    AND a.after_data->>'change_id'=c.change_id::text
                    AND a.after_data->>'diff_hash'=c.diff_hash
                    AND a.after_data->>'action'=c.payload->>'action'
                    AND a.version=(c.payload->>'address_version')::bigint + 1
                    AND o.published_at IS NULL AND o.event->'event_id'=to_jsonb(a.id)
                    AND o.event->'version'=to_jsonb(a.version)
                    AND o.event->'subject_id'=to_jsonb(s.id)
                    AND o.event->>'trace_id'=c.change_id::text))
    FROM ipam.current_address s WHERE s.vrf='core' AND s.ip='{IP}'
"""


def _lsn(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9A-F]{1,8}/[0-9A-F]{1,8}', value):
        raise RuntimeError('Invalid WAL position')
    high, low = value.split('/')
    return (int(high, 16) << 32) + int(low, 16)


def _verify_target(point):
    target = _lsn(point['target_lsn'])
    if not (_lsn(point['backup_lsn']) < target < _lsn(point['later_lsn'])
            and _lsn(point['replay_lsn']) == target
            and point['recovery_target_name'] == TARGET and point['promoted'] is True):
        raise RuntimeError('Did not recover to the exact named restore point')


def _verify_state(state, receipts):
    n = len(receipts)
    if n not in (1, 2) or state != {
        'ip': IP, 'version': n, 'allocation': 'ASSIGNED' if n == 1 else 'BLOCKED',
        'department': 'DEV', 'audit': n, 'outbox': n, 'receipts': n, 'holds': n - 1,
        'chain': receipts,
    }:
        raise RuntimeError('Address or approval receipt/audit/outbox mismatch')


def _exec(cid, *args, data=None):
    interactive = ('-i',) if data is not None else ()
    return recovery._docker('exec', *interactive, '-u', 'postgres', cid, 'env', '-i',
                            'PATH=/usr/local/bin:/usr/bin:/bin', *args, data=data)


def _sql(cid, query, *, restored=False):
    return _exec(cid, 'psql', '-h', SOCKET if restored else recovery.SOCKET, *PSQL, query)


def _marker(cid, *, restored=False):
    directory = COPY if restored else PRIMARY
    # The pinned Alpine server reports the canonical /run path for /var/run.
    socket = SOCKET if restored else '/run/postgresql'
    sql = f"""SELECT synthetic AND current_database()='ipatlas' AND inet_server_addr() IS NULL
                     AND current_setting('server_version_num')::int / 10000 = 17
                     AND current_setting('data_directory')='{directory}'
                     AND current_setting('unix_socket_directories')='{socket}'
                     AND current_setting('listen_addresses')='' AND NOT pg_is_in_recovery()
              FROM ipam_demo.v2_marker"""
    if _sql(cid, sql, restored=restored) != b't\n':
        raise RuntimeError('Expected a private synthetic PostgreSQL 17 database')


def _approve(db, **fields):
    import workflow
    from auth.policy import resolve

    payload = {'vrf': 'core', 'ip': IP, 'policy_version': 1, 'reason': 'PITR drill', **fields}
    key = str(uuid4())
    request = workflow.submit(db, resolve(db, 'manager'), payload, key)
    db.commit()
    result = workflow.approve(db, resolve(db, 'approver'), request['change_id'], request['diff_hash'])
    db.commit()
    if request['status'] != 'PENDING' or result['status'] != 'APPLIED':
        raise RuntimeError('Approval failed')
    return {'change_id': request['change_id'], 'request_key': key, 'action': payload['action'],
            'audit_id': result['audit_id'], 'diff_hash': request['diff_hash']}


def _archive(cid, db, point, *, primary=PRIMARY):
    if primary not in (PRIMARY, f'{WORK}/primary') or db.execute('SHOW data_directory').fetchone() != (primary,):
        raise RuntimeError('Wrong synthetic WAL source')
    # The base contains streamed WAL only through backup completion. Switch
    # *after* the second commit so the archive includes even the unwanted work.
    last, = db.execute('SELECT pg_walfile_name(pg_switch_wal())').fetchone()
    rows = db.execute("""
        SELECT name FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$'
        AND name BETWEEN pg_walfile_name(%s::pg_lsn + 1) AND %s ORDER BY name
    """, (point['backup_lsn'], last))
    segments = [row[0] for row in rows]
    if not segments or segments[-1] != last:
        raise RuntimeError('Missing completed WAL')
    _exec(cid, 'cp', *(f'{primary}/pg_wal/{name}' for name in segments), WAL)
    return segments


@contextmanager
def _restore(cid, *, resume=False):
    # Default: in-container verification only. The separate R2 container needs
    # a different Unix socket from its own seed for the loopback account server.
    if resume:
        from ops.failover import STANDBY
        socket, port = recovery.SOCKET, STANDBY
    else:
        socket, port = SOCKET, '5432'
    _exec(cid, 'cp', '-a', BASE, COPY)
    settings = f"""
listen_addresses = ''
unix_socket_directories = '{socket}'
port = {port}
timezone = 'UTC'
hot_standby = off
restore_command = 'cp {WAL}/%f %p'
recovery_target_name = '{TARGET}'
recovery_target_action = 'promote'
"""
    _exec(cid, 'tee', '-a', f'{COPY}/postgresql.auto.conf', data=settings.encode())
    _exec(cid, 'touch', f'{COPY}/recovery.signal')
    ctl = ('pg_ctl', '-D', COPY, '-w', '-t', '60')
    _exec(cid, *ctl, '-l', f'{WORK}/recovery.log', 'start')
    try:
        # pg_ctl can return at consistency, while the server still rejects
        # connections. Retry only that status (1), bounded inside the container.
        _exec(cid, 'timeout', '60', 'sh', '-ec',
              'until pg_isready -q -t 2 -h "$1" -p "$2" -U postgres -d ipatlas; '
              'do [ "$?" -eq 1 ] || exit 1; sleep 0.2; done', 'wait', socket, port)
        yield
    finally:
        _exec(cid, *ctl, '-m', 'fast', 'stop')


def _exercise(config, cid):
    import psycopg

    _exec(cid, 'mkdir', '-m', '700', WORK, WAL, SOCKET)
    start = monotonic()
    _exec(cid, 'pg_basebackup', '-h', recovery.SOCKET, '-p', '5432', '-U', 'postgres', '-w',
          '-D', BASE, '--checkpoint=fast', '--wal-method=stream')
    backed_up = monotonic()
    _exec(cid, 'pg_verifybackup', BASE)
    with psycopg.connect(host=config['PGHOST'], port=5432, dbname='ipatlas', user='postgres') as db:
        backup, = db.execute('SELECT pg_current_wal_insert_lsn()::text').fetchone()
        first = _approve(db, action='ASSIGN', address_version=0, department_code='DEV',
                         ticket='PITR-1', purpose='PITR')
        target, = db.execute('SELECT pg_create_restore_point(%s)::text', (TARGET,)).fetchone()
        db.commit()
        expected = recovery._fingerprint(cid, 'ipatlas')
        later = _approve(db, action='RELEASE', address_version=1, ticket='PITR-2',
                         checks='ASSET_DNS_SECURITY')
        flushed, = db.execute('SELECT pg_current_wal_flush_lsn()::text').fetchone()
        point = {'backup_lsn': backup, 'target_lsn': target, 'later_lsn': flushed}
        primary = json.loads(_sql(cid, STATE))
        _verify_state(primary, [first, later])
        archiving = monotonic()
        segments = _archive(cid, db, point)
    restoring = monotonic()
    with _restore(cid):
        restored_at = monotonic()
        _marker(cid, restored=True)
        point.update(json.loads(_sql(cid, """
            SELECT json_build_object('recovery_target_name', current_setting('recovery_target_name'),
                                     'replay_lsn', pg_last_wal_replay_lsn(),
                                     'promoted', NOT pg_is_in_recovery())
        """, restored=True)))
        _verify_target(point)
        restored = json.loads(_sql(cid, STATE, restored=True))
        _verify_state(restored, [first])
        if json.loads(_sql(cid, recovery._FINGERPRINT, restored=True)) != expected:
            raise RuntimeError('Restored tables differ from the named target')
    return {'verified': True, **point, 'wal_segments': segments, 'primary': primary,
            'restored': restored, 'backup_ms': round((backed_up - start) * 1000),
            'archive_ms': round((restoring - archiving) * 1000),
            'restore_ms': round((restored_at - restoring) * 1000)}


def drill():
    started = monotonic()
    with local.private_engine(), local.private_postgres() as config:
        cid = recovery._private_container(config)
        local.install(config)
        for module in ('ops.seed', 'projections.worker'):
            subprocess.run([sys.executable, '-B', '-m', module], cwd=local.ROOT, check=True,
                           env=local.environment(config), stdout=subprocess.DEVNULL, timeout=90)
        _marker(cid)
        report = _exercise(config, cid)
    return {**report, 'elapsed_ms': round((monotonic() - started) * 1000)}


if __name__ == '__main__':
    argparse.ArgumentParser(description=__doc__).parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(drill(), sort_keys=True))
