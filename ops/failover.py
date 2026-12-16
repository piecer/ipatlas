"""Planned physical switchover, not an unplanned-outage or production guarantee.

Only the two private clones participate. PID 1 supplies the immutable seed,
not the application primary. Socket numbers distinguish Unix sockets only.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
from collections import Counter
from time import monotonic, sleep
from uuid import uuid4

from ops import local, recovery

DOCKER_HOST = 'unix:///var/run/docker.sock'
PRIMARY = '55431'
STANDBY = '55432'


def _exec(cid, *args, expected=0):
    result = subprocess.run(['docker', '--host=' + DOCKER_HOST, 'exec', '--user', 'postgres', cid,
                             'env', '-i', 'PATH=/usr/local/bin:/usr/bin:/bin', *args],
                            env={'PATH': os.environ['PATH']}, stdout=subprocess.PIPE, timeout=90)
    if result.returncode != expected:
        raise RuntimeError(f'Unexpected {args[0]} exit: {result.returncode}')


def _clone(cid, root, name, source, port):
    data = root + '/' + name
    _exec(cid, 'pg_basebackup', '-h', recovery.SOCKET, '-p', source, '-U', 'postgres', '-w',
          '-D', data, '-X', 'stream', '-c', 'fast', *(['-R'] if name == 'standby' else []))
    options = f'-c listen_addresses= -c timezone=UTC -k {recovery.SOCKET} -p {port}'
    _exec(cid, 'pg_ctl', '-D', data, '-l', data + '.log', '-o', options, '-w', '-t', '30', 'start')
    return data


def _stop(cid, data):
    _exec(cid, 'pg_ctl', '-D', data, '-m', 'fast', '-w', '-t', '30', 'stop')
    # Only pg_ctl's explicit "not running" result is a fence, not any failure.
    _exec(cid, 'pg_ctl', '-D', data, 'status', expected=3)


def _promote(cid, root):
    _stop(cid, root + '/primary')
    _exec(cid, 'pg_ctl', '-D', root + '/standby', '-w', '-t', '30', 'promote')


def _connect(host, port, *, autocommit=False):
    import psycopg

    return psycopg.connect(host=host, port=port, dbname='ipatlas', user='postgres',
                           autocommit=autocommit, connect_timeout=5, options='-c statement_timeout=15000')


def _verify_node(db, data, standby):
    rows = db.execute("""
        SELECT synthetic AND current_database()='ipatlas' AND inet_server_addr() IS NULL
               AND current_setting('listen_addresses')='' AND current_setting('data_directory')=%s
               AND current_setting('server_version_num')::int / 10000=17
               AND pg_is_in_recovery()=%s AND current_setting('transaction_read_only')=%s
        FROM ipam_demo.v2_marker
    """, (data, standby, 'on' if standby else 'off')).fetchall()
    if rows != [(True,)]:
        raise RuntimeError('Expected a private synthetic PostgreSQL 17 node in the correct role')


def _wait_for_replay(db, target):
    # Autocommit gives every poll a new statistics snapshot. Compare LSNs as
    # pg_lsn, not text; the receiver must actually be streaming from our clone.
    deadline = monotonic() + 30
    while monotonic() < deadline:
        row = db.execute("""
            WITH replay AS MATERIALIZED (SELECT pg_last_wal_replay_lsn() AS pos)
            SELECT status, pos::text, pos >= %s::pg_lsn
            FROM pg_stat_wal_receiver, replay
            WHERE pg_is_in_recovery() AND sender_port=%s
        """, (target, int(PRIMARY))).fetchone()
        if row and row[0] == 'streaming' and row[2] is True:
            return row[1]
        sleep(0.05)
    raise RuntimeError('Timed out awaiting streaming WAL replay')


def _apply(db, ip, key, previous=None):
    import workflow
    from auth.policy import resolve

    payload = {'vrf': 'core', 'action': 'ASSIGN', 'ip': ip, 'department_code': 'DEV',
               'address_version': 0, 'policy_version': 1, 'purpose': 'standby drill',
               'ticket': 'CR-55', 'reason': 'synthetic failover'}
    request = workflow.submit(db, resolve(db, 'manager'), payload, key)
    if (previous is None and request['status'] != 'PENDING') or (previous and request != previous):
        raise RuntimeError('Unexpected request receipt')
    db.commit()
    applied = workflow.approve(db, resolve(db, 'approver'), request['change_id'], request['diff_hash'])
    if applied['status'] != 'APPLIED' or (previous and applied != previous):
        raise RuntimeError('Unexpected approval receipt')
    db.commit()
    return applied


def _ledger(db):
    # The seed has no workflow rows; compare every row including pending events.
    return {name: db.execute(f'SELECT row_to_json(t)::text FROM ipam.{name} t').fetchall()
            for name in ('change_request', 'audit', 'outbox')}


def _verify_changes(db, receipts):
    chains = db.execute("""
        SELECT c.change_id::text, a.id, host(s.ip), c.diff_hash
        FROM ipam.change_request c JOIN ipam.audit a ON a.id=c.audit_id
        JOIN ipam.outbox o ON o.audit_id=a.id JOIN ipam.current_address s ON s.id=a.address_id
        WHERE c.requester='manager' AND c.approver='approver' AND a.actor=c.approver
          AND a.after_data->>'change_id'=c.change_id::text AND a.after_data->>'diff_hash'=c.diff_hash
          AND o.event->>'trace_id'=c.change_id::text AND o.event->'event_id'=to_jsonb(a.id)
          AND o.event->'version'=to_jsonb(a.version) AND o.published_at IS NULL
          AND s.vrf='core' AND s.version=a.version AND a.version=1
          AND s.allocation='ASSIGNED' AND s.department_code='DEV'
    """).fetchall()
    expected = [(r['change_id'], r['audit_id'], r['payload']['ip'], r['diff_hash']) for r in receipts]
    if Counter(chains) != Counter(expected) or any(len(rows) != len(expected) for rows in _ledger(db).values()):
        raise RuntimeError('Missing or duplicate approval, audit, assignment or pending outbox')
    return len(chains)


def _reconcile(source, recovered):
    """Measure lost and extra full rows; neither counts nor sets suffice."""
    lost = extra = 0
    for table in source.keys() | recovered.keys():
        before = Counter(source.get(table, ()))
        after = Counter(recovered.get(table, ()))
        lost += (before - after).total()
        extra += (after - before).total()
    if lost or extra:
        raise RuntimeError(f'Ledger mismatch: lost={lost} extra={extra}')
    return lost


def _exercise(cid, host, root):
    primary = _clone(cid, root, 'primary', '5432', PRIMARY)
    key = str(uuid4())
    with _connect(host, PRIMARY) as writer:
        _verify_node(writer, primary, False)
        writer.commit()
        standby = _clone(cid, root, 'standby', PRIMARY, STANDBY)
        with _connect(host, STANDBY, autocommit=True) as reader:
            _verify_node(reader, standby, True)
            flush = 'SELECT pg_current_wal_flush_lsn()::text'
            _wait_for_replay(reader, writer.execute(flush).fetchone()[0])
            # Neither this request nor its approval can have come from the base backup.
            original = _apply(writer, '10.10.10.8', key)
            acknowledged = monotonic()
            target, = writer.execute(flush).fetchone()
            source = _ledger(writer)
            _verify_changes(writer, [original])
            replayed = _wait_for_replay(reader, target)
            _reconcile(source, _ledger(reader))
            _verify_changes(reader, [original])

    fenced_at = monotonic()
    _promote(cid, root)
    with _connect(host, STANDBY) as promoted:
        _verify_node(promoted, standby, False)
        lost = _reconcile(source, _ledger(promoted))
        recovered = _verify_changes(promoted, [original])
        _apply(promoted, '10.10.10.8', key, previous=original)
        _reconcile(source, _ledger(promoted))
        fresh = _apply(promoted, '10.10.10.13', str(uuid4()))
    with _connect(host, STANDBY) as check:
        _verify_node(check, standby, False)
        linked = _verify_changes(check, [original, fresh])
    restored_at = monotonic()
    _stop(cid, standby)
    return {
        'verified': True, 'scope': 'synthetic-single-container-planned-switchover',
        'streaming': True, 'flush_lsn': target, 'replay_lsn': replayed,
        'primary_stopped': True, 'promoted': True, 'writable': True, 'idempotent': True,
        'recovered_approvals': recovered, 'lost_rows': lost,
        'linked_audits': linked, 'pending_outbox': linked,
        'rpo_ms': round((fenced_at - acknowledged) * 1000, 3),
        'rpo_basis': 'age of last recovered approval acknowledgement at start of stop',
        'rto_ms': round((restored_at - fenced_at) * 1000, 3),
        'rto_basis': 'start of stop through independent readback of new approval',
    }


def _verify_cleanup(cid):
    result = subprocess.run(['docker', '--host=' + DOCKER_HOST, 'container', 'inspect',
                             '--format', '{{.Id}}', cid], env={'PATH': os.environ['PATH']},
                            capture_output=True, text=True, timeout=15)
    missing = ('no such container: ' + cid, 'no such object: ' + cid)
    if result.returncode != 1 or not result.stderr.strip().lower().endswith(missing):
        raise RuntimeError('Cannot confirm private container removal')


def _drill():
    started = monotonic()
    with local.private_engine(), local.private_postgres() as config:
        cid = recovery._private_container(config)
        local.install(config)
        local.run(config, sys.executable, '-m', 'ops.seed')
        local.run(config, sys.executable, '-m', 'projections.worker')
        host = config['PGHOST']
        with _connect(host, '5432') as seed:
            _verify_node(seed, '/var/lib/postgresql/data', False)
        # Private writable layer, never the bind-mounted socket directory or PGDATA.
        root = '/var/lib/postgresql/drill-' + uuid4().hex
        recovery._docker('exec', cid, 'mkdir', '-m', '0700', root)
        recovery._docker('exec', cid, 'chown', 'postgres:postgres', root)
        report = _exercise(cid, host, root)
    _verify_cleanup(cid)
    report['container_removed'] = True
    report['elapsed_ms'] = round((monotonic() - started) * 1000, 3)
    return report


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()

    signal.signal(signal.SIGTERM, signal.default_int_handler)
    # Child processes (especially projections.worker) inherit fd 1, not sys.stdout.
    with os.fdopen(os.dup(1), 'w') as output:
        os.dup2(2, 1)
        try:
            report = _drill()
        finally:
            os.dup2(output.fileno(), 1)
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
