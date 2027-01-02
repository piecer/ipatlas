"""R2: crash only a disposable clone, recover in a second networkless container."""
import os
from contextlib import closing, contextmanager
from secrets import token_urlsafe
from time import monotonic
from uuid import uuid4

import psycopg

from auth.accounts import replace_password, revoke_all
from auth.passwords import encode
from ops import accounts, failover, local, pitr, recovery
from ops.seed import seed
from projections.worker import refresh
from tests.test_accounts import Browser, server

USERS = ('manager', 'approver')


@contextmanager
def _clients(passwords):
    with server() as url, closing(Browser(url)) as manager, closing(Browser(url)) as approver:
        for name, user in zip(USERS, (manager, approver), strict=True):
            user.login(name, passwords[name])
            session = user.api('session')
            if session['subject'] != name or not session['write_enabled']:
                raise RuntimeError('wrong account profile')
            user.headers['X-Access-Revision'] = str(session['revision'])
        yield manager, approver


def _assign(manager, approver, ip):
    body = {'action': 'ASSIGN', 'vrf': 'core', 'ip': ip, 'department_code': 'DEV',
            'address_version': 0, 'policy_version': 1, 'ticket': 'R2-1',
            'purpose': 'private recovery drill', 'reason': 'business readback'}
    preview = manager.api('changes/preview', body)
    manager.headers['Idempotency-Key'] = str(uuid4())
    pending = manager.api('changes', body, 202)
    del manager.headers['Idempotency-Key']
    path = 'changes/' + pending['change_id']
    if pending['status'] != 'PENDING' or pending['diff_hash'] != preview['diff_hash'] or approver.api(path) != pending:
        raise RuntimeError('unexpected approval request')
    receipt = approver.api(path + '/approve', {'diff_hash': pending['diff_hash']})
    if receipt['status'] != 'APPLIED' or manager.api(path) != receipt:
        raise RuntimeError('approval not visible')
    return receipt


def _snapshot(db):
    return (db.execute(recovery._FINGERPRINT).fetchone()[0],
            db.execute('SELECT * FROM ipam.login_audit ORDER BY id').fetchall())


def _backup(source, destination, db, passwords, primary):
    pitr._exec(source, 'pg_basebackup', '-h', recovery.SOCKET, '-p', failover.PRIMARY,
               '-U', 'postgres', '-w', '-D', pitr.BASE, '--checkpoint=fast', '--wal-method=stream')
    with _clients(passwords) as users:
        backup, = db.execute('SELECT pg_current_wal_insert_lsn()::text').fetchone()
        first = _assign(*users, pitr.IP)
        acknowledged = monotonic()
        target, = db.execute('SELECT pg_create_restore_point(%s)::text', (pitr.TARGET,)).fetchone()
        snapshot = _snapshot(db)
        later = _assign(*users, '10.10.10.13')
        original_count = failover._verify_changes(db, [first, later])
        flushed, = db.execute('SELECT pg_current_wal_flush_lsn()::text').fetchone()
        point = {'backup_lsn': backup, 'target_lsn': target, 'later_lsn': flushed}
        pitr._archive(source, db, point, primary=primary)
    # Only the small fixed seed is supported. No host archive or shared volume.
    archive = pitr._exec(source, 'tar', '-czf', '-', '-C', pitr.WORK, 'base', 'wal')
    pitr._exec(destination, 'tar', '-xzf', '-', '-C', pitr.WORK, data=archive)
    pitr._exec(destination, 'pg_verifybackup', pitr.BASE)
    return point, first, later, snapshot, acknowledged, original_count


def _crash(source, primary, db):
    failover._verify_node(db, primary, False)
    db.execute('BEGIN')
    db.execute('SELECT 1')
    started = monotonic()
    # Immediate shutdown aborts an active transaction; never stop the seed/PID 1.
    failover._exec(source, 'pg_ctl', '-D', primary, '-m', 'immediate', '-w', '-t', '30', 'stop')
    failover._exec(source, 'pg_ctl', '-D', primary, 'status', expected=3)
    try:
        db.execute('SELECT 1')
    except psycopg.OperationalError:
        return started
    raise RuntimeError('source still serving')


def _resume(host, point, first, later, snapshot, passwords):
    def connect():
        return failover._connect(host, failover.STANDBY)

    with connect() as db:
        failover._verify_node(db, pitr.COPY, False)
        name, replay, promoted = db.execute('''SELECT current_setting('recovery_target_name'),
            pg_last_wal_replay_lsn()::text, NOT pg_is_in_recovery()''').fetchone()
        point.update(recovery_target_name=name, replay_lsn=replay, promoted=promoted)
        pitr._verify_target(point)
        if _snapshot(db) != snapshot:
            raise RuntimeError('restored ledger or login audit differs from target')
        recovered = failover._verify_changes(db, [first])
        sessions = db.execute('SELECT subject FROM ipam.login_session ORDER BY subject').fetchall()
        if sessions != [(user,) for user in sorted(USERS)]:
            raise RuntimeError('expected both pre-incident sessions at target')
        revoke_all(db, [row[0] for row in db.execute('SELECT subject FROM ipam.login_user')])
    # Service stays closed until a new connection confirms the committed cleanup.
    with connect() as db:
        if db.execute('SELECT 1 FROM ipam.login_session').fetchone() or _snapshot(db) != snapshot:
            raise RuntimeError('session retirement not committed or changed the ledger')
    with _clients(passwords) as (manager, approver):
        if manager.api('changes/' + first['change_id']) != first:
            raise RuntimeError('missing original receipt')
        manager.api('changes/' + later['change_id'], status=404)
        fresh = _assign(manager, approver, '10.10.10.13')
        if fresh['change_id'] == later['change_id']:
            raise RuntimeError('post-target change was not excluded')
        with connect() as db:
            linked = failover._verify_changes(db, [first, fresh])
            generation = refresh(db, db.execute('SELECT clock_timestamp()').fetchone()[0])
        if manager.api('rollups?vrf=core&group_by=total')['generation'] != generation:
            raise RuntimeError('new publication not visible')
        with connect() as db:
            if db.execute('SELECT count(*) FROM ipam.outbox WHERE published_at IS NOT NULL').fetchone() != (linked,):
                raise RuntimeError('publication incomplete')
        resumed = monotonic()
    return resumed, len(sessions), recovered, linked


def exercise():
    if os.getenv('IPATLAS_PITR_TEST') != 'yes':
        raise RuntimeError('private recovery opt-in required')
    with local.private_engine(), local.private_postgres() as original, local.private_postgres() as restore:
        source, destination = map(recovery._private_container, (original, restore))
        if source == destination or original['PGHOST'] == restore['PGHOST']:
            raise RuntimeError('expected independent clusters')
        os.environ.update(original)
        local.install(original)
        passwords = {user: token_urlsafe(24) for user in USERS}
        with psycopg.connect() as db:
            seed(db)
            accounts.install(db, local=True)
            accounts.bootstrap(db, token_urlsafe(24), local=True)
            for name, password in passwords.items():
                replace_password(db, name, encode(password), temporary=False)
        pitr._marker(source)
        pitr._exec(source, 'mkdir', '-m', '700', pitr.WORK, pitr.WAL)
        pitr._exec(destination, 'mkdir', '-m', '700', pitr.WORK)
        primary = failover._clone(source, pitr.WORK, 'primary', '5432', failover.PRIMARY)
        os.environ['PGPORT'] = failover.PRIMARY
        with closing(failover._connect(original['PGHOST'], failover.PRIMARY, autocommit=True)) as db:
            failover._verify_node(db, primary, False)
            point, first, later, snapshot, acknowledged, original_count = _backup(
                source, destination, db, passwords, primary)
            started = _crash(source, primary, db)
        os.environ.update(restore, PGPORT=failover.STANDBY)
        with pitr._restore(destination, resume=True):
            ready = monotonic()
            resumed, retired, recovered, linked = _resume(restore['PGHOST'], point, first, later, snapshot, passwords)
    for cid in (source, destination):
        failover._verify_cleanup(cid)
    return {**point, 'sessions_retired': retired, 'recovered_approvals': recovered,
            'excluded_approvals': original_count - recovered, 'linked_after_resume': linked,
            'approval_age_ms': round((started - acknowledged) * 1000),
            'database_ready_ms': round((ready - started) * 1000),
            'business_resume_ms': round((resumed - started) * 1000)}
