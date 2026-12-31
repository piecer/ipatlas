"""PostgreSQL export queue. The caller owns the transaction, including the audit."""
import csv
import io
from uuid import UUID

from psycopg.errors import CheckViolation, QueryCanceled
from psycopg.rows import dict_row

from auth import policy
from importers.ledger import IDENTIFIER

from . import inventory
from .inputs import AddressQuery, Problem, check_keys

_FILTERS = ('department_code', 'allocation', 'activity')
_COLUMNS = ('vrf', 'ip', 'allocation', 'department_code', 'activity')
_MIN_PREFIX = 16
_MAP_BYTES = 65_536
_WIDE_BYTES = 16 * 1024 * 1024
_FIELDS = '''job_id,owner,request_id,policy_revision,vrf,cidr::text,reason,department_code,
             allocation,activity,requested_at,generated_at,expires_at,status,row_count,sha256,
             expires_at <= clock_timestamp() AS expired'''


def _uuid(value):
    if type(value) is not str or len(value) != 36:
        raise Problem()
    try:
        parsed = UUID(value)
    except ValueError:
        raise Problem() from None
    if str(parsed) != value.lower():
        raise Problem()
    return parsed


def _valid_department(code):
    return code in (None, '-') or IDENTIFIER.fullmatch(code) is not None


def _query(payload):
    if (type(payload) is not dict or not {'vrf', 'cidr', 'reason'} <= payload.keys() <=
            {'vrf', 'cidr', 'reason', *_FILTERS} or not all(type(v) is str for v in payload.values())):
        raise Problem()
    params = payload.copy()
    reason = params.pop('reason')
    if not 1 <= len(reason) <= 200 or not reason.isprintable() or reason != reason.strip():
        raise Problem()
    q = AddressQuery.parse(params)
    if q.network.prefixlen < _MIN_PREFIX or not IDENTIFIER.fullmatch(q.vrf) or not _valid_department(q.department_code):
        raise Problem()
    return q


def _transaction(db):
    # The admission lock is useful only if the next statement sees the
    # preceding submitter's commit. A pinned snapshot can miss revocations too.
    if db.autocommit or db.execute('SHOW transaction_isolation').fetchone() != ('read committed',):
        raise Problem(503, 'UNSAFE_TRANSACTION')


def _scope(actor, q, job=None):
    if actor is None or 'export' not in actor.actions:
        raise Problem(403, 'FORBIDDEN')
    if job and job['status'] in ('QUEUED', 'READY') and job['policy_revision'] != actor.revision:
        raise Problem(409, 'POLICY_STALE')
    return inventory.scope(actor, q.vrf, q.network, 'export')


def _payload(job):
    return {k: job[k] for k in ('vrf', 'cidr', 'reason', *_FILTERS) if job[k] is not None}


def _receipt(job):
    state = 'EXPIRED' if job['expired'] else job['status']
    return dict(as_of=inventory.utc(job['generated_at'] or job['requested_at']), job_id=str(job['job_id']),
                status=state, expires_at=inventory.utc(job['expires_at']),
                row_count=job['row_count'] if state == 'READY' else None,
                sha256=job['sha256'] if state == 'READY' else None)


def _audit(db, job_id, action, request_id):
    written = db.execute('''INSERT INTO ipam.export_audit
            (job_id,request_id,actor,action,vrf,cidr,reason,row_count)
            SELECT job_id,%s,owner,%s,vrf,cidr,reason,row_count FROM ipam.export_job
            WHERE job_id=%s RETURNING job_id''', (request_id, action, job_id)).fetchone()
    if written != (job_id,):
        raise Problem(503, 'AUDIT_UNAVAILABLE')


def submit(db, actor, payload, key: str, request_id: str) -> dict:
    _transaction(db)
    q = _query(payload)
    _scope(actor, q)
    key, request_id = _uuid(key), _uuid(request_id)
    # Serialize admission, not generation. The caller's READ COMMITTED transaction
    # retains the lock until the job and its audit are visible to other submitters.
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended('ipam.export_job.admission', 0))")
    with db.transaction(), db.cursor(row_factory=dict_row) as cur:
        job = cur.execute(f'''SELECT {_FIELDS} FROM ipam.export_job WHERE owner=%s AND request_key=%s''',
                          (actor.subject, key)).fetchone()
        if job:
            if _payload(job) != payload:
                raise Problem(409, 'IDEMPOTENCY_CONFLICT')
            _scope(actor, q, job)
            return _receipt(job)
        total, owned = db.execute('''SELECT count(*), count(*) FILTER (WHERE owner=%s)
                                    FROM ipam.export_job WHERE status='QUEUED' ''', (actor.subject,)).fetchone()
        if total >= 64 or owned >= 8:
            raise Problem(429, 'EXPORT_BUSY')
        try:
            job = cur.execute(f'''INSERT INTO ipam.export_job
                    (owner,request_key,request_id,policy_revision,vrf,cidr,reason,department_code,allocation,activity)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {_FIELDS}''',
                              (actor.subject, key, request_id, actor.revision, q.vrf, q.network,
                               payload['reason'], q.department_code, q.allocation, q.activity)).fetchone()
        except CheckViolation as exc:
            if q.network.prefixlen < 24 and exc.diag.constraint_name == 'export_job_cidr_check':
                raise Problem(503, 'EXPORT_UPGRADE_REQUIRED') from None
            raise
        if not job:
            raise Problem(503, 'WRITE_FAILED')
        _audit(db, job['job_id'], 'REQUESTED', request_id)
    return _receipt(job)


def page(db, actor, params, cursors):
    """List request metadata only. A READY row is not authority to release a file."""
    check_keys(params, ('vrf',), ('cursor',))
    vrf, token = params['vrf'], params.get('cursor')
    if not IDENTIFIER.fullmatch(vrf):
        raise Problem()
    if actor is None or 'export' not in actor.actions:
        raise Problem(403, 'FORBIDDEN')
    binding = ('exports', actor.subject)
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    ceiling, (before, key) = cursors.resume(token, binding, vrf, actor.revision) if token else (at, (None, None))
    parts = inventory.scope(actor, vrf, action='export')
    # A partial overlap suffices, just as for generation. Keep range and
    # department together; more than one matching part still means one job.
    rows = db.execute('''
        SELECT job_id, requested_at, expires_at, status, cidr::text, department_code, allocation, activity
        FROM ipam.export_job j
        WHERE owner=%(owner)s AND vrf=%(vrf)s AND policy_revision=%(revision)s
          AND requested_at <= %(ceiling)s
          AND (%(before)s::timestamptz IS NULL OR (requested_at,job_id) < (%(before)s,%(key)s::uuid))
          AND EXISTS (
              SELECT FROM unnest(%(nets)s::cidr[], %(departments)s::jsonb[]) AS n(net, codes)
              WHERE j.cidr && n.net AND (j.department_code IS NULL OR n.codes IS NULL
                    OR (j.department_code <> '-' AND n.codes ? j.department_code)))
        ORDER BY requested_at DESC, job_id DESC LIMIT 11
    ''', {**inventory.parameters(parts), 'owner': actor.subject, 'vrf': vrf, 'revision': actor.revision,
          'ceiling': ceiling, 'before': before, 'key': key}).fetchall()
    items = []
    for job, start, end, state, cidr, code, allocation, activity in rows[:10]:
        if not _valid_department(code):
            raise Problem(503, 'UNAVAILABLE')
        items.append({'job_id': str(job), 'requested_at': inventory.utc(start), 'expires_at': inventory.utc(end),
                      'status': 'EXPIRED' if end <= at else state, 'cidr': cidr, 'department_code': code,
                      'allocation': allocation, 'activity': activity})
    cursor = None
    if len(rows) > 10:
        cursor = cursors.issue(binding, vrf, actor.revision, ceiling, (rows[9][1], rows[9][0]))
    return {'vrf': vrf, 'as_of': inventory.utc(at), 'items': items, 'next_cursor': cursor}


def _owned(db, actor, job_id):
    _transaction(db)
    if actor is None or 'export' not in actor.actions:
        raise Problem(403, 'FORBIDDEN')
    with db.cursor(row_factory=dict_row) as cur:
        job = cur.execute(f'''SELECT {_FIELDS} FROM ipam.export_job WHERE job_id=%s AND owner=%s''',
                          (_uuid(job_id), actor.subject)).fetchone()
    if not job:
        raise Problem(404, 'NOT_FOUND')
    q = _query(_payload(job))
    return job, q, _scope(actor, q, job)


def status(db, actor, job_id: str) -> dict:
    job, _, _ = _owned(db, actor, job_id)
    return _receipt(job)


def _csv(items, network):
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer)
    writer.writerow(_COLUMNS)
    count = 0
    for count, row in enumerate(items, 1):
        if count > network.num_addresses:
            raise Problem(409, 'EXPORT_LIMIT')
        # CSV quoting does not neutralize formulas. Even ledger-sourced
        # codes must be bounded, ASCII and alphanumeric in the first cell byte.
        fields = [row[k] for k in _COLUMNS]
        if any(v is not None and not IDENTIFIER.fullmatch(v) for v in fields):
            raise Problem(409, 'EXPORT_UNSAFE')
        writer.writerow(fields)
    # The identifier grammar is ASCII-only, so character and byte counts agree.
    if buffer.tell() > (_MAP_BYTES if network.prefixlen >= 24 else _WIDE_BYTES):
        raise Problem(409, 'EXPORT_LIMIT')
    return count, buffer.getvalue().encode('utf-8')


def _capture(db, q, parts):
    # One clock and one ordered projection for both generation and download.
    # A READ COMMITTED worker transaction can predate the job it claims.
    instant, = db.execute('SELECT clock_timestamp()').fetchone()
    with db.cursor(row_factory=dict_row) as cur:
        # One additional row detects a broken partition without silently truncating.
        cur.execute(f'''SELECT vrf,host(ip) AS ip,allocation,department_code,activity
                        FROM ({inventory.ADDRESS_SQL}) visible ORDER BY visible.ip LIMIT %(cap)s''',
                    dict(**inventory.parameters(parts), vrf=q.vrf, instant=instant, include_gap=False,
                         code=q.department_code, allocation=q.allocation, activity=q.activity,
                         cap=q.network.num_addresses + 1))
        count, data = _csv(cur, q.network)
    return instant, count, data


def run_one(db, *, operator_local=None) -> bool:
    """Claim and finish at most one job. Never commit the caller's transaction."""
    _transaction(db)
    # Take the policy lock before any resource lock, like the HTTP caller.
    db.execute('SELECT revision FROM ipam.access_state FOR SHARE')
    with db.transaction():
        return _process(db, operator_local)


def _process(db, operator_local):
    # Expired content must also be retired when the queue is never idle.
    scrubbed = db.execute('''UPDATE ipam.export_job SET status='EXPIRED',content=NULL,row_count=NULL,generated_at=NULL
                      WHERE job_id=(SELECT job_id FROM ipam.export_job
                          WHERE status='READY' AND expires_at<=statement_timestamp()
                          ORDER BY expires_at,job_id LIMIT 1 FOR UPDATE SKIP LOCKED)''').rowcount
    with db.cursor(row_factory=dict_row) as cur:
        job = cur.execute(f'''SELECT {_FIELDS} FROM ipam.export_job WHERE status='QUEUED'
                              ORDER BY requested_at,job_id LIMIT 1 FOR UPDATE SKIP LOCKED''').fetchone()
    if not job:
        return scrubbed == 1
    if not job['expired']:
        try:
            actor = policy.resolve(db, job['owner'])
            if job['owner'] == 'access' and operator_local is not None:
                from auth.single_operator import inventory_actor
                actor = inventory_actor(db, actor, local=operator_local)
            q = _query(_payload(job))
            parts = _scope(actor, q, job)
            # A timed-out capture must not reclaim the front of the queue on
            # every worker retry. Keep the claim and audit its failure atomically.
            try:
                with db.transaction():
                    instant, count, data = _capture(db, q, parts)
            except QueryCanceled:
                raise Problem(503, 'EXPORT_CANCELED') from None
            state = 'READY'
        except (Problem, ValueError, RuntimeError):
            # Revoked, canceled, invalid policy or unsafe artifact. Other DB
            # and audit errors abort the transaction and release the claim.
            instant = count = data = None
            state = 'FAILED'
        changed = db.execute('''UPDATE ipam.export_job SET status=%s,generated_at=%s,row_count=%s,content=%s
                                WHERE job_id=%s AND expires_at>clock_timestamp()''',
                             (state, instant, count, data, job['job_id']))
        if changed.rowcount == 1:
            _audit(db, job['job_id'], state, job['request_id'])
            return True
    expired = db.execute('''UPDATE ipam.export_job SET status='EXPIRED'
                            WHERE job_id=%s AND expires_at<=clock_timestamp()''', (job['job_id'],))
    if expired.rowcount != 1:
        raise Problem(503, 'WRITE_FAILED')
    return True


def download(db, actor, job_id: str, request_id: str) -> bytes:
    job, q, parts = _owned(db, actor, job_id)
    request_id = _uuid(request_id)
    if job['expired'] or job['status'] == 'EXPIRED':
        raise Problem(409, 'EXPORT_EXPIRED')
    if job['status'] != 'READY':
        raise Problem(409, 'EXPORT_NOT_READY')
    _, count, data = _capture(db, q, parts)
    # Matching counts alone would miss one address replacing another.
    result = db.execute('''SELECT content FROM ipam.export_job WHERE job_id=%s AND status='READY'
                           AND row_count=%s AND content=%s AND expires_at>clock_timestamp() FOR SHARE''',
                        (job['job_id'], count, data)).fetchone()
    if not result:
        raise Problem(409, 'EXPORT_STALE')
    _audit(db, job['job_id'], 'DOWNLOADED', request_id)
    return result[0]
