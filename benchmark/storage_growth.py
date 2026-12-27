"""Measure retained records and PostgreSQL allocation on an isolated synthetic ledger."""
import argparse
import json
import os
import signal
import subprocess
from datetime import timedelta
from hashlib import sha256
from io import BytesIO
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile
from uuid import uuid4

import psycopg
from psycopg import sql

import workflow
from api import access, exports
from api.inputs import Problem
from auth import policy
from auth.accounts import invalidate
from importers.ledger import import_csv
from ops import accounts, local, observations
from ops.recovery import _private_container

METRICS = ('rows', 'table_bytes', 'index_bytes', 'total_bytes')
TABLES = ('observation_event', 'last_observation', 'coverage_interval', 'observation_quarantine',
          'import_quarantine', 'change_request', 'audit', 'outbox', 'observation_audit',
          'access_audit', 'login_audit', 'export_job', 'export_audit')
EXPORT = {'vrf': 'core', 'cidr': '10.10.40.0/24', 'reason': '합성 기록 보존 확인'}
OPTIONS = '-c jit=off -c statement_timeout=30000 -c lock_timeout=5000'


def growth(before, after):
    """Allocated pages can be reused or freed; never clamp signed differences."""
    for point in (before, after):
        indexes = point.get('indexes')
        if (not isinstance(indexes, dict) or not indexes
                or any(type(n) is not int or n < 0 for n in (*indexes.values(), *(point.get(k) for k in METRICS)))
                or sum(indexes.values()) != point['index_bytes']
                or point['table_bytes'] + point['index_bytes'] != point['total_bytes']):
            raise ValueError('inconsistent physical sizes')
    if before['indexes'].keys() != after['indexes'].keys():
        raise ValueError('index set changed')
    return {k: after[k] - before[k] for k in METRICS}


def sizes(db, name):
    if name not in TABLES:
        raise ValueError('unexpected relation')
    (rows,), = db.execute(sql.SQL('SELECT count(*) FROM {}').format(sql.Identifier('ipam', name)))
    (table, indexes, total, parts), = db.execute('''
        SELECT pg_table_size(t), pg_indexes_size(t), pg_total_relation_size(t),
            (SELECT jsonb_object_agg(c.relname, pg_total_relation_size(c.oid))
             FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE i.indrelid=t)
        FROM (SELECT %s::regclass AS t) rel''', ('ipam.' + name,))
    return {'rows': rows, 'table_bytes': table, 'index_bytes': indexes, 'total_bytes': total, 'indexes': parts}


def _require(ok):
    if not ok:
        raise ValueError('storage reconciliation failed')


def _prepare(db):
    # Separate observation faults from the addresses used for real approvals.
    with db.transaction():
        db.execute('''INSERT INTO ipam.vrf VALUES ('core','10.10.0.0/16');
            INSERT INTO ipam.department VALUES ('DEV','개발'),('SEC','보안');
            INSERT INTO ipam.department_history(code,name,valid_from)
                SELECT code,name,'2020-01-01Z' FROM ipam.department;
            INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('core',1,'2020-01-01Z');
            INSERT INTO ipam.pool VALUES ('core','10.10.40.0/23','synthetic');
            INSERT INTO ipam.pool_leaf VALUES
                ('core','10.10.40.0/23','10.10.40.0/24','DELEGATED','DEV'),
                ('core','10.10.40.0/23','10.10.41.0/24','DELEGATED','DEV');
            INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                SELECT vrf,cidr,department_code,'2020-01-01Z' FROM ipam.pool_leaf;
            WITH added AS (INSERT INTO ipam.address(vrf,ip,pool_root)
                SELECT 'core',inet '10.10.40.0'+n,'10.10.40.0/23' FROM generate_series(0,511) n RETURNING id)
            INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,'2020-01-01Z' FROM added''')
        policy.seed_access(db, vrfs=('core',))
        accounts.install(db)
        accounts.bootstrap(db, token_urlsafe(24))
    with db.transaction():
        observations._execute(db, argparse.Namespace(operation='install'))
    for number in (40, 41):
        with db.transaction():
            observations._execute(db, argparse.Namespace(operation='register', vrf='core', ticket='O2',
                scope=f's{number}', source=f'src{number}', cidr=f'10.10.{number}.0/24',
                evidence_type='FLOW_SRC', freshness_seconds=300))


def _load(db, wave, events, faults):
    with db.transaction():
        (now,), = db.execute('SELECT statement_timestamp()')
        invalid = 'vrf,ip,allocation,department_code\n' + ''.join(
            f'core,invalid-{wave}-{i},FREE,\n' for i in range(faults))
        for _ in range(2):
            summary = import_csv(db, BytesIO(invalid.encode()), as_of=now, apply=True)
            _require(summary['quarantined'] == faults and not summary['accepted'])
    records = [{'source': 'src41', 'scope_id': 's41', 'vrf': 'core', 'event_id': f'{wave}-{i:06}',
                'observed_at': now.isoformat(), 'ip': f'10.10.41.{i % 256}' if i < events else '10.10.42.1'}
               for i in range(events + faults)]
    _batch(db, 'events', 's41', records, [(events, 0, faults), (0, events, faults)])
    with db.transaction():
        (end,), = db.execute('SELECT statement_timestamp()')
    _batch(db, 'coverage', 's40', [{'scope_id': 's40', 'quality': 'COMPLETE', 'reason': 'OK',
           'start_at': (end - timedelta(days=40)).isoformat(), 'end_at': end.isoformat(),
           'completed_at': end.isoformat()}], [(1, 0, 0)])


def _batch(db, kind, scope, rows, expected):
    raw = b''.join((json.dumps(r) + '\n').encode() for r in rows)
    with NamedTemporaryFile() as source:
        source.write(raw)
        source.flush()
        args = argparse.Namespace(operation=kind, scope=scope, ticket='O2', path=source.name,
                                  expect_sha256=sha256(raw).hexdigest())
        for counts in expected:
            with db.transaction():
                receipt = observations._execute(db, args)
                _require(tuple(receipt[k] for k in ('accepted', 'duplicate', 'quarantined')) == counts)


def _approve(db, offset, count, edits):
    for i in range(edits):
        with db.transaction():
            admin = policy.resolve(db, 'access', edit=True)
            payload = {'op': 'update_group', 'id': 'auditors', 'name': f'감사-{offset}-{i}',
                       'parent_id': None, 'revision': admin.revision, 'reason': '합성 관리'}
            request = uuid4()
            access.update(db, admin, payload, request)
            invalidate(db, payload, request, admin)
    for host in range(offset + 1, offset + count + 1):
        payload = {'action': 'ASSIGN', 'vrf': 'core', 'ip': f'10.10.40.{host}', 'department_code': 'DEV',
                   'address_version': 0, 'policy_version': 1, 'ticket': f'O2-{host}',
                   'purpose': '합성 할당', 'reason': '보관량 실측'}
        with db.transaction():
            change = workflow.submit(db, policy.resolve(db, 'manager'), payload, str(uuid4()))
            _require(change['status'] == 'PENDING')
        with db.transaction():
            receipt = workflow.approve(db, policy.resolve(db, 'approver'), change['change_id'], change['diff_hash'])
            _require(receipt['status'] == 'APPLIED' and receipt['audit_id'] and receipt['affected_count'] == 1)


def _generate(db, count):
    jobs = {}
    for _ in range(count):
        key = str(uuid4())
        with db.transaction():
            job = exports.submit(db, policy.resolve(db, 'manager'), EXPORT, key, str(uuid4()))
            _require(job['status'] == 'QUEUED')
            jobs[key] = job['job_id']
        with db.transaction():
            _require(exports.run_one(db))
        with db.transaction():
            actor = policy.resolve(db, 'manager')
            ready = exports.status(db, actor, jobs[key])
            body = exports.download(db, actor, jobs[key], str(uuid4()))
            _require(ready['row_count'] == 256 and ready['sha256'] == sha256(body).hexdigest())
    return jobs


def _expire(db, count):
    # Accelerate the clock boundary only on this private fixture. Account for
    # this write separately; the application worker must retire every body.
    with db.transaction():
        changed = db.execute("""UPDATE ipam.export_job SET expires_at=statement_timestamp()
            WHERE status='READY' AND expires_at>statement_timestamp()""")
        _require(changed.rowcount == count)


def _retire(db, count):
    for _ in range(count):
        with db.transaction():
            _require(exports.run_one(db))
    with db.transaction():
        _require(not exports.run_one(db))


def _verify_expiry(db, jobs, *, replay=False):
    with db.transaction():
        actor = policy.resolve(db, 'manager')
        for key, job_id in jobs.items():
            if replay:
                receipt = exports.submit(db, actor, EXPORT, key, str(uuid4()))
                _require(receipt['job_id'] == job_id and receipt['status'] == 'EXPIRED')
            try:
                exports.download(db, actor, job_id, str(uuid4()))
            except Problem as exc:
                _require((exc.status, exc.code) == (409, 'EXPORT_EXPIRED'))
            else:
                raise ValueError('released expired content')
    return {'denied': len(jobs), 'replayed': len(jobs) if replay else 0}


def _csv(db):
    (ready, due, expired, content, tuples, deadlines, digest), = db.execute('''
        SELECT count(*) FILTER (WHERE status='READY'),
               count(*) FILTER (WHERE status='READY' AND expires_at<=statement_timestamp()),
               count(*) FILTER (WHERE status='EXPIRED'), coalesce(sum(octet_length(content)),0),
               coalesce(sum(pg_column_size(j)) FILTER (WHERE status='EXPIRED'),0),
               encode(sha256(convert_to(jsonb_agg(jsonb_build_array(job_id,expires_at)
                   ORDER BY job_id)::text,'UTF8')), 'hex'),
               encode(sha256(convert_to(jsonb_build_array(
                   jsonb_agg(jsonb_build_array(job_id, owner, request_key, request_id, policy_revision,
                       vrf, cidr, reason, department_code, allocation, activity, requested_at) ORDER BY job_id),
                   (SELECT jsonb_agg(a ORDER BY id) FROM ipam.export_audit a))::text,'UTF8')), 'hex')
        FROM ipam.export_job j''')
    return {'ready': ready, 'due': due, 'expired': expired, 'content_bytes': content,
            'expired_tuple_bytes': tuples, 'retention_sha256': digest, 'deadlines_sha256': deadlines}


def _sample(phase, wave, *, replayed=0, denied=0):
    with psycopg.connect(options=OPTIONS) as reader:
        reader.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        tables = {name: sizes(reader, name) for name in TABLES}
        csv = {**_csv(reader), 'replayed': replayed, 'denied': denied}
        (linked,), = reader.execute('''SELECT count(*) FROM ipam.change_request r
            JOIN ipam.audit a ON a.id=r.audit_id JOIN ipam.outbox o USING(audit_id)
            WHERE r.requester='manager' AND r.approver='approver' AND a.actor=r.approver
              AND a.after_data->>'change_id'=r.change_id::text AND o.event->>'trace_id'=r.change_id::text''')
        _require(linked == tables['change_request']['rows'])
        (audited,), = reader.execute('''SELECT count(*) FROM ipam.export_job j WHERE
            (SELECT array_agg(a.action ORDER BY a.id) FROM ipam.export_audit a WHERE a.job_id=j.job_id)
            = ARRAY['REQUESTED','READY','DOWNLOADED']''')
        _require(audited == tables['export_job']['rows'])
        return {'phase': phase, 'wave': wave, 'tables': tables, 'csv': csv}


def reconcile(result):
    """Check each phase, including prior expired jobs, before publishing any measurements."""
    samples = result['samples']
    waves = result['waves']
    events, faults = result['events_per_wave'], result['faults_per_wave']
    count, edits = result['jobs_per_wave'], result['edits_per_wave']
    _require(waves in (1, 2) and len(samples) == 1 + waves * 3 and count == result['approvals_per_wave'])
    start = samples[0]
    _require((start['phase'], start['wave']) == ('baseline', 0))
    base = start['tables']
    initial = {'login_audit': 1, 'observation_audit': 2}
    _require(set(base) == set(TABLES) and all(base[k]['rows'] == initial.get(k, 0) for k in TABLES))
    for wave in range(1, waves + 1):
        phases = samples[3 * wave - 2:3 * wave + 1]
        _require([s['phase'] for s in phases] == ['ready', 'due', 'expired'])
        ready, due, expired = (s['csv'] for s in phases)
        _require(ready['ready'] == due['ready'] == due['due'] == count and not ready['due'])
        _require(ready['expired'] == due['expired'] == count * (wave - 1))
        _require(ready['content_bytes'] == due['content_bytes'] > 0 and not expired['content_bytes'])
        _require(expired['expired'] == expired['replayed'] == count * wave and expired['expired_tuple_bytes'] > 0)
        _require(due['denied'] == expired['denied'] == count * wave and not expired['ready'] and not expired['due'])
        _require(ready['retention_sha256'] == due['retention_sha256'] == expired['retention_sha256'])
        _require(ready['deadlines_sha256'] != due['deadlines_sha256'] == expired['deadlines_sha256'])
        expected = {'observation_event': events * wave, 'last_observation': min(events, 256),
                    'coverage_interval': 2 * wave, 'observation_quarantine': faults * wave,
                    'import_quarantine': faults * wave, 'change_request': count * wave,
                    'audit': count * wave, 'outbox': count * wave, 'observation_audit': 3 * wave,
                    'access_audit': edits * wave, 'login_audit': edits * wave,
                    'export_job': count * wave, 'export_audit': 3 * count * wave}
        for sample in phases:
            _require(sample['wave'] == wave and sample['tables'].keys() == base.keys())
            delta = {k: growth(base[k], sample['tables'][k]) for k in TABLES}
            _require({k: v['rows'] for k, v in delta.items()} == expected)
    return delta


def measure(smoke):
    waves, events, faults, count, edits = (1, 16, 2, 2, 1) if smoke else (2, 4096, 256, 96, 64)
    with local.private_engine(), local.private_postgres() as config:
        _private_container(config)
        local.install(config)
        os.environ.update(config)
        os.environ.pop('IPAM_DISPOSABLE')  # Exercise the dedicated 016/017 profile only after ownership proof.
        with psycopg.connect(options=OPTIONS) as db:
            _prepare(db)
            samples = [_sample('baseline', 0)]
            jobs = {}
            for wave in range(1, waves + 1):
                _load(db, wave, events, faults)
                _approve(db, (wave - 1) * count, count, edits)
                jobs.update(_generate(db, count))
                samples.append(_sample('ready', wave))
                _expire(db, count)
                samples.append(_sample('due', wave, **_verify_expiry(db, jobs)))
                _retire(db, count)
                samples.append(_sample('expired', wave, **_verify_expiry(db, jobs, replay=True)))
            (block,), = db.execute("SELECT current_setting('block_size')::int")
            result = {'profile': 'synthetic', 'postgres': db.info.server_version, 'samples': samples,
                      'block_bytes': block, 'waves': waves, 'events_per_wave': events, 'faults_per_wave': faults,
                      'approvals_per_wave': count, 'jobs_per_wave': count, 'edits_per_wave': edits}
            return {**result, 'growth': reconcile(result)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--smoke', action='store_true', help='one small wave instead of two')
    args = parser.parse_args(argv)
    try:
        result = measure(args.smoke)
    except (RuntimeError, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError,
            psycopg.Error, Problem, workflow.ChangeError, observations.Refused) as exc:
        print(json.dumps({'complete': False, 'errors': 1, 'failure': type(exc).__name__}))
        return 1
    print(json.dumps(dict(result, complete=True, errors=0), sort_keys=True, allow_nan=False))
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
