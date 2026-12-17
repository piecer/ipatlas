"""Single-use authority handoff for ops.s5. Each transition owns its commit."""
import os
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import IPv4Network

import psycopg

from api.sample import snapshot
from ops import local
from ops.recovery import _private_container
from ops.s5_chain import approved, verify_receipts
from ops.seed import CODES
from projections.worker import refresh

VRF = 'lab'
NETWORK = IPv4Network('10.10.10.128/28')


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def _outside(db):
    rows = db.execute('''SELECT row_to_json(s)::text FROM ipam.current_address s
        WHERE NOT (vrf=%s AND ip <<= %s) ORDER BY vrf,ip''', (VRF, NETWORK)).fetchall()
    check(len(rows) == 512 - NETWORK.num_addresses, 'unexpected inventory size')
    return sha256('\n'.join(row[0] for row in rows).encode()).hexdigest()


def _atlas(db, instant):
    # This fixed seed has no finite or scheduled intervals. A point-in-time
    # comparison alone would silently discard a future reservation on return.
    unexpected = db.execute('''SELECT 1 FROM ipam.allocation WHERE valid_from>%s OR valid_to IS NOT NULL
                               UNION ALL
                               SELECT 1 FROM ipam.prefix WHERE valid_from>%s OR valid_to IS NOT NULL
                               LIMIT 1''', (instant, instant)).fetchone()
    check(unexpected is None, 'interval outside rehearsal model')
    rows = db.execute('''SELECT host(ip),address_version,allocation,managing_department_code,
                          department_code,purpose,valid_from,valid_to
                          FROM ipam.ledger_at(%s,%s,%s)
                          WHERE history_complete AND policy_version=1 ORDER BY ip''',
                      (VRF, NETWORK, instant)).fetchall()
    check([r[0] for r in rows] == list(map(str, NETWORK)), 'missing or incomplete handover address')
    return rows


def _legacy(db, *, backup=False):
    query = '''SELECT host(ip),version,allocation,managing,department,purpose,valid_from,valid_to
               FROM ipam_demo.legacy ORDER BY ip'''
    return db.execute(query.replace('ipam_demo.legacy', 'ipam_demo.backup') if backup else query).fetchall()


def _now(db):
    (instant,), = db.execute('SELECT clock_timestamp()').fetchall()
    return instant


def _record(db, phase):
    actor = 'synthetic-fallback' if phase in ('STOPPED', 'REPLAYED', 'RETURNED') else 'synthetic-cutover'
    db.execute('INSERT INTO ipam_demo.handover_log(phase,operator) VALUES (%s,%s)', (phase, actor))
    check(db.execute('UPDATE ipam_demo.cutover SET phase=%s', (phase,)).rowcount == 1, 'missing fence')


def _seed_rows():
    start = datetime(2020, 1, 1, tzinfo=UTC)
    source = snapshot()[VRF]
    return [(ip, 0, r['allocation'], 'QA', CODES[r['department']], r['purpose'],
             None if r['allocation'] == 'FREE' else start, None)
            for ip in map(str, NETWORK) for r in (source[ip],)]


def install():
    _private_container(os.environ)
    with psycopg.connect() as db:
        check(db.execute('''SELECT synthetic FROM ipam_demo.v2_marker
              WHERE inet_server_addr() IS NULL AND current_database()='ipatlas'
                AND current_setting('listen_addresses')='' AND NOT EXISTS (SELECT FROM ipam.audit)
                AND NOT EXISTS (SELECT FROM ipam.change_request)''').fetchall() == [(True,)], 'not a clean seed')
        db.execute(psycopg.sql.SQL((local.ROOT / 'ops/s5.sql').read_text(encoding='utf-8')))
        db.execute("INSERT INTO ipam_demo.cutover(phase,outside_hash) VALUES ('LEGACY',%s)", (_outside(db),))
        with db.cursor() as cur:
            cur.executemany('INSERT INTO ipam_demo.legacy VALUES (%s,%s,%s,%s,%s,%s,%s,%s)', _seed_rows())
        check(_legacy(db) == _atlas(db, _now(db)), 'initial ledger mismatch')
        _record(db, 'LEGACY')
        refresh(db, _now(db))


@contextmanager
def _locked(*allowed):
    # No caller transaction: e.g. a rollback of a failed replay must NOT undo STOPPED.
    with psycopg.connect(options='-c lock_timeout=5000 -c statement_timeout=10000 -c timezone=UTC') as db:
        # Same order as the HTTP application. Exclusive transitions drain admitted requests.
        db.execute('SELECT revision FROM ipam.access_state FOR UPDATE')
        row = db.execute('SELECT phase FROM ipam_demo.cutover FOR UPDATE').fetchone()
        if row is None or row[0] not in allowed:
            raise RuntimeError('closed handover phase')
        yield db, row[0]


def phase():
    with psycopg.connect() as db:
        (current,), = db.execute('SELECT phase FROM ipam_demo.cutover').fetchall()
        return current


def legacy_assign(ip):
    with _locked('LEGACY', 'RETURNED') as (db, _):
        changed = db.execute('''WITH edited AS (
            UPDATE ipam_demo.legacy SET allocation='ASSIGNED', department='DEV', purpose='legacy assignment',
                valid_from=clock_timestamp(), version=version+1 WHERE ip=%s AND allocation='FREE'
            RETURNING ip,department,purpose,valid_from)
            INSERT INTO ipam_demo.delta(ip,department,purpose,assigned_at) SELECT * FROM edited RETURNING id''',
                             (ip,)).fetchone()
        if changed is None:
            raise RuntimeError('legacy address unavailable')
        return changed[0]


def freeze():
    with _locked('LEGACY') as (db, _):
        db.execute('INSERT INTO ipam_demo.backup SELECT * FROM ipam_demo.legacy')
        db.execute('''UPDATE ipam_demo.cutover SET frozen_at=clock_timestamp(),
                      last_delta=(SELECT coalesce(max(id),0) FROM ipam_demo.delta)''')
        _record(db, 'FROZEN')


def _match(db):
    instant = _now(db)
    actual = _atlas(db, instant)
    check(_legacy(db) == actual, 'ledger mismatch')
    check(db.execute('SELECT outside_hash FROM ipam_demo.cutover').fetchone() == (_outside(db),),
          'unrelated address changed')
    return actual


def activate():
    with _locked('FROZEN') as (db, _):
        check(_atlas(db, _now(db)) == _seed_rows(), 'new ledger drift')
        check(_legacy(db) == _legacy(db, backup=True), 'frozen copy drift')
        (last, frozen), = db.execute('SELECT last_delta,frozen_at FROM ipam_demo.cutover').fetchall()
        changes = db.execute('SELECT id,ip,department,purpose,assigned_at FROM ipam_demo.delta ORDER BY id').fetchall()
        check(changes and changes[-1][0] == last, 'delta boundary mismatch')
        for _, ip, department, purpose, at in changes:
            check(at <= frozen, 'late legacy delta')
            target = db.execute('''UPDATE ipam.address SET version=1 WHERE vrf=%s AND ip=%s AND version=0
                                   RETURNING id''', (VRF, ip)).fetchone()
            if target is None:
                raise RuntimeError('legacy version conflict')
            db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
                          VALUES (%s,'ASSIGNED',%s,%s,%s)''', (*target, department, purpose, at))
        _match(db)
        refresh(db, _now(db))
        _record(db, 'ATLAS')
        return len(changes)


def stop():
    with _locked('ATLAS') as (db, _):
        _record(db, 'STOPPED')


def _confirmed(db, receipts):
    records = approved(db)
    verify_receipts(db, receipts)
    check(len(records) == len(receipts), 'acknowledgement mismatch')
    # Recheck each time, including retries and RETURNED. Hold the publication
    # evidence until the phase change commits, not merely until the CLI polls it.
    published = db.execute('''SELECT o.audit_id FROM ipam.outbox o
                              JOIN ipam.audit a ON a.id=o.audit_id
                              JOIN ipam.rollup_head h ON h.as_of>=a.changed_at
                              WHERE o.published_at IS NOT NULL
                              ORDER BY o.audit_id FOR SHARE OF o,h''').fetchall()
    check(published == [(r['audit_id'],) for r in records], 'incomplete approval publication')
    return records


def _reconcile(db, records):
    links = db.execute('''SELECT audit_id,change_id,host(ip) FROM ipam_demo.replayed ORDER BY audit_id''').fetchall()
    check(links == [(r['audit_id'], r['change_id'], r['ip']) for r in records], 'replay receipt mismatch')
    _match(db)


def replay(receipts):
    with _locked('STOPPED', 'REPLAYED') as (db, stage):
        records = _confirmed(db, receipts)
        if stage == 'REPLAYED':
            _reconcile(db, records)
            return 0
        check(_legacy(db) == _legacy(db, backup=True), 'legacy changed while fenced')
        for change in records:
            edited = db.execute('''UPDATE ipam_demo.legacy SET allocation='ASSIGNED',
                  department=%(department_code)s, purpose=%(purpose)s, valid_from=%(valid_from)s,
                  version=%(version)s WHERE ip=%(ip)s AND version=%(version)s-1 AND allocation='FREE' ''', change)
            check(edited.rowcount == 1, 'legacy replay conflict')
            db.execute('''INSERT INTO ipam_demo.replayed(audit_id,change_id,ip)
                          VALUES (%(audit_id)s,%(change_id)s,%(ip)s)''', change)
        _reconcile(db, records)
        _record(db, 'REPLAYED')
        return len(records)


def reopen(receipts):
    with _locked('REPLAYED') as (db, _):
        records = _confirmed(db, receipts)
        _reconcile(db, records)
        _record(db, 'RETURNED')
