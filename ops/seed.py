"""Seed an empty disposable v2 database, aging observations relative to DB UTC now."""
import os
from datetime import datetime

import psycopg

from api.sample import AS_OF, NETWORK, PREFIXES, snapshot
from auth.policy import seed_access

CODES = {'망운영팀': 'NET', 'IDC운영팀': 'IDC', '기업망팀': 'BIZ', '보안팀': 'SEC',
         '개발팀': 'DEV', '플랫폼개발팀': 'LAB', '인프라검증팀': 'QA'}


def seed(db, *, pilot=False, legacy_schema=False):
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise SystemExit('IPAM_DISPOSABLE=yes required for synthetic data')
    if db.execute('SELECT EXISTS(SELECT FROM ipam.vrf) OR EXISTS(SELECT FROM ipam.department)').fetchone()[0]:
        raise SystemExit('Expected a new, empty v2 database')
    db.execute('CREATE SCHEMA ipam_demo')
    db.execute('CREATE TABLE ipam_demo.v2_marker (synthetic boolean PRIMARY KEY CHECK (synthetic))')
    db.execute('INSERT INTO ipam_demo.v2_marker VALUES (true)')
    if pilot:
        db.execute('CREATE TABLE ipam_demo.read_pilot AS SELECT synthetic FROM ipam_demo.v2_marker')
    now, = db.execute('SELECT now()').fetchone()
    shift = now - datetime.fromisoformat(AS_OF)
    for name, code in CODES.items():
        db.execute('INSERT INTO ipam.department VALUES (%s,%s)', (code, name))
    db.execute("""INSERT INTO ipam.department_history(code,name,valid_from)
                  SELECT code,name,'2020-01-01Z' FROM ipam.department""")
    for vrf, rows in snapshot().items():
        if pilot and vrf != 'core':
            continue
        if legacy_schema:  # Only for tests starting from a pre-026 schema.
            db.execute('INSERT INTO ipam.vrf(vrf) VALUES (%s)', (vrf,))
        else:
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,'10.10.0.0/16')", (vrf,))
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,1,'2020-01-01Z')", (vrf,))
        for network, name in PREFIXES[vrf].items():
            db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                          VALUES (%s,%s,%s,'2020-01-01Z')""", (vrf, network, CODES[name]))
        if pilot:
            db.execute('''INSERT INTO ipam.observation_scope
                          (scope_id,source,vrf,network,freshness_seconds,evidence_type)
                          VALUES ('pilot:core','PILOT-IPFIX','core',%s,300,'FLOW_SRC')''', (NETWORK,))
        for source, evidence in (() if pilot else (('IPFIX', 'FLOW_SRC'), ('ARP', 'ARP'))):
            db.execute('''INSERT INTO ipam.observation_scope
                          (scope_id,source,vrf,network,freshness_seconds,evidence_type)
                          VALUES (%s,%s,%s,%s,300,%s)''', (vrf + source, source, vrf, NETWORK, evidence))
            db.execute("""INSERT INTO ipam.coverage_interval
                          (scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES (%s,now()-interval '120 days',now(),now(),'COMPLETE','OK')""", (vrf + source,))
        # This extra mandatory source has no matching completion for the /28.
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                      VALUES (%s,'BRANCH',%s,'10.10.10.112/28')""", (vrf + 'BRANCH', vrf))
        for ip, row in rows.items():
            aid, = db.execute('INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s) RETURNING id', (vrf, ip)).fetchone()
            if not pilot and vrf == 'core' and ip == '10.10.10.7':
                db.execute("INSERT INTO ipam.release_blocker VALUES (%s,'VIP')", (aid,))
            db.execute("INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,'2020-01-01Z')", (aid,))
            if row['allocation'] != 'FREE':
                override = CODES[row['department']] if row['owner_origin'] == 'override' else None
                db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from)
                              VALUES (%s,%s,%s,%s,'2020-01-01Z')""",
                           (aid, row['allocation'], override, row['purpose']))
            if not pilot and row['last_seen']:
                db.execute('''INSERT INTO ipam.observation_event
                              (address_id,source,event_id,observed_at,scope_id,evidence_type)
                              SELECT %s,source,%s,%s,scope_id,evidence_type FROM ipam.observation_scope
                              WHERE scope_id=%s''', (aid, vrf + ':' + ip, datetime.fromisoformat(row['last_seen']) + shift,
                                                     vrf + row['source']))
    seed_access(db, vrfs=('core',) if pilot else ('core', 'lab'))
    db.execute('ANALYZE ipam.address')
    db.execute('ANALYZE ipam.observation_event')


if __name__ == '__main__':
    with psycopg.connect() as connection:
        seed(connection)
