"""Fixed synthetic office for ops.local small-site. No site files or remote sources."""
from datetime import timedelta
from ipaddress import IPv4Network
from uuid import uuid4

import psycopg

import workflow
from auth import ADMIN_GROUP
from auth.policy import resolve
from ops import recovery
from ops.mixed import replay
from projections.worker import refresh

VRF = 'branch'
SCOPE = '10.34.32.0/20'
DEPARTMENTS = {'NET': '네트워크팀', 'OPS': '서비스운영팀'}
# Disjoint delegations: the unlisted gaps in the /20 remain unregistered.
READERS = {'reader1': (32, 33), 'reader2': (34, 35), 'reader3': (36,),
           'reader4': (39,), 'reader5': (40, 41), 'reader6': (44,), 'reader7': (47,)}
BLOCKS = {n: f'10.34.{n}.0/24' for group in READERS.values() for n in group}
FEEDS = {n: f'small:{n}' for n in BLOCKS if n != 47}


def _directory(db):
    db.execute('INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)', (VRF, SCOPE))
    db.execute('INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,1,now())', (VRF,))
    for code, name in DEPARTMENTS.items():
        db.execute('INSERT INTO ipam.department(code,name) VALUES (%s,%s)', (code, name))
        db.execute('INSERT INTO ipam.department_history(code,name,valid_from) VALUES (%s,%s,now())', (code, name))
    roles = {'access': ('권한 관리자', []), 'maker': ('신청자', ['read', 'request', 'history', 'export']),
             'checker': ('승인자', ['read', 'approve', 'history', 'audit'])}
    for reader, blocks in READERS.items():
        roles[reader] = ('조회 · ' + ', '.join(str(n) for n in blocks), ['read'])
    for subject, (title, actions) in roles.items():
        group = ADMIN_GROUP if subject == 'access' else subject
        db.execute('INSERT INTO ipam.access_group(id,name) VALUES (%s,%s)', (group, title))
        db.execute('INSERT INTO ipam.access_user(subject,name,enabled) VALUES (%s,%s,true)', (subject, title))
        db.execute('INSERT INTO ipam.access_member VALUES (%s,%s)', (subject, group))
        if actions:
            scopes = [BLOCKS[n] for n in READERS[subject]] if subject in READERS else [SCOPE]
            for cidr in scopes:
                db.execute('''INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                              VALUES (%s,%s,%s,%s)''', (group, VRF, cidr, actions))


def _enroll(db):
    maker, checker = resolve(db, 'maker'), resolve(db, 'checker')
    version = 1
    for n, cidr in BLOCKS.items():
        code = 'NET' if n < 39 else 'OPS'
        for fields in ({'action': 'POOL_REGISTER', 'name': f'{DEPARTMENTS[code]} {n}'},
                       {'action': 'POOL_ALLOCATE', 'department_code': code}):
            payload = {'vrf': VRF, 'cidr': cidr, 'ticket': f'DEMO-{n}', 'reason': '합성 대역 초기 설정',
                       'policy_version': version, **fields}
            request = workflow.submit(db, maker, payload, str(uuid4()))
            workflow.approve(db, checker, request['change_id'], request['diff_hash'])
            version += 1
        # Simulate an existing office ledger, not new approvals or evidence of use.
        db.execute('''INSERT INTO ipam.allocation(address_id,state,department_code,purpose,valid_from,valid_to)
            SELECT id, CASE WHEN host_no>=200 THEN 'RESERVED' ELSE 'ASSIGNED' END, %s,
                   CASE WHEN host_no>=200 THEN '증설 예약' WHEN host_no=1 THEN '게이트웨이'
                        WHEN host_no<=10 THEN '업무 서버' ELSE '사무용 단말' END,
                   clock_timestamp(), CASE WHEN host_no>=200 THEN now()+interval '7 days' END
            FROM (SELECT id, ip-host(%s::cidr)::inet AS host_no FROM ipam.address
                  WHERE vrf=%s AND ip <<= %s::cidr) hosts
            WHERE (host_no BETWEEN 1 AND %s AND host_no<>50) OR host_no BETWEEN 200 AND 204''',
                   (code, cidr, VRF, cidr, 40 + 10 * (n % 12)))


def _simulate(db):
    for n, scope in FEEDS.items():
        db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                      VALUES (%s,'SYNTH-OFFICE',%s,%s,300)''', (scope, VRF, BLOCKS[n]))
        (instant,), = db.execute('SELECT clock_timestamp()').fetchall()
        network = IPv4Network(BLOCKS[n])
        events = [{'source': 'SYNTH-OFFICE', 'vrf': VRF, 'event_id': f'office:{n}:{host}',
                   'ip': str(network[host]), 'observed_at': instant.isoformat()} for host in range(1, 21)]
        if replay(db, scope, 'events', events)['accepted'] != len(events):
            raise RuntimeError('Synthetic office events rejected')
        period = {'start_at': (instant - timedelta(days=31)).isoformat(), 'end_at': instant.isoformat(),
                  'completed_at': instant.isoformat(), 'quality': 'COMPLETE', 'reason': 'OK'}
        if replay(db, scope, 'coverage', [period])['accepted'] != 1:
            raise RuntimeError('Synthetic office coverage rejected')


def seed(config, *, monitoring=True):
    """Accept only the fresh local harness's private container, never a caller DSN."""
    recovery._private_container(config)
    with psycopg.connect(host=config['PGHOST'], hostaddr='', dbname='ipatlas', user='postgres', port=5432) as db:
        (clean,), = db.execute('''SELECT inet_server_addr() IS NULL AND current_database()='ipatlas'
            AND current_setting('listen_addresses')='' AND to_regnamespace('ipam_demo') IS NULL
            AND to_regclass('ipam.login_profile') IS NULL AND to_regclass('ipam.observation_audit') IS NULL
            AND NOT EXISTS (TABLE ipam.vrf) AND NOT EXISTS (TABLE ipam.department)
            AND NOT EXISTS (TABLE ipam.access_user)''').fetchall()
        if not clean:
            raise RuntimeError('Expected a fresh, isolated small-site database')
        db.execute('CREATE SCHEMA ipam_demo')
        db.execute('CREATE TABLE ipam_demo.v2_marker (synthetic boolean PRIMARY KEY CHECK (synthetic))')
        db.execute('INSERT INTO ipam_demo.v2_marker VALUES (true)')
        db.execute('CREATE TABLE ipam_demo.small_site AS SELECT synthetic FROM ipam_demo.v2_marker')
        _directory(db)
        _enroll(db)
        if monitoring:
            _simulate(db)
        (instant,), = db.execute('SELECT clock_timestamp()').fetchall()
        refresh(db, instant)
