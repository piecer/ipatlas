"""R1 scope rehearsal: HTTPS accounts and synthetic data, never the field ledger."""
import hashlib
import ssl
import unittest
from collections import Counter
from contextlib import closing
from secrets import token_urlsafe
from time import monotonic, sleep
from urllib.parse import urlencode
from uuid import uuid4

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server

BLOCK = '192.0.2.0/24'
QUERY = f'vrf=east&cidr={BLOCK}'
REQUEST = {'vrf': 'east', 'cidr': BLOCK, 'reason': '합성 범위 대조'}
NAMES = {'LAB': '연구', 'OPS': '운영', None: None}
# Independent expectations: suffix, allocation, activity, effective, managing and using codes.
# The managing department of assigned addresses is masked. No scope has complete coverage.
VISIBLE = (
    (1, 'FREE', 'UNKNOWN', 'OPS', 'OPS', None),
    (2, 'ASSIGNED', 'SEEN', 'OPS', None, 'OPS'),
    (129, 'FREE', 'UNKNOWN', 'LAB', 'LAB', None),
    (131, 'ASSIGNED', 'UNKNOWN', 'LAB', None, 'LAB'),
    (132, 'ASSIGNED', 'UNKNOWN', 'LAB', None, 'LAB'),
)


def _seed(db):
    from projections.worker import refresh

    db.execute("""INSERT INTO ipam.vrf(vrf,management_cidr) VALUES
                  ('east','192.0.0.0/16'), ('twin','192.0.0.0/16')""")
    db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) SELECT vrf,1,now() FROM ipam.vrf")
    db.execute("INSERT INTO ipam.department(code,name) VALUES ('OPS','운영'),('LAB','연구'),('HID','비공개')")
    db.execute('INSERT INTO ipam.department_history(code,name,valid_from) SELECT code,name,now() FROM ipam.department')
    db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from) VALUES
                  ('east','192.0.2.0/24','HID',now()), ('twin','192.0.2.0/24','OPS',now()),
                  ('east','192.0.2.1/32','OPS',now()), ('east','192.0.2.3/32','LAB',now()),
                  ('east','192.0.2.129/32','LAB',now()), ('east','192.0.2.130/32','OPS',now())""")
    db.execute("""INSERT INTO ipam.address(vrf,ip)
                  SELECT 'east','192.0.2.0'::inet+n FROM unnest(ARRAY[1,2,3,129,130,131,132]) n""")
    db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('twin','192.0.2.1')")
    db.execute('INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now() FROM ipam.address')
    db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
                  SELECT id,'ASSIGNED',CASE WHEN ip='192.0.2.2' THEN 'OPS' ELSE 'LAB' END,now()
                  FROM ipam.address WHERE ip IN ('192.0.2.2','192.0.2.131','192.0.2.132')""")
    db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                  VALUES ('r1','SAMPLE','east','192.0.2.0/24')""")
    db.execute("""INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                  SELECT id,'SAMPLE','first',now(),'r1' FROM ipam.address WHERE ip='192.0.2.2'""")
    db.execute("INSERT INTO ipam.access_group VALUES ('parent','상위',NULL),('desk','담당','parent')")
    db.execute("INSERT INTO ipam.access_user(subject,name,enabled) VALUES ('reader','담당자',true)")
    db.execute("INSERT INTO ipam.access_member VALUES ('reader','desk')")
    db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions) VALUES
                  ('parent','east','192.0.2.0/25','OPS','{export,history,read}'),
                  ('desk','east','192.0.2.128/25','LAB','{history,read}'),
                  ('parent','east','192.0.2.132/32','LAB','{export,read}')""")
    return refresh(db, db.execute('SELECT clock_timestamp()').fetchone()[0])


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class ScopedAccountReads(unittest.TestCase):
    def check_views(self, user, generation):
        session = user.api('session')
        self.assertEqual((session['subject'], session['vrfs']), ('reader', ['east']))
        self.assertEqual(session['vrf_scopes'], {'east': '192.0.0.0/16'})
        fields = ('ip', 'allocation', 'activity', 'department_code', 'managing_department_code', 'using_department_code')
        path = f'addresses?{QUERY}&limit=2'
        items = []
        cursor = instant = None
        for size in (2, 2, 1):
            page = user.api(path + ('&' + urlencode({'cursor': cursor}) if cursor else ''))
            if not items:
                instant = page['as_of']
            self.assertEqual(page['as_of'], instant)
            self.assertEqual(len(page['items']), size)
            items.extend(page['items'])
            cursor = page['next_cursor']
            self.assertEqual(cursor is None, len(items) == len(VISIBLE))
        self.assertEqual([(f'192.0.2.{n}', *values) for n, *values in VISIBLE],
                         [tuple(row[key] for key in fields) for row in items])
        for row in items:
            self.assertEqual(row['vrf'], 'east')
            self.assertEqual(row['department'], NAMES[row['department_code']])
            for role in ('managing', 'using'):
                self.assertEqual(row[role + '_department_name'], NAMES[row[role + '_department_code']])
            self.assertEqual(user.api('addresses?vrf=east&ip=' + row['ip'])['items'], [row])
        for vrf, n in [('east', 3), ('east', 130), ('twin', 1)]:
            user.api(f'addresses?vrf={vrf}&ip=192.0.2.{n}', status=404)
        user.api('rollups?vrf=twin', status=404)
        # Even a single readable host with department-scoped history is not
        # authority to compare all ledger and publication memberships.
        for cidr in (BLOCK, '192.0.2.2/32'):
            user.api(f'dashboard/verification?vrf=east&cidr={cidr}&generation={generation}', status=404)

        dashboard = user.api('dashboard?vrf=east&cidr=192.0.0.0/16')
        self.assertEqual((dashboard['generation'], dashboard['total']), (generation, len(VISIBLE)))
        published = user.api(f'addresses?{QUERY}&' + urlencode({'as_of': dashboard['as_of']}))
        self.assertEqual(published['as_of'], dashboard['as_of'])
        self.assertIsNone(published['next_cursor'])
        self.assertEqual(published['items'], items)
        for axis, index in [('total', None), ('block', None), ('department', 3), ('managing', 4), ('using', 5)]:
            report = user.api(f'rollups?{QUERY}&group_by={axis}' + ('&names=true' if index else ''))
            self.assertEqual((report['vrf'], report['group_by']), ('east', axis))
            self.assertEqual((report['generation'], report['as_of'], report['total']),
                             (generation, dashboard['as_of'], len(VISIBLE)))
            constant = BLOCK if axis == 'block' else None
            wanted = Counter((row[index] if index else constant, row[1], row[2]) for row in VISIBLE)
            self.assertCountEqual([(r['key'], r['allocation'], r['activity'], r['count']) for r in report['groups']],
                                  [(*key, count) for key, count in wanted.items()])
            if index:
                self.assertEqual(report['department_names'], [{'code': 'LAB', 'name': '연구'},
                                                               {'code': 'OPS', 'name': '운영'}])
            if axis == 'department':
                self.assertEqual(dashboard['departments'], report['groups'])
                self.assertEqual(dashboard['department_names'], report['department_names'])
            if axis == 'block':
                self.assertEqual(dashboard['blocks'], report['groups'])

    def submit_export(self, user, status, **overrides):
        user.headers['Idempotency-Key'] = str(uuid4())
        try:
            return user.api('exports', REQUEST | overrides, status=status)
        finally:
            del user.headers['Idempotency-Key']

    def check_export(self, user, lab_host):
        accepted = self.submit_export(user, 202)
        self.assertEqual(accepted['status'], 'QUEUED')
        job = accepted['job_id']
        path = 'exports/' + job
        deadline = monotonic() + 10
        while True:
            receipt = user.api(path)
            self.assertEqual(receipt['job_id'], job)
            if receipt['status'] == 'READY':
                break
            self.assertEqual(receipt['status'], 'QUEUED')
            self.assertLess(monotonic(), deadline, receipt)
            sleep(.05)
        self.assertEqual([job], [item['job_id'] for item in user.api('exports?vrf=east')['items']])
        reply = user.client.post('/api/v2/' + path + '/download', headers=user.headers, json={})
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(reply.headers['cache-control'], 'no-store')
        self.assertEqual(reply.headers['content-type'].split(';')[0], 'text/csv')
        self.assertEqual(reply.headers['content-disposition'], f'attachment; filename="ipatlas-{job}.csv"')
        expected = ('vrf,ip,allocation,department_code,activity\r\n'
                    'east,192.0.2.1,FREE,OPS,UNKNOWN\r\n'
                    'east,192.0.2.2,ASSIGNED,OPS,SEEN\r\n'
                    f'east,192.0.2.{lab_host},ASSIGNED,LAB,UNKNOWN\r\n').encode()
        self.assertEqual(reply.content, expected)
        self.assertEqual((receipt['row_count'], receipt['sha256']), (3, hashlib.sha256(expected).hexdigest()))
        return job

    def test_scoped_reads_and_export_membership_after_grant_edit(self):
        import psycopg

        from ops import accounts

        self.enterContext(private_db())
        tls = self.enterContext(tls_material())
        context = ssl.create_default_context(cafile=str(tls[0]))
        secret, temporary, password = (token_urlsafe(24) for _ in range(3))
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, secret)
            generation = _seed(db)
            accounts.reset(db, 'reader', temporary)
        base = self.enterContext(server(tls=tls))
        user = self.enterContext(closing(Browser(base, verify=context)))
        user.login('reader', temporary)
        user.api('auth/password', {'current_password': temporary, 'new_password': password})
        user.login('reader', password)
        self.check_views(user, generation)
        self.assertEqual(self.submit_export(user, 404, vrf='twin')['code'], 'NOT_FOUND')
        self.assertEqual(self.submit_export(user, 404, cidr='192.0.2.129/32')['code'], 'NOT_FOUND')
        previous = self.check_export(user, 132)
        path = 'exports/' + previous

        # The read-only server must not release even an existing, otherwise valid CSV.
        with server(writes=False, tls=tls) as other, closing(Browser(other, verify=context)) as readonly:
            readonly.login('reader', password)
            self.assertFalse(readonly.api('session')['write_enabled'])
            self.check_views(readonly, generation)
            self.assertEqual(readonly.api(path)['status'], 'READY')
            self.assertEqual(self.submit_export(readonly, 403)['code'], 'FORBIDDEN')
            self.assertEqual(readonly.api(path + '/download', {}, status=403)['code'], 'FORBIDDEN')

        # Move only the inherited /32 export rule. The visible rows and the
        # published generation stay fixed, even the CSV row count is unchanged.
        admin = self.enterContext(closing(Browser(base, verify=context)))
        admin.login('access', secret)
        directory = admin.api('access')
        rule, = [r for r in directory['grants'] if r['cidr'] == '192.0.2.132/32']
        edited = admin.api('access', {'op': 'update_grant', 'revision': directory['revision'], 'id': rule['id'],
                                      'vrf': 'east', 'cidr': '192.0.2.131/32', 'department_code': 'LAB',
                                      'actions': ['read', 'export'], 'reason': '반출 대상 변경'})
        user.api('session', status=401)
        user.login('reader', password)
        self.assertEqual(user.api('session')['revision'], edited['revision'])
        self.assertEqual(user.api('exports?vrf=east')['items'], [])
        self.assertEqual(user.api(path, status=409)['code'], 'POLICY_STALE')
        self.assertEqual(user.api(path + '/download', {}, status=409)['code'], 'POLICY_STALE')
        self.check_views(user, generation)
        current = self.check_export(user, 131)
        self.assertNotEqual(previous, current)
        with psycopg.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM ipam.export_job').fetchone(), (2,))
            for job in (previous, current):
                events = db.execute('SELECT action FROM ipam.export_audit WHERE job_id=%s ORDER BY id', (job,))
                self.assertEqual(events.fetchall(), [('REQUESTED',), ('READY',), ('DOWNLOADED',)])
