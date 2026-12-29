"""R1: overlap ordinary HTTPS approvals with audited CLI imports in private PostgreSQL."""
import json
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

from tests.test_account_tls import tls_material
from tests.test_accounts import DOCKER, Browser, private_db, server
from tests.test_observation_ops import event, intake, interval, invoke, registration

IP = '10.10.32.4'
QUERY = f'vrf=west-hq&cidr={IP}/32'


def _seed(db):
    db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('west-hq','10.10.0.0/16')")
    db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES ('west-hq',1,now())")
    db.execute("INSERT INTO ipam.department(code,name) VALUES ('HQ-ENG','개발')")
    db.execute("INSERT INTO ipam.department_history(code,name,valid_from) VALUES ('HQ-ENG','개발',now())")
    db.execute("INSERT INTO ipam.pool VALUES ('west-hq','10.10.32.0/24','합성 시험망')")
    db.execute("INSERT INTO ipam.pool_leaf VALUES ('west-hq','10.10.32.0/24','10.10.32.0/24','DELEGATED','HQ-ENG')")
    db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                  VALUES ('west-hq','10.10.32.0/24','HQ-ENG',now())""")
    db.execute("""INSERT INTO ipam.address(vrf,ip,pool_root)
                  SELECT 'west-hq','10.10.32.0'::inet+n,'10.10.32.0/24' FROM generate_series(0,255) n""")
    db.execute('INSERT INTO ipam.address_lifecycle(address_id,valid_from) SELECT id,now() FROM ipam.address')
    db.execute("INSERT INTO ipam.access_group VALUES ('desk','신청',NULL),('review','승인',NULL)")
    db.execute("""INSERT INTO ipam.access_user(subject,name,enabled)
                  VALUES ('writer','신청자',true),('reviewer','승인자',true)""")
    db.execute("INSERT INTO ipam.access_member VALUES ('writer','desk'),('reviewer','review')")
    db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions) VALUES
                  ('desk','west-hq','10.10.32.0/24',NULL,'{history,read,request}'),
                  ('review','west-hq','10.10.32.0/24',NULL,'{approve,read}')""")


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class AccountContention(unittest.TestCase):
    def setUp(self):
        import psycopg

        from ops import accounts

        self.enterContext(private_db())
        users = {name: token_urlsafe(24) for name in ('writer', 'reviewer')}
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, token_urlsafe(24))
            _seed(db)
            for subject, temporary in users.items():
                accounts.reset(db, subject, temporary)
        self.db = self.enterContext(psycopg.connect(autocommit=True))
        invoke('install')
        invoke(*registration('r1'))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        complete = self.folder / 'complete.jsonl'
        complete.write_text(json.dumps(interval(self.now(), 'r1')), encoding='utf-8')
        self.assertEqual(intake('coverage', 'r1', complete)['accepted'], 1)
        self.initial = invoke('publish', '--ticket', 'R1-before')
        tls = self.enterContext(tls_material())
        verify = ssl.create_default_context(cafile=str(tls[0]))
        base = self.enterContext(server(tls=tls))
        clients = {}
        for subject, temporary in users.items():
            user = self.enterContext(closing(Browser(base, verify=verify)))
            password = token_urlsafe(24)
            user.login(subject, temporary)
            user.api('auth/password', {'current_password': temporary, 'new_password': password})
            user.login(subject, password)
            session = user.api('session')
            self.assertEqual(session['subject'], subject)
            user.headers['X-Access-Revision'] = str(session['revision'])
            clients[subject] = user
        self.writer, self.reviewer = clients['writer'], clients['reviewer']
        body = {'action': 'ASSIGN', 'vrf': 'west-hq', 'ip': IP, 'department_code': 'HQ-ENG',
                'purpose': '합성 서버', 'reason': '경합 시험', 'ticket': 'R1-1', 'address_version': 0, 'policy_version': 1}
        preview = self.writer.api('changes/preview', body)
        self.writer.headers['Idempotency-Key'] = str(uuid4())
        self.pending = self.writer.api('changes', body, 202)
        del self.writer.headers['Idempotency-Key']
        self.path = 'changes/' + self.pending['change_id']
        self.assertEqual((self.pending['status'], self.pending['diff_hash']), ('PENDING', preview['diff_hash']))
        self.assertEqual((self.pending['requester'], self.pending['payload']), ('writer', body))
        self.assertEqual(self.reviewer.api(self.path), self.pending)

    def now(self):
        (instant,), = self.db.execute('SELECT clock_timestamp()').fetchall()
        return instant

    def approve(self, status):
        return self.reviewer.api(self.path + '/approve', {'diff_hash': self.pending['diff_hash']}, status)

    def waiter(self, work, relation, mode, blocker):
        deadline = monotonic() + 2.5
        while monotonic() < deadline:
            waiting = self.db.execute('''SELECT pid FROM pg_locks WHERE locktype='relation'
                AND relation=%s::regclass AND mode=%s AND NOT granted AND %s=ANY(pg_blocking_pids(pid))''',
                                      (relation, mode, blocker)).fetchall()
            if waiting:
                (pid,), = waiting
                return pid
            if work.done():
                work.result()
                self.fail(f'operation completed without waiting on {relation}')
            sleep(.01)
        self.fail(f'missing {mode} wait on {relation}')

    def overlap(self, kind, row, *, approval_first=False):
        path = self.folder / 'input.jsonl'
        raw = (json.dumps(row) + '\n').encode()
        path.write_bytes(raw)
        digest = sha256(raw).hexdigest()
        command = (kind, '--scope', 'r1', '--ticket', 'R1-import', '--expect-sha256', digest, str(path))
        # Gate only the leading writer's audit INSERT. The other writer must
        # wait on that writer (not our gate) at the real collector boundary.
        with ThreadPoolExecutor(max_workers=2) as pool:
            with self.db.transaction():
                gate = self.db.info.backend_pid
                if approval_first:
                    self.db.execute('LOCK TABLE ipam.audit IN SHARE MODE')
                    approval = pool.submit(self.approve, 200)
                    leader = self.waiter(approval, 'ipam.audit', 'RowExclusiveLock', gate)
                    batch = pool.submit(invoke, *command)
                    self.waiter(batch, 'ipam.observation_event', 'RowExclusiveLock', leader)
                else:
                    self.db.execute('LOCK TABLE ipam.observation_audit IN SHARE MODE')
                    batch = pool.submit(invoke, *command)
                    leader = self.waiter(batch, 'ipam.observation_audit', 'RowExclusiveLock', gate)
                    approval = pool.submit(self.approve, 409)
                    self.waiter(approval, 'ipam.observation_event', 'ShareLock', leader)
                self.assert_unapplied()
                self.assertEqual(self.db.execute('''SELECT (SELECT count(*) FROM ipam.observation_event),
                    (SELECT count(*) FROM ipam.coverage_interval),
                    (SELECT count(*) FROM ipam.observation_audit WHERE ticket='R1-import')''').fetchone(), (0, 1, 0))
            # Release before joining either caller, including on assertion failure.
            result, receipt = approval.result(), batch.result()
        self.check_import(kind, row)
        self.assertEqual(self.writer.api(self.path), result if approval_first else self.pending)
        replay = invoke(*command)
        self.check_import(kind, row)
        expected = []
        for item, new, duplicate in ((receipt, 1, 0), (replay, 0, 1)):
            self.assertEqual(item, {'operation': kind, 'scope_id': 'r1', 'sha256': digest, 'accepted': new,
                                    'duplicate': duplicate, 'quarantined': 0, 'audit_id': item['audit_id']})
            expected.append((item['audit_id'], kind, 'r1', digest, new, duplicate, 0))
        self.assertEqual(self.db.execute('''
            SELECT id,operation,scope_id,encode(sha256,'hex'),accepted,duplicates,quarantined
            FROM ipam.observation_audit WHERE ticket='R1-import' ORDER BY id''').fetchall(), expected)
        return result

    def check_import(self, kind, row):
        if kind == 'events':
            at = datetime.fromisoformat(row['observed_at'])
            self.assertEqual(self.db.execute('''SELECT scope_id,source,event_id,vrf,host(ip),observed_at
                FROM ipam.observation_event e JOIN ipam.address a ON a.id=e.address_id''').fetchall(),
                             [('r1', 'branch-flow', row['event_id'], 'west-hq', IP, at)])
        else:
            times = [datetime.fromisoformat(row[key]) for key in ('start_at', 'end_at', 'completed_at')]
            self.assertEqual(self.db.execute('''SELECT scope_id,quality,start_at,end_at,completed_at
                FROM ipam.coverage_interval WHERE quality<>'COMPLETE' ''').fetchall(), [('r1', 'OUTAGE', *times)])

    def assert_unapplied(self):
        self.assertEqual(self.db.execute('''SELECT approver,approved_at,audit_id,
            (SELECT version FROM ipam.address WHERE ip=%s), (SELECT count(*) FROM ipam.allocation),
            (SELECT count(*) FROM ipam.audit), (SELECT count(*) FROM ipam.outbox)
            FROM ipam.change_request''', (IP,)).fetchall(), [(None, None, None, 0, 0, 0, 0)])

    def check_publication(self, allocation, activity, reason, gap=None):
        item, = self.writer.api(f'addresses?vrf=west-hq&ip={IP}')['items']
        self.assertEqual((item['ip'], item['allocation'], item['activity'], item['reason']),
                         (IP, allocation, activity, reason))
        self.assertEqual((item['covered'], item['coverage_reason']), (gap is None, gap))
        self.assertFalse(item['seen_during_assignment'])
        rollups = f'rollups?{QUERY}&group_by=total'
        old = self.writer.api(rollups)
        self.assertEqual(old['generation'], self.initial['generation'])
        self.assertEqual(datetime.fromisoformat(old['as_of']), datetime.fromisoformat(self.initial['as_of']))
        self.assertEqual(old['groups'], [{'key': None, 'allocation': 'FREE', 'activity': 'QUIET', 'count': 1}])
        published = invoke('publish', '--ticket', 'R1-after')
        generation = published['generation']
        self.assertGreater(generation, old['generation'])
        current = self.writer.api(rollups)
        self.assertEqual(current['generation'], generation)
        self.assertEqual(datetime.fromisoformat(current['as_of']), datetime.fromisoformat(published['as_of']))
        self.assertEqual(current['groups'], [{'key': None, 'allocation': allocation, 'activity': activity, 'count': 1}])
        check = self.writer.api(f'dashboard/verification?{QUERY}&generation={generation}&include_matches=true')
        self.assertEqual((check['generation'], check['as_of'], check['matched_ips'], check['difference_count'],
                          check['history_incomplete_count']), (generation, current['as_of'], [IP], 0, 0))
        self.assertEqual(self.db.execute('SELECT audit_id FROM ipam.outbox WHERE published_at IS NULL').fetchall(), [])

    def test_event_before_approval(self):
        result = self.overlap('events', event(self.now(), 'recent', IP))
        self.assertEqual(result['code'], 'RECENT_EVIDENCE')
        self.assert_unapplied()
        self.check_publication('FREE', 'SEEN', 'UNALLOCATED_SEEN')

    def test_outage_before_approval(self):
        result = self.overlap('coverage', interval(self.now(), 'r1', 'OUTAGE'))
        self.assertEqual(result['code'], 'COVERAGE_GAP')
        self.assert_unapplied()
        self.check_publication('FREE', 'UNKNOWN', 'COVERAGE_GAP', gap='OUTAGE')

    def test_approval_before_late_event(self):
        observed = self.now()
        applied = self.overlap('events', event(observed, 'late', IP), approval_first=True)
        self.assertEqual((applied['status'], applied['change_id']), ('APPLIED', self.pending['change_id']))
        self.assertEqual(self.approve(200), applied)
        self.assertEqual(self.writer.api(self.path), applied)
        approved = datetime.fromisoformat(applied['as_of'])
        self.assertLess(observed, approved)
        self.assertEqual(self.db.execute('''SELECT host(ip),version,state,department_code,purpose,valid_from
            FROM ipam.address a JOIN ipam.allocation l ON l.address_id=a.id''').fetchall(),
                         [(IP, 1, 'ASSIGNED', 'HQ-ENG', '합성 서버', approved)])
        self.assertEqual(self.db.execute('''SELECT c.requester,c.approver,c.approved_at,a.actor,a.id,a.version,
            a.after_data->>'change_id',o.event->>'trace_id',o.published_at,
            a.address_id=(SELECT id FROM ipam.address WHERE ip=%s),o.event->>'affected_cidr'
            FROM ipam.change_request c FULL JOIN ipam.audit a ON c.audit_id=a.id
            FULL JOIN ipam.outbox o ON o.audit_id=a.id''', (IP,)).fetchall(),
                         [('writer', 'reviewer', approved, 'reviewer', applied['audit_id'], 1,
                           applied['change_id'], applied['change_id'], None, True, IP + '/32')])
        self.check_publication('ASSIGNED', 'SEEN', 'PREVIOUS_ALLOCATION')
        self.assertEqual(self.db.execute('SELECT audit_id,published_at IS NOT NULL FROM ipam.outbox').fetchall(),
                         [(applied['audit_id'], True)])
