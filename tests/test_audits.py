"""Rollback-only PostgreSQL fixtures independent of demo identities and grants."""
import json
import os
import unittest
from uuid import uuid4

from api.inputs import Problem
from auth import Grant, Principal
from tests.vrf_fixture import insert_vrf


BLOCK = '10.10.20.0/24'
IP = '10.10.20.2'
REQUESTED = '2025-01-01T00:00:00Z'
APPROVED = '2025-01-01T00:01:00Z'
PUBLISHED = '2025-01-01T00:02:00Z'


def principal(*grants):
    return Principal('auditor', 'Auditor', (), grants, 1)


@unittest.skipUnless(os.getenv('IPAM_DISPOSABLE') == 'yes', 'requires migrated disposable PG')
class AuditTests(unittest.TestCase):
    def setUp(self):
        import psycopg
        from api import audits

        self.audits = audits
        self.db = psycopg.connect('')
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)
        self.vrf = 'audit-' + uuid4().hex[:12]
        self.query = dict(vrf=self.vrf, ip=IP)
        self.actor = principal(self.grant())
        self.limited = principal(self.grant(code='AUD-M'), self.grant(IP + '/32', 'AUD-U'))
        sql = self.db.execute
        sql("SET LOCAL TIME ZONE 'Asia/Seoul'")
        insert_vrf(self.db, self.vrf, '10.10.0.0/16')
        sql("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,8,'2024-01-01Z')",
            (self.vrf,))
        sql("""WITH d AS (
                   INSERT INTO ipam.department(code,name) VALUES ('AUD-M','Manager'), ('AUD-U','User')
                   RETURNING code,name)
               INSERT INTO ipam.department_history(code,name,valid_from)
               SELECT code,name,'2024-01-01Z' FROM d""")
        sql("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
               VALUES (%s,%s,'AUD-M','2024-01-01Z')""", (self.vrf, BLOCK))
        self.aid, = sql('INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s) RETURNING id',
                        (self.vrf, IP)).fetchone()
        sql("""INSERT INTO ipam.address_lifecycle(address_id,valid_from)
               VALUES (%s,'2024-01-01Z')""", (self.aid,))
        sql("""INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
               VALUES (%s,'ASSIGNED','AUD-U',%s)""", (self.aid, APPROVED))

    def grant(self, cidr=BLOCK, code=None, actions=('read', 'audit'), vrf=None):
        return Grant('audit', 'Audit', vrf or self.vrf, cidr, code, frozenset(actions))

    def changes(self, n=1, *, original=('AUD-M',), before='AUD-M', after='AUD-U',
                action='ASSIGN', release=None, legacy=False, old_fields=None, new_fields=None):
        # Seed the same persisted approval boundary without depending on writer or policy seed.
        payload = dict(self.query, action=action, ticket='T-1', reason='change', policy_version=8,
                       purpose='private purpose')
        states = {'RELEASE': ('ASSIGNED', 'BLOCKED'), 'FINALIZE': ('BLOCKED', 'FREE'),
                  'COMPENSATE': ('BLOCKED', 'ASSIGNED'), 'RESERVE': ('FREE', 'RESERVED')}
        prior, result = states.get(action, ('FREE', 'ASSIGNED'))
        old = dict(ip=IP, allocation=prior, department_code=before)
        new = dict(payload, allocation=result, department_code=after, expected_policy_version=8,
                   result='APPLIED', diff_hash='private hash')
        old.update(old_fields or {})
        new.update(new_fields or {})
        if release is not None:
            new['release_id'] = release
        sql = self.db.execute
        ids = [row[0] for row in sql("""
            WITH v AS (UPDATE ipam.address SET version=version+%(n)s WHERE id=%(aid)s
                       RETURNING id,version)
            INSERT INTO ipam.audit(address_id,version,actor,reason,changed_at,before_data,after_data)
            SELECT v.id, v.version-%(n)s+i, 'reviewer', 'change', %(at)s, %(old)s, %(new)s
            FROM v, generate_series(1,%(n)s) i RETURNING id
        """, dict(n=n, aid=self.aid, at=APPROVED, old=json.dumps(old), new=json.dumps(new)))]
        sql('INSERT INTO ipam.outbox(audit_id) SELECT unnest(%s::bigint[])', (ids,))
        if legacy:
            return
        return sql("""
            INSERT INTO ipam.change_request(requester,request_key,payload,original_departments,
                diff_hash,affected_count,requested_at,expires_at,approver,approved_at,audit_id)
            SELECT 'owner', gen_random_uuid(), %s, %s, repeat('a',64), 1, %s, '2025-01-01T00:15Z',
                   'reviewer', %s, id FROM unnest(%s::bigint[]) id
            RETURNING audit_id, change_id::text
        """, (json.dumps(payload), list(original), REQUESTED, APPROVED, ids)).fetchall()

    def test_interactive_projection(self):
        (aid, change), = self.changes()
        self.db.execute('UPDATE ipam.outbox SET published_at=%s WHERE audit_id=%s', (PUBLISHED, aid))
        self.changes(legacy=True)
        page = self.audits.address(self.db, self.actor, self.query)
        self.assertTrue(page['as_of'].endswith('Z'))
        self.assertEqual(page, dict(self.query, as_of=page['as_of'], next_before=None, items=[dict(
            audit_id=aid, change_id=change, action='ASSIGN', requester='owner', approver='reviewer',
            requested_at=REQUESTED, approved_at=APPROVED, ticket='T-1', reason='change', version=1,
            policy_version=8, before='FREE', after='ASSIGNED', before_department='AUD-M',
            after_department='AUD-U', published_at=PUBLISHED, release_id=None)]))

    def denied(self, status, reader, actor, params):
        with self.assertRaises(Problem) as caught:
            reader(self.db, actor, params)
        self.assertEqual(caught.exception.status, status)
        self.assertEqual(caught.exception.code, {403: 'FORBIDDEN', 404: 'NOT_FOUND',
                                                422: 'INVALID_INPUT'}[status])

    def test_current_ledger_scope(self):
        read = self.audits.address
        self.assertEqual(read(self.db, self.limited, self.query)['items'], [])
        read_only = self.grant(actions=('read',))
        self.denied(403, read, principal(read_only), self.query)
        for grant in (self.grant(code='AUD-U'), self.grant(code='AUD-M'),
                      self.grant(vrf='other'), self.grant('10.10.20.128/25'),
                      self.grant(actions=('audit',))):
            with self.subTest(grant=grant):
                self.denied(404, read, principal(grant, read_only), self.query)
        self.denied(404, read, self.actor, dict(self.query, ip='10.10.20.3'))
        self.db.execute("UPDATE ipam.address_lifecycle SET valid_to='2025-01-02Z' WHERE address_id=%s",
                        (self.aid,))
        self.denied(404, read, self.actor, self.query)

    def test_original_and_both_snapshots_are_scoped_before_paging(self):
        self.changes(before='HIDDEN')  # an invisible tail must not produce a continuation
        ids = sorted((i for i, _ in self.changes(51)), reverse=True)
        self.changes(52, original=('AUD-M', 'HIDDEN'))
        self.changes(original=('AUD-M', None))
        self.changes(before='HIDDEN')
        self.changes(after='HIDDEN')
        self.changes(before=None)
        self.changes(after=None)
        self.changes(action='DELEGATE')
        actor = principal(*self.limited.grants, self.grant('10.10.20.128/25', 'HIDDEN'),
                          self.grant(vrf='other'), self.grant(actions=('read', 'history')))
        read = self.audits.address
        page = read(self.db, actor, self.query)
        self.assertEqual([r['audit_id'] for r in page['items']], ids[:50])
        self.assertEqual(page['next_before'], ids[49])
        more = read(self.db, actor, dict(self.query, before=str(page['next_before'])))
        self.assertEqual([r['audit_id'] for r in more['items']], ids[50:])
        self.assertIsNone(more['next_before'])
        exactly = read(self.db, actor, dict(self.query, before=str(ids[0])))
        self.assertEqual(len(exactly['items']), 50)
        self.assertIsNone(exactly['next_before'])
        wildcard = read(self.db, self.actor, self.query)['items']
        self.assertNotIn('DELEGATE', {r['action'] for r in wildcard})
        self.assertIsNone(wildcard[0]['after_department'])

    def test_snapshot_managers_and_invalid_states_do_not_escape(self):
        (visible, _), = self.changes()
        hidden = dict(managing_department_code='HIDDEN')
        (before, _), = self.changes(old_fields=hidden)
        (after, _), = self.changes(new_fields=hidden)
        self.changes(new_fields={'allocation': {'private': 'invalid'}})
        for actor, expected in ((self.limited, [visible]), (self.actor, [after, before, visible])):
            page = self.audits.address(self.db, actor, self.query)
            self.assertEqual([r['audit_id'] for r in page['items']], expected)

    def test_release_links_and_unpublished_rows(self):
        self.changes(action='RESERVE')
        (_, first), = self.changes(action='RELEASE')
        self.changes(action='COMPENSATE', release=first)
        (_, second), = self.changes(action='RELEASE')
        self.changes(action='FINALIZE', release=second)
        page = self.audits.address(self.db, self.actor, dict(self.query, before=str(2**63 - 1)))
        self.assertEqual([(r['action'], r['release_id']) for r in page['items']],
                         [('FINALIZE', second), ('RELEASE', second), ('COMPENSATE', first),
                          ('RELEASE', first), ('RESERVE', None)])
        self.assertTrue(all(r['published_at'] is None for r in page['items']))

    def invalid_cursor(self, reader, query):
        for value in ('', '0', '01', '-1', '+1', '1.0', 1, None, ' 2', '１２', '1\n', str(2**63), '9' * 129):
            with self.subTest(before=value):
                self.denied(422, reader, self.actor, dict(query, before=value))
        self.denied(422, reader, self.actor, dict(query, limit='2'))

    def test_address_inputs(self):
        read = self.audits.address
        self.invalid_cursor(read, self.query)
        for params in ({}, dict(vrf=self.vrf), dict(ip=IP), dict(self.query, ip='::1'),
                       dict(self.query, ip=IP + '/32'), dict(self.query, cidr=BLOCK)):
            self.denied(422, read, self.actor, params)

    def prepare_exports(self):
        self.db.execute("INSERT INTO ipam.access_user VALUES ('owner','Inventory Owner',true)")

    def events(self, cidr, n=1, action='REQUESTED', count=None, vrf=None):
        return self.db.execute("""
            WITH jobs AS (
                INSERT INTO ipam.export_job(owner,request_key,request_id,policy_revision,vrf,cidr,reason)
                SELECT 'owner',gen_random_uuid(),gen_random_uuid(),1,%s,%s,'inventory review'
                FROM generate_series(1,%s) RETURNING *)
            INSERT INTO ipam.export_audit(job_id,request_id,actor,action,at,cidr,reason,row_count,vrf)
            SELECT job_id,request_id,owner,%s,%s,cidr,reason,%s,vrf FROM jobs RETURNING id,job_id::text
        """, (vrf or self.vrf, cidr, n, action, PUBLISHED, count)).fetchall()

    def test_export_whole_block_projection(self):
        self.prepare_exports()
        other = self.vrf + '-alt'
        insert_vrf(self.db, other, '10.10.0.0/16')
        expected = []
        for action, count in [('REQUESTED', None), ('READY', 10), ('FAILED', None), ('DOWNLOADED', 10)]:
            (eid, job), = self.events(BLOCK, action=action, count=count)
            expected.append(dict(id=eid, job_id=job, actor='owner', action=action, at=PUBLISHED,
                                 cidr=BLOCK, reason='inventory review', row_count=count))
        self.events(BLOCK, vrf=other)
        self.events('10.10.21.0/24')
        left = self.grant('10.10.20.0/25')
        right = self.grant('10.10.20.128/25')
        actor = principal(left, right, self.grant(IP + '/32', 'AUD-M'), self.grant('10.10.20.0/26'))
        read, query = self.audits.exports, dict(vrf=self.vrf)
        page = read(self.db, actor, query)
        self.assertTrue(page['as_of'].endswith('Z'))
        self.assertEqual(page, dict(as_of=page['as_of'], vrf=self.vrf,
                                    items=expected[::-1], next_before=None))
        # A department condition, an unrestricted read, or an audit grant in
        # another VRF cannot fill the missing quarter of this block.
        partial = principal(left, self.grant('10.10.20.128/26'), self.grant(code='AUD-U'),
                            self.grant(actions=('read',)), self.grant(vrf=other))
        for denied in (partial, self.limited):
            page = read(self.db, denied, query)
            self.assertEqual(page['items'], [])
            self.assertIsNone(page['next_before'])
        self.denied(403, read, principal(self.grant(actions=('read',))), query)
        self.denied(404, read, principal(self.grant(vrf=other)), query)
        self.invalid_cursor(read, query)
        self.denied(422, read, actor, self.query)
        self.denied(422, read, actor, {})

    def test_export_filter_then_lookahead(self):
        self.prepare_exports()
        read, query = self.audits.exports, dict(vrf=self.vrf)
        self.events(BLOCK)
        ids = sorted((i for i, _ in self.events('10.10.20.0/25', 51)), reverse=True)
        self.events(BLOCK, 55)
        actor = principal(self.grant('10.10.20.0/25'), self.grant(code='AUD-M'))
        first = read(self.db, actor, query)
        self.assertEqual([r['id'] for r in first['items']], ids[:50])
        self.assertEqual(first['next_before'], ids[49])
        last = read(self.db, actor, dict(query, before=str(first['next_before'])))
        self.assertEqual([r['id'] for r in last['items']], ids[50:])
        self.assertIsNone(last['next_before'])
