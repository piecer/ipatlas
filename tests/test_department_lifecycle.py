"""Department edits in a caller-owned transaction on a private PostgreSQL ledger."""
import unittest
from datetime import timedelta

from tests.test_accounts import DOCKER, private_db

BEFORE = {'code': 'OPS', 'name': '운영팀'}
RENAME = {'op': 'update_department', 'code': 'OPS', 'name': '기술  운영팀'}
DELETE = {'op': 'delete_department', 'code': 'OPS'}
SOURCES = ('department', 'department_history', 'access_grant', 'allocation', 'prefix', 'pool_leaf',
           'change_request', 'release_hold', 'audit')


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class DepartmentLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.enterClassContext(private_db())
        with psycopg.connect() as db:
            db.execute("INSERT INTO ipam.department(code,name) VALUES ('ROOT','본부'), ('OPS','운영팀')")
            db.execute("""INSERT INTO ipam.department_history(code,name,parent_code,valid_from)
                          VALUES ('ROOT','본부',NULL,'2020-01-01Z'), ('OPS','운영팀','ROOT','2021-01-01Z')""")
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('lab','10.1.0.0/16')")
            db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('lab','10.1.1.7')")
            db.execute("INSERT INTO ipam.access_group(id,name) VALUES ('team','테스트')")

    def setUp(self):
        import psycopg

        self.db = psycopg.connect()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

    def history(self):
        return self.db.execute("""SELECT name,parent_code,valid_from,valid_to FROM ipam.department_history
                                  WHERE code='OPS' ORDER BY valid_from""").fetchall()

    def department(self):
        return self.db.execute("SELECT name,deleted_at FROM ipam.department WHERE code='OPS'").fetchone()

    def refused(self, payload, status, code, before=BEFORE):
        from api.department_lifecycle import change
        from api.inputs import Problem

        state = self.department(), self.history()
        with self.assertRaises(Problem) as problem:
            change(self.db, payload, before)
        self.assertEqual((problem.exception.status, problem.exception.code), (status, code))
        self.assertEqual((self.department(), self.history()), state)

    def test_delete_retires_code_at_history_end_without_rewriting_previous_names(self):
        from api.department_lifecycle import change

        renamed = change(self.db, RENAME, BEFORE)
        old, current = self.history()
        start, = self.db.execute('SELECT clock_timestamp()').fetchone()
        self.assertIsNone(change(self.db, DELETE, renamed))
        end, = self.db.execute('SELECT clock_timestamp()').fetchone()
        name, at = self.department()
        self.assertEqual(name, renamed['name'])
        self.assertLessEqual(start, at)
        self.assertLessEqual(at, end)
        self.assertEqual(self.history(), [old, (*current[:3], at)])
        for payload in (RENAME, DELETE):
            self.refused(payload, 404, 'NOT_FOUND', None)

    def test_missing_or_stale_target_and_unchanged_name(self):
        self.refused(dict(RENAME, op='create_department'), 422, 'INVALID_INPUT')
        self.refused(dict(RENAME, name=BEFORE['name']), 409, 'NO_CHANGE')
        for payload in (RENAME, DELETE):
            self.refused(dict(payload, code='OTHER'), 404, 'NOT_FOUND', None)
            self.refused(payload, 409, 'POLICY_STALE', dict(BEFORE, name='이전 팀명'))

    def test_missing_mismatched_or_scheduled_history_is_not_replaced(self):
        for sql in ("DELETE FROM ipam.department_history WHERE code='OPS'",
                    "UPDATE ipam.department_history SET name='다른 팀' WHERE code='OPS'",
                    "UPDATE ipam.department_history SET valid_to=now()-interval '1 day' WHERE code='OPS'",
                    "UPDATE ipam.department_history SET valid_to=now()+interval '1 day' WHERE code='OPS'",
                    "UPDATE ipam.department_history SET valid_from=now()+interval '1 day' WHERE code='OPS'"):
            with self.subTest(sql=sql), self.db.transaction(force_rollback=True):
                self.db.execute(sql)
                for payload in (RENAME, DELETE):
                    self.refused(payload, 409, 'HISTORY_INCOMPLETE')

    def test_grant_and_pool_leaf_prevent_only_deletion(self):
        from api.department_lifecycle import change

        db = self.db
        db.execute("INSERT INTO ipam.pool(vrf,cidr,name) VALUES ('lab','10.1.2.0/24','풀')")
        for sql in ("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                       VALUES ('team','lab','10.1.2.0/24','OPS',ARRAY['read'])""",
                    """INSERT INTO ipam.pool_leaf(vrf,root,cidr,state,department_code)
                       VALUES ('lab','10.1.2.0/24','10.1.2.0/24','DELEGATED','OPS')"""):
            with self.subTest(sql=sql), db.transaction(force_rollback=True):
                db.execute(sql)
                self.refused(DELETE, 409, 'DEPARTMENT_IN_USE')
                self.assertEqual(change(db, RENAME, BEFORE)['name'], RENAME['name'])

    def test_current_and_scheduled_dependencies_but_not_ended_history_or_wildcards(self):
        from api.department_lifecycle import change

        db = self.db
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions) VALUES
                      ('team','lab','10.1.0.0/16',NULL,ARRAY['read']),
                      ('team','lab','10.1.0.0/16','ROOT',ARRAY['read'])""")
        db.execute("INSERT INTO ipam.department(code,name) VALUES ('CHILD','하위')")
        for sql in ("""INSERT INTO ipam.department_history(code,name,parent_code,valid_from,valid_to)
                       VALUES ('CHILD','하위','OPS',%s,%s)""",
                    """INSERT INTO ipam.prefix(vrf,network,department_code,valid_from,valid_to)
                       VALUES ('lab','10.1.1.0/24','OPS',%s,%s)""",
                    """INSERT INTO ipam.allocation(address_id,state,department_code,valid_from,valid_to)
                       SELECT id,'RESERVED','OPS',%s,%s FROM ipam.address"""):
            now, = db.execute('SELECT clock_timestamp()').fetchone()
            day = timedelta(days=1)
            for start, end in ((now - day, None), (now - day, now + day), (now + day, now + 2 * day)):
                with self.subTest(sql=sql, start=start, end=end), db.transaction(force_rollback=True):
                    db.execute(sql, (start, end))
                    self.refused(DELETE, 409, 'DEPARTMENT_IN_USE')
            db.execute(sql, (now - day, now))
        self.assertIsNone(change(db, DELETE, BEFORE))

    def request(self, payload, original):
        from psycopg.types.json import Jsonb

        query = '''INSERT INTO ipam.change_request(
            requester,request_key,payload,original_departments,diff_hash,affected_count,requested_at,expires_at)
            VALUES ('requester',gen_random_uuid(),%s,%s,repeat('a',64),1,
                    now()-interval '1 minute',now()+interval '14 minutes') RETURNING change_id'''
        change_id, = self.db.execute(query, (Jsonb(payload), original)).fetchone()
        return change_id

    def test_pending_targets_pool_sources_and_original_departments_until_expiry(self):
        from api.department_lifecycle import change

        for payload, original in (({'action': 'ASSIGN', 'department_code': 'OPS'}, [None]),
                                  ({'action': 'POOL_MOVE', 'from_department': 'OPS'}, []),
                                  ({'action': 'RELEASE'}, ['ROOT', None, 'OPS'])):
            with self.subTest(payload=payload), self.db.transaction(force_rollback=True):
                ident = self.request(payload, original)
                self.refused(DELETE, 409, 'DEPARTMENT_IN_USE')
                self.db.execute('UPDATE ipam.change_request SET expires_at=now() WHERE change_id=%s', (ident,))
                self.assertIsNone(change(self.db, DELETE, BEFORE))

    def test_unresolved_hold_keeps_compensation_owner_but_closed_hold_is_history(self):
        from api.department_lifecycle import change

        db = self.db
        # Isolate the hold's linked owner from any explicit allocation override.
        for previous, original in (('OPS', ['ROOT']), ('ROOT', ['OPS'])):
            with self.subTest(previous=previous), db.transaction(force_rollback=True):
                ident = self.request({'action': 'RELEASE'}, original)
                audit, = db.execute("""INSERT INTO ipam.audit(address_id,version,actor,reason,changed_at,
                                                             before_data,after_data)
                    SELECT id,1,'reviewer','반납',now(),jsonb_build_object('department_code',%s::text),'{}'
                    FROM ipam.address RETURNING id""", (previous,)).fetchone()
                db.execute("""UPDATE ipam.change_request SET approver='reviewer',approved_at=now(),audit_id=%s
                              WHERE change_id=%s""", (audit, ident))
                db.execute("""INSERT INTO ipam.allocation(address_id,state,valid_from)
                              SELECT id,'BLOCKED',now() FROM ipam.address""")
                db.execute("""INSERT INTO ipam.release_hold(release_id,address_id,released_at,eligible_at)
                              SELECT %s,id,now(),now()+interval '24 hours' FROM ipam.address""", (ident,))
                self.refused(DELETE, 409, 'DEPARTMENT_IN_USE')
                db.execute('UPDATE ipam.allocation SET valid_to=clock_timestamp()')
                self.assertIsNone(change(db, DELETE, BEFORE))

    def test_rejects_filtered_sources_instead_of_treating_them_as_empty(self):
        db = self.db
        db.execute('CREATE ROLE scoped_editor')
        db.execute('GRANT USAGE ON SCHEMA ipam TO scoped_editor')
        db.execute('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA ipam TO scoped_editor')
        for table in SOURCES:
            with self.subTest(table=table), db.transaction(force_rollback=True):
                if table == 'prefix':
                    db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                                  VALUES ('lab','10.1.0.0/16','OPS',now())""")
                db.execute(f'ALTER TABLE ipam.{table} ENABLE ROW LEVEL SECURITY')
                db.execute('SET LOCAL ROLE scoped_editor')
                db.execute('SET LOCAL row_security = on')
                self.assertEqual(db.execute(f"SELECT row_security_active('ipam.{table}')").fetchone(), (True,))
                self.assertIsNone(db.execute(f'SELECT 1 FROM ipam.{table}').fetchone())
                self.refused(DELETE, 503, 'UNAVAILABLE')
                if table in ('department', 'department_history'):
                    self.refused(RENAME, 503, 'UNAVAILABLE')

    def test_rejects_autocommit_or_stale_transaction_snapshots(self):
        db = self.db
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        self.refused(DELETE, 503, 'UNSAFE_TRANSACTION')
        db.rollback()
        db.autocommit = True
        self.refused(RENAME, 503, 'UNSAFE_TRANSACTION')

    def test_delete_fences_reference_writers_until_caller_ends_transaction(self):
        import psycopg

        from api.department_lifecycle import change

        self.assertIsNone(change(self.db, DELETE, BEFORE))
        with psycopg.connect() as other:
            self.assertEqual(other.execute("SELECT deleted_at FROM ipam.department WHERE code='OPS'").fetchone(),
                             (None,))
            for table in SOURCES:
                with self.subTest(table=table), self.assertRaises(psycopg.errors.LockNotAvailable), other.transaction():
                    other.execute(f'LOCK TABLE ipam.{table} IN ROW EXCLUSIVE MODE NOWAIT')
            self.db.rollback()
            for table in SOURCES:
                other.execute(f'LOCK TABLE ipam.{table} IN ROW EXCLUSIVE MODE NOWAIT')

    def test_delete_rechecks_reference_committed_during_lock_wait(self):
        from concurrent.futures import ThreadPoolExecutor
        from time import monotonic, sleep

        import psycopg

        from api.department_lifecycle import change
        from api.inputs import Problem

        db = self.db
        db.execute("SET LOCAL lock_timeout='5s'")
        pid = db.info.backend_pid
        with ThreadPoolExecutor(max_workers=1) as pool, psycopg.connect() as writer:
            writer.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                              VALUES ('lab','10.1.4.0/24','OPS',now())""")
            result = pool.submit(change, db, DELETE, BEFORE)
            deadline = monotonic() + 4
            while not writer.execute('SELECT pg_backend_pid()=ANY(pg_blocking_pids(%s))', (pid,)).fetchone()[0]:
                self.assertFalse(result.done(), 'edit did not wait for the new reference')
                self.assertLess(monotonic(), deadline)
                sleep(.01)
            writer.commit()
            try:
                with self.assertRaises(Problem) as problem:
                    result.result(timeout=6)
                self.assertEqual((problem.exception.status, problem.exception.code), (409, 'DEPARTMENT_IN_USE'))
                self.assertEqual(self.department(), ('운영팀', None))
            finally:
                db.rollback()
                writer.execute("DELETE FROM ipam.prefix WHERE vrf='lab' AND network='10.1.4.0/24'")
                writer.commit()

    def test_suppressed_write_rolls_back_to_caller_even_when_problem_is_caught(self):
        db = self.db
        db.execute('''CREATE FUNCTION pg_temp.skip_edit() RETURNS trigger LANGUAGE plpgsql AS $$
                      BEGIN RETURN NULL; END $$''')
        for event, table, payloads in (('UPDATE', 'department_history', (RENAME, DELETE)),
                                       ('UPDATE', 'department', (RENAME, DELETE)),
                                       ('INSERT', 'department_history', (RENAME,))):
            with self.subTest(table=table, event=event), db.transaction(force_rollback=True):
                db.execute(f'''CREATE TRIGGER skip_edit BEFORE {event} ON ipam.{table}
                               FOR EACH ROW EXECUTE FUNCTION pg_temp.skip_edit()''')
                for payload in payloads:
                    self.refused(payload, 503, 'WRITE_FAILED')

    def test_read_back_both_history_and_directory_after_triggers(self):
        db = self.db
        for sql in ("UPDATE ipam.department SET name='변조' WHERE code=NEW.code",
                    "UPDATE ipam.department_history SET parent_code=NULL WHERE code=NEW.code AND valid_to IS NULL",
                    ("UPDATE ipam.department_history SET valid_to=valid_to-interval '1 microsecond' "
                     "WHERE code=NEW.code AND valid_to=NEW.valid_from")):
            with self.subTest(sql=sql), db.transaction(force_rollback=True):
                db.execute(f'''CREATE FUNCTION pg_temp.rewrite_edit() RETURNS trigger LANGUAGE plpgsql AS $$
                               BEGIN {sql}; RETURN NULL; END $$''')
                db.execute('''CREATE TRIGGER rewrite_edit AFTER INSERT ON ipam.department_history
                              FOR EACH ROW EXECUTE FUNCTION pg_temp.rewrite_edit()''')
                self.refused(RENAME, 503, 'WRITE_FAILED')

    def test_rename_preserves_parent_and_exact_effective_boundary(self):
        from api.department_lifecycle import change

        db = self.db
        db.execute("""INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                      VALUES ('lab','10.1.1.0/24','OPS','2021-01-01Z')""")
        old, = self.history()
        start, = db.execute('SELECT clock_timestamp()').fetchone()
        self.assertEqual(change(db, RENAME, BEFORE), {'code': 'OPS', 'name': '기술  운영팀'})
        end, = db.execute('SELECT clock_timestamp()').fetchone()
        self.assertEqual(self.department(), ('기술  운영팀', None))
        closed, opened = self.history()
        at = closed[3]
        self.assertLessEqual(start, at)
        self.assertLessEqual(at, end)
        self.assertEqual(closed, (*old[:3], at))
        self.assertEqual(opened, ('기술  운영팀', 'ROOT', at, None))
        for instant, name in ((at - timedelta(microseconds=1), '운영팀'), (at, '기술  운영팀')):
            result = db.execute("SELECT department_code,name FROM ipam.ledger_prefix_at('lab','10.1.1.7',%s)",
                                (instant,)).fetchall()
            self.assertEqual(result, [('OPS', name)])
        db.rollback()
        self.assertEqual(self.history(), [old])
        self.assertEqual(self.department(), ('운영팀', None))
