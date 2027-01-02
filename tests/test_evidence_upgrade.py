"""Upgrade an existing synthetic ledger without replacing grants or published evidence."""
import json
import os
import subprocess
import sys
import unittest
from datetime import timedelta
from secrets import token_urlsafe

from tests.test_live_read import CORE, Client


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class Preflight(unittest.TestCase):
    def setUp(self):
        import psycopg

        from ops import local, recovery

        self.enterContext(local.private_engine())
        self.config = self.enterContext(local.private_postgres())
        recovery._private_container(self.config)
        os.environ.update(self.config)
        os.environ.pop('IPAM_DISPOSABLE')
        self.db = self.enterContext(psycopg.connect(autocommit=True))

    def check(self, profile='common', *, status=2, user=None):
        from tests.test_observation_ops import operator_env

        env = operator_env()
        if user:
            env['PGUSER'] = user
        proc = subprocess.run([sys.executable, '-B', '-m', 'ops.preflight', '--profile', profile],
                              env=env, capture_output=True, timeout=20, check=False)
        self.assertEqual(proc.returncode, status, proc.stderr[:180])
        if status == 1:
            self.assertEqual((proc.stdout, proc.stderr), (b'', b'PREFLIGHT_FAILED\n'))
            return
        self.assertFalse(proc.stderr)
        return json.loads(proc.stdout)

    def bootstrap(self):
        import psycopg

        from ops import accounts

        with psycopg.connect() as db:
            accounts.bootstrap(db, token_urlsafe(24))

    def test_committed_steps_and_retry_after_failed_021(self):
        from ops import local

        self.assertEqual(self.check()['status'], 'NO_SCHEMA')
        first = local.MIGRATIONS.index('db/015_pools.sql')
        local.install(self.config, local.MIGRATIONS[:first + 1])
        self.db.execute("INSERT INTO ipam.vrf VALUES ('original')")
        self.db.execute('INSERT INTO ipam.rollup_head(generation,as_of) VALUES (5,now())')
        old = self.db.execute('TABLE ipam.rollup_head').fetchall()
        for index in range(first, len(local.MIGRATIONS)):
            version = local.MIGRATIONS[index][3:6]
            step = local.MIGRATIONS[index + 1] if index + 1 < len(local.MIGRATIONS) else None
            with self.subTest(version=version):
                result = self.check(status=2 if step else 0)
                self.assertEqual(result, {'postgres_major': 17, 'profile': 'common', 'common_version': version,
                                          'options': [], 'status': 'UPGRADE_REQUIRED' if step else 'CURRENT',
                                          'next_step': step})
                if version == '020':
                    # 020 committed. A non-owner cannot replace the bulk publisher in 021.
                    assert step is not None
                    self.db.execute('CREATE ROLE installer LOGIN')
                    self.db.execute('GRANT USAGE,CREATE ON SCHEMA ipam TO installer')
                    failed = subprocess.run(['psql', '-Xq', '-v', 'ON_ERROR_STOP=1', '-f', step],
                                            cwd=local.ROOT, env=local.environment({**self.config, 'PGUSER': 'installer'}),
                                            capture_output=True, timeout=15, check=False)
                    self.assertEqual(failed.returncode, 3)
                    self.assertIn(b'must be owner of function refresh_rollup_bulk', failed.stderr)
                    self.assertEqual(self.check(), result)
                if step:
                    local.install(self.config, (step,))
        self.assertEqual(self.db.execute('TABLE ipam.rollup_head').fetchall(), old)
        self.assertEqual(self.db.execute('SELECT vrf,management_cidr::text FROM ipam.vrf').fetchall(),
                         [('original', '10.10.0.0/16')])

    def test_profiles_from_new_ledger_through_managed_replacement(self):
        from ops import accounts, local
        from tests.test_observation_ops import invoke

        local.install(self.config)
        self.assertEqual(self.check('accounts')['next_step'], 'ops.accounts install')
        accounts.install(self.db)
        self.assertEqual(self.check('observations')['next_step'], 'ops.accounts bootstrap')
        self.bootstrap()
        self.assertEqual(self.check('accounts', status=0)['options'], ['016'])
        self.assertEqual(self.check('observations')['next_step'], 'ops.observations install')
        invoke('install')
        self.assertEqual(self.check('observations', status=0)['options'], ['016', '017'])
        self.assertEqual(self.check('replacement')['next_step'], 'db/025_scope_replacement.sql')
        local.install(self.config, ('db/025_scope_replacement.sql',))
        for profile in ('common', 'accounts', 'observations', 'replacement'):
            self.assertEqual(self.check(profile)['next_step'], 'db/027_replacement_network.sql')
        local.install(self.config, ('db/027_replacement_network.sql',))
        self.assertEqual(self.check('replacement', status=0), {
            'postgres_major': 17, 'profile': 'replacement', 'common_version': '032',
            'options': ['016', '017', '025', '027'], 'status': 'CURRENT', 'next_step': None})
        self.assertEqual(self.db.execute('SELECT count(*) FROM ipam.observation_audit').fetchone(), (0,))

    def test_existing_options_do_not_hide_partial_common_upgrade(self):
        from ops import accounts, local
        from tests.test_observation_ops import invoke

        start = local.MIGRATIONS.index('db/018_evidence_replay.sql')
        local.install(self.config, local.MIGRATIONS[:start])
        accounts.install(self.db)
        self.bootstrap()
        invoke('install')
        for path in local.MIGRATIONS[start:]:
            if path == 'db/026_vrf_networks.sql':
                local.install(self.config, ('db/025_scope_replacement.sql',))
            self.assertEqual(self.check('observations')['next_step'], path)
            local.install(self.config, (path,))
        self.assertEqual(self.check('observations')['next_step'], 'db/027_replacement_network.sql')
        local.install(self.config, ('db/027_replacement_network.sql',))
        self.assertEqual(self.check('observations', status=0)['common_version'], '032')

    def test_flexible_ipv4_upgrade_with_existing_replacement(self):
        from ops import accounts, local
        from tests.test_observation_ops import invoke

        end = local.MIGRATIONS.index('db/026_vrf_networks.sql') + 1
        local.install(self.config, local.MIGRATIONS[:end])
        db = self.db
        accounts.install(db)
        self.bootstrap()
        invoke('install')
        local.install(self.config, ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        db.execute("INSERT INTO ipam.vrf VALUES ('east','172.20.0.0/16')")
        db.execute("INSERT INTO ipam.access_group(id,name) VALUES ('east','East')")
        db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                      VALUES ('east','east','172.20.0.0/16','{read}')""")
        db.execute("INSERT INTO ipam.pool VALUES ('east','172.20.0.0/16','East')")
        self.insert_change('POOL_REGISTER', 65536)

        def snapshot():
            return (db.execute('SELECT vrf,management_cidr FROM ipam.vrf').fetchall(),
                    db.execute('TABLE ipam.access_grant').fetchall(),
                    db.execute('TABLE ipam.pool').fetchall(), db.execute('TABLE ipam.change_request').fetchall(),
                    db.execute("""SELECT oid,tgfoid FROM pg_trigger WHERE tgrelid='ipam.vrf'::regclass
                                  AND tgname='fixed_management_cidr'""").fetchone())

        before = snapshot()
        self.assertIsNotNone(before[-1])
        self.assertEqual(self.check('replacement')['next_step'], 'db/028_flexible_ipv4.sql')
        local.install(self.config, local.MIGRATIONS[end:])
        self.assertEqual(snapshot(), before)
        result = self.check('replacement', status=0)
        self.assertEqual((result['common_version'], result['options']), ('032', ['016', '017', '025', '027']))

    def test_directory_upgrade_preserves_accounts_and_history(self):
        from ops import accounts, local

        end = local.MIGRATIONS.index('db/028_flexible_ipv4.sql') + 1
        local.install(self.config, local.MIGRATIONS[:end])
        db = self.db
        accounts.install(db)
        self.bootstrap()
        db.execute("INSERT INTO ipam.access_user VALUES ('paused','Paused',false),('staff','Staff',true)")
        db.execute("INSERT INTO ipam.department VALUES ('OPS','Operations')")
        db.execute("""INSERT INTO ipam.department_history(code,name,valid_from)
                      VALUES ('OPS','Operations','2020-01-01Z')""")

        def snapshot():
            return (db.execute('TABLE ipam.access_state').fetchall(),
                    db.execute('TABLE ipam.access_member').fetchall(),
                    db.execute('SELECT subject,must_change,revision FROM ipam.login_user').fetchall(),
                    db.execute('TABLE ipam.login_audit').fetchall(),
                    db.execute('TABLE ipam.department_history').fetchall())

        before = snapshot()
        users = db.execute('SELECT * FROM ipam.access_user ORDER BY subject').fetchall()
        for profile in ('common', 'accounts', 'observations', 'replacement'):
            self.assertEqual(self.check(profile), {
                'postgres_major': 17, 'profile': profile, 'common_version': '028', 'options': ['016'],
                'status': 'UPGRADE_REQUIRED', 'next_step': 'db/029_directory_lifecycle.sql'})
        local.install(self.config, ('db/029_directory_lifecycle.sql',))
        self.assertEqual(db.execute('SELECT * FROM ipam.access_user ORDER BY subject').fetchall(),
                         [(*row, None) for row in users])
        self.assertEqual(db.execute('TABLE ipam.department').fetchall(), [('OPS', 'Operations', None)])
        self.assertEqual(snapshot(), before)
        db.execute("INSERT INTO ipam.vrf VALUES ('keep','192.0.2.0/24')")
        prior = self.check('accounts')
        self.assertEqual((prior['common_version'], prior['status'], prior['next_step']),
                         ('029', 'UPGRADE_REQUIRED', 'db/030_vrf_retirement.sql'))
        local.install(self.config, (prior['next_step'],))
        self.assertEqual(db.execute('SELECT vrf,management_cidr::text,deleted_at FROM ipam.vrf').fetchall(),
                         [('keep', '192.0.2.0/24', None)])
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.check('accounts')['next_step'], 'db/031_wide_exports.sql')
        local.install(self.config, ('db/031_wide_exports.sql',))
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.check('accounts')['next_step'], 'db/032_probe_registry.sql')
        local.install(self.config, ('db/032_probe_registry.sql',))
        self.assertEqual(self.check('accounts', status=0)['common_version'], '032')
        self.assertEqual(snapshot(), before)

    def test_probe_upgrade_preserves_grants_and_requires_unrestricted_read(self):
        import psycopg

        from ops import local

        end = local.MIGRATIONS.index('db/031_wide_exports.sql') + 1
        local.install(self.config, local.MIGRATIONS[:end])
        db = self.db
        db.execute("INSERT INTO ipam.vrf VALUES ('east','192.0.2.0/24')")
        db.execute("INSERT INTO ipam.department VALUES ('OPS','Operations')")
        db.execute("INSERT INTO ipam.access_group(id,name) VALUES ('east','East')")
        grant = """INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                   VALUES ('east','east','192.0.2.0/24',%s,%s)"""
        old = ['read', 'history', 'request', 'approve', 'audit', 'export']
        db.execute(grant, ('OPS', old))
        before = db.execute('TABLE ipam.access_grant').fetchall()
        with self.assertRaises(psycopg.errors.CheckViolation):
            db.execute(grant, (None, ['read', 'manage_probes']))
        step = 'db/032_probe_registry.sql'
        self.assertEqual(local.MIGRATIONS[end:end + 1], (step,))
        local.install(self.config, (step,))
        self.assertEqual(db.execute('TABLE ipam.access_grant').fetchall(), before)
        db.execute(grant, (None, ['read', 'manage_probes']))
        db.execute(grant, (None, old + ['manage_probes']))
        for dept, actions in (('OPS', ['read', 'manage_probes']), (None, ['manage_probes']),
                              (None, ['read', 'unknown']), (None, old + ['manage_probes', 'read'])):
            with self.subTest(dept=dept, actions=actions), self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(grant, (dept, actions))

    def test_probe_registry_sources_and_limits_without_options(self):
        import psycopg

        from ops import local

        local.install(self.config)
        db = self.db
        self.assertEqual(db.execute("SELECT to_regclass('ipam.probe') IS NOT NULL").fetchone(), (True,))
        db.execute("INSERT INTO ipam.vrf VALUES ('east','192.0.2.0/24'),('west','192.0.2.0/24')")
        db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,evidence_type)
                      VALUES ('a','lan','east','192.0.2.0/24','ARP'),('b','dhcp','east','192.0.2.0/24','LEASE')""")
        insert = """INSERT INTO ipam.probe(vrf,id,kind,name,local_cidr,enabled,origin,scope_id,sealed,version)
                    VALUES (%s,%s,%s,%s,%s,true,%s,%s,%s,gen_random_uuid())"""
        origin = 'https://east.example'
        remote = ('east', 'p_1', 'revealnetwork', '지' * 40, '192.0.2.0/24', origin, None, b'x' * 2048)
        db.execute(insert, remote)
        db.execute(insert, ('west', *remote[1:-1], None))
        db.execute(insert, ('east', 'a', 'arp', 'A', '192.0.2.0/24', None, 'a', None))
        db.execute(insert, ('east', 'b' * 32, 'lease', 'B', '192.0.2.0/24', None, 'b', None))
        for probe_id, src, scope in (('p_1', 'https://other.example', None), ('other', origin, None),
                                     ('other', None, 'a')):
            with self.subTest(id=probe_id, scope=scope), self.assertRaises(psycopg.errors.UniqueViolation):
                db.execute(insert, ('east', probe_id, 'arp' if scope else 'revealnetwork', 'X',
                                    '192.0.2.0/24', src, scope, None))
        for change in ("id='X'", "id='a-b'", "id=repeat('a',33)", "name=''", "name=repeat('x',41)",
                       "local_cidr='::/0'", "kind='other'", 'origin=NULL', "scope_id='a'",
                       "sealed=repeat('x',2049)::bytea"):
            with self.subTest(change=change), self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(f"UPDATE ipam.probe SET {change} WHERE vrf='east' AND id='p_1'")
        for change in ('scope_id=NULL', "origin='https://other.example'", "sealed='x'::bytea", "kind='other'"):
            with self.subTest(change=change), self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(f"UPDATE ipam.probe SET {change} WHERE kind='arp'")
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            db.execute("UPDATE ipam.probe SET scope_id='missing' WHERE kind='lease'")
        with self.assertRaises(psycopg.errors.NotNullViolation):
            db.execute("UPDATE ipam.probe SET version=NULL WHERE kind='lease'")

    def test_probe_audit_snapshots_and_lookup_indexes(self):
        import psycopg

        from ops import local

        local.install(self.config)
        db = self.db
        indexes = db.execute("""SELECT tablename,split_part(indexdef,' USING btree ',2)
            FROM pg_indexes WHERE schemaname='ipam' AND indexname IN ('observation_event_probe','probe_audit_history')
            ORDER BY tablename""").fetchall()
        self.assertEqual(indexes, [('observation_event', '(scope_id, received_at DESC)'),
                                   ('probe_audit', '(vrf, at DESC, request_id DESC)')])
        db.execute("INSERT INTO ipam.vrf VALUES ('east','192.0.2.0/24')")
        db.execute("INSERT INTO ipam.access_user VALUES ('staff','Staff',true)")
        insert = """INSERT INTO ipam.probe_audit
                    (request_id,vrf,id,kind,actor,op,reason,before_data,after_data,token_changed)
                    VALUES (gen_random_uuid(),'east','a','arp','staff',%s,%s,%s,%s,false) RETURNING at"""
        for op, before, after in (('create', None, '{}'), ('update', '{}', '{}'), ('delete', '{}', None)):
            (at,), = db.execute(insert, (op, '가' * 200, before, after)).fetchall()
            self.assertIsNotNone(at)
        for args in (('delete', 'x', None, None), ('other', 'x', '{}', None),
                     ('create', '', None, '{}'), ('create', 'x' * 201, None, '{}')):
            with self.subTest(args=args), self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(insert, args)
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            db.execute("UPDATE ipam.probe_audit SET actor='missing'")
        with self.assertRaises(psycopg.errors.UniqueViolation):
            db.execute('INSERT INTO ipam.probe_audit SELECT * FROM ipam.probe_audit LIMIT 1')

    def test_probe_web_roles_read_ciphertext_and_only_append_audit(self):
        import psycopg

        from ops import accounts, local
        from tests.test_observation_ops import invoke

        local.install(self.config)
        db = self.db
        accounts.install(db)
        self.bootstrap()
        with psycopg.connect() as web:
            accounts.ready(web)
        for column in ('before_data', 'after_data'):
            with self.subTest(column=column), psycopg.connect() as web, web.transaction(force_rollback=True):
                web.execute(f'ALTER TABLE ipam.probe_audit RENAME COLUMN {column} TO missing_column')
                with self.assertRaises(psycopg.errors.UndefinedColumn):
                    accounts.ready(web)
        invoke('install')
        local.install(self.config, ('docs/Small-Site-Roles.sql', 'docs/Small-Site-Writer.sql',
                                    'docs/Small-Site-Handover.sql'))
        db.execute("INSERT INTO ipam.vrf VALUES ('east','192.0.2.0/24')")
        for role in ('ipatlas_web_read', 'ipatlas_web_write', 'ipatlas_publish', 'ipatlas_inspect', 'ipatlas_handover'):
            for table in ('ipam.probe', 'ipam.probe_audit'):
                with self.subTest(role=role, table=table):
                    rights = db.execute("""SELECT has_table_privilege(%s,%s,'SELECT'),
                        has_any_column_privilege(%s,%s,'SELECT'),
                        has_any_column_privilege(%s,%s,'INSERT'), has_any_column_privilege(%s,%s,'UPDATE'),
                        has_table_privilege(%s,%s,'DELETE'), has_table_privilege(%s,%s,'TRUNCATE,TRIGGER,MAINTAIN')""",
                                        (role, table) * 6).fetchone()
                    writer = role == 'ipatlas_web_write'
                    read = writer or role == 'ipatlas_web_read'
                    edit = writer and table == 'ipam.probe'
                    self.assertEqual(rights, (read, read, writer, edit, edit, False))
        with db.transaction():
            db.execute('SET LOCAL ROLE ipatlas_web_write')
            db.execute("""INSERT INTO ipam.probe(vrf,id,kind,name,local_cidr,enabled,origin,sealed,version)
                VALUES ('east','p','revealnetwork','P','192.0.2.0/24',true,
                        'https://east.example','x',gen_random_uuid())""")
            db.execute("UPDATE ipam.probe SET enabled=false WHERE id='p'")
            db.execute("""INSERT INTO ipam.probe_audit(request_id,vrf,id,kind,actor,op,reason,after_data,token_changed)
                VALUES (gen_random_uuid(),'east','p','revealnetwork','access','create','등록','{}',true)""")
        with db.transaction():
            db.execute('SET LOCAL ROLE ipatlas_web_read')
            self.assertEqual(db.execute('SELECT enabled,sealed FROM ipam.probe').fetchall(), [(False, b'x')])
            self.assertEqual(db.execute('SELECT token_changed FROM ipam.probe_audit').fetchall(), [(True,)])
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute('DELETE FROM ipam.probe')
        with db.transaction():
            db.execute('SET LOCAL ROLE ipatlas_web_write')
            self.assertEqual(db.execute('DELETE FROM ipam.probe').rowcount, 1)
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                db.execute('DELETE FROM ipam.probe_audit')
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.probe_audit').fetchone(), (1,))

    def seed_exports(self):
        db = self.db
        db.execute("INSERT INTO ipam.vrf VALUES ('east','172.20.0.0/16')")
        db.execute("INSERT INTO ipam.access_user VALUES ('staff','Staff',true)")
        db.execute("""INSERT INTO ipam.export_job
            (owner,request_key,request_id,policy_revision,vrf,cidr,reason,department_code,allocation,activity)
            SELECT 'staff',gen_random_uuid(),gen_random_uuid(),1,'east',network,'review','OPS','FREE','SEEN'
            FROM unnest(ARRAY['172.20.0.0/24','172.20.0.1/32']::cidr[]) AS network""")
        db.execute("""INSERT INTO ipam.export_audit(job_id,request_id,actor,action,vrf,cidr,reason)
            SELECT job_id,request_id,owner,'REQUESTED',vrf,cidr,reason FROM ipam.export_job""")
        db.execute("""UPDATE ipam.export_job SET status='READY',generated_at=now(),row_count=256,
            content=repeat('x',65536)::bytea WHERE masklen(cidr)=24""")
        db.execute("""INSERT INTO ipam.export_audit(job_id,request_id,actor,action,vrf,cidr,reason,row_count)
            SELECT job_id,request_id,owner,'READY',vrf,cidr,reason,row_count FROM ipam.export_job WHERE status='READY'""")

    def test_wide_export_upgrade_preserves_jobs_and_audit_with_options(self):
        from ops import accounts, local
        from tests.test_observation_ops import invoke

        end = local.MIGRATIONS.index('db/030_vrf_retirement.sql') + 1
        step = 'db/031_wide_exports.sql'
        self.assertEqual(local.MIGRATIONS[end], step)
        local.install(self.config, local.MIGRATIONS[:end])
        accounts.install(self.db)
        self.bootstrap()
        invoke('install')
        local.install(self.config, ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        self.seed_exports()

        def snapshot():
            return (self.db.execute('SELECT * FROM ipam.export_job ORDER BY job_id').fetchall(),
                    self.db.execute('SELECT * FROM ipam.export_audit ORDER BY id').fetchall())

        before = snapshot()
        profiles = ('common', 'accounts', 'observations', 'replacement')
        for profile in profiles:
            self.assertEqual(self.check(profile), {
                'postgres_major': 17, 'profile': profile, 'common_version': '030',
                'options': ['016', '017', '025', '027'], 'status': 'UPGRADE_REQUIRED', 'next_step': step})
        local.install(self.config, (step,))
        self.assertEqual(snapshot(), before)
        for profile in profiles:
            self.assertEqual(self.check(profile), {
                'postgres_major': 17, 'profile': profile, 'common_version': '031',
                'options': ['016', '017', '025', '027'], 'status': 'UPGRADE_REQUIRED',
                'next_step': 'db/032_probe_registry.sql'})
        local.install(self.config, ('db/032_probe_registry.sql',))
        self.assertEqual(snapshot(), before)
        for profile in profiles:
            self.assertEqual(self.check(profile, status=0), {
                'postgres_major': 17, 'profile': profile, 'common_version': '032',
                'options': ['016', '017', '025', '027'], 'status': 'CURRENT', 'next_step': None})
        self.db.execute('ALTER TABLE ipam.export_job DROP CONSTRAINT export_job_wide_cidr_check')
        self.db.execute('ALTER TABLE ipam.export_audit DROP CONSTRAINT export_audit_wide_row_count_check')
        drift = self.check('replacement')
        self.assertEqual((drift['status'], drift['next_step'], drift['changed']),
                         ('SCHEMA_MISMATCH', None, ['table:export_audit', 'table:export_job']))

    def test_wide_export_upgrade_rolls_back_on_inconsistent_legacy_audit(self):
        from ops import local

        step = 'db/031_wide_exports.sql'
        local.install(self.config, local.MIGRATIONS[:local.MIGRATIONS.index(step)])
        self.seed_exports()
        # 030 accepted 256 rows on a /32 event. Never rewrite history to make it fit.
        self.db.execute("UPDATE ipam.export_audit SET cidr='172.20.0.1/32' WHERE action='READY'")
        before = self.db.execute('SELECT * FROM ipam.export_audit ORDER BY id').fetchall()
        failed = subprocess.run(['psql', '-Xq', '-v', 'ON_ERROR_STOP=1', '-f', step],
                                cwd=local.ROOT, env=local.environment(self.config),
                                capture_output=True, timeout=15, check=False)
        self.assertEqual(failed.returncode, 3)
        self.assertIn(b'export_audit_wide_row_count_check', failed.stderr)
        self.assertEqual(self.db.execute('SELECT * FROM ipam.export_audit ORDER BY id').fetchall(), before)
        prior = self.check()
        self.assertEqual((prior['common_version'], prior['status'], prior['next_step']),
                         ('030', 'UPGRADE_REQUIRED', step))

    def test_export_cidr_and_row_limits(self):
        import psycopg

        from ops import local

        local.install(self.config)
        self.seed_exports()
        for update in ("UPDATE ipam.export_job SET cidr=%s,row_count=%s WHERE status='READY'",
                       "UPDATE ipam.export_audit SET cidr=%s,row_count=%s WHERE action='READY'"):
            for prefix in range(16, 33):
                cidr = f'172.20.0.0/{prefix}'
                limit = 1 << (32 - prefix)
                with self.subTest(update=update, cidr=cidr):
                    for count in (0, limit):
                        self.assertEqual(self.db.execute(update, (cidr, count)).rowcount, 1)
                    for count in (-1, limit + 1, None):
                        with self.assertRaises(psycopg.errors.CheckViolation):
                            self.db.execute(update, (cidr, count))
            for invalid in ('172.20.0.0/15', '::/16', '::1/128'):
                with self.subTest(update=update, invalid=invalid), self.assertRaises(psycopg.errors.CheckViolation):
                    self.db.execute(update, (invalid, 1))
            with self.assertRaises(psycopg.errors.InvalidTextRepresentation):
                self.db.execute(update, ('172.20.0.1/16', 1))

    def test_export_content_byte_limits_and_digest(self):
        import hashlib

        import psycopg

        from ops import local

        local.install(self.config)
        self.seed_exports()
        update = """UPDATE ipam.export_job SET cidr=%s,row_count=1,content=repeat('x',%s)::bytea
                    WHERE status='READY' RETURNING octet_length(content),sha256"""
        for prefix, limit in ((16, 16777216), (23, 16777216), (24, 65536), (32, 65536)):
            cidr = f'172.20.0.0/{prefix}'
            with self.subTest(cidr=cidr):
                for size in (1, limit):
                    self.assertEqual(self.db.execute(update, (cidr, size)).fetchone(),
                                     (size, hashlib.sha256(b'x' * size).hexdigest()))
                for size in (0, limit + 1, None):
                    with self.assertRaises(psycopg.errors.CheckViolation):
                        self.db.execute(update, (cidr, size))

    def test_directory_tombstones_without_accounts(self):
        import psycopg

        from ops import local

        local.install(self.config)
        db = self.db
        self.assertEqual(db.execute("SELECT to_regclass('ipam.login_user')").fetchone(), (None,))
        self.assertEqual(db.execute("""SELECT table_name,data_type,is_nullable,column_default
            FROM information_schema.columns WHERE table_schema='ipam' AND column_name='deleted_at'
            AND table_name IN ('access_user','department') ORDER BY table_name""").fetchall(),
            [(name, 'timestamp with time zone', 'YES', None) for name in ('access_user', 'department')])
        db.execute("""INSERT INTO ipam.access_user VALUES ('access','Administrator',true),
                      ('staff','Staff',true),('paused','Paused',false)""")
        db.execute("INSERT INTO ipam.department VALUES ('OPS','Operations')")
        for subject in ('access', 'staff'):
            with self.subTest(subject=subject), self.assertRaises(psycopg.errors.CheckViolation):
                db.execute('UPDATE ipam.access_user SET deleted_at=now() WHERE subject=%s', (subject,))
        user = "UPDATE ipam.access_user SET deleted_at=%s WHERE subject='paused'"
        department = "UPDATE ipam.department SET deleted_at=%s WHERE code='OPS'"
        for statement in (user, department):
            for invalid in ('infinity', '-infinity'):
                with self.subTest(statement=statement, invalid=invalid), self.assertRaises(psycopg.errors.CheckViolation):
                    db.execute(statement, (invalid,))
        at, = db.execute('SELECT now()').fetchone()
        db.execute(user, (at,))
        db.execute(department, (at,))
        with self.assertRaises(psycopg.errors.CheckViolation):
            db.execute("UPDATE ipam.access_user SET enabled=true WHERE subject='paused'")
        self.assertEqual(db.execute("SELECT * FROM ipam.access_user WHERE subject='paused'").fetchall(),
                         [('paused', 'Paused', False, at)])
        self.assertEqual(db.execute('TABLE ipam.department').fetchall(), [('OPS', 'Operations', at)])
        with self.assertRaises(psycopg.errors.UniqueViolation):
            db.execute("INSERT INTO ipam.access_user VALUES ('paused','New',true)")
        with self.assertRaises(psycopg.errors.UniqueViolation):
            db.execute("INSERT INTO ipam.department VALUES ('OPS','New')")
        self.assertEqual(self.check(status=0)['options'], [])

    def test_directory_preflight_detects_missing_guards_and_list_indexes(self):
        from ops import local

        local.install(self.config)
        db = self.db
        self.assertEqual(db.execute("""SELECT c.relname,pg_get_indexdef(i.indexrelid,1,false),
                pg_get_expr(i.indpred,i.indrelid) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid
            WHERE i.indrelid IN ('ipam.access_user'::regclass,'ipam.department'::regclass)
                AND i.indpred IS NOT NULL ORDER BY c.relname""").fetchall(),
            [('access_user', 'subject', '(deleted_at IS NULL)'), ('department', 'code', '(deleted_at IS NULL)')])
        db.execute('DROP INDEX ipam.access_user_current')
        db.execute('ALTER TABLE ipam.department DROP CONSTRAINT department_deleted_at_check')
        result = self.check()
        self.assertEqual((result['status'], result['common_version'], result['next_step']),
                         ('SCHEMA_MISMATCH', None, None))
        self.assertEqual(result['missing'], ['index:access_user_current'])
        self.assertEqual(result['changed'], ['table:department'])

    def test_flexible_ipv4_prefixes(self):
        import psycopg

        from ops import local

        local.install(self.config)
        db = self.db
        db.execute("INSERT INTO ipam.access_group(id,name) VALUES ('east','East')")
        vrf = 'INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)'
        grant = "INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES ('east',%s,%s,'{read}')"
        pool = "INSERT INTO ipam.pool(vrf,cidr,name) VALUES (%s,%s,'East')"
        for length in range(33):
            args = (f'east-{length}', f'0.0.0.0/{length}')
            for statement in (vrf, grant, pool):
                db.execute(statement, args)
        with self.assertRaises(psycopg.errors.NotNullViolation):
            db.execute("INSERT INTO ipam.vrf(vrf) VALUES ('missing')")
        for statement, name in ((vrf, 'v6'), (grant, 'east-0'), (pool, 'east-0')):
            with self.subTest(statement=statement), self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(statement, (name, '::/0'))

    def test_vrf_requires_explicit_strict_expansion(self):
        import psycopg

        from ops import local

        local.install(self.config)
        db = self.db
        db.execute("INSERT INTO ipam.vrf VALUES ('east','172.20.0.0/16')")
        update = "UPDATE ipam.vrf SET management_cidr=%s WHERE vrf='east' RETURNING management_cidr::text"
        with self.assertRaises(psycopg.errors.CheckViolation):
            db.execute(update, ('172.16.0.0/12',))
        with db.transaction():
            db.execute("SET LOCAL ipam.expand_vrf = 'no'")
            with self.assertRaises(psycopg.errors.CheckViolation), db.transaction():
                db.execute(update, ('172.16.0.0/12',))
            db.execute("SET LOCAL ipam.expand_vrf = 'yes'")
            for invalid in ('172.20.0.0/17', '172.21.0.0/16', '10.0.0.0/8', '::/0'):
                with self.subTest(cidr=invalid), self.assertRaises(psycopg.errors.CheckViolation), db.transaction():
                    db.execute(update, (invalid,))
            self.assertEqual(db.execute(update, ('172.16.0.0/12',)).fetchone(), ('172.16.0.0/12',))
        with self.assertRaises(psycopg.errors.CheckViolation):
            db.execute(update, ('0.0.0.0/0',))

    def insert_change(self, action, count):
        return self.db.execute("""INSERT INTO ipam.change_request
            (requester,request_key,payload,original_departments,diff_hash,affected_count,requested_at,expires_at)
            VALUES ('east',gen_random_uuid(),jsonb_build_object('action',%s::text),'{}',repeat('0',64),%s,
                    now(),now()+interval '1 hour') RETURNING affected_count""", (action, count)).fetchone()

    def test_flexible_ipv4_change_count_boundaries(self):
        import psycopg

        from ops import local

        local.install(self.config)
        self.assertEqual(self.insert_change('POOL_REGISTER', 65537), (65537,))
        for action, limit in (('POOL_REGISTER', 4294967296), ('ASSIGN', 256), ('POOLX', 256), (None, 256)):
            with self.subTest(action=action):
                for count in (0, limit):
                    self.assertEqual(self.insert_change(action, count), (count,))
                for count in (-1, limit + 1):
                    with self.assertRaises(psycopg.errors.CheckViolation):
                        self.insert_change(action, count)
        self.assertEqual(self.db.execute('SELECT pg_typeof(affected_count)::text FROM ipam.change_request LIMIT 1')
                         .fetchone(), ('bigint',))

    def test_partial_and_changed_objects_are_not_an_upgrade_prefix(self):
        from ops import local

        end = local.MIGRATIONS.index('db/018_evidence_replay.sql')
        local.install(self.config, local.MIGRATIONS[:end - 1])
        incomplete = self.check()
        self.assertIn('table:pool_leaf', incomplete['missing'])
        self.assertIsNone(incomplete['next_step'])
        local.install(self.config, local.MIGRATIONS[end - 1:])
        self.db.execute('DROP INDEX ipam.address_requests_pending')
        self.db.execute('ALTER FUNCTION ipam.evidence_at(bigint,timestamptz) VOLATILE')
        self.db.execute('ALTER TABLE ipam.vrf DISABLE TRIGGER fixed_management_cidr')
        self.db.execute('CREATE TABLE ipam.private_marker (note text)')
        result = self.check()
        self.assertEqual(result, {'postgres_major': 17, 'profile': 'common', 'common_version': None,
                                  'options': [], 'status': 'SCHEMA_MISMATCH', 'next_step': None,
                                  'missing': ['index:address_requests_pending'], 'unexpected_count': 1,
                                  'changed': ['function:evidence_at', 'trigger:vrf.fixed_management_cidr']})
        self.db.execute('CREATE INDEX address_requests_pending ON ipam.change_request(requester)')
        self.assertIn('index:address_requests_pending', self.check()['changed'])
        self.db.execute('CREATE FUNCTION ipam.evidence_at() RETURNS int LANGUAGE SQL RETURN 1')
        self.check(status=1)  # A second signature must not overwrite the one being checked.

    def test_colliding_replay_type_blocks_020(self):
        from psycopg import sql

        from ops import local, preflight

        local.install(self.config, local.MIGRATIONS[:local.MIGRATIONS.index('db/020_mixed_replay.sql')])
        self.db.execute("CREATE TYPE ipam.replay_fact AS ENUM ('private')")
        collision = self.check()
        self.assertEqual((collision['status'], collision['next_step']), ('SCHEMA_MISMATCH', None))
        with self.db.transaction():
            size = len(preflight._catalog(self.db))
            self.db.execute(sql.SQL(';').join(sql.SQL('CREATE DOMAIN ipam.{} AS int').format(sql.Identifier(f'extra{i}'))
                                             for i in range(512 - size)))
        self.assertEqual(self.check()['unexpected_count'], 512 - size + 1)
        self.db.execute('CREATE DOMAIN ipam.one_more AS int')
        self.check(status=1)

    def test_read_only_snapshot_ignores_session_format_and_concurrent_profile_change(self):
        from unittest.mock import patch

        import psycopg

        from ops import accounts, local, preflight

        local.install(self.config)
        accounts.install(self.db)
        self.bootstrap()
        self.db.execute('SET quote_all_identifiers=on')
        catalog = preflight._catalog

        def after_catalog(db):
            result = catalog(db)
            flags = db.execute('''SELECT current_setting('transaction_read_only'),
                current_setting('transaction_isolation'),current_schemas(false)::text[],
                pg_current_xact_id_if_assigned()''').fetchone()
            self.assertEqual(flags, ('on', 'repeatable read', ['pg_catalog'], None))
            with psycopg.connect() as writer:
                writer.execute('UPDATE ipam.login_profile SET local_only=true')
            return result

        with patch.object(preflight, '_catalog', after_catalog):
            result = preflight.inspect(self.db, 'accounts')
        self.assertEqual(result['status'], 'CURRENT')
        self.assertEqual(self.db.info.transaction_status, psycopg.pq.TransactionStatus.IDLE)
        self.assertEqual(self.db.execute('SHOW quote_all_identifiers').fetchone(), ('on',))
        self.assertEqual(self.check()['status'], 'PROFILE_MISMATCH')
        self.db.execute('DELETE FROM ipam.login_profile')
        self.assertEqual(self.check()['status'], 'PROFILE_MISMATCH')

    def test_explicit_target_only_and_no_disposable_profile(self):
        from types import SimpleNamespace

        from ops import preflight
        from tests.test_observation_ops import operator_env

        for args in ([], ['--prof', 'accounts'], ['--profile', 'demo'], ['--profile', 'common', '--apply'],
                     ['--profile', 'common', '--profile', 'replacement'], ['--profile', 'common']):
            with self.subTest(args=args):
                proc = subprocess.run([sys.executable, '-B', '-m', 'ops.preflight', *args],
                                      env={**operator_env(), 'IPAM_DISPOSABLE': 'yes'},
                                      capture_output=True, timeout=15, check=False)
                self.assertFalse(proc.stdout)
                if args == ['--profile', 'common']:
                    self.assertEqual((proc.returncode, proc.stderr), (1, b'PROFILE_REQUIRED\n'))
                else:
                    self.assertEqual(proc.returncode, 2)
        for version in (160000, 180000):
            stub = SimpleNamespace(info=SimpleNamespace(server_version=version))
            result = preflight._inventory(stub, 'accounts')
            self.assertEqual((result['status'], result['next_step']), ('UNSUPPORTED_POSTGRES', None))

    def test_pg17_logical_restore_preserves_checkpoint_but_not_altered_checks(self):
        import psycopg

        from ops import local, preflight, recovery

        cid = recovery._private_container(self.config)
        start = 0
        for version in ('015', '030', '031', '032'):
            end = next(i + 1 for i, path in enumerate(local.MIGRATIONS) if path[3:6] == version)
            local.install(self.config, local.MIGRATIONS[start:end])
            start = end
            expected = preflight.inspect(self.db, 'common')
            self.assertEqual(expected['common_version'], version)
            target = 'restored_' + version
            archive = recovery._pg(cid, 'pg_dump', '--format=custom', '-d', 'ipatlas')
            recovery._pg(cid, 'createdb', '--maintenance-db=ipatlas', '--template=template0', target)
            recovery._pg(cid, 'pg_restore', '--exit-on-error', '--single-transaction', '-d', target, data=archive)
            with psycopg.connect(dbname=target, autocommit=True) as restored:
                with self.subTest(version=version):
                    self.assertEqual(preflight.inspect(restored, 'common'), expected)
                if version == '031':
                    restored.execute('ALTER TABLE ipam.access_grant DROP CONSTRAINT access_grant_actions_check')
                    restored.execute('ALTER TABLE ipam.export_job DROP CONSTRAINT export_job_wide_row_count_check')
                    restored.execute('ALTER TABLE ipam.export_audit DROP CONSTRAINT export_audit_wide_row_count_check')
                    drift = preflight.inspect(restored, 'common')
                    self.assertEqual((drift['status'], drift['next_step']), ('SCHEMA_MISMATCH', None))
                    self.assertEqual(drift['changed'], ['table:access_grant', 'table:export_audit', 'table:export_job'])
                if version == '032':
                    restored.execute('ALTER TABLE ipam.access_grant DROP CONSTRAINT access_grant_actions_check')
                    restored.execute('ALTER TABLE ipam.probe DROP CONSTRAINT probe_sealed_check')
                    restored.execute('ALTER TABLE ipam.probe_audit ALTER COLUMN token_changed DROP NOT NULL')
                    restored.execute('DROP INDEX ipam.observation_event_probe, ipam.probe_audit_history')
                    drift = preflight.inspect(restored, 'common')
                    self.assertEqual((drift['status'], drift['next_step']), ('SCHEMA_MISMATCH', None))
                    self.assertEqual(drift['changed'], ['table:access_grant', 'table:probe', 'table:probe_audit'])
                    self.assertEqual(drift['missing'], ['index:observation_event_probe', 'index:probe_audit_history'])

    def test_pg17_reference_matches_fresh_migrations(self):
        from ops import accounts, local, preflight
        from tests.test_observation_ops import invoke

        # Rebuild only against a new private installation. Never learn the
        # expected definitions from the database being checked by the CLI.
        changes = {}
        previous = {}

        def record(step):
            nonlocal previous
            with self.db.transaction():
                current = preflight._catalog(self.db)
            changes[step] = {key: current.get(key) for key in current.keys() | previous.keys()
                             if current.get(key) != previous.get(key)}
            self.assertTrue(changes[step])
            previous = current

        split = local.MIGRATIONS.index('db/015_pools.sql') + 1
        local.install(self.config, local.MIGRATIONS[:split])
        record('015')
        for path in local.MIGRATIONS[split:]:
            local.install(self.config, (path,))
            record(path[3:6])
        accounts.install(self.db)
        record('016')
        self.bootstrap()
        invoke('install')
        record('017')
        for path in ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'):
            local.install(self.config, (path,))
            record(path[3:6])
        reference = preflight.REFERENCE.read_bytes()
        expected = json.loads(reference)
        for step, signatures in changes.items():
            with self.subTest(step=step):
                self.assertEqual(expected.get(step, {}), signatures)
        self.assertEqual(reference, (json.dumps(changes, sort_keys=True, indent=2) + '\n').encode())

    def test_restricted_reader_profile_and_scope_guards(self):
        import psycopg

        from ops import accounts, local

        local.install(self.config)
        db = self.db
        db.execute('CREATE ROLE inventory_reader LOGIN')
        db.execute('GRANT USAGE ON SCHEMA ipam TO inventory_reader')
        self.assertEqual(self.check(user='inventory_reader', status=0)['status'], 'CURRENT')
        db.execute("ALTER ROLE inventory_reader SET client_encoding='SQL_ASCII'")
        with psycopg.connect(user='inventory_reader') as reader:
            self.assertEqual(reader.execute('SHOW client_encoding').fetchone(), (b'SQL_ASCII',))
        self.assertEqual(self.check(user='inventory_reader', status=0)['status'], 'CURRENT')
        accounts.install(db)
        self.bootstrap()
        self.check('accounts', user='inventory_reader', status=1)
        db.execute('GRANT SELECT(version,local_only) ON ipam.login_profile TO inventory_reader')
        db.execute('GRANT SELECT(subject,must_change) ON ipam.login_user TO inventory_reader')
        self.assertEqual(self.check('accounts', user='inventory_reader', status=0)['status'], 'CURRENT')
        self.check('observations', user='inventory_reader', status=1)
        db.execute('GRANT SELECT(scope_id) ON ipam.observation_scope TO inventory_reader')
        db.execute("INSERT INTO ipam.vrf VALUES ('old','10.10.0.0/16')")
        db.execute('''INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
            VALUES ('private-scope','source','old','10.10.10.0/24')''')
        review = self.check('observations', user='inventory_reader')
        self.assertEqual((review['status'], review['next_step']), ('REVIEW_SCOPES', None))
        self.assertNotIn('private-scope', json.dumps(review))
        db.execute('ALTER TABLE ipam.observation_scope ENABLE ROW LEVEL SECURITY')
        self.check('observations', user='inventory_reader', status=1)
        db.execute('ALTER TABLE ipam.login_user ENABLE ROW LEVEL SECURITY')
        self.check('accounts', user='inventory_reader', status=1)
        db.execute('UPDATE ipam.login_profile SET local_only=true')
        self.assertEqual(self.check('accounts')['status'], 'PROFILE_MISMATCH')
        db.execute('UPDATE ipam.login_profile SET local_only=false')
        db.execute('CREATE SCHEMA ipam_demo')
        self.assertEqual(self.check()['status'], 'PROFILE_MISMATCH')

    def test_incomplete_optional_installations_do_not_suggest_a_file(self):
        from ops import accounts, local

        local.install(self.config)
        local.install(self.config, ('db/017_observation_audit.sql',))
        audit_only = self.check('observations')
        self.assertEqual((audit_only['status'], audit_only['next_step']), ('SCHEMA_MISMATCH', None))
        accounts.install(self.db)
        incomplete = self.check('observations')
        self.assertEqual((incomplete['status'], incomplete['next_step']), ('PROFILE_MISMATCH', None))
        self.bootstrap()
        self.assertEqual(self.check('observations', status=0)['status'], 'CURRENT')
        self.db.execute('UPDATE ipam.login_user SET must_change=true')
        invalid = self.check('observations')
        self.assertEqual((invalid['status'], invalid['next_step']), ('PROFILE_MISMATCH', None))

    def test_invalid_reference_stops_before_advising_an_upgrade(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        from ops import local, preflight

        local.install(self.config, local.MIGRATIONS[:local.MIGRATIONS.index('db/018_evidence_replay.sql')])
        reference = json.loads(preflight.REFERENCE.read_text(encoding='utf-8'))
        for bad in (None, [], {}, {'table:login_profile': 'broken'}):
            with self.subTest(step=bad), patch.object(preflight, 'REFERENCE') as file:
                file.read_text.return_value = json.dumps({**reference, '016': bad})
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    status = preflight.main(['--profile', 'observations'])
                self.assertEqual((status, out.getvalue(), err.getvalue()), (1, '', 'PREFLIGHT_FAILED\n'))


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private PostgreSQL')
class ReplayUpgrade(Client):
    def test_replacement_needs_managed_validator_and_accepts_new_network(self):
        import psycopg

        from ops import local
        from tests.test_observation_ops import (
            invoke,
            operator_env,
            registration,
            replacement_pair,
            replacement_signer,
        )

        db = replacement_pair(self)
        local.install(operator_env(), ('db/025_scope_replacement.sql',))
        old = ('--vrf', 'west-hq', '--old-scope', 'original', '--new-scope', 'successor')
        self.assertEqual(invoke('request-replacement', *old, '--ticket', 'OLD-1', status=1),
                         'REPLACEMENT_NOT_INSTALLED')
        self.assertEqual(db.execute('TABLE ipam.scope_replacement_request').fetchall(), [])
        oid, = db.execute("SELECT 'ipam.validate_replacement()'::regprocedure::oid").fetchone()
        local.install(operator_env(), ('db/027_replacement_network.sql',))
        self.assertEqual(db.execute("SELECT 'ipam.validate_managed_replacement()'::regprocedure::oid").fetchone(), (oid,))
        db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('east','172.20.0.0/16')")
        db.execute("INSERT INTO ipam.pool VALUES ('east','172.20.0.0/24','test')")
        db.execute("INSERT INTO ipam.pool_leaf VALUES ('east','172.20.0.0/24','172.20.0.0/24','DELEGATED','HQ-ENG')")
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('east','172.20.0.1')")
        for scope in ('east-old', 'east-new'):
            invoke(*registration(scope, vrf='east', cidr='172.20.0.0/24'))
        db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                      VALUES ('east-new',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        pair = ('--vrf', 'east', '--old-scope', 'east-old', '--new-scope', 'east-new')
        pending = invoke('request-replacement', *pair, '--ticket', 'EAST-1')
        replacement_signer(db)
        db.execute('GRANT INSERT ON ipam.scope_replacement TO signer')
        with psycopg.connect(user='signer') as signer:
            signer.execute('''INSERT INTO ipam.scope_replacement(request_id,vrf,old_scope,new_scope,ticket)
                              VALUES (%s,'east','east-old','east-new','EAST-2')''', (pending['request_id'],))
        self.assertEqual(db.execute('SELECT vrf,old_scope,new_scope,approver FROM ipam.scope_replacement').fetchall(),
                         [('east', 'east-old', 'east-new', 'signer')])

    def _covered_pair(self):
        from tests.test_observation_ops import replacement_pair

        db = replacement_pair(self)
        db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
            SELECT scope_id,now()-interval '31 days',now(),now(),'COMPLETE','OK' FROM ipam.observation_scope""")
        return db

    def test_replacement_opt_in_preserves_published_evidence(self):
        from ops import local
        from tests.test_observation_ops import invoke, operator_env

        db = self._covered_pair()
        self.assertEqual(db.execute("""SELECT to_regclass('ipam.scope_replacement_request'),
            to_regclass('ipam.scope_replacement')""").fetchone(), (None, None))
        db.execute("""INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
            SELECT id,'branch-flow','prior',now(),'original' FROM ipam.address""")
        db.execute("INSERT INTO ipam.address(vrf,ip) VALUES ('west-hq','10.10.32.5')")
        at = invoke('publish', '--ticket', 'NOC-100', '--bulk')['as_of']

        def snapshot():
            points = db.execute('''SELECT e.* FROM ipam.address a CROSS JOIN LATERAL
                ipam.evidence_at(a.id,%s) e ORDER BY a.ip''', (at,)).fetchall()
            self.assertEqual([p[2:] for p in points], [(True, 'SEEN', None), (True, 'QUIET', None)])
            inventory = db.execute("SELECT * FROM ipam.inventory_at('west-hq','10.10.32.0/24',%s) ORDER BY ip",
                                   (at,)).fetchall()
            self.assertEqual(len(inventory), 2)
            report = invoke('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.5', '--gaps', '--as-of', at)
            return (points, inventory, report,
                    db.execute('SELECT * FROM ipam.observation_scope ORDER BY scope_id').fetchall(),
                    db.execute('TABLE ipam.observation_event').fetchall(),
                    db.execute('SELECT * FROM ipam.coverage_interval ORDER BY scope_id').fetchall(),
                    db.execute('SELECT * FROM ipam.observation_audit ORDER BY id').fetchall(),
                    db.execute('TABLE ipam.rollup_head').fetchall(),
                    db.execute('SELECT * FROM ipam.rollup ORDER BY activity').fetchall())

        before = snapshot()
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        self.assertEqual(db.execute('TABLE ipam.scope_replacement_request').fetchall(), [])
        self.assertEqual(db.execute('TABLE ipam.scope_replacement').fetchall(), [])
        self.assertEqual(snapshot(), before)

    def test_replacement_serializes_reverse_approval_registration_and_intake(self):
        import json
        from argparse import Namespace
        from concurrent.futures import ThreadPoolExecutor
        from time import monotonic, sleep

        import psycopg

        from connectors.ingest import ingest_batch
        from ops import local, observations
        from tests.test_observation_ops import (
            invoke,
            operator_env,
            registration,
            replacement_signer,
        )

        db = self._covered_pair()
        at, = db.execute('SELECT now()').fetchone()
        history = ('address-coverage', '--vrf', 'west-hq', '--ip', '10.10.32.4', '--as-of', at.isoformat())
        before = invoke(*history)
        local.install(operator_env(), ('db/025_scope_replacement.sql', 'db/027_replacement_network.sql'))
        replacement_signer(db)
        db.execute('GRANT INSERT ON ipam.scope_replacement TO signer')

        def request(old, new):
            pending = invoke('request-replacement', '--vrf', 'west-hq', '--old-scope', old, '--new-scope', new,
                             '--ticket', 'request-' + old)
            return Namespace(operation='approve-replacement', vrf='west-hq', old_scope=old, new_scope=new,
                             request_id=pending['request_id'], ticket='approve-' + old)

        # Opposite directions don't collide on either UNIQUE column. The second
        # approval must recheck the first decision after it acquires the lock.
        forward = request('original', 'successor')
        reverse = request('successor', 'original')

        def compete():
            with psycopg.connect(user='signer') as other:
                return observations._execute(other, reverse)

        db.execute("SET lock_timeout='5s'")
        with ThreadPoolExecutor(max_workers=3) as pool:
            with psycopg.connect(user='signer') as signer:
                applied = observations._execute(signer, forward)
                self.assertEqual(applied['status'], 'APPLIED')
                cut = applied['effective_at']
                fault = {'scope_id': 'successor', 'start_at': cut, 'end_at': cut, 'completed_at': cut,
                         'quality': 'OUTAGE', 'reason': 'LINK_DOWN'}
                competing = pool.submit(compete)
                registering = pool.submit(invoke, *registration('parallel', cidr='10.10.32.5/32'))
                importing = pool.submit(ingest_batch, db, json.dumps(fault).encode(), scope_id='successor',
                                        kind='coverage', bound_coverage=True)
                deadline = monotonic() + 4
                while signer.execute('''SELECT count(DISTINCT pid) FROM pg_locks WHERE NOT granted
                        AND pg_backend_pid()=ANY(pg_blocking_pids(pid))''').fetchone() != (3,):
                    self.assertLess(monotonic(), deadline, 'expected three writers blocked by approval')
                    sleep(.01)
            with self.assertRaisesRegex(observations.Refused, '^REPLACEMENT_CONFLICT$'):
                competing.result(timeout=6)
            receipt = registering.result(timeout=6)
            self.assertEqual(importing.result(timeout=6)['accepted'], 1)
        self.assertEqual(db.execute('''SELECT scope_id,mandatory FROM ipam.observation_scope
            JOIN ipam.observation_audit USING (scope_id) WHERE operation='register' AND id=%s''',
                                    (receipt['audit_id'],)).fetchall(), [('parallel', True)])
        self.assertEqual(db.execute('SELECT request_id::text,approver FROM ipam.scope_replacement').fetchall(),
                         [(forward.request_id, 'signer')])
        self.assertEqual(invoke(*history), before)
        self.assertEqual(invoke('scope-status', '--scope', 'successor', '--as-of', cut, status=2)['coverage_reason'],
                         'OUTAGE')

    def test_operator_preview_across_upgrade_with_different_row_factories(self):
        import psycopg
        from psycopg import sql
        from psycopg.rows import dict_row, tuple_row

        from ops import local, observations, recovery

        queries = []

        class Capture(psycopg.Cursor):
            def execute(self, query, params=None, **kwargs):
                result = super().execute(query, params, **kwargs)
                if self.description and {'scope_id', 'issue', 'completed_at'} <= {c.name for c in self.description}:
                    queries.append((query, params))
                return result

        def visits(node):
            rows = node['Actual Rows'] + node.get('Rows Removed by Filter', 0)
            return rows * node['Actual Loops'] + sum(visits(child) for child in node.get('Plans', []))

        def connect(factory):
            return psycopg.connect(row_factory=factory, cursor_factory=Capture)

        end = local.MIGRATIONS.index('db/020_mixed_replay.sql')
        with local.private_engine(), local.private_postgres() as config:
            recovery._private_container(config)
            os.environ.update(config)
            local.install(config, (*local.MIGRATIONS[:end], 'db/017_observation_audit.sql'))
            with psycopg.connect() as db:
                db.execute("INSERT INTO ipam.vrf VALUES ('old')")
                db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                    VALUES ('old','old','old','10.10.10.0/24')""")
                db.execute("INSERT INTO ipam.observation_audit(ticket,operation,scope_id) VALUES ('T','register','old')")
                (at,), = db.execute("SELECT transaction_timestamp() - interval '1 day'").fetchall()
            start, pivot = at - timedelta(hours=720), at - timedelta(hours=1)
            tick = timedelta(microseconds=1)
            # A full report repairs all the older faults. The one newer
            # fault has only been partially repaired, even on the legacy DB.
            n = 512
            facts = {(start, at, at + i * tick, 'OUTAGE') for i in range(n)}
            facts.update([(start, at, at + n * tick, 'COMPLETE'),
                          (start, at, at + (n + 1) * tick, 'INVALID'),
                          (start, pivot, at + (n + 2) * tick, 'COMPLETE')])
            recent = [at + (n + 3 + i) * tick for i in range(32)]
            overflow = facts | {(start, at, done, 'DELAYED') for done in recent}
            expected = None
            for upgraded in (False, True):
                if upgraded:
                    local.install(config, local.MIGRATIONS[end:])
                for factory in (tuple_row, dict_row):
                    with self.subTest(upgraded=upgraded, factory=factory.__name__), connect(factory) as db:
                        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                        db.execute("SET LOCAL TIME ZONE 'America/New_York'")
                        db.execute('SET LOCAL jit=off')
                        queries.clear()
                        result = observations._coverage(db, ['old'], faults=True, gaps=True, as_of=at,
                                                        proposal=('old', facts))
                        summary, _ = result
                        self.assertFalse(summary['faults_more'])
                        self.assertEqual([f['quality'] for f in summary['faults']], ['INVALID'])
                        self.assertEqual(summary['faults'][0]['gaps'], [
                            {'start_at': pivot.isoformat(), 'end_at': at.isoformat(),
                             'start_inclusive': False, 'end_inclusive': True}])
                        (query, params), = queries
                        capped, _ = observations._coverage(db, ['old'], faults=True, gaps=True, as_of=at,
                                                           proposal=('old', overflow))
                        self.assertTrue(capped['faults_more'])
                        self.assertEqual([f['completed_at'] for f in capped['faults']],
                                         [done.isoformat() for done in reversed(recent)])
                        if expected is None:
                            expected = result, capped
                        self.assertEqual((result, capped), expected)
                        with db.cursor(row_factory=tuple_row) as cur:
                            explain = sql.SQL('EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) ') + query
                            (doc,), = cur.execute(explain, params, prepare=False).fetchall()
                        self.assertLess(visits(doc[0]['Plan']), 30 * len(facts))

    def test_upgrade_preserves_acl_and_map_across_dense_recovery(self):
        import psycopg

        from ops import local, recovery
        from ops.http_test import serve
        from ops.seed import seed
        from projections.worker import refresh

        end = local.MIGRATIONS.index('db/015_pools.sql') + 1
        upgrade = ('db/018_evidence_replay.sql', 'db/019_bulk_replay.sql')
        self.assertEqual(local.MIGRATIONS[end:end + len(upgrade)], upgrade)
        with local.private_engine(), local.private_postgres() as config:
            recovery._private_container(config)
            os.environ.update(config)
            local.install(config, local.MIGRATIONS[:end])
            with psycopg.connect() as db:
                seed(db, legacy_schema=True)
                db.execute('CREATE ROLE evidence_reader')
                db.execute('REVOKE EXECUTE ON FUNCTION ipam.evidence_at(bigint,timestamptz) FROM PUBLIC')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.evidence_at(bigint,timestamptz) TO evidence_reader')
                db.execute('CREATE ROLE bulk_writer')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.refresh_rollup_bulk(timestamptz) TO bulk_writer')
                db.execute('CREATE ROLE map_reader')
                db.execute('GRANT USAGE ON SCHEMA ipam TO map_reader')
                db.execute('GRANT SELECT ON ALL TABLES IN SCHEMA ipam TO map_reader')
                db.execute('GRANT map_reader TO evidence_reader')
                db.execute('REVOKE EXECUTE ON FUNCTION ipam.inventory_at(text,cidr,timestamptz) FROM PUBLIC')
                db.execute('GRANT EXECUTE ON FUNCTION ipam.inventory_at(text,cidr,timestamptz) TO map_reader')
                (now,), = db.execute('SELECT transaction_timestamp()').fetchall()
                at = now - timedelta(hours=1)
                generation = refresh(db, at, bulk=True)
                (pending,), = db.execute("""INSERT INTO ipam.audit(address_id,version,actor,reason,before_data,after_data)
                    SELECT min(id),1,'test','pending','{}','{}' FROM ipam.address RETURNING id""").fetchall()
                db.execute('INSERT INTO ipam.outbox(audit_id) VALUES (%s)', (pending,))

            def snapshot(db):
                functions = db.execute('''SELECT oid,proowner,proacl,prosecdef,provolatile,proconfig
                    FROM pg_proc WHERE oid IN ('ipam.evidence_at(bigint,timestamptz)'::regprocedure,
                                              'ipam.refresh_rollup_bulk(timestamptz)'::regprocedure,
                                              'ipam.inventory_at(text,cidr,timestamptz)'::regprocedure)
                    ORDER BY oid''').fetchall()
                self.assertEqual(len(functions), 3)
                self.assertEqual(db.execute('SELECT * FROM ipam.rollup_head').fetchall(), [(generation, at)])
                outbox = db.execute('SELECT * FROM ipam.outbox ORDER BY audit_id').fetchall()
                self.assertIn((pending, None, None), outbox)
                regions = db.execute('SELECT * FROM ipam.rollup_region ORDER BY 1,2,3,4,5,6,7,8').fetchall()
                self.assertTrue(regions)
                return functions, outbox, regions, db.execute('SELECT * FROM ipam.rollup ORDER BY 1,2,3,4,5,6,7,8').fetchall()

            params = {**CORE, 'as_of': at.isoformat()}
            with psycopg.connect(autocommit=True) as db, serve() as self.url:
                original = snapshot(db)
                expected = self.call('addresses', params)
                self.assertEqual(len(expected['items']), 256)

                def check_access():
                    query = "SELECT ip,activity FROM ipam.inventory_at('core','10.10.10.0/24',%s) ORDER BY ip"
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege), db.transaction():
                        db.execute('SET LOCAL ROLE map_reader')
                        db.execute(query, (at,))
                    with db.transaction():
                        db.execute('SET LOCAL ROLE evidence_reader')
                        rows = db.execute(query, (at,)).fetchall()
                        self.assertEqual([(str(ip), state) for ip, state in rows],
                                         [(r['ip'], r['activity']) for r in expected['items']])

                check_access()
                local.install(config, upgrade)
                self.assertEqual(snapshot(db), original)
                self.assertEqual(self.call('addresses', params), expected)
                # A newly added, fully recovered scope must leave every map row unchanged.
                with db.transaction():
                    db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        VALUES ('dense','dense','core','10.10.10.0/24')""")
                    db.execute("""INSERT INTO ipam.coverage_interval
                            (scope_id,start_at,end_at,completed_at,quality,reason)
                        SELECT 'dense', %s::timestamptz - interval '720 hours' - i * interval '1 microsecond',
                               %s, %s::timestamptz + i * interval '1 microsecond',
                               CASE WHEN i < 5000 THEN 'OUTAGE' ELSE 'COMPLETE' END,
                               CASE WHEN i < 5000 THEN 'FAULT' ELSE 'OK' END
                        FROM generate_series(0,9999) i""", (at, at, at))
                self.assertEqual(self.call('addresses', params), expected)
                self.assertEqual(snapshot(db), original)

                # Mixed cutoffs: an old COMPLETE and many faults followed by
                # two partial replays. Use the real map's DB deadline, not a
                # larger test-only timeout for 256 successive point checks.
                mixed = ('db/020_mixed_replay.sql', 'db/021_bulk_mixed_replay.sql', 'db/022_inventory_replay.sql')
                self.assertEqual(local.MIGRATIONS[end + len(upgrade):end + len(upgrade) + len(mixed)], mixed)
                local.install(config, mixed)
                self.assertEqual(snapshot(db), original)
                pivot = at - timedelta(hours=1)
                start = at - timedelta(hours=720)
                with db.transaction():
                    db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network)
                        VALUES ('partial','partial','core','10.10.10.0/24')""")
                    db.execute("""INSERT INTO ipam.coverage_interval
                            (scope_id,start_at,end_at,completed_at,quality,reason)
                        SELECT 'partial', %s::timestamptz - i * interval '1 microsecond',
                               CASE WHEN i >= 5000 THEN %s ELSE %s END,
                               %s::timestamptz + i * interval '1 microsecond',
                               CASE WHEN i BETWEEN 1 AND 4999 THEN 'OUTAGE' ELSE 'COMPLETE' END,
                               CASE WHEN i BETWEEN 1 AND 4999 THEN 'FAULT' ELSE 'OK' END
                        FROM generate_series(0,9998) i""", (start, pivot, at, at))
                affected = next(r['ip'] for r in expected['items'] if r['activity'] == 'QUIET')
                single = {**params, 'cidr': affected + '/32'}
                (blocked,) = self.call('addresses', single)['items']
                self.assertEqual((blocked['activity'], blocked['coverage_reason']), ('UNKNOWN', 'OUTAGE'))
                db.execute("""INSERT INTO ipam.coverage_interval
                        (scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES ('partial',%s,%s,%s,'COMPLETE','OK')""", (pivot, at, at + timedelta(seconds=1)))
                self.assertEqual(self.call('addresses', params), expected)
                check_access()
                self.assertEqual(snapshot(db), original)
