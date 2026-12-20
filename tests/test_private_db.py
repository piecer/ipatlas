"""Local runner must not modify or connect to a caller-supplied database."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from ops import local


class InterruptedSetup(unittest.TestCase):
    def test_ambiguous_creation_cleans_only_the_matching_container_by_full_id(self):
        cid = 'a' * 64
        for cause in ('timeout', 'malformed', 'interrupt', 'wrong_label', 'wrong_mount', 'wrong_id'):
            with self.subTest(cause=cause):
                calls = []
                state = {}

                def docker(command, *args, calls=calls, state=state, cause=cause):
                    calls.append((command, args))
                    if command in ('run', 'create'):
                        if '--label' in args:
                            state['label'] = args[args.index('--label') + 1].split('=', 1)[1]
                            state['name'] = args[args.index('--name') + 1]
                            state['path'] = args[args.index('--mount') + 1].split('src=')[1].split(',dst=')[0]
                        if cause == 'interrupt':
                            raise KeyboardInterrupt
                        if cause == 'malformed':
                            return 'short'
                        if cause == 'wrong_id':
                            return 'b' * 64
                        raise subprocess.TimeoutExpired('create', 180)
                    if command == 'ps':
                        self.assertIn('label=org.ipatlas.run=' + state['label'], args)
                        return cid
                    if command == 'inspect':
                        mount = {'Type': 'bind', 'Source': state['path'], 'Destination': '/var/run/postgresql', 'RW': True}
                        if cause == 'wrong_mount':
                            mount['Source'] = '/wrong'
                        label = 'foreign' if cause == 'wrong_label' else state['label']
                        return json.dumps([cid, '/' + state['name'], label, local.IMAGE, 'none', [mount]])
                    if command not in ('stop', 'rm'):
                        self.fail(command)

                with (patch.object(local, 'docker', side_effect=docker),
                      self.assertRaises((RuntimeError, subprocess.TimeoutExpired, KeyboardInterrupt)),
                      local.private_postgres()):
                    self.fail('unexpected yield')
                if cause.startswith('wrong'):
                    self.assertFalse([c for c, _ in calls if c in ('start', 'stop', 'rm')])
                else:
                    self.assertEqual([a for c, a in calls if c == 'rm'], [('-fv', cid)])

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_real_create_lost_response_removes_container_and_anonymous_volume(self):
        original = local.docker
        created = []

        def lost(*args):
            if args[0] == 'run':
                self.fail('do not start a container before recording ownership')
            result = original(*args)
            if args[0] == 'create':
                created.append(result)
                created.append(original('inspect', '--format',
                                        '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}', result))
                raise subprocess.TimeoutExpired('lost reply', 180)
            return result

        with (patch.object(local, 'docker', side_effect=lost), self.assertRaises(subprocess.TimeoutExpired),
              local.private_postgres()):
            self.fail('lost response was accepted')
        cid, volume = created
        self.assertRegex(volume, r'^[a-f0-9]{64}$')
        self.assertEqual('', original('ps', '-aq', '--filter', 'id=' + cid))
        self.assertEqual('', original('volume', 'ls', '-q', '--filter', 'name=' + volume))


class PrivateCluster(unittest.TestCase):
    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_private_socket_directory_remains_owned_by_the_runner(self):
        from ops import recovery

        with local.private_engine(), local.private_postgres() as config:
            cid = recovery._private_container(config)
            sock = Path(config['PGHOST'])
            self.assertEqual(sock.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(sock.stat().st_uid, os.getuid())
            self.assertEqual(sock.stat().st_mode & 0o7777, 0o1770)
            self.assertEqual(local.docker('exec', cid, 'id', '-un'), 'postgres')
            self.assertIn(str(sock.stat().st_gid), local.docker('exec', cid, 'id', '-G').split())
        self.assertFalse(sock.parent.exists())

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_hard_stop_retires_stale_socket_and_lock_without_masking_body_failure(self):
        from ops import recovery

        failure = RuntimeError('inside disposable cluster')
        with local.private_engine():
            with self.assertRaises(RuntimeError) as raised, local.private_postgres() as config:
                cid = recovery._private_container(config)
                sock = Path(config['PGHOST'])
                # Do not induce a crash unless we can retire the directory ourselves.
                self.assertEqual(sock.stat().st_uid, os.getuid())
                volume = local.docker('inspect', '--format',
                                      '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}', cid)
                self.assertRegex(volume, r'^[a-f0-9]{64}$')
                local.docker('kill', '--signal=KILL', cid)
                self.assertEqual(local.docker('wait', cid), '137')
                self.assertTrue((sock / '.s.PGSQL.5432').is_socket())
                self.assertTrue((sock / '.s.PGSQL.5432.lock').is_file())
                raise failure
            self.assertIs(raised.exception, failure)
            self.assertFalse(sock.parent.exists())
            self.assertEqual('', local.docker('ps', '-aq', '--filter', 'id=' + cid))
            self.assertEqual('', local.docker('volume', 'ls', '-q', '--filter', 'name=' + volume))

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_fresh_migrations(self):
        import psycopg

        with local.private_engine(), local.private_postgres() as config:
            root = Path(config['PGHOST']).parent
            local.install(config)
            with psycopg.connect(host=config['PGHOST'], dbname=config['PGDATABASE'],
                                 user=config['PGUSER'], port=config['PGPORT']) as db:
                self.assertEqual((0,), db.execute("""SELECT count(*) FROM
                    ipam.inventory_at('core','10.10.10.0/24',now())""").fetchone())
                local.run(config, sys.executable, '-m', 'ops.seed')
                local.run(config, sys.executable, '-m', 'projections.worker')
                before = db.execute('SELECT max(end_at) FROM ipam.coverage_interval').fetchone()[0]
                local.run(config, sys.executable, '-m', 'ops.simulation')
                self.assertGreater(db.execute('SELECT max(end_at) FROM ipam.coverage_interval').fetchone()[0],
                                   before)
                self.assertEqual((2,), db.execute('SELECT generation FROM ipam.rollup_head').fetchone())
                self.assertEqual((8,), db.execute("""SELECT sum(count) FROM ipam.rollup
                    WHERE vrf='core' AND activity='UNKNOWN'""").fetchone())
        self.assertFalse(root.exists())

    @unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires Docker')
    def test_private_socket_and_cleanup_on_failure(self):
        import psycopg

        with (local.private_engine(), self.assertRaisesRegex(RuntimeError, 'inside test'),
              local.private_postgres() as config):
            socket = Path(config['PGHOST']) / '.s.PGSQL.5432'
            self.assertTrue(socket.is_socket())
            self.assertEqual(0, socket.parent.parent.stat().st_mode & 0o077)
            with psycopg.connect(host=config['PGHOST'], dbname=config['PGDATABASE'],
                                 user=config['PGUSER'], port=config['PGPORT']) as db:
                self.assertEqual((None, 'ipatlas'), db.execute(
                    'SELECT inet_server_addr(), current_database()').fetchone())
            raise RuntimeError('inside test')
        self.assertFalse(socket.exists())
        self.assertFalse(socket.parent.parent.exists())
