"""Operator checks are read-only, independent of the account portal and the timer."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests.test_accounts import DOCKER, private_db
from tests.test_probe_access import seed_hosts
from tests.test_probes import config


class Schedule(unittest.TestCase):
    def test_dedicated_single_shot_has_bounded_lifetime_and_no_embedded_secrets(self):
        from configparser import ConfigParser
        import shlex

        folder = Path(__file__).resolve().parents[1] / 'ops' / 'systemd'
        units = ConfigParser(interpolation=None)
        units.optionxform = lambda optionstr: optionstr
        loaded = units.read([folder / f'ipatlas-probes.{suffix}' for suffix in ('service', 'timer')])
        self.assertEqual(len(loaded), 2)
        service, timer = units['Service'], units['Timer']
        self.assertEqual(service['Type'], 'oneshot')
        self.assertEqual(service['User'], 'ipatlas')
        self.assertEqual(service['WorkingDirectory'], '/opt/ipatlas')
        self.assertEqual(service['EnvironmentFile'], '/etc/ipatlas/probes.env')
        self.assertNotIn('Environment', service)
        self.assertEqual(shlex.split(service['ExecStart']), [
            '/usr/bin/env', '/opt/ipatlas/.venv/bin/python', '-B', '-E', '-s', '-m', 'ops.probes',
            '--probe-dir', '/var/lib/ipatlas/probes'])
        self.assertEqual(service['ReadWritePaths'], '/var/lib/ipatlas/probes')
        self.assertEqual(service['UMask'], '0077')
        self.assertEqual(service['ProtectSystem'], 'strict')
        self.assertEqual(service['NoNewPrivileges'], 'yes')
        self.assertEqual(service.get('Restart', 'no'), 'no')
        self.assertNotIn('RemainAfterExit', service)
        self.assertEqual((service['TimeoutStartSec'], service['TimeoutStopSec']), ('85s', '3s'))
        self.assertEqual(dict(timer), dict(Unit='ipatlas-probes.service', OnBootSec='15s',
                                           OnUnitActiveSec='90s', AccuracySec='1s'))
        self.assertEqual(units['Install']['WantedBy'], 'timers.target')


class OperatorChecks(unittest.TestCase):
    def invoke(self, *flags):
        from ops import probes

        stdout, stderr = io.StringIO(), io.StringIO()
        args = ['ops.probes', '--probe-dir', str(self.folder), *flags]
        with (patch.object(sys, 'argv', args), redirect_stdout(stdout), redirect_stderr(stderr),
              patch.object(probes, 'observe', side_effect=AssertionError('sent a request')),
              patch.object(probes, 'publish', side_effect=AssertionError('published a snapshot'))):
            try:
                code = probes.main()
            except SystemExit as exc:
                code = exc.code
        return code, stdout.getvalue() + stderr.getvalue()

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_check_requires_credentials_but_never_probes_or_connects_on_bad_setup(self):
        cfg = config()
        for site in cfg['sites']:
            site['origin'] = site['origin'].replace('http://127.0.0.1', 'https://192.0.2.1')
        cfg['services'][0]['ip'] = '10.0.0.1'
        (self.folder / 'config.json').write_text(json.dumps(cfg))
        with patch.dict('os.environ', IPATLAS_PROBE_EAST=''), patch('ops.probes.psycopg.connect') as connect:
            code, message = self.invoke('--check')
            self.assertEqual(code, 1, message)
            self.assertNotIn('192.0.2.1', message)
            self.assertEqual(self.invoke('--check', '--status')[0], 2)
            connect.assert_not_called()
        self.assertFalse((self.folder / 'latest.json').exists())

    @unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
    def test_managed_inspection_reports_active_sites_when_whole_vrf_leaves_policy(self):
        import psycopg

        from ops import accounts, probes
        from tests.test_probe_settings import policy

        self.enterContext(private_db(synthetic=True))
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            seed_hosts(db)
            db.execute("""INSERT INTO ipam.probe(vrf,id,name,kind,enabled,local_cidr,origin,version)
                          SELECT vrf,'office','지점','revealnetwork',true,'127.0.0.0/24'::cidr,
                                 'http://127.0.0.1:9091',gen_random_uuid()
                          FROM ipam.vrf WHERE vrf IN ('edge','isolated')""")
        (self.folder / 'config.json').write_text(json.dumps(policy()))

        def sample(site, bindings, _token):
            self.assertEqual(site.vrf, 'edge')
            return {'state': 'ready', 'checks': {s.endpoint: {'binding': key, 'reason': 'connected',
                    'latency_ms': 0, 'source_check': 'match'} for s, key in bindings.items()}}

        with patch.object(probes, 'observe', sample):
            probes.collect(self.folder, local=True)
        latest = self.folder / 'latest-edge.json'
        before = latest.read_bytes()
        for flag in ('--check', '--status', '--review'):
            with self.subTest(flag=flag):
                code, text = self.invoke('--local-accounts', flag)
                self.assertEqual(code, 3, text)
                self.assertIn('vrf=isolated active=1 authorized=0', text)
                self.assertIn('vrf=edge active=1 authorized=1', text)
                self.assertNotIn('9091', text)
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.probe SET enabled=false WHERE vrf='isolated'")
        for flag in ('--check', '--status', '--review'):
            code, text = self.invoke('--local-accounts', flag)
            self.assertEqual(code, 0, text)
            self.assertNotIn('isolated', text)
        self.assertEqual(before, latest.read_bytes())
        self.assertFalse((self.folder / 'latest-isolated.json').exists())

    @unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
    def test_only_sites_inside_their_own_active_management_network_can_run(self):
        import psycopg

        from ops import accounts, probes

        self.enterContext(private_db(synthetic=True))
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            seed_hosts(db, isolated_scope='127.0.0.0/23')
        cfg = config()
        for s in cfg['sites']:
            s.update(vrf='edge', local_cidr='127.0.0.0/25')
        cfg['sites'][1]['local_cidr'] = '127.0.0.0/23'  # Fits isolated, only intersects edge.
        cfg['services'][0]['vrf'] = 'edge'
        (self.folder / 'config.json').write_text(json.dumps(cfg))
        code, message = self.invoke('--local-accounts', '--check')
        self.assertEqual(code, 3, message)
        self.assertIn('outside=1', message)
        self.assertNotIn('127.0.0.', message)
        with patch.object(probes, 'exchange', return_value=(403, None)) as request:
            sites = probes.collect(self.folder, local=True)
        self.assertEqual([call.args[0].id for call in request.call_args_list], ['east'])
        self.assertEqual(sites['west'], {'state': 'scope_error', 'checks': {}})
        self.assertEqual(sites['east']['state'], 'denied')
        code, text = self.invoke('--local-accounts', '--review')
        self.assertEqual(code, 3, text)
        self.assertIn('site=west vrf=edge local_cidr=127.0.0.0/23 review=outside', text)
        self.assertIn('site=east vrf=edge local_cidr=127.0.0.0/25 review=unknown', text)

    @unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
    def test_review_is_read_only_and_separate_from_service_health(self):
        import psycopg

        from ops import accounts, probes

        self.enterContext(private_db(synthetic=True))
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            seed_hosts(db)
        cfg = config()
        for site in cfg['sites']:
            site.update(vrf='edge', local_cidr='127.0.0.0/24')
        cfg['services'] = [{'vrf': 'edge', 'ip': f'127.0.0.{i}', 'port': 443} for i in (1, 2)]
        settings = self.folder / 'config.json'
        settings.write_text(json.dumps(cfg))
        latest = self.folder / 'latest.json'

        def review(expected, *parts):
            before = latest.read_bytes() if latest.exists() else None
            code, text = self.invoke('--local-accounts', '--review')
            self.assertEqual(code, expected, text)
            self.assertEqual(before, latest.read_bytes() if latest.exists() else None)
            self.assertNotIn('9091', text)
            self.assertNotIn('127.0.0.1:', text)
            for part in parts:
                self.assertIn(part, text)

        review(3, 'snapshot=missing', 'review=unknown')

        def sample(site, bindings, _token):
            checks = {s.endpoint: {'binding': key, 'reason': 'connected', 'latency_ms': 0, 'source_check': 'match'}
                      for s, key in bindings.items()}
            return {'state': 'ready', 'checks': checks}

        with patch.object(probes, 'observe', sample):
            probes.collect(self.folder, local=True)
        review(0, 'site=east vrf=edge local_cidr=127.0.0.0/24 review=match', 'match=2 mismatch=0 unknown=0')
        data = json.loads(latest.read_bytes())
        data['sites']['west']['checks']['127.0.0.2:443']['source_check'] = 'unknown'
        latest.write_text(json.dumps(data))
        review(3, 'review=partial match=1 mismatch=0 unknown=1')
        data['sites']['west']['checks']['127.0.0.2:443']['source_check'] = 'mismatch'
        latest.write_text(json.dumps(data))
        review(3, 'site=west vrf=edge local_cidr=127.0.0.0/24 review=mismatch', 'match=1 mismatch=1 unknown=0')
        code, text = self.invoke('--local-accounts', '--status')
        self.assertEqual(code, 0, text)
        self.assertIn('ok=4', text)
        self.assertIn('source_mismatch=1', text)
        self.assertNotIn('127.0.0.', text)
        latest.write_text(json.dumps(dict(data, collected_at='2020-01-01T00:00:00Z')))
        review(3, 'snapshot=expired', 'match=0 mismatch=0 unknown=2')
        latest.write_text(json.dumps(data))
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.address SET version=version+1 WHERE vrf='edge'")
        review(3, 'snapshot=fresh', 'review=unknown', 'match=0 mismatch=0 unknown=2')
        with psycopg.connect() as db:
            db.execute("""UPDATE ipam.allocation SET valid_to=clock_timestamp() WHERE valid_to IS NULL
                          AND address_id IN (SELECT id FROM ipam.address WHERE vrf='edge')""")
        review(3, 'eligible=0', 'review=unknown match=0 mismatch=0 unknown=0')
        del cfg['sites'][1]['local_cidr']
        settings.write_text(json.dumps(cfg))
        review(3, 'snapshot=invalid', 'site=west vrf=edge local_cidr=- review=unregistered')

    @unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
    def test_preflight_active_scope_and_publication_lifecycle(self):
        import psycopg
        from ops import accounts, probes

        self.enterContext(private_db(synthetic=True))
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            seed_hosts(db)
        cfg = config()
        for site in cfg['sites']:
            site['vrf'] = 'edge'
        cfg['services'][0]['vrf'] = 'edge'
        settings = self.folder / 'config.json'
        settings.write_text(json.dumps(cfg))
        latest = self.folder / 'latest.json'

        def verify(flag, expected, *parts):
            before = latest.read_bytes() if latest.exists() else None
            code, message = self.invoke('--local-accounts', flag)
            self.assertEqual(code, expected, message)
            for text in parts:
                self.assertIn(text, message)
            self.assertNotIn('127.0.0.', message)
            self.assertEqual(before, latest.read_bytes() if latest.exists() else None)

        verify('--check', 0, 'eligible=2', 'configured=2')
        verify('--status', 3, 'snapshot=missing', 'unknown=2')

        def sample(site, bindings, _token):
            return dict(state='ready', checks={s.endpoint: dict(binding=key, reason='connected', latency_ms=0)
                                               for s, key in bindings.items()})

        with patch.object(probes, 'observe', sample):
            probes.collect(self.folder, local=True)
        verify('--status', 0, 'snapshot=fresh', 'ok=2', 'failed=0', 'unknown=0')
        data = json.loads(latest.read_bytes())
        west = data['sites']['west']
        west['checks']['127.0.0.1:443']['reason'] = 'connection_failed'
        latest.write_text(json.dumps(data))
        verify('--status', 4, 'ok=1', 'failed=1', 'unknown=0')
        west['state'] = 'offline'
        west['checks']['127.0.0.1:443'].update(reason='offline', latency_ms=None)
        latest.write_text(json.dumps(data))
        verify('--status', 3, 'ok=1', 'failed=0', 'unknown=1')
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.address SET version=version+1 WHERE vrf='edge' AND ip='127.0.0.1'")
        verify('--status', 3, 'ok=0', 'unknown=2')
        data['collected_at'] = '2020-01-01T00:00:00Z'
        latest.write_text(json.dumps(data))
        verify('--status', 3, 'snapshot=expired', 'unknown=2')
        latest.write_bytes(b'{')
        verify('--status', 3, 'snapshot=invalid')
        cfg['services'].append(dict(vrf='edge', ip='127.0.0.3', port=443))
        settings.write_text(json.dumps(cfg))
        verify('--check', 3, 'eligible=2', 'configured=4')
        cfg['services'].pop(0)
        settings.write_text(json.dumps(cfg))
        verify('--check', 3, 'eligible=0')
