"""Service observations stay separate from allocation and activity evidence."""
import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch


def config():
    return dict(version=1, generation='test1', sites=[
        dict(id='east', name='동부', vrf='core', origin='http://127.0.0.1:9091'),
        dict(id='west', name='서부', vrf='core', origin='http://127.0.0.1:9092')],
        services=[dict(vrf='core', ip='127.0.0.1', port=443)])


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def load(self, data, local=True):
        from api.probes import Plan
        (self.folder / 'config.json').write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return Plan.load(self.folder, local=local)

    def test_exact_allowlist_and_limits(self):
        plan = self.load(config())
        self.assertEqual(len(plan.sites), 2)
        with self.assertRaises(ValueError):
            self.load(config(), local=False)
        for source in [b'{"version":1,"version":1}', b' ' * 16385, b'{"version":NaN}']:
            with self.assertRaises(ValueError):
                self.load(source)
        for key, value in [('origin', 'http://10.0.0.1:80'), ('origin', 'http://127.0.0.1:80/path'),
                           ('origin', 'http://127.0.0.1:80?x'), ('origin', 'http://localhost:80'),
                           ('origin', 'http://u@127.0.0.1:80'), ('name', 'a\nb'), ('id', 'west'),
                           ('origin', 'http://127.0.0.1:9092'), ('token', 'no'), ('vrf', 'lab')]:
            item = config()
            item['sites'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.load(item)
        for key, value in [('port', True), ('port', 0), ('port', 65536), ('port', '443'),
                           ('ip', '10.10.10.0/24'), ('ip', '169.254.169.254'), ('ip', '::1')]:
            item = config()
            item['services'][0][key] = value
            with self.assertRaises(ValueError):
                self.load(item)
        settings = config()
        settings['services'] *= 2
        with self.assertRaises(ValueError):
            self.load(settings)
        settings['services'] = [dict(vrf='core', ip='127.0.0.1', port=8000+i) for i in range(8)]
        settings['sites'] = [dict(id=f's{i}', vrf='core', name=f'S{i}', origin=f'http://127.0.0.1:{9000+i}') for i in range(8)]
        self.assertEqual(len(self.load(settings).services), 8)
        for k in ('services', 'sites'):
            invalid = deepcopy(settings)
            invalid[k].append(config()[k][0])
            with self.assertRaises(ValueError):
                self.load(invalid)

    def test_disabled_and_non_account_instances(self):
        from api.live import create_app
        from api.signin import Origin
        with patch.dict(os.environ, IPAM_DISPOSABLE='yes'):
            create_app()
            with self.assertRaises(ValueError):
                create_app(probe_dir=self.folder)
        with self.assertRaises((OSError, ValueError)):
            create_app(probe_dir=self.folder, accounts=Origin('https://atlas.example'))

    def test_register_local_network_without_changing_service_destinations(self):
        cfg = config()
        original = self.load(cfg)
        cfg['sites'][0]['local_cidr'] = '127.0.0.128/25'
        current = self.load(cfg)
        self.assertEqual(str(current.sites[0].local_cidr), '127.0.0.128/25')
        self.assertIsNone(current.sites[1].local_cidr)
        self.assertEqual(current.services, original.services)
        self.assertNotEqual(current.digest, original.digest)
        for bad in (None, True, 1, [], '', '127.0.0.1', '127.0.0.1/24', '127.0.0.0/024',
                    '127.0.0.0/255.255.255.0', '::1/128', '10.0.0.0/24', '126.0.0.0/7'):
            cfg['sites'][0]['local_cidr'] = bad
            with self.subTest(cidr=bad), self.assertRaises(ValueError):
                self.load(cfg)
        for site in cfg['sites']:
            site['origin'] = site['origin'].replace('http://127.0.0.1', 'https://192.0.2.10')
        cfg['services'][0]['ip'] = '10.0.0.1'
        cfg['sites'][0]['local_cidr'] = '10.20.0.0/16'
        self.assertEqual(str(self.load(cfg, local=False).sites[0].local_cidr), '10.20.0.0/16')
        for bad in ('127.0.0.0/8', '0.0.0.0/0', '126.0.0.0/7', '169.0.0.0/8', '224.0.0.0/4'):
            cfg['sites'][0]['local_cidr'] = bad
            with self.subTest(cidr=bad), self.assertRaises(ValueError):
                self.load(cfg, local=False)

    def test_report_must_match_order_identity_status_and_counts(self):
        from ops.probes import parse_report
        targets = ['127.0.0.1:443', '127.0.0.1:8443']
        data: dict = dict(status='degraded', summary=dict(total=2, passed=1, failed=1), results=[
            dict(kind='tcp', address=targets[0], status='healthy', latency_ms=0,
                 details=dict(remote_address=targets[0])),
            dict(kind='tcp', address=targets[1], status='unreachable', latency_ms=23,
                 error_code='connection_failed', message='must not persist')])
        self.assertEqual(parse_report(data, targets), [('connected', 0), ('connection_failed', 23)])
        for mutation in [dict(details={'remote_address': targets[1]}), dict(details={}),
                         dict(kind='dns'), dict(address=targets[1]), dict(error_code='timeout'),
                         dict(latency_ms=-1), dict(latency_ms=True), dict(status='unknown')]:
            change = deepcopy(data)
            change['results'][0].update(mutation)
            with self.assertRaises(ValueError):
                parse_report(change, targets)
        for invalid in [dict(data, results=data['results'][::-1]), dict(data, status='healthy'),
                        dict(data, summary=dict(total=2, passed=2, failed=0)), dict(data, results=[])]:
            with self.assertRaises(ValueError):
                parse_report(invalid, targets)
        data['results'][1]['error_code'] = 'checker_capacity_unavailable'
        self.assertEqual(parse_report(data, targets)[1], ('unavailable', None))

    def test_compare_only_successful_local_sockets_and_discard_raw_sources(self):
        from api import probes
        from ops.probes import observe

        cfg = config()
        cfg['sites'][0]['local_cidr'] = '127.0.0.128/25'
        cfg['services'] = [{'vrf': 'core', 'ip': '127.0.0.1', 'port': p} for p in range(443, 447)]
        plan = self.load(cfg)
        bindings = dict.fromkeys(plan.services, 'a' * 64)
        rows: list[dict] = [{'kind': 'tcp', 'address': s.endpoint, 'status': 'healthy', 'latency_ms': 0,
                             'details': {'remote_address': s.endpoint}} for s in bindings]
        rows[0]['details']['local_address'] = '127.0.0.160:54321'
        rows[1]['details']['local_address'] = '127.0.0.50:54322'
        rows[3].update(status='unreachable', error_code='timeout', details={'local_address': '127.0.0.160:54321'})
        body = {'status': 'degraded', 'results': rows, 'summary': {'total': 4, 'passed': 3, 'failed': 1}}

        def sample(site):
            with patch('ops.probes.exchange', side_effect=[(200, {'status': 'ready'}), (200, body)]):
                return observe(site, bindings, None)

        east, west = map(sample, plan.sites)
        self.assertEqual([(c['reason'], c.get('source_check')) for c in east['checks'].values()],
                         [('connected', 'match'), ('connected', 'mismatch'), ('connected', 'unknown'),
                          ('timeout', 'unknown')])
        payload: dict = {'plan': plan.digest, 'collected_at': '2026-10-01T00:00:00Z', 'sites': {'east': east, 'west': west}}
        probes.validate_snapshot(payload, plan)
        for forbidden in ('127.0.0.160', '127.0.0.50', '54322', 'local_address'):
            self.assertNotIn(forbidden, json.dumps(payload))
        self.assertNotIn('source_check', json.dumps(west))
        for i, key, value in [(3, 'source_check', 'match'), (0, 'source_check', None),
                              (1, 'source_check', 'other'), (0, 'local_address', '127.0.0.160:54321')]:
            invalid = deepcopy(payload)
            invalid['sites']['east']['checks'][plan.services[i].endpoint][key] = value
            with self.assertRaises(ValueError):
                probes.validate_snapshot(invalid, plan)
        for bad in (None, {}, 1, 'localhost:25', '::1:25', '127.0.0.1', '127.0.0.1:0',
                    '127.0.0.1:65536', '127.0.0.1:08', '127.0.0.1:80\n', '0.0.0.0:443'):
            rows[1]['details']['local_address'] = bad
            with self.subTest(bad=bad):
                rejected = sample(plan.sites[0])
                self.assertEqual({(c['reason'], c['source_check']) for c in rejected['checks'].values()},
                                 {('invalid', 'unknown')})

    def test_distinguish_not_ready_from_failed_checks_and_bad_reports(self):
        from ops.probes import observe
        plan = self.load(config())
        service = plan.services[0]
        for state, expected, calls in [('starting', 'not_ready', 1), ('draining', 'not_ready', 1),
                                       ('traceroute_unavailable', 'limited', 2)]:
            with patch('ops.probes.exchange', side_effect=[(503, {'status': 'not_ready', 'reason': state}),
                                                            (200, {})]) as fetch:
                value = observe(plan.sites[0], {service: 'a' * 64}, None)
            self.assertEqual(fetch.call_count, calls)
            self.assertEqual(value['state'], expected)
            cell = value['checks'][service.endpoint]
            self.assertEqual(cell['reason'], 'not_ready' if calls == 1 else 'invalid')
            self.assertIsNone(cell['latency_ms'])

    def test_snapshot_expiry_binding_and_bad_files(self):
        from datetime import UTC, datetime, timedelta
        from api import probes
        from ops.probes import publish

        def snapshot(plan, now):
            return probes.snapshot(plan, now, probes.capture(plan))

        plan = self.load(config())
        start = datetime(2026, 10, 1, tzinfo=UTC)
        self.assertEqual(snapshot(plan, start)[0], 'missing')
        payload = dict(plan=plan.digest, collected_at='2026-10-01T00:00:00Z',
                       sites={s.id: dict(state='offline', checks={}) for s in plan.sites})
        publish(plan, payload)
        self.assertEqual(snapshot(plan, start)[0:3], ('fresh', payload['collected_at'], 210000))
        just_before = start + timedelta(seconds=210) - timedelta(microseconds=1)
        self.assertEqual(snapshot(plan, just_before)[0:3], ('fresh', payload['collected_at'], 1))
        self.assertEqual(snapshot(plan, start + timedelta(seconds=210))[0], 'expired')
        self.assertEqual(snapshot(plan, start - timedelta(microseconds=1))[0], 'invalid')
        self.load(dict(config(), generation='replacement'))
        self.assertEqual(snapshot(plan, start)[0], 'invalid')
        self.load(config())
        for bad in [b'', b'{}', b'{"sites":{},"sites":{}}', b'x' * 65537]:
            (self.folder / 'latest.json').write_bytes(bad)
            self.assertEqual(snapshot(plan, start)[0], 'invalid')
