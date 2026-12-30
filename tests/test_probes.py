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
