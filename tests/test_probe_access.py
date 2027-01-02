"""Disposable ledger controls for active service monitoring, not passive evidence."""
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from secrets import token_urlsafe
from unittest.mock import patch

from tests.test_accounts import DOCKER, Browser, private_db, server
from tests.test_probes import config


def seed_hosts(db, *, isolated_scope='127.0.0.0/24'):
    for name in ('edge', 'isolated'):
        scope = isolated_scope if name == 'isolated' else '127.0.0.0/24'
        db.execute('INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)', (name, scope))
        db.execute("INSERT INTO ipam.policy_history(vrf,version,valid_from) VALUES (%s,1,'2020-01-01Z')", (name,))
        for i, department in enumerate(('SEC', 'NET', None), start=1):
            (key,), = db.execute('INSERT INTO ipam.address(vrf,ip) VALUES (%s,%s) RETURNING id',
                                 (name, f'127.0.0.{i}')).fetchall()
            db.execute("INSERT INTO ipam.address_lifecycle(address_id,valid_from) VALUES (%s,'2020-01-01Z')", (key,))
            if department:
                db.execute("""INSERT INTO ipam.allocation(address_id,state,department_code,valid_from)
                              VALUES (%s,'ASSIGNED',%s,'2020-01-01Z')""", (key, department))
    db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                  VALUES ('security-team','edge','127.0.0.0/24','SEC',ARRAY['read'])""")


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class ProbeAccess(unittest.TestCase):
    def test_location_needs_whole_network_permission_in_addition_to_visible_target(self):
        import psycopg
        from jsonschema import ValidationError

        from contracts.check_v2 import validate
        from ops import accounts, probes

        self.enterContext(private_db(synthetic=True))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = config()
        cfg['sites'][0].update(vrf='edge', local_cidr='127.0.0.128/25')
        cfg['sites'][1].update(vrf='edge', local_cidr='127.0.0.0/23')
        cfg['services'] = [{'vrf': 'edge', 'ip': f'127.0.0.{i}', 'port': 443} for i in (1, 2)]
        settings = folder / 'config.json'
        settings.write_text(json.dumps(cfg))
        password = token_urlsafe(24)
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            accounts.bootstrap(db, password, local=True)
            seed_hosts(db)
            # A department rule, a narrower rule and an unrelated VRF cannot be combined.
            db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES
                           ('security-team','edge','127.0.0.128/26',ARRAY['read']),
                           ('security-team','isolated','127.0.0.0/24',ARRAY['read'])""")
        base = self.enterContext(server(probe_dir=folder))
        admin = self.enterContext(closing(Browser(base)))
        admin.login('access', password)
        temp, new = token_urlsafe(24), token_urlsafe(24)
        admin.api('auth/admin/reset', {'subject': 'security', 'password': temp})
        user = self.enterContext(closing(Browser(base)))
        user.login('security', temp)
        user.api('auth/password', {'current_password': temp, 'new_password': new})
        user.login('security', new)

        def read(query=''):
            result = user.api('probes?vrf=edge' + query)
            validate('/api/v2/probes', 'get', 200, result)
            return result

        def sample(site, bindings, _token):
            checks = {s.endpoint: {'binding': key, 'reason': 'connected', 'latency_ms': 0,
                                   'source_check': 'match' if s.ip.endswith('.1') else 'mismatch'}
                      for s, key in bindings.items()}
            return {'state': 'ready', 'checks': checks}

        with patch.object(probes, 'observe', sample):
            probes.collect(folder, local=True)
        limited = read()
        self.assertNotIn('local_cidr', json.dumps(limited))
        self.assertNotIn('source_check', json.dumps(limited))
        self.assertEqual(limited['services'][0]['observations'][0]['outcome'], 'ok')
        self.assertEqual(limited['sites'][1]['state'], 'unknown')
        self.assertEqual(read('&ip=127.0.0.2')['sites'], [])
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions)
                          VALUES ('security-team','edge','127.0.0.128/25',ARRAY['read'])""")
            db.execute('UPDATE ipam.access_state SET revision=revision+1')
        visible = read()
        self.assertEqual(visible['sites'][0].get('local_cidr'), '127.0.0.128/25')
        self.assertNotIn('local_cidr', visible['sites'][1])
        self.assertNotIn('mismatch', json.dumps(visible))
        self.assertEqual(len(visible['services']), 1)
        first, other = visible['services'][0]['observations']
        self.assertEqual(first['source_check'], 'match')
        self.assertNotIn('source_check', other)
        # Even 'unknown' needs an authorized location, and vice versa.
        for value in ('unknown', 'match'):
            other['source_check'] = value
            with self.subTest(source=value), self.assertRaises(ValidationError):
                validate('/api/v2/probes', 'get', 200, visible)
        del other['source_check'], first['source_check']
        with self.assertRaises(ValidationError):
            validate('/api/v2/probes', 'get', 200, visible)
        settings.write_text(json.dumps(dict(cfg, generation='replacement')))
        invalid = read()
        self.assertEqual(invalid['snapshot'], 'invalid')
        self.assertNotIn('local_cidr', json.dumps(invalid))
        self.assertNotIn('source_check', json.dumps(invalid))
        settings.write_text(json.dumps(cfg))
        with psycopg.connect() as db:
            db.execute("UPDATE ipam.address SET version=version+1 WHERE vrf='edge' AND ip='127.0.0.1'")
        moved = read()['services'][0]['observations'][0]
        self.assertEqual((moved['outcome'], moved['source_check']), ('unknown', 'unknown'))
        with psycopg.connect() as db:
            db.execute("DELETE FROM ipam.access_grant WHERE vrf='edge' AND cidr='127.0.0.128/25'")
            db.execute('UPDATE ipam.access_state SET revision=revision+1')
        self.assertNotIn('local_cidr', json.dumps(read()))

    def test_scope_and_per_site_reassignment_on_the_same_ledger(self):
        import psycopg
        from contracts.check_v2 import validate
        from ops import accounts, probes

        self.enterContext(private_db(synthetic=True))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        password = token_urlsafe(24)
        with psycopg.connect() as db:
            accounts.install(db, local=True)
            accounts.bootstrap(db, password, local=True)
            seed_hosts(db)
        with server() as base, closing(Browser(base)) as user:
            user.login('access', password)
            self.assertNotIn('probes', user.api('session'))
            user.api('probes?vrf=edge', status=404)
        cfg = config()
        for s in cfg['sites']:
            s['vrf'] = 'edge'
        cfg['sites'].append(dict(id='other', name='비공개', vrf='isolated', origin='http://127.0.0.1:9093'))
        cfg['services'] = [dict(vrf=vrf, ip=f'127.0.0.{i}', port=443) for vrf in ('edge', 'isolated') for i in range(1, 4)]
        (folder / 'config.json').write_text(json.dumps(cfg))
        base = self.enterContext(server(probe_dir=folder))
        admin = self.enterContext(closing(Browser(base)))
        admin.api('probes?vrf=edge', status=401)
        admin.login('access', password)
        admin.api('probes?vrf=edge', status=403)
        temporary, permanent = token_urlsafe(25), token_urlsafe(25)
        admin.api('auth/admin/reset', dict(subject='security', password=temporary))
        user = self.enterContext(closing(Browser(base)))
        user.login('security', temporary)
        user.api('auth/password', dict(current_password=temporary, new_password=permanent))
        user.login('security', permanent)
        session = user.api('session')
        validate('/api/v2/session', 'get', 200, session)
        self.assertIs(session['probes'], True)
        user.api('probes?vrf=isolated', status=404)
        user.api('probes?vrf=edge&port=80', status=422)
        user.api('probes?vrf=edge&vrf=isolated', status=422)
        for ip in ('127.0.0.2', '127.0.0.3', '127.0.0.8'):
            empty = user.api('probes?vrf=edge&ip=' + ip)
            self.assertEqual((empty['sites'], empty['services'], empty['snapshot']), ([], [], 'empty'))
        self.assertEqual(user.api('probes?vrf=edge')['snapshot'], 'missing')
        seen = []

        def observe(site, bindings, _token):
            seen.append((site.id, sorted(s.ip for s in bindings)))
            if site.id == 'east':
                # The first observation must not be inherited by the subsequent assignment.
                with psycopg.connect() as db:
                    db.execute("""UPDATE ipam.address SET version=version+1
                                  WHERE vrf='edge' AND ip='127.0.0.1'""")
            return dict(state='ready', checks={s.endpoint: dict(binding=key, reason='connected', latency_ms=0)
                                               for s, key in bindings.items()})

        with patch.object(probes, 'observe', observe):
            probes.collect(folder, local=True)
        self.assertEqual(seen, [(s, ['127.0.0.1', '127.0.0.2']) for s in ('east', 'west', 'other')])
        with patch.object(probes, 'exchange', side_effect=AssertionError('reads must not send probes')):
            status = user.api('probes?vrf=edge')
        validate('/api/v2/probes', 'get', 200, status)
        self.assertEqual([s['id'] for s in status['sites']], ['east', 'west'])
        self.assertEqual([s['ip'] for s in status['services']], ['127.0.0.1'])
        self.assertEqual([(c['outcome'], c['latency_ms']) for c in status['services'][0]['observations']],
                         [('unknown', None), ('ok', 0)])
        self.assertNotIn('9091', json.dumps(status['sites']))

        # A report for a collection started earlier can finish after this reader's
        # ledger snapshot, even after the service has changed hands. Never join it.
        from api import probes as view
        previous = view.ledger
        delayed = json.loads((folder / 'latest.json').read_bytes())
        delayed['sites']['west']['checks']['127.0.0.1:443']['latency_ms'] = 917

        def finish_late(*args):
            current = previous(*args)
            with psycopg.connect() as writer:
                writer.execute("UPDATE ipam.address SET version=version+1 WHERE vrf='edge' AND ip='127.0.0.1'")
            probes.publish(args[1], delayed)
            return current

        with patch.object(view, 'ledger', finish_late):
            held = user.api('probes?vrf=edge')
        self.assertEqual(held['services'], status['services'])
        newer = user.api('probes?vrf=edge')
        self.assertTrue(all(c['latency_ms'] is None for c in newer['services'][0]['observations']))
        with psycopg.connect() as db:
            db.execute("DELETE FROM ipam.access_grant WHERE group_id='security-team' AND vrf='edge'")
            db.execute('UPDATE ipam.access_state SET revision=revision+1')
        user.api('probes?vrf=edge', status=404)
