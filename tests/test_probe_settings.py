"""Delegated probe registry: operator sessions and a private ledger, no external traffic."""
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from secrets import token_urlsafe
from unittest.mock import patch

from tests.test_accounts import DOCKER, Browser, private_db, server
from tests.test_probe_access import seed_hosts


def policy(origin_port=9091, service_port=443):
    return {'version': 2, 'generation': 'start', 'public_key': None,
                'gateways': [{'vrf': 'edge', 'cidr': '127.0.0.0/24', 'port': origin_port, 'limit': 2}],
                'services': [{'vrf': 'edge', 'ip': '127.0.0.1', 'port': service_port}]}


class Policy(unittest.TestCase):
    def test_collector_key_never_supplies_a_legacy_site_token(self):
        from api.probes import Plan
        from ops.probes import credentials
        from tests.test_probes import config

        cfg = config()
        cfg['sites'] = [dict(cfg['sites'][0], id='private_key', origin='https://192.0.2.1:9091')]
        cfg['services'][0]['ip'] = '10.0.0.2'
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / 'config.json').write_text(json.dumps(cfg))
        legacy = Plan.load(folder, local=False)
        with patch.dict('os.environ', {'IPATLAS_COLLECTOR_PRIVATE_KEY': token_urlsafe(32)}, clear=True), self.assertRaises(ValueError):
            credentials(legacy)

    def test_sealed_credentials_only_open_for_the_original_vrf_probe_and_endpoint(self):
        from nacl.public import PrivateKey

        from api import probe_settings as registry
        from api import probes
        from ops import probes as collector
        self.assertTrue(hasattr(collector, 'open_token'))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        private = PrivateKey.generate()
        cfg = policy()
        cfg['public_key'] = bytes(private.public_key).hex()
        cfg['services'][0]['ip'] = '10.0.0.2'
        cfg['gateways'][0]['cidr'] = '192.0.2.0/24'
        (folder / 'config.json').write_text(json.dumps(cfg))
        plan = probes.load_policy(folder, local=False)
        token = token_urlsafe(31)
        data = {'id': 'east', 'origin': 'https://192.0.2.12:9091', 'token': token, 'name': '본사', 'reason': '신규 연동'}
        sealed = registry._seal(plan, 'edge', data, None)
        self.assertNotIn(token.encode(), sealed)
        site = probes.Site('east', '본사', 'edge', '192.0.2.12', 9091)
        from dataclasses import replace
        with patch.dict('os.environ', IPATLAS_COLLECTOR_PRIVATE_KEY=bytes(private).hex()):
            self.assertTrue(collector.open_token(plan, site, sealed) == token)
            for bad in ({'vrf': 'other'}, {'id': 'other'}, {'host': '192.0.2.13'}, {'port': 9092}):
                with self.assertRaises(ValueError):
                    collector.open_token(plan, replace(site, **bad), sealed)
            with self.assertRaises(ValueError):
                collector.open_token(plan, site, sealed[:-1])
        with (patch.dict('os.environ', IPATLAS_COLLECTOR_PRIVATE_KEY=bytes(PrivateKey.generate()).hex()),
              self.assertRaises(ValueError)):
            collector.open_token(plan, site, sealed)

    def test_explicit_managed_policy_is_closed_and_vrf_bound(self):
        from api import probes
        self.assertTrue(hasattr(probes, 'load_policy'))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        def load(data):
            (folder / 'config.json').write_text(json.dumps(data))
            return probes.load_policy(folder, local=True)
        cfg = policy()
        rules = load(cfg)
        self.assertEqual(rules.gateways[0].vrf, 'edge')
        self.assertEqual(rules.gateway('edge', 'http://127.0.0.15:9091').limit, 2)
        for vrf, origin in [('isolated', 'http://127.0.0.1:9091'), ('edge', 'http://127.0.0.1:1234'),
                            ('edge', 'http://127.0.1.1:9091'), ('edge', 'http://127.0.0.1:9091/path')]:
            with self.assertRaises(ValueError):
                rules.gateway(vrf, origin)
        g = cfg['gateways'][0]
        for bad in ({'limit': True}, {'limit': 9}, {'cidr': '0.0.0.0/0'}, {'vrf': 'other'}, {'port': 0}):
            with self.assertRaises(ValueError):
                load(dict(cfg, gateways=[g | bad]))
        with self.assertRaises(ValueError):
            load(dict(cfg, gateways=[g, g]))
        with self.assertRaises(ValueError):
            load(dict(cfg, public_key='bad'))
        with self.assertRaises(ValueError):
            load(dict(cfg, sites=[]))

    def test_tighter_limit_blocks_ambiguous_gateways_but_allows_disabling(self):
        from ipaddress import IPv4Network

        from api import probe_settings as registry
        from api import probes

        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = policy()
        cfg['gateways'][0]['limit'] = 1
        (folder / 'config.json').write_text(json.dumps(cfg))
        rules = probes.load_policy(folder, local=True)
        net = IPv4Network('127.0.0.0/24')
        rows = [registry.Entry(name, name, 'revealnetwork', net, True, f'http://127.0.0.{i}:9091', None,
                               str(i), None) for i, name in enumerate(('east', 'west'), start=1)]
        self.assertEqual(registry.managed_plan(rules, 'edge', rows).sites, ())
        old = rows[0]
        data = {'id': old.id, 'name': old.name, 'enabled': False, 'kind': old.kind, 'origin': old.origin,
                    'vrf': 'edge', 'local_cidr': str(net)}
        for current in (rules, None):
            disabled = registry._build(None, data, current, net, rows, old)
            self.assertFalse(disabled.enabled)
            self.assertEqual([s.id for s in registry.managed_plan(rules, 'edge', [disabled, rows[1]]).sites], ['west'])
        other = rows[1]
        rename = dict(data, id=other.id, origin=other.origin, enabled=True, name='새 이름')
        updated = registry._build(None, rename, rules, net, [disabled, other], other)
        self.assertEqual(updated.name, '새 이름')
        with self.assertRaises(registry.Problem) as conflict:
            registry._build(None, dict(data, enabled=True), rules, net, [disabled, updated], disabled)
        self.assertEqual(conflict.exception.code, 'POLICY_LIMIT')
        stopped = registry._build(None, dict(rename, enabled=False), rules, net, [disabled, updated], updated)
        resumed = registry._build(None, dict(data, enabled=True), rules, net, [disabled, stopped], disabled)
        self.assertTrue(resumed.enabled)

    def test_new_policy_does_not_grant_existing_writers_probe_access(self):
        from auth import DATA_ACTIONS, Grant, Principal, authenticate
        self.assertIn('manage_probes', DATA_ACTIONS)
        from api.probe_settings import permitted
        self.assertFalse(permitted(authenticate('Bearer demo-manager'), 'core'))
        def grant(vrf='edge', cidr='127.0.0.0/24', department=None, action='manage_probes'):
            return Grant('team', '팀', vrf, cidr, department, frozenset(('read', action)))
        def allowed(*grants):
            actor = Principal('owner', '운영자', (), grants, 1, (('edge', '127.0.0.0/24'),))
            return permitted(actor, 'edge')
        self.assertTrue(allowed(grant()))
        self.assertFalse(allowed(grant('lab'), grant(action='approve'), grant(department='SEC'),
                                 grant(cidr='127.0.0.0/25'), grant(cidr='127.0.0.128/25')))
        self.assertFalse(allowed(grant(cidr='127.0.0.0/23')))


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class Registry(unittest.TestCase):
    def setUp(self):
        import psycopg

        from ops import accounts
        self.enterContext(private_db(synthetic=True))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.password = token_urlsafe(24)
        self.db = self.enterContext(psycopg.connect())
        with self.db.transaction():
            accounts.install(self.db, local=True)
            accounts.bootstrap(self.db, self.password, local=True)
            seed_hosts(self.db)
            self.db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,evidence_type) VALUES
                ('a1','a','edge','127.0.0.0/25','ARP'),('l1','l','edge','127.0.0.128/25','LEASE'),
                ('private','b','isolated','127.0.0.0/25','ARP')""")
        self.db.autocommit = True
        self.base = self.enterContext(server())
        self.admin = self.enterContext(closing(Browser(self.base)))
        self.admin.login('access', self.password)
        self.grant = {'op': 'add_grant', 'group_id': 'managers', 'vrf': 'edge', 'cidr': '127.0.0.0/24',
                          'department_code': None, 'actions': ['read', 'manage_probes'], 'reason': '지점 위임'}

    def delegate(self, **kw):
        data = self.admin.api('access', dict(self.grant, revision=self.admin.api('access')['revision'], **kw))
        return data['revision']

    def operator(self, base=None, name='manager'):
        temp, password = token_urlsafe(24), token_urlsafe(24)
        self.admin.api('auth/admin/reset', {'subject': name, 'password': temp})
        user = self.enterContext(closing(Browser(base or self.base)))
        user.login(name, temp)
        user.api('auth/password', {'current_password': temp, 'new_password': password})
        user.login(name, password)
        user.headers['X-Access-Revision'] = str(user.api('session')['revision'])
        return user

    def test_acl_is_explicit_full_scope_and_latest(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        for bad in ({'department_code': 'SEC'}, {'cidr': '127.0.0.0/25'}):
            self.admin.api('access', {**self.grant, 'revision': self.admin.api('access')['revision'], **bad}, 422)
        self.delegate()
        user = self.operator()
        session = user.api('session')
        self.assertEqual(session['probe_vrfs'], ['edge'])
        validate('/api/v2/session', 'get', 200, session)
        with self.assertRaises(ValidationError):
            validate('/api/v2/session', 'get', 200, dict(session, probe_vrfs=['core']))
        self.assertNotIn('probe_vrfs', self.admin.api('session'))
        self.admin.api('probe-settings?vrf=edge', status=403)
        user.api('probe-settings?vrf=core', status=404)
        user.api('probe-settings?vrf=isolated', status=404)
        settings = user.api('probe-settings?vrf=edge')
        self.assertEqual([s['id'] for s in settings['scopes']], ['a1', 'l1'])
        self.assertNotIn('private', json.dumps(settings))
        self.db.execute("DELETE FROM ipam.access_grant WHERE group_id='managers' AND vrf='edge'")
        self.db.execute('UPDATE ipam.access_state SET revision=revision+1')
        user.headers['X-Access-Revision'] = str(user.api('session')['revision'])
        user.api('probe-settings?vrf=edge', status=404)
        user.api('probe-settings', {'vrf': 'edge'}, status=404)

    def test_expanded_vrf_keeps_stored_grant_but_requires_new_delegation(self):
        from jsonschema import ValidationError

        from contracts.check_v2 import validate

        self.delegate()
        user = self.operator()
        original = self.admin.api('access')
        self.assertIn('edge', user.api('session')['probe_vrfs'])
        change = {'op': 'expand_vrf', 'vrf': 'edge', 'scope': '127.0.0.0/23', 'reason': '지점 확장',
                  'revision': original['revision'], 'policy_version': original['pool_versions']['edge']}
        saved = self.admin.api('access', change)
        self.assertEqual(saved['grants'], original['grants'])
        validate('/api/v2/access', 'post', 200, saved)
        session = user.api('session')
        user.headers['X-Access-Revision'] = str(session['revision'])
        self.assertNotIn('probe_vrfs', session)
        user.api('probe-settings?vrf=edge', status=404)
        self.assertNotIn('manage_probes', session['actions'])
        grant, = [g for g in session['grants'] if g['vrf'] == 'edge']
        self.assertEqual((grant['cidr'], grant['actions']), ('127.0.0.0/24', ['read']))
        validate('/api/v2/session', 'get', 200, session)
        with self.assertRaises(ValidationError):
            validate('/api/v2/session', 'get', 200, dict(session, actions=[*session['actions'], 'manage_probes']))
        self.delegate(cidr='127.0.0.0/23')
        renewed = self.operator().api('session')
        validate('/api/v2/session', 'get', 200, renewed)
        self.assertEqual(renewed['probe_vrfs'], ['edge'])
        self.assertEqual([g['cidr'] for g in renewed['grants'] if 'manage_probes' in g['actions']], ['127.0.0.0/23'])

    def test_single_operator_can_manage_passive_links_without_monitoring(self):
        base = self.enterContext(server(single_operator=True))
        user = self.enterContext(closing(Browser(base)))
        user.login('access', self.password)
        session = user.api('session')
        self.assertIn('edge', session.get('probe_vrfs', []))
        self.assertNotIn('probes', session)
        user.headers['X-Access-Revision'] = str(session['revision'])
        create = {'vrf': 'edge', 'op': 'create', 'id': 'lan', 'kind': 'arp', 'name': '동부 ARP', 'enabled': True,
                      'scope_id': 'a1', 'local_cidr': '127.0.0.0/25', 'reason': '관측 원천 연결'}
        for bad in ({'scope_id': 'private'}, {'scope_id': 'l1'}, {'local_cidr': '127.0.0.0/24'},
                    {'origin': 'http://127.0.0.1:9091'}, {'token': token_urlsafe()}, {'enabled': 1},
                    {'kind': 'other'}, {'name': ' '}, {'id': 'bad!'}):
            user.api('probe-settings', create | bad, 422)
        first = user.api('probe-settings', create)
        self.assertEqual((len(first['items']), first['items'][0]['state']), (1, 'pending'))
        user.api('probe-settings', create, 409)
        user.api('probe-settings', dict(create, id='other'), 409)
        self.db.execute("""INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id,evidence_type)
            SELECT id,'a','one',clock_timestamp(),'a1','ARP' FROM ipam.address WHERE vrf='edge' AND ip='127.0.0.1'""")
        saved = user.api('probe-settings?vrf=edge')['items'][0]
        self.assertEqual(saved['state'], 'received')
        self.assertIsNotNone(saved['last_at'])
        edit = dict(create, op='update', version=saved['version'], enabled=False)
        result = user.api('probe-settings', edit)
        self.assertEqual(result['items'][0]['state'], 'disabled')
        user.api('probe-settings', edit, 409)
        remove = {'op': 'delete', 'vrf': 'edge', 'id': 'lan', 'reason': '해제', 'version': result['items'][0]['version']}
        gone = user.api('probe-settings', remove)
        self.assertEqual(gone['items'], [])
        self.assertEqual([x['op'] for x in gone['history']], ['delete', 'update', 'create'])
        self.assertEqual(self.db.execute("SELECT count(*) FROM ipam.observation_event WHERE scope_id='a1'").fetchone(), (1,))

    def test_two_vrfs_independent_collection_and_retirement(self):
        from contracts.check_v2 import validate, validate_request
        from ops import probes

        self.delegate()
        self.delegate(vrf='isolated', group_id='approvers')
        cfg = policy()
        cfg['gateways'].append(dict(cfg['gateways'][0], vrf='isolated', port=9092))
        cfg['services'].append(dict(cfg['services'][0], vrf='isolated'))
        (self.folder / 'config.json').write_text(json.dumps(cfg))
        base = self.enterContext(server(probe_dir=self.folder))
        east, other = self.operator(base), self.operator(base, 'approver')
        create = {'op': 'create', 'id': 'gateway', 'name': '동부', 'vrf': 'edge', 'kind': 'revealnetwork', 'enabled': True,
                      'local_cidr': '127.0.0.0/25', 'origin': 'http://127.0.0.1:9091', 'reason': '설치'}
        second = dict(create, vrf='isolated', name='별관', origin='http://127.0.0.1:9092')
        route = '/api/v2/probe-settings'
        validate_request(route, create)
        validate('/api/v2/session', 'get', 200, east.api('session'))
        with patch.object(probes, 'exchange', side_effect=AssertionError('never dial on save')):
            for bad in ({'origin': second['origin']}, {'token': 'unwanted'}, {'origin': create['origin'] + '/'},
                        {'local_cidr': '127.0.1.0/24'}, {'services': []}):
                east.api('probe-settings', create | bad, 422)
            east.api('probe-settings', second, 404)
            east.api('probe-settings?vrf=isolated', status=404)
            result = east.api('probe-settings', create)
            validate(route, 'post', 200, result)
            self.assertEqual(result['items'][0]['state'], 'pending')
            old = result['items'][0]['version']
            other.api('probe-settings', second)
            other.api('probe-settings', dict(create, op='update', version=old), 404)
            self.assertEqual(east.api('probes?vrf=edge')['snapshot'], 'missing')
        def sample(site, bindings, token):
            self.assertIsNone(token)
            self.assertEqual([s.vrf for s in bindings], [site.vrf])
            return {'state': 'ready', 'checks': {s.endpoint: {'binding': b, 'latency_ms': 0, 'reason': 'connected',
                                                                 'source_check': 'match'} for s, b in bindings.items()}}
        with patch.object(probes, 'observe', side_effect=sample) as observe:
            probes.collect(self.folder, local=True)
            self.assertEqual(observe.call_count, 2)
        first = east.api('probes?vrf=edge')
        self.assertEqual(first['snapshot'], 'fresh')
        self.assertNotIn('9091', json.dumps(first))
        self.assertEqual(east.api('probe-settings?vrf=edge')['items'][0]['state'], 'ready')
        edit = dict(create, op='update', version=old, name='이전 후')
        result = east.api('probe-settings', edit)
        self.assertEqual(result['items'][0]['state'], 'pending')
        self.assertEqual(east.api('probes?vrf=edge')['snapshot'], 'missing')
        self.assertEqual(other.api('probes?vrf=isolated')['snapshot'], 'fresh')
        (self.folder / 'latest-edge.json').write_bytes(b'')
        self.assertEqual(east.api('probe-settings?vrf=edge')['items'][0]['state'], 'invalid')
        disabled = east.api('probe-settings', dict(edit, enabled=False, version=result['items'][0]['version']))
        self.assertEqual(disabled['items'][0]['state'], 'disabled')
        with patch.object(probes, 'observe', side_effect=sample) as observe:
            probes.collect(self.folder, local=True)
            self.assertEqual([c.args[0].vrf for c in observe.call_args_list], ['isolated'])
        self.assertEqual(east.api('probes?vrf=edge')['snapshot'], 'empty')
        self.assertEqual(len(other.api('probe-settings?vrf=isolated')['history']), 1)

    def test_passive_overflow_never_blocks_active_management_or_hides_existing_links(self):
        from contracts.check_v2 import validate

        self.delegate()
        (self.folder / 'config.json').write_text(json.dumps(policy()))
        user = self.operator(self.enterContext(server(probe_dir=self.folder)))
        site = {'op': 'create', 'id': 'east', 'name': '서울', 'vrf': 'edge', 'kind': 'revealnetwork', 'enabled': True,
                'local_cidr': '127.0.0.0/24', 'origin': 'http://127.0.0.1:9091', 'reason': '등록'}
        version = user.api('probe-settings', site)['items'][0]['version']
        self.db.execute("""INSERT INTO ipam.observation_scope(scope_id, source, vrf, network, evidence_type)
                           SELECT 'z' || lpad(i::text,3,'0'),'remote','edge',
                                  ('127.0.0.' || i::text || '/32')::cidr,'ARP' FROM generate_series(1,255) AS i""")
        query = 'probe-settings?vrf=edge'
        user.api(query + '&scope_after=bad!', status=422)
        first = user.api(query)
        validate('/api/v2/probe-settings', 'get', 200, first)
        self.assertEqual(len(first['scopes']), 256)
        self.assertEqual(first['next_scope'], 'z254')
        last = user.api(query + '&scope_after=' + first['next_scope'])
        self.assertIsNone(last['next_scope'])
        self.assertEqual([s['id'] for s in last['scopes']], ['z255'])
        link = {'op': 'create', 'id': 'z', 'name': '운영', 'vrf': 'edge', 'kind': 'arp', 'enabled': True,
                'local_cidr': '127.0.0.255/32', 'scope_id': 'z255', 'reason': '마지막 범위'}
        user.api('probe-settings', dict(link, local_cidr='127.0.0.254/32'), 422)
        linked = user.api('probe-settings', link)
        self.assertEqual(linked['items'][-1]['state'], 'pending')
        stop = user.api('probe-settings', dict(site, op='update', enabled=False, version=version))
        self.assertEqual([r['state'] for r in stop['items']], ['disabled', 'pending'])
        user.api('probe-settings', {'op': 'delete', 'id': 'east', 'vrf': 'edge', 'reason': '해제',
                                    'version': stop['items'][0]['version']})
        self.assertEqual([r['id'] for r in user.api(query)['items']], ['z'])

    def test_collection_lock_refuses_busy_write_without_audit(self):
        from api.probe_settings import LOCK_DOMAIN

        self.delegate()
        user = self.operator()
        link = {'op': 'create', 'id': 'z', 'name': '운영', 'vrf': 'edge', 'kind': 'arp', 'enabled': True,
                'local_cidr': '127.0.0.0/25', 'scope_id': 'a1', 'reason': '수집 중'}
        with self.db.transaction():
            self.db.execute("SELECT pg_advisory_xact_lock_shared(%s,hashtext('edge'))", (LOCK_DOMAIN,))
            self.assertEqual(user.api('probe-settings', link, 429)['code'], 'BUSY')
        self.assertFalse(user.api('probe-settings?vrf=edge')['history'])
        self.assertEqual(len(user.api('probe-settings', link)['history']), 1)

    def test_changed_vrf_before_dispatch_or_publication_skips_old_cycle(self):
        from psycopg.pq import TransactionStatus

        from ops import probes

        self.delegate()
        (self.folder / 'config.json').write_text(json.dumps(policy()))
        user = self.operator(self.enterContext(server(probe_dir=self.folder)))
        data = {'op': 'create', 'id': 'edge', 'name': '서울', 'vrf': 'edge', 'kind': 'revealnetwork', 'enabled': True,
                    'local_cidr': '127.0.0.0/24', 'origin': 'http://127.0.0.1:9091', 'reason': '등록'}
        user.api('probe-settings', data)
        original = probes._pinned
        with probes.connect() as db:
            for before in (1, 2, None):
                calls = []

                def interleave(conn, config, plan, *, calls=calls, before=before):
                    calls.append(plan.digest)
                    if len(calls) == before:
                        current = user.api('probe-settings?vrf=edge')['items'][0]
                        user.api('probe-settings', dict(data, op='update', version=current['version'], name=f'갱신 {before}'))
                    return original(conn, config, plan)

                def observe(*args):
                    self.assertEqual(db.info.transaction_status, TransactionStatus.IDLE)
                    return {'state': 'offline', 'checks': {}}

                with (patch.object(probes, '_pinned', side_effect=interleave),
                      patch.object(probes, 'observe', side_effect=observe) as check):
                    result = probes._collect_managed(db, probes.load_policy(self.folder, local=True))
                self.assertEqual(check.call_count, int(before != 1))
                self.assertEqual(bool(result), before is None)
                self.assertEqual((self.folder / 'latest-edge.json').exists(), before is None)
        self.assertEqual(user.api('probe-settings?vrf=edge')['items'][0]['state'], 'offline')

    def test_audit_rollback_read_only_and_csrf(self):
        self.delegate()
        user = self.operator()
        data = {'vrf': 'edge', 'op': 'create', 'id': 'lease', 'kind': 'lease', 'name': '임대', 'enabled': True,
                    'scope_id': 'l1', 'local_cidr': '127.0.0.128/25', 'reason': '임대 연결'}
        response = user.client.post('/api/v2/probe-settings', json=data, headers={'Origin': self.base})
        self.assertEqual(response.status_code, 403)
        with patch.dict(user.headers, {'X-Access-Revision': '0'}):
            user.api('probe-settings', data, 409)
        self.db.execute('''CREATE FUNCTION ipam.skip_config_audit() RETURNS trigger LANGUAGE plpgsql AS $$
                          BEGIN RETURN NULL; END $$; CREATE TRIGGER suppress BEFORE INSERT ON ipam.probe_audit
                          FOR EACH ROW EXECUTE FUNCTION ipam.skip_config_audit()''')
        self.assertEqual(user.api('probe-settings', data, 503)['code'], 'AUDIT_UNAVAILABLE')
        self.assertEqual(user.api('probe-settings?vrf=edge')['items'], [])
        self.db.execute('DROP TRIGGER suppress ON ipam.probe_audit')
        read_only = self.operator(self.enterContext(server(writes=False)))
        self.assertFalse(read_only.api('probe-settings?vrf=edge')['write_enabled'])
        read_only.api('probe-settings', data, 403)
        self.assertEqual(self.db.execute('SELECT count(*) FROM ipam.probe_audit').fetchone(), (0,))

    def test_simultaneous_writers_only_one_receipt_and_no_stale_aba(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        self.delegate()
        user = self.operator()
        create = {'vrf': 'edge', 'op': 'create', 'id': 'lan', 'kind': 'arp', 'name': '운영', 'enabled': True,
                      'scope_id': 'a1', 'local_cidr': '127.0.0.0/25', 'reason': '관측'}
        barrier = Barrier(2, timeout=5)

        def submit(data):
            barrier.wait()
            return user.client.post('/api/v2/probe-settings', json=data, headers=user.headers).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(submit, [create, create])), [200, 409])
            version = user.api('probe-settings?vrf=edge')['items'][0]['version']
            edits = [dict(create, op='update', name=label, version=version) for label in ('현장', '지점')]
            self.assertEqual(sorted(pool.map(submit, edits)), [200, 409])
        result = user.api('probe-settings?vrf=edge')
        self.assertEqual(len(result['history']), 2)
        removal = {'vrf': 'edge', 'op': 'delete', 'id': 'lan', 'version': result['items'][0]['version'], 'reason': '제거'}
        user.api('probe-settings', removal)
        new = user.api('probe-settings', create)
        user.api('probe-settings', removal, 409)
        self.assertNotEqual(new['items'][0]['version'], version)
        self.assertEqual(len(new['history']), 4)


@unittest.skipUnless(DOCKER, 'requires private PostgreSQL')
class SecureRegistry(unittest.TestCase):
    def test_https_token_rotation_and_origin_binding(self):
        import ssl

        import psycopg
        from nacl.public import PrivateKey

        from api import probes as model
        from api.probe_settings import entries, managed_plan
        from contracts.check_v2 import validate, validate_request
        from ops import accounts, probes
        from tests.test_account_tls import tls_material

        self.enterContext(private_db())
        tls = self.enterContext(tls_material())
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        private = PrivateKey.generate()
        cfg = policy()
        cfg['public_key'] = bytes(private.public_key).hex()
        cfg['services'][0]['ip'] = '10.0.0.2'
        cfg['gateways'][0]['cidr'] = '192.0.2.0/24'
        (folder / 'config.json').write_text(json.dumps(cfg))
        password = token_urlsafe(28)
        with psycopg.connect() as db:
            accounts.install(db)
            accounts.bootstrap(db, password)
            db.execute("INSERT INTO ipam.vrf(vrf,management_cidr) VALUES ('edge','10.0.0.0/24')")
        base = self.enterContext(server(tls=tls, single_operator=True, probe_dir=folder))
        user = self.enterContext(closing(Browser(base, verify=ssl.create_default_context(cafile=str(tls[0])))))
        user.login('access', password)
        user.headers['X-Access-Revision'] = str(user.api('session')['revision'])
        first, replacement = token_urlsafe(31), token_urlsafe(31)
        body = {'op': 'create', 'id': 'office', 'name': '회선', 'vrf': 'edge', 'kind': 'revealnetwork', 'enabled': True,
                    'local_cidr': '10.0.0.0/24', 'origin': 'https://192.0.2.1:9091', 'reason': '설치'}
        user.api('probe-settings', body, 422)
        user.api('probe-settings', dict(body, token=first, reason=first), 422)
        user.api('probe-settings', dict(body, token=first, origin='https://192.0.3.1:9091'), 422)

        def save(data, expected):
            validate_request('/api/v2/probe-settings', data)
            response = user.api('probe-settings', data)
            validate('/api/v2/probe-settings', 'post', 200, response)
            row, = response['items']
            self.assertTrue(row['has_token'])
            self.assertNotIn('sealed', row)
            plan = model.load_policy(folder, local=False)
            with psycopg.connect() as db:
                records = entries(db, 'edge')
                site, = managed_plan(plan, 'edge', records).sites
                for text in (json.dumps(response), json.dumps(user.api('probe-settings?vrf=edge')),
                             str(db.execute('TABLE ipam.probe_audit').fetchall()), str(db.execute('TABLE ipam.probe').fetchall())):
                    self.assertFalse(any(key in text for key in (first, replacement)))
                with patch.dict('os.environ', IPATLAS_COLLECTOR_PRIVATE_KEY=bytes(private).hex()):
                    self.assertTrue(probes.open_token(plan, site, records[0].sealed) == expected)
            return row['version']

        version = save(dict(body, token=first), first)
        edit = dict(body, op='update', version=version, name='동부')
        edit['version'] = save(edit, first)
        changed = dict(edit, origin='https://192.0.2.2:9091')
        user.api('probe-settings', changed, 422)
        save(dict(changed, token=replacement), replacement)
        self.assertEqual([h['token_changed'] for h in user.api('probe-settings?vrf=edge')['history']], [True, False, True])
