"""Offline Chromium coverage of the Probe settings view, independent of live routing."""
import os
import unittest
from pathlib import Path

from playwright.sync_api import sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'
BASE = 'http://127.0.0.1/'
VERSION = '7f13855b-2d96-4230-8d61-d27093480a8e'
HTML = '''<!doctype html><html lang="ko"><meta charset="utf-8">
<link rel="stylesheet" href="/live.css">
<body><div class="console"><aside id="rail"></aside><header class="bar"></header>
<main id="main"><section id="probe-settings" hidden aria-label="Probe 관리"></section></main>
</div></body></html>'''

# Hold completion at the same callback boundary as live.js; never contact a collector or an API.
MOUNT = r'''async session => {
  const {mountProbeSettings} = await import('/probe_settings.js');
  const validIP = s => typeof s === 'string' && s.split('.').length === 4 &&
    s.split('.').every(n => /^(0|[1-9]\d{0,2})$/.test(n) && +n <= 255);
  const number = ip => ip.split('.').reduce((x, y) => x * 256 + Number(y), 0);
  function network(s) {
    if (typeof s !== 'string') return null;
    const [ip, bits, ...tail] = s.split('/');
    return !tail.length && validIP(ip) && /^(0|[1-9]\d?)$/.test(bits) && +bits <= 32 &&
      number(ip) % (2 ** (32 - bits)) === 0 ? {ip, bits: +bits} : null;
  }
  function contains(scope, cidr) {
    const a = network(scope), b = network(cidr);
    return !!a && !!b && b.bits >= a.bits && number(b.ip) >= number(a.ip) &&
      number(b.ip) < number(a.ip) + 2 ** (32 - a.bits);
  }
  window.owner = new AbortController();
  window.calls = [];
  window.monitored = false;
  mountProbeSettings(document.querySelector('#probe-settings'), {
    vrf: 'east', session, signal: owner.signal, validIP, contains, network,
    monitor: () => { window.monitored = true; },
    node: (tag, text = '', style = '') => Object.assign(document.createElement(tag),
      {textContent: text, className: style}),
    stamp: iso => iso ? iso.slice(11, 19) + ' UTC' : '기록 없음',
    requireData: ok => { if (!ok) throw new Error('Invalid response'); },
    api(channel, path, params, done, error, payload) {
      calls.push(structuredClone({channel, path, params, payload: payload ?? null}));
      window.reply = done;
      window.fail = status => error('untrusted error', 'TEST', status);
    },
  });
}'''


def settings(**overrides):
    return {'as_of': '2026-03-28T05:12:30Z', 'vrf': 'east', 'management_cidr': '10.8.0.0/16',
                'write_enabled': True, 'local': False, 'gateways': [{'cidr': '192.0.2.0/24', 'port': 8443}],
                'services': [{'ip': '10.8.4.5', 'port': 443}], 'networks': ['10.8.4.0/24'],
                'next_scope': None, 'scopes': [{'id': 'a1', 'kind': 'arp', 'network': '10.8.1.0/24'},
                        {'id': 'l1', 'kind': 'lease', 'network': '10.8.2.0/24'}],
                'items': [{'id': 'hq', 'name': '본사 <svg>', 'kind': 'revealnetwork', 'local_cidr': '10.8.4.0/24',
                            'enabled': True, 'version': VERSION, 'origin': 'https://192.0.2.5:8443', 'scope_id': None,
                            'has_token': True, 'state': 'ready', 'last_at': '2026-03-28T05:10:00Z'}],
                'history': [{'at': '2026-03-27T13:00:00Z', 'actor': 'operator', 'id': 'hq', 'kind': 'revealnetwork',
                              'op': 'create', 'reason': '장비 등록 <img src=x>', 'token_changed': True}]} | overrides


class ProbeSettingsView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.errors = []
        self.page = page = self.browser.new_page(offline=True, service_workers='block')
        self.addCleanup(page.close)
        page.set_default_timeout(2500)
        page.on('pageerror', self.errors.append)
        page.on('console', lambda msg: self.errors.append(msg.text) if msg.type == 'error' else None)
        self.confirmations = []
        self.accept = False
        page.on('dialog', self.confirm)
        page.route('**/*', self.serve)
        page.goto(BASE)
        self.root = page.get_by_role('region', name='Probe 관리')

    def serve(self, route):
        url = route.request.url
        if url == BASE:
            route.fulfill(content_type='text/html', body=HTML)
        elif url in {BASE + name for name in ('live.css', 'metrics.js', 'probe_settings.js', 'probe_settings.css')}:
            route.fulfill(path=PORTAL / url.removeprefix(BASE))
        else:
            self.errors.append(url)
            route.abort()

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def mount(self, data=None, **session):
        self.assertTrue((PORTAL / 'probe_settings.js').is_file(), 'missing Probe settings module')
        self.page.evaluate(MOUNT, {'probe_vrfs': ['east'], 'probes': True} | session)
        if data is not None:
            self.page.evaluate('reply', data)

    def calls(self):
        return self.page.evaluate('calls')

    def test_vrf_inventory_and_history(self):
        self.mount(settings())
        self.assertEqual(self.calls(), [{'channel': 'probe-settings', 'path': 'probe-settings',
                                             'params': {'vrf': 'east'}, 'payload': None}])
        self.assertTrue(self.root.is_visible())
        self.assertEqual(self.page.locator('link[href="/probe_settings.css"]').count(), 1)
        for text in ('east', '10.8.0.0/16', '05:12:30 UTC', '본사 <svg>', 'RevealNetwork', '10.8.4.0/24',
                     '준비됨', '05:10:00 UTC', '10.8.4.5:443', '192.0.2.0/24', '8443', '변경 이력',
                     '13:00:00 UTC', 'operator', '장비 등록 <img src=x>', '토큰 변경'):
            self.assertIn(text, self.root.inner_text())
        self.assertEqual(self.root.locator('svg, img, a').count(), 0)
        self.root.get_by_role('button', name='지점 감시').click()
        self.assertTrue(self.page.evaluate('monitored'))

    def test_authorization_and_response_binding(self):
        self.mount(probe_vrfs=['west'])
        self.assertEqual(self.calls(), [])
        self.assertIn('권한', self.root.inner_text())
        self.mount(probes=False)
        self.assertTrue(self.page.locator('#ps-refresh').is_disabled())
        self.assertNotIn('지점 감시', self.root.inner_text())
        for invalid in (settings(vrf='west'), settings(local=None), settings(write_enabled='yes'),
                        settings(management_cidr='10.8.1.0/16'), settings(history=[{}]),
                        settings(items=[dict(settings()['items'][0], version=None)])):
            self.page.evaluate('reply', invalid)
            self.assertNotIn('본사', self.root.inner_text())
            self.assertNotIn('operator', self.root.inner_text())
            self.assertIn('확인', self.root.inner_text())
            self.page.click('#ps-refresh')
        self.page.evaluate('reply', settings(write_enabled=False))
        self.assertIn('읽기 전용', self.root.inner_text())
        self.assertIn('본사', self.root.inner_text())
        self.assertEqual(self.root.locator('#ps-add:enabled, [data-edit]:enabled, [data-delete]:enabled').count(), 0)
        self.page.click('#ps-refresh')
        self.page.evaluate('fail(403)')
        self.assertNotIn('본사', self.root.inner_text())
        self.assertIn('권한', self.root.inner_text())
        self.assertNotIn('untrusted', self.root.inner_text())

    def confirm(self, dialog):
        self.confirmations.append(dialog.message)
        dialog.accept() if self.accept else dialog.dismiss()

    def add_site(self):
        page = self.page
        self.assertTrue(page.locator('#ps-add').is_enabled())
        page.click('#ps-add')
        page.select_option('#ps-kind', 'revealnetwork')
        page.fill('#ps-id', 'branch')
        page.fill('#ps-name', '송파 지점')
        page.fill('#ps-cidr', '10.8.6.0/25')
        page.fill('#ps-origin', 'https://192.0.2.8:8443')
        page.check('#ps-enabled')

    def test_create_revealnetwork_confirm_and_clear(self):
        page = self.page
        data = settings(items=[], history=[])
        self.mount(data)
        self.assertIn('등록된 Probe가 없습니다', self.root.inner_text())
        self.add_site()
        self.assertIn('10.8.4.0/24', page.eval_on_selector('#ps-cidr', 'e => [...e.list.options].map(o => o.value)'))
        self.assertEqual(page.get_attribute('#ps-token', 'type'), 'password')
        self.assertIn('변경 사유', self.root.aria_snapshot())
        page.fill('#ps-reason', '지점 개설')
        page.click('#ps-save')  # missing token
        self.assertEqual(self.confirmations, [])
        page.fill('#ps-token', 'synthetic-new-secret')
        page.fill('#ps-reason', '   ')
        page.click('#ps-save')
        self.assertEqual(self.confirmations, [])
        page.fill('#ps-reason', '지점 개설')
        page.click('#ps-save')  # cancel
        self.assertEqual(len(self.calls()), 1)
        self.assertEqual(len(self.confirmations), 1)
        for label in ('branch', 'east', '활성', '등록', '지점 개설'):
            self.assertIn(label, self.confirmations[0])
        self.assertNotIn('synthetic-new-secret', self.confirmations[0])
        self.accept = True
        saved = page.query_selector('#ps-token')
        page.click('#ps-save')
        self.assertEqual(saved.input_value(), '')
        self.assertTrue(page.locator('#ps-refresh').is_disabled())
        self.assertFalse(page.locator('#ps-save:enabled').count())
        fields = {'id': 'branch', 'name': '송파 지점', 'kind': 'revealnetwork', 'origin': 'https://192.0.2.8:8443',
                      'local_cidr': '10.8.6.0/25', 'enabled': True}
        payload = dict(op='create', vrf='east', reason='지점 개설', token='synthetic-new-secret', **fields)
        self.assertEqual(self.calls()[1:], [{'channel': 'probe-settings', 'path': 'probe-settings', 'params': None,
                                                'payload': payload}])
        data['items'].append(dict(**fields, has_token=True, scope_id=None, version=VERSION, state='pending', last_at=None))
        data['history'].append({'at': data['as_of'], 'id': 'branch', 'actor': 'kim', 'op': 'create',
                                    'kind': 'revealnetwork', 'reason': '지점 개설', 'token_changed': True})
        page.evaluate('reply', data)
        self.assertIn('송파 지점', self.root.inner_text())
        self.assertIn('지점 개설', self.root.inner_text())
        self.assertIn('수집 대기', self.root.inner_text())
        self.assertNotIn('synthetic-new-secret', page.content())
        self.assertTrue(page.locator('#ps-add').is_enabled())
        self.assertEqual(len(self.calls()), 2)

    def test_exact_origin_gateway_pair_and_installation_scope(self):
        self.mount(settings(gateways=[{'cidr': '192.0.2.0/24', 'port': 8443},
                                      {'cidr': '198.51.100.8/32', 'port': 443}]))
        self.add_site()
        page = self.page
        page.fill('#ps-reason', '신규 등록')
        for origin in ('http://192.0.2.8:8443', 'https://192.0.2.8:8443/', 'https://192.0.2.8:8443?x',
                       'https://192.0.2.8:8443#x', 'https://user@192.0.2.8:8443', 'https://host:8443',
                       'https://192.0.2.08:8443', 'https://192.0.2.8:08443', 'https://192.0.2.8:443',
                       'https://198.51.100.9:443', 'https://192.0.2.8', ' https://192.0.2.8:8443'):
            page.fill('#ps-origin', origin)
            page.fill('#ps-token', 'sample-input-for-form')
            page.click('#ps-save')
            self.assertEqual(self.confirmations, [], origin)
            self.assertIn('게이트웨이', page.get_by_role('alert').inner_text())
        page.fill('#ps-origin', 'https://198.51.100.8:443')
        page.fill('#ps-token', 'sample-input-for-form')
        for cidr in ('10.8.1.7/24', '10.8.0.0/15', '10.9.0.0/24', '10.8.1.0/33'):
            page.fill('#ps-cidr', cidr)
            page.click('#ps-save')
            self.assertEqual(self.confirmations, [], cidr)
            self.assertIn('CIDR', page.get_by_role('alert').inner_text())
        page.fill('#ps-cidr', '10.8.255.0/24')
        for value in ('hq', '1abc', 'ab cd'):
            page.fill('#ps-id', value)
            page.click('#ps-save')
            self.assertEqual(self.confirmations, [])
        page.fill('#ps-id', 'east_b')
        self.accept = True
        page.click('#ps-save')
        self.assertEqual(len(self.calls()), 2)
        self.assertEqual(self.calls()[-1]['payload']['origin'], 'https://198.51.100.8:443')

    def test_local_loopback_only_and_no_token(self):
        page = self.page
        self.mount(settings(local=True, items=[], history=[], services=[], management_cidr='127.0.0.0/8',
                            networks=[], scopes=[], gateways=[{'cidr': '127.0.0.0/8', 'port': 8080},
                                                            {'cidr': '192.0.2.0/24', 'port': 8080}]))
        self.add_site()
        self.assertEqual(page.locator('#ps-token').count(), 0)
        page.fill('#ps-cidr', '127.0.0.0/24')
        page.fill('#ps-reason', '로컬 시험')
        self.accept = True
        for origin in ('https://127.0.0.1:8080', 'http://192.0.2.4:8080', 'http://127.1:8080'):
            page.fill('#ps-origin', origin)
            page.click('#ps-save')
            self.assertEqual(len(self.calls()), 1)
        page.fill('#ps-origin', 'http://127.0.0.1:8080')
        page.press('#ps-reason', 'Enter')
        self.assertEqual(len(self.calls()), 2)
        self.assertEqual(self.calls()[-1]['payload'], {'op': 'create', 'vrf': 'east', 'id': 'branch', 'name': '송파 지점',
                         'kind': 'revealnetwork', 'origin': 'http://127.0.0.1:8080', 'local_cidr': '127.0.0.0/24',
                         'enabled': True, 'reason': '로컬 시험'})

    def test_cancel_abort_and_late_callback(self):
        page = self.page
        self.mount(settings())
        for action in ('cancel', 'escape', 'abort'):
            self.add_site()
            page.fill('#ps-token', 'discard')
            page.fill('#ps-reason', '폐기')
            old = page.query_selector('#ps-token')
            page.evaluate("window.oldSave = document.querySelector('#ps-save')")
            if action == 'abort':
                page.evaluate('owner.abort()')
            elif action == 'escape':
                page.keyboard.press('Escape')
            else:
                page.click('#ps-cancel')
            self.assertEqual(old.input_value(), '')
            if action != 'abort':
                self.assertTrue(page.evaluate("document.activeElement.id === 'ps-add'"))
            page.evaluate('oldSave.click()')
            self.assertFalse(self.confirmations)
            self.assertEqual(len(self.calls()), 1)
        self.mount()
        page.evaluate('owner.abort()')
        page.evaluate('reply', settings())
        self.assertFalse(page.locator('[data-edit]').count())
        self.assertNotIn('본사', page.inner_text('body'))

    def test_passive_kinds_bind_only_matching_registered_scope(self):
        page = self.page
        data = settings()
        data['scopes'].extend([{'id': 'a2', 'kind': 'arp', 'network': '10.8.8.0/24'},
                               {'id': 'other', 'kind': 'arp', 'network': '10.9.0.0/24'}])
        self.mount(data)
        self.add_site()
        page.fill('#ps-token', 'discard')
        token = page.query_selector('#ps-token')
        self.assertEqual(page.locator('#ps-kind option').count(), 3)
        for kind, scopes in [('arp', ['a1', 'a2']), ('lease', ['l1'])]:
            page.select_option('#ps-kind', kind)
            self.assertEqual(token.input_value(), '')
            self.assertEqual(page.locator('#ps-token, #ps-origin').count(), 0)
            self.assertIn('수집', self.root.inner_text())
            self.assertEqual(page.eval_on_selector('#ps-scope', 'e => [...e.options].map(o => o.value).filter(Boolean)'), scopes)
            page.select_option('#ps-scope', scopes[-1])
            self.assertFalse(page.locator('#ps-cidr').is_editable())
            self.assertEqual(page.input_value('#ps-cidr'), '10.8.8.0/24' if kind == 'arp' else '10.8.2.0/24')
        page.fill('#ps-reason', '임대 연동')
        self.accept = True
        page.click('#ps-save')
        self.assertEqual(len(self.calls()), 2)
        self.assertEqual(self.calls()[-1]['payload'], {'op': 'create', 'vrf': 'east', 'id': 'branch', 'name': '송파 지점',
                         'kind': 'lease', 'scope_id': 'l1', 'local_cidr': '10.8.2.0/24', 'enabled': True, 'reason': '임대 연동'})

    def test_page_to_passive_kind_and_keep_link_outside_first_page(self):
        page = self.page
        data = settings(scopes=[{'id': f'a{i:03}', 'kind': 'arp', 'network': f'10.8.{i}.0/24'}
                                for i in range(256)], next_scope='a255')
        self.mount(data)
        page.click('#ps-add')
        self.assertTrue(page.locator('#ps-kind option[value=lease]').is_enabled())
        page.select_option('#ps-kind', 'lease')
        page.fill('#ps-id', 'tail')
        page.fill('#ps-name', '마지막 원천')
        page.click('#ps-next')
        self.assertEqual(self.calls()[-1]['params'], {'vrf': 'east', 'scope_after': 'a255'})
        page.evaluate('reply', settings(scopes=[{'id': 'end', 'kind': 'lease', 'network': '10.8.0.1/32'}]))
        page.select_option('#ps-scope', 'end')
        self.assertEqual(page.input_value('#ps-cidr'), '10.8.0.1/32')
        self.assertEqual(page.input_value('#ps-name'), '마지막 원천')
        page.check('#ps-enabled')
        page.fill('#ps-reason', '연결')
        self.accept = True
        page.click('#ps-save')
        self.assertEqual(self.calls()[-1]['payload']['scope_id'], 'end')
        data['items'].append({'id': 'tail', 'name': '마지막 원천', 'enabled': True, 'kind': 'lease', 'origin': None,
                              'scope_id': 'end', 'local_cidr': '10.8.0.1/32', 'has_token': False, 'state': 'pending',
                              'version': VERSION, 'last_at': None})
        page.evaluate('reply', data)
        page.click('[data-edit=tail]')
        self.assertEqual(page.input_value('#ps-scope'), 'end')
        self.assertEqual(page.input_value('#ps-cidr'), '10.8.0.1/32')
        page.click('#ps-next')
        page.click('#ps-cancel')
        page.click('[data-edit=hq]')
        page.evaluate('reply', settings(vrf='west'))
        self.assertEqual(page.input_value('#ps-id'), 'hq')
        self.assertEqual(page.get_by_role('alert').inner_text(), '')

    def test_missing_gateway_only_blocks_revealnetwork(self):
        page = self.page
        arp = settings()['scopes'][0]
        self.mount(settings(gateways=[], services=[], scopes=[arp]), probes=False)
        self.assertIn('수집기 정책', self.root.inner_text())
        self.assertTrue(page.locator('#ps-add').is_enabled())
        page.click('#ps-add')
        self.assertEqual(page.input_value('#ps-kind'), 'arp')
        self.assertTrue(page.locator('#ps-kind option[value=revealnetwork]').is_disabled())
        self.assertTrue(page.locator('#ps-kind option[value=lease]').is_disabled())
        page.fill('#ps-id', 'neighbor')
        page.fill('#ps-name', '동부 ARP')
        page.fill('#ps-reason', '연결 등록')
        self.accept = True
        page.click('#ps-save')
        self.assertEqual(len(self.calls()), 1)
        page.select_option('#ps-scope', 'a1')
        page.uncheck('#ps-enabled')
        page.click('#ps-save')
        self.assertEqual(self.calls()[-1]['payload'], {'op': 'create', 'vrf': 'east', 'id': 'neighbor', 'name': '동부 ARP',
                         'kind': 'arp', 'scope_id': 'a1', 'local_cidr': '10.8.1.0/24', 'enabled': False, 'reason': '연결 등록'})

    def test_edit_toggles_pinned_version_preserves_token(self):
        page = self.page
        data = settings()
        self.mount(data)
        self.assertTrue(page.locator('[data-edit=hq]').is_visible())
        page.click('[data-edit=hq]')
        self.assertTrue(page.locator('#ps-id').is_disabled())
        self.assertTrue(page.locator('#ps-kind').is_disabled())
        self.assertEqual(page.input_value('#ps-id'), 'hq')
        self.assertEqual(page.input_value('#ps-name'), '본사 <svg>')
        self.assertEqual(page.input_value('#ps-cidr'), '10.8.4.0/24')
        self.assertEqual(page.input_value('#ps-origin'), 'https://192.0.2.5:8443')
        self.assertEqual(page.input_value('#ps-token'), '')
        self.assertTrue(page.is_checked('#ps-enabled'))
        page.fill('#ps-name', '본사')
        page.uncheck('#ps-enabled')
        page.fill('#ps-reason', '점검 시작')
        self.accept = True
        page.click('#ps-save')
        self.assertIn('비활성', self.confirmations[-1])
        expected = {'op': 'update', 'vrf': 'east', 'id': 'hq', 'name': '본사', 'version': VERSION,
                        'kind': 'revealnetwork', 'origin': 'https://192.0.2.5:8443', 'local_cidr': '10.8.4.0/24',
                        'enabled': False, 'reason': '점검 시작'}
        self.assertEqual(self.calls()[-1]['payload'], expected)
        version = 'a293b37a-ad6b-4dbb-9573-0600def2172a'
        data['items'][0].update(enabled=False, state='disabled', name='본사', version=version)
        page.evaluate('reply', data)
        self.assertIn('비활성', self.root.inner_text())
        page.click('[data-edit=hq]')
        page.check('#ps-enabled')
        page.fill('#ps-reason', '점검 완료')
        page.fill('#ps-origin', 'https://192.0.2.6:8443')
        page.click('#ps-save')
        self.assertEqual(len(self.calls()), 2)
        page.fill('#ps-token', 'synthetic-new-secret')
        page.click('#ps-save')
        self.assertEqual(self.calls()[-1]['payload'], dict(expected, version=version, enabled=True,
                         origin='https://192.0.2.6:8443', reason='점검 완료', token='synthetic-new-secret'))
        self.assertNotIn('synthetic-new-secret', self.confirmations[-1])

    def test_passive_update_selects_registered_scope_and_rebinds_cidr(self):
        data = settings(gateways=[])
        data['scopes'].append({'id': 'a2', 'kind': 'arp', 'network': '10.8.3.0/24'})
        data['items'][0].update(id='edge', name='동부 지점', kind='arp', origin=None, scope_id='a2',
                                has_token=False, local_cidr='10.8.3.0/24', state='received')
        self.mount(data)
        page = self.page
        page.click('[data-edit=edge]')
        self.assertEqual(page.input_value('#ps-scope'), 'a2')
        self.assertEqual(page.input_value('#ps-cidr'), '10.8.3.0/24')
        page.select_option('#ps-scope', 'a1')
        page.fill('#ps-reason', '연결 변경')
        self.accept = True
        page.click('#ps-save')
        self.assertEqual(self.calls()[-1]['payload'], {'op': 'update', 'vrf': 'east', 'id': 'edge', 'name': '동부 지점',
                         'kind': 'arp', 'scope_id': 'a1', 'local_cidr': '10.8.1.0/24', 'enabled': True, 'reason': '연결 변경',
                         'version': VERSION})

    def test_delete_requires_reason_and_confirmation(self):
        self.mount(settings())
        page = self.page
        self.assertTrue(page.locator('[data-delete=hq]').is_visible())
        page.click('[data-delete=hq]')
        self.assertFalse(page.locator('#ps-token, #ps-id, #ps-origin').count())
        self.assertIn('본사 <svg>', page.inner_text('#ps-editor'))
        self.assertIn('hq', page.inner_text('#ps-editor'))
        page.click('#ps-save')
        self.assertEqual(self.confirmations, [])
        page.fill('#ps-reason', '장비 철거')
        page.click('#ps-save')
        self.assertEqual(len(self.calls()), 1)
        for text in ('삭제', 'east', 'hq', '장비 철거'):
            self.assertIn(text, self.confirmations[-1])
        self.accept = True
        page.click('#ps-save')
        self.assertEqual(self.calls()[-1]['payload'], {'op': 'delete', 'id': 'hq', 'vrf': 'east', 'version': VERSION,
                                                         'reason': '장비 철거'})
        page.evaluate('reply', settings(items=[], history=[]))
        self.assertNotIn('본사', self.root.inner_text())
        self.assertEqual(len(self.calls()), 2)

    def test_rejected_or_uncertain_write_requires_explicit_read_only_recovery(self):
        data = settings()
        data['items'][0]['has_token'] = False
        self.mount(data)
        page = self.page
        self.accept = True
        for outcome, message in ((409, '충돌'), (403, '권한'), (None, '저장 여부'), (503, '저장 여부'),
                                 ({}, '저장 여부'), (settings(vrf='west'), '저장 여부'),
                                 (settings(items=[]), '저장 여부'), (settings(), '저장 여부')):
            calls = self.calls()
            page.click('[data-edit=hq]')
            page.fill('#ps-reason', '인증 정보 설정')
            page.click('#ps-save')  # no existing token
            self.assertEqual(self.calls(), calls)
            page.fill('#ps-token', 'synthetic-only-once')
            page.click('#ps-save')
            self.assertEqual(len(self.calls()), len(calls) + 1)
            self.assertEqual(self.calls()[-1]['payload']['token'], 'synthetic-only-once')
            if isinstance(outcome, dict):
                page.evaluate('reply', outcome)
            else:
                page.evaluate('status => fail(status)', outcome)
            status = page.locator('#ps-status').inner_text()
            self.assertIn(message, status)
            self.assertNotIn('untrusted', status)
            self.assertNotIn('synthetic-only-once', page.content())
            self.assertFalse(self.root.locator('#ps-save, #ps-add, [data-edit], [data-delete], #ps-token').count())
            self.assertEqual(len(self.calls()), len(calls) + 1)
            page.click('#ps-refresh')
            self.assertEqual(self.calls()[-1], calls[0])
            page.evaluate('reply', data)
            self.assertEqual(len(self.calls()), len(calls) + 2)
            self.assertTrue(page.get_by_role('button', name='지점 감시').is_enabled())

    def test_phone_layout_long_labels_and_usable_controls(self):
        page = self.page
        page.set_viewport_size({'width': 320, 'height': 720})
        data = settings()
        data['items'][0]['name'] = '지' * 40
        data['history'][0]['reason'] = 'a' * 256
        data['scopes'][0]['id'] = 'a' * 32
        self.mount(data)

        def check_width():
            self.assertTrue(page.evaluate('document.documentElement.scrollWidth <= 320'))
            self.assertEqual(self.root.evaluate('''root => Array.from(root.querySelectorAll('*')).filter(e => {
              const r = e.getBoundingClientRect();
              return r.width && (r.left < 0 || r.right > 320 ||
                (!e.matches('input,select,option') && e.clientWidth && e.scrollWidth > e.clientWidth + 1));
            }).map(e => e.id || e.className || e.tagName)'''), [])

        check_width()
        page.click('[data-edit=hq]')
        check_width()
        self.assertGreater(page.locator('#ps-origin').bounding_box()['width'], 210)
        self.assertGreaterEqual(page.locator('#ps-save').bounding_box()['height'], 42)
        page.click('#ps-cancel')
        page.click('#ps-add')
        page.select_option('#ps-kind', 'arp')
        page.select_option('#ps-scope', 'a' * 32)
        check_width()
        page.click('#ps-cancel')
        page.click('[data-delete=hq]')
        check_width()
        page.click('#ps-cancel')
        self.assertTrue(page.evaluate("document.activeElement.dataset.delete === 'hq'"))

    def test_stop_after_gateway_removed_and_no_retarget_of_entered_token(self):
        page = self.page
        data = settings(gateways=[{'cidr': '192.0.2.8/32', 'port': 8443}])
        data['items'][0]['state'] = 'unavailable'
        self.mount(data)
        self.accept = True
        page.click('[data-edit=hq]')
        page.fill('#ps-token', 'a' * 24)
        page.fill('#ps-origin', 'https://192.0.2.8:8443')
        self.assertEqual(page.input_value('#ps-token'), '')
        page.click('#ps-cancel')
        page.click('[data-edit=hq]')
        page.uncheck('#ps-enabled')
        page.fill('#ps-reason', '허용 범위 조정')
        page.click('#ps-save')
        self.assertFalse(self.calls()[-1]['payload']['enabled'])
        self.assertNotIn('token', self.calls()[-1]['payload'])

    def test_invalid_token_and_duplicate_secret_never_reach_confirmation(self):
        page = self.page
        self.mount(settings())
        self.add_site()
        for value, reason in [('short', '짧음'), ('a' * 513, '길이 초과'), ('x' * 20, '기록 ' + 'x' * 20)]:
            page.fill('#ps-token', value)
            page.fill('#ps-reason', reason)
            page.click('#ps-save')
            self.assertEqual(self.confirmations, [])
            self.assertIn('토큰', page.get_by_role('alert').inner_text())
        self.assertEqual(len(self.calls()), 1)

    def test_guidance_and_explicit_token_rotation(self):
        page = self.page
        self.mount(settings())
        self.assertIn('즉시', self.root.inner_text())
        page.click('[data-edit=hq]')
        page.fill('#ps-token', 'synthetic-rotate-once')
        page.fill('#ps-reason', '정기 교체')
        self.accept = True
        page.click('#ps-save')
        self.assertIn('토큰 변경', self.confirmations[-1])
        self.assertNotIn('synthetic-rotate-once', self.confirmations[-1])
        self.assertEqual(self.calls()[-1]['payload']['token'], 'synthetic-rotate-once')
        page.evaluate('owner.abort()')
        page.evaluate('reply', settings())
        page.evaluate('fail(409)')
        self.assertNotIn('충돌', page.inner_text('body'))
        self.assertNotIn('본사', page.inner_text('body'))
        self.assertEqual(len(self.calls()), 2)

    def test_no_display_of_unsafe_or_missing_destination(self):
        page = self.page
        data = settings()
        data['items'][0].update(origin='https://hidden@192.0.2.5:8443')
        self.mount(data)
        self.assertNotIn('hidden', self.root.inner_text())
        self.assertFalse(page.locator('[data-edit]').count())
        page.click('#ps-refresh')
        data['items'][0].update(origin=None, state='unavailable')
        page.evaluate('reply', data)
        self.assertIn('확인 불가', self.root.inner_text())
        self.assertNotIn('null', self.root.inner_text())


if __name__ == '__main__':
    unittest.main()
