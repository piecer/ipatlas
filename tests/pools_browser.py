"""Offline pool boundary checks and manager/reviewer UI on an isolated database."""
import os
import re
import unittest
from ipaddress import IPv4Network

from tests.pool_tree_view import PORTAL, leaf, pool
from tests.test_pools import AREA, sandbox


class PoolScopes(unittest.TestCase):
    """Mount the shipped pool module with the parent callbacks, without a server."""

    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright

        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        cls.addClassCleanup(browser.close)
        page = cls.page = browser.new_page(offline=True, service_workers='block')
        page.set_default_timeout(2000)
        cls.errors = []
        page.on('pageerror', lambda error: cls.errors.append(error.name))
        origin = 'https://atlas.invalid'
        page.route(origin + '/', lambda r: r.fulfill(path=PORTAL / 'live.html'))
        page.route(origin + '/*.{css,js}', lambda r: r.fulfill(path=PORTAL / r.request.url.rsplit('/', 1)[-1]))
        page.route(origin + '/live.js', lambda r: r.fulfill(content_type='text/javascript', body=''))
        page.goto(origin + '/')
        page.evaluate(r'''async () => {
            const {mountPools} = await import('/pools.js');
            const {actions} = await import('/change_receipt.js');
            const {timeKey} = await import('/metrics.js');
            const numericIP = ip => ip.split('.').reduce((v, n) => v * 256 + Number(n), 0);
            function network(cidr) {
                if (typeof cidr !== 'string' || !/^(?:\d+\.){3}\d+\/(?:[0-9]|[12]\d|3[012])$/.test(cidr)) return null;
                const [ip, suffix] = cidr.split('/'), bits = Number(suffix);
                if (!ip.split('.').every(n => +n < 256 && String(+n) === n) || numericIP(ip) % 2 ** (32 - bits)) return null;
                return {ip, bits};
            }
            const intersects = (a, b) => {
                const x = network(a), y = network(b);
                return !!x && !!y && numericIP(x.ip) < numericIP(y.ip) + 2 ** (32 - y.bits) &&
                    numericIP(y.ip) < numericIP(x.ip) + 2 ** (32 - x.bits);
            };
            window.draw = ({data, scope, registration, appliedPool}) => {
                window.previews = []; window.reads = []; window.reply = null;
                mountPools({vrf: 'core', session: {vrf_scopes: {core: scope}, write_enabled: true},
                    actions, registration, appliedPool, network, numericIP, intersects, timeKey, canRequest: true,
                    node: (tag, text = '', className = '') => Object.assign(document.createElement(tag), {textContent: text, className}),
                    requireData: ok => { if (!ok) throw new Error('Invalid response'); },
                    retire: () => document.getElementById('pools').replaceChildren(),
                    stamp: s => s, cancel: () => {}, changeNotes: () => ({ticket: 'NET-1', reason: '시험'}),
                    previewPool: body => previews.push(body),
                    api: (channel, path, params, done) => { reads.push(params); done(structuredClone(reply ?? data)); }
                });
            };
        }''')

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def draw(self, scope, pools=(), *, registration=None, applied=None, **changes):
        data = {'vrf': 'core', 'scope': scope, 'as_of': '2026-12-17T16:00:00Z', 'policy_version': 3,
                'pools': pools, 'history': [], 'legacy': [], 'departments': [{'code': 'DEV', 'name': '개발팀'}]} | changes
        self.page.evaluate('draw', {'scope': scope, 'registration': registration, 'appliedPool': applied, 'data': data})
        return data

    def rejected(self):
        self.assertIn('대역 원장 응답', self.page.locator('#message').text_content())
        self.assertEqual(self.page.locator('#pools > *').count(), 0)
        self.assertEqual(self.page.evaluate('previews'), [])

    def test_canonical_scope_and_root_at_every_prefix(self):
        p = self.page
        for bits in range(33):
            net = IPv4Network(('255.255.255.255', bits), strict=False)
            cidr = str(net)
            with self.subTest(cidr=cidr):
                self.draw(cidr)
                self.assertEqual(p.locator('#message').text_content(), '')
                self.assertEqual(p.locator('#pool-cidr').input_value(), cidr)
                self.assertTrue(p.locator('#pool-preview').is_enabled())
                self.assertTrue(IPv4Network(p.locator('#pool-cidr').get_attribute('placeholder')).subnet_of(net))
                self.assertIn('개별 IP를 만들지 않습니다', p.locator('#pool-impact').text_content())
                self.draw(cidr, [pool(cidr, '경계', [leaf(cidr, 'FREE')])])
                self.assertEqual(p.locator('#message').text_content(), '')
                self.assertIn(f'{net.num_addresses:,}개 주소', p.locator('.ptree-hero').text_content())
                self.assertEqual(p.locator('#pool-free').input_value(), cidr)
                self.assertEqual(p.locator('#pool-preview').is_enabled(), bits >= 16)
                self.assertEqual(p.locator('#pool-block option').count(), 0)
                self.assertEqual(p.locator('#pool-action option[value=POOL_SPLIT]').count(), int(bits != 32))
                self.assertEqual(p.locator('#pool-action option[value=POOL_MERGE]').count(), 0)

    def test_small_root_and_protected_import(self):
        p = self.page
        cidr = '10.10.0.128/25'
        self.draw(AREA, registration=cidr)
        self.assertTrue(p.locator('#pool-preview').is_enabled())
        self.draw(AREA, registration=cidr, legacy=[leaf('10.10.0.0/24', 'LEGACY', 1)])
        self.assertTrue(p.locator('#pool-preview').is_disabled())
        self.assertIn('10.10.0.0/24', p.locator('#pool-impact').text_content())
        p.locator('#pool-cidr').fill('10.10.0.0/23')
        self.assertIn('기존 원장 256개 보호 · 미배정 256개', p.locator('#pool-impact').text_content())
        for scope in (cidr, '255.255.255.254/31', '255.255.255.255/32'):
            with self.subTest(scope=scope):
                old = leaf(scope, 'LEGACY', 1)
                self.draw(scope, legacy=[old])
                self.assertEqual(p.locator('#message').text_content(), '')
                count = IPv4Network(scope).num_addresses
                self.assertIn(f'기존 원장 {count}개 보호 · 미배정 0개', p.locator('#pool-impact').text_content())
                self.assertNotIn('/24 전체', p.locator('#pool-tree').text_content())
                self.draw(scope, [pool(scope, '기존', [old])])
                self.assertEqual(p.locator('#pool-block').input_value(), scope)
                self.assertTrue(p.locator('#pool-edit').is_hidden())

    def test_scope_rejects_ancestors_and_impossible_partitions(self):
        scope = '10.10.0.0/25'
        for changes in ({'registration': '10.10.0.0/24'}, {'registration': '10.10.0.7/25'},
                        {'pools': [pool(AREA, '역포함', [leaf(AREA, 'FREE')])]},
                        {'pools': [pool(scope, '역포함', [leaf(AREA, 'FREE')])]},
                        {'pools': [pool(scope, '누락', [leaf('10.10.0.0/26', 'FREE')])]},
                        {'legacy': [leaf('10.10.0.0/24', 'LEGACY', 1)]},
                        {'legacy': [leaf('10.10.0.0/26', 'LEGACY', 1)]},
                        {'policy_version': 2**53}, {'next_before': 'not-a-cursor'}):
            with self.subTest(changes=changes):
                self.draw(scope, **changes)
                self.rejected()
        for state, n in [('DELEGATED', 131072), ('HELD', 1), ('FREE', 1)]:
            with self.subTest(state=state):
                cidr = '255.254.0.0/15'
                block = leaf(cidr, state, n, code='DEV' if state == 'DELEGATED' else None)
                self.draw('0.0.0.0/0', [pool(cidr, '범위', [block])])
                self.rejected()

    def test_history_and_return_bind_the_operation_and_both_endpoints(self):
        p = self.page
        scope = '128.0.0.0/1'
        change = '10000000-0000-4000-9000-000000000001'
        payload = {'action': 'POOL_HOLD', 'policy_version': 2, 'vrf': 'core', 'cidr': scope, 'ticket': 'T', 'reason': '예비'}
        entry = {'status': 'APPLIED', 'change_id': change, 'audit_id': 1, 'payload': payload,
                 'requested_at': '2026-12-17T15:59:00Z', 'approved_at': '2026-12-17T16:00:00Z',
                 'requester': '담당자', 'approver': '승인자'}
        page = self.draw(scope, history=[entry], next_before=change)
        self.assertIn(scope, p.locator('#pool-history').text_content())
        history = {k: v for k, v in page.items() if k not in ('legacy', 'pools')}
        move = dict(payload, action='POOL_MOVE', cidr='128.0.0.0/16', destination='255.255.0.0/16', from_department='DEV')
        p.evaluate('v => window.reply = v', dict(history, view='history', history=[dict(entry, payload=move)]))
        p.locator('#pool-older').click()
        self.assertIn(move['destination'], p.locator('#pool-history').text_content())
        for bad in (dict(payload, cidr='0.0.0.0/0'), dict(payload, action='POOL_ALLOCATE', department_code='DEV'),
                    dict(move, destination='0.0.0.0/0'), dict(move, destination='128.1.0.0/17'),
                    dict(move, destination=move['cidr']), dict(move, policy_version=-1), dict(move, vrf='lab')):
            with self.subTest(payload=bad):
                bad_history = [dict(entry, payload=bad)]
                self.draw(scope, history=bad_history)
                self.rejected()
                self.draw(scope, applied=bad)
                self.rejected()
                self.draw(scope, next_before=change)
                p.evaluate('v => window.reply = v', dict(history, view='history', history=bad_history))
                p.locator('#pool-older').click()
                self.rejected()

    def test_recommendation_cannot_expand_the_allocation_limit_or_free_leaf(self):
        p = self.page
        scope = '0.0.0.0/0'
        left, right = '0.0.0.0/1', '128.0.0.0/1'
        roots = [pool(scope, '전체', [leaf(left, 'HELD'), leaf(right, 'FREE')])]
        request = {'root': scope, 'cidr': '128.0.0.0/16', 'usable': 65534}
        for changes in ({'recommendation': dict(request, cidr='128.0.0.0/15', usable=131070)},
                        {'recommendation': dict(request, cidr='0.0.0.0/16')},
                        {'recommendation': dict(request, usable=65536)}, {'demand': 1},
                        {'pools': [pool(scope, '전체', [leaf(scope, 'HELD')])]}):
            with self.subTest(changes=changes):
                data = self.draw(scope, roots)
                p.evaluate('v => window.reply = v', dict(data, demand=65534, recommendation=request) | changes)
                p.locator('#pool-demand').fill('65534')
                p.locator('#pool-suggest').click()
                self.rejected()

    def test_max_demand_adoption_and_draft_are_bounded(self):
        p = self.page
        scope, target = '0.0.0.0/0', '0.0.0.0/16'
        data = self.draw(scope, [pool(scope, '전체', [leaf(scope, 'FREE')])])
        self.assertIn('65,536', p.locator('#pool-impact').text_content())
        self.assertIn('/16', p.locator('#pool-allocate-help').text_content())
        p.locator('#pool-demand').fill('65535')
        p.locator('#pool-fit').dispatch_event('submit')
        self.assertEqual(p.evaluate('reads'), [{'vrf': 'core'}])
        recommendation = {'root': scope, 'cidr': target, 'usable': 65534}
        p.evaluate('v => window.reply = v', dict(data, demand=65534, recommendation=recommendation))
        p.locator('#pool-demand').fill('65534')
        p.locator('#pool-suggest').click()
        self.assertEqual(p.evaluate('reads.at(-1)'), {'vrf': 'core', 'demand': 65534})
        p.locator('#pool-adopt').click()
        self.assertEqual(p.locator('#pool-cidr').input_value(), target)
        p.locator('#pool-team').select_option('DEV')
        p.locator('#pool-ticket').fill('NET-1')
        p.locator('#pool-reason').fill('시험')
        p.locator('#pool-preview').click()
        self.assertEqual(p.evaluate('previews'), [{'action': 'POOL_ALLOCATE', 'cidr': target, 'department_code': 'DEV',
                                                  'vrf': 'core', 'policy_version': 3, 'ticket': 'NET-1', 'reason': '시험'}])
        for invalid in ('0.0.0.0/15', '255.255.255.255/16', '0.0.0.0/00'):
            p.locator('#pool-cidr').fill(invalid)
            self.assertTrue(p.locator('#pool-preview').is_disabled())
            p.locator('#pool-edit').dispatch_event('submit')
        self.assertEqual(p.evaluate('previews.length'), 1)
        p.locator('#pool-action').select_option('POOL_SPLIT')
        self.assertIn('2,147,483,648개', p.locator('#pool-impact').text_content())
        p.locator('#pool-action').select_option('POOL_HOLD')
        p.locator('#pool-cidr').fill(scope)
        self.assertTrue(p.locator('#pool-preview').is_enabled())
        self.assertIn('4,294,967,296개', p.locator('#pool-impact').text_content())

    def test_tiny_scopes_use_both_endpoints_and_bind_the_selected_root(self):
        p = self.page
        last = '255.255.255.255/32'
        for scope, n in ((last, 1), ('255.255.255.254/31', 2)):
            with self.subTest(scope=scope):
                data = self.draw(scope, [pool(scope, '끝', [leaf(scope, 'FREE')])])
                self.assertEqual(p.locator('#pool-demand').input_value(), str(n))
                match = {'root': scope, 'cidr': scope, 'usable': n}
                p.evaluate('v => window.reply = v', dict(data, demand=n, recommendation=match))
                p.locator('#pool-suggest').click()
                p.locator('#pool-adopt').click()
                self.assertEqual(p.locator('#pool-cidr').input_value(), scope)
                self.assertIn(f'호스트 {n}개 · 경계 보호 0개', p.locator('#pool-impact').text_content())
        first = '0.0.0.0/32'
        data = self.draw('0.0.0.0/0', [pool(c, '끝', [leaf(c, 'FREE')]) for c in (first, last)])
        p.locator('#pool-root').select_option(last)
        p.locator('#pool-demand').fill('1')
        match = {'root': first, 'cidr': first, 'usable': 1}
        p.evaluate('v => window.reply = v', dict(data, demand=1, recommendation=match))
        p.locator('#pool-suggest').click()
        self.assertEqual(p.evaluate('reads.at(-1)'), {'vrf': 'core', 'demand': 1, 'root': last})
        self.rejected()

    def test_deep_tree_retains_all_parents_and_fits_mobile(self):
        p = self.page
        scope, last = IPv4Network('0.0.0.0/0'), IPv4Network('255.255.255.255/32')
        blocks = [leaf(str(n), 'FREE') for n in scope.address_exclude(last)]
        blocks.append(leaf(str(last), 'DELEGATED', 1, code='DEV'))
        self.draw(str(scope), [pool(str(scope), '전체', blocks)])
        self.assertEqual(p.locator('#pool-block').input_value(), str(last))
        self.assertEqual(p.locator('#pool-tree summary code').all_text_contents(),
                         [str(last.supernet(new_prefix=bits)) for bits in range(32)])
        self.assertLessEqual(p.locator('#pool-tree [data-pool-cidr]').count(), 12)
        self.assertIn('4,294,967,295', p.locator('.ptree-legend').text_content())
        for width in (320, 360, 390, 440, 510, 560, 660, 768, 1024, 1366):
            with self.subTest(width=width):
                p.set_viewport_size({'width': width, 'height': 840})
                overflow = p.locator('#pool-tree').evaluate('''tree => {
                    const rows = tree.querySelectorAll('section,summary,button,code,select,dd');
                    return [...rows].filter(e => e.scrollWidth > e.clientWidth ||
                        e.getBoundingClientRect().right > innerWidth || (e.tagName === 'CODE' && e.offsetHeight > 25))
                        .map(e => [e.tagName, e.textContent.slice(0, 20)]).slice(0, 2);
                }''')
                self.assertEqual(overflow, [])
                self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        p.locator('#pool-tree [aria-pressed=true]').click()
        self.assertIn(str(last), p.locator('#pool-selected').text_content())

    def test_merge_zero_and_top_allocation_drill_down(self):
        p = self.page
        scope = '0.0.0.0/0'
        blocks = [leaf('0.0.0.0/1', 'FREE'), leaf('128.0.0.0/1', 'FREE')]
        self.draw(scope, [pool(scope, '전체', blocks)])
        p.locator('#pool-free').select_option('128.0.0.0/1')
        p.locator('#pool-action').select_option('POOL_MERGE')
        self.assertEqual(p.locator('#pool-cidr').input_value(), scope)
        self.assertTrue(p.locator('#pool-preview').is_enabled())
        p.locator('#pool-cidr').evaluate("input => input.value = '0.0.0.0/2'")
        p.locator('#pool-edit').dispatch_event('submit')
        self.assertEqual(p.evaluate('previews'), [])
        self.assertTrue(p.locator('#pool-preview').is_disabled())
        last = '255.255.0.0/16'
        self.draw(scope, [pool(last, '끝', [leaf(last, 'DELEGATED', 65536, code='DEV')])])
        options = p.locator('#pool-block option')
        self.assertEqual(options.count(), 256)
        self.assertEqual(options.last.text_content(), '255.255.255.0/24')


def check_pool_styles(page):
    from playwright.sync_api import expect

    # A populated tree and approval history both need their responsive styles.
    page.set_viewport_size({'width': 320, 'height': 910})
    pending = []

    def hold(route):
        pending.append(route)
        page.evaluate('window.heldPoolStyle = true')

    for css in ('pools.css', 'pool_tree.css'):
        page.route('**/' + css, hold, times=1)
        page.reload(wait_until='domcontentloaded')
        try:
            page.wait_for_function('''() => window.heldPoolStyle &&
                [...document.querySelectorAll('link[href*="pool"]')].some(link => link.sheet)''')
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), css
            expect(page.locator('#pools')).to_be_hidden()
        finally:
            while pending:
                pending.pop().continue_()
        expect(page.locator('#pool-tree')).to_contain_text('DEV')
        expect(page.locator('#pool-history')).to_contain_text('적용 완료')
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), css

    page.route('**/pools.css', lambda route: route.abort('failed'), times=1)
    page.reload()
    expect(page.locator('#message')).to_contain_text('IP 자원 관리 화면을 불러오지 못했습니다')
    expect(page.locator('#pools')).to_be_hidden()
    page.reload()
    expect(page.locator('#pool-steps')).to_be_visible()


def check_directory_refresh(page, admin, apply):
    from playwright.sync_api import expect

    # Use the real history cursor, but shorten the first page to a single receipt.
    pools = '**/api/v2/pools?*'
    teams = 1
    pages = []

    def directory(route):
        reply = route.fetch()
        data = reply.json()
        if data.get('view') == 'history':
            pages.append((route.request.method, route.request.url.split('?', 1)[1], set(data)))
        data['departments'] = data['departments'][:teams]
        if data['history']:
            data['next_before'] = data['history'][0]['change_id']
        route.fulfill(response=reply, json=data)

    page.route(pools, directory)
    page.reload()
    older = page.locator('#pool-older')
    adopt = page.locator('#pool-adopt')
    ticket = page.locator('#pool-ticket')
    expect(older).to_be_visible()
    ticket.fill('IP-KEEP')

    def edit_directory(name):
        admin.locator('#acl-create-group').click()
        admin.locator('#acl-id').fill(name)
        admin.locator('#acl-name').fill('다른 팀')
        admin.locator('#acl-parent').select_option('')
        admin.locator('#acl-reason').fill('조직 개편')
        admin.locator('#acl-save').click()
        expect(admin.locator(f'[data-group="{name}"]')).to_be_visible()

    def rename_manager(name):
        admin.locator('#acl-users').click()
        user = admin.locator('[data-user=manager]')
        user.click()
        admin.locator('#acl-edit-user').click()
        admin.locator('#acl-name').fill(name)
        admin.locator('#acl-reason').fill('표시 이름 수정')
        admin.locator('#acl-save').click()
        expect(user).to_contain_text(name)
        admin.locator('#acl-groups').click()

    pending = []

    def hold(route):
        pending.append((route, route.fetch()))
        page.evaluate('window.heldDirectoryReply = true')

    def hold_history(recheck=False):
        page.evaluate('window.heldDirectoryReply = false')
        page.route('**/api/v2/session' if recheck else '**/api/v2/pools?*before=*', hold, times=1)
        older.click()
        page.wait_for_function('() => window.heldDirectoryReply')
        return pending.pop()

    # A history response, or its permission recheck, can finish after a newer
    # recommendation. Neither may reset the pool form or regress its revision.
    for recheck in (False, True):
        if recheck:
            edit_directory('before-check')
        route, reply = hold_history(recheck)
        name = '신임 대역 담당자' if recheck else '주소 관리 담당자'
        rename_manager(name)
        page.locator('#pool-demand').fill('250' if recheck else '125')
        page.locator('#pool-suggest').click()
        expect(adopt).to_be_visible()
        expect(page.locator('#access-summary')).to_contain_text(f'{name} (manager)')
        route.fulfill(response=reply)
        expect(page.locator('#pool-error')).to_contain_text('이전 응답')
        expect(page.locator('#access-summary')).to_contain_text(f'{name} (manager)')
        expect(page.locator('#pool-team option')).to_have_count(teams + 1)
        expect(ticket).to_have_value('IP-KEEP')
        expect(older).to_be_visible()
    old = adopt.element_handle()
    teams = 0
    # The next read has the current revision and must not need another recheck.
    checks = []
    page.on('request', checks.append)
    pages.clear()
    older.click()
    expect(page.locator('#pool-allocate')).to_be_disabled()
    page.remove_listener('request', checks.append)
    assert checks and not any(request.url.endswith('/api/v2/session') for request in checks)
    expect(adopt).to_have_count(0)
    old.evaluate('button => button.click()')
    expect(ticket).to_have_value('IP-KEEP')
    teams = 1
    page.locator('#pool-first').click()
    expect(page.locator('#pool-allocate')).to_be_enabled()
    assert len(pages) == 2, pages
    assert re.fullmatch(r'vrf=core&view=history&before=[0-9a-f-]{36}', pages[0][1])
    assert pages[1][1] == 'vrf=core&view=history'
    for method, _, keys in pages:
        assert method == 'GET' and keys == {'view', 'as_of', 'scope', 'vrf', 'policy_version',
                                            'departments', 'history', 'next_before'}
    expect(adopt).to_be_visible()
    expect(ticket).to_have_value('IP-KEEP')

    # Another writer holds the recommended block while this page keeps its
    # earlier snapshot. A same-grant directory change must not mask the hold.
    page.locator('#pool-demand').fill('500')
    page.locator('#pool-suggest').click()
    expect(adopt).to_be_visible()
    old = adopt.element_handle()
    recommended = page.locator('#pool-result strong').inner_text()
    sibling = page.context.browser.new_page()
    sibling.set_default_timeout(8000)
    sibling.goto(page.url)
    sibling.locator('#pool-suggest').click()
    sibling.locator('#pool-adopt').click()
    expect(sibling.locator('#pool-cidr')).to_have_value(recommended)
    sibling.locator('#pool-action').select_option('POOL_HOLD')
    apply('예비 지정', sibling)
    # The history read sees the hold, but a receipt advances the access
    # revision before that response arrives. Only its policy evidence is useful.
    route, reply = hold_history()
    assert reply.ok
    assert reply.json()['policy_version'] > int(page.locator('#pool-meta').inner_text().split('정책 v')[-1])
    edit_directory('new-policy')
    with page.expect_response('**/api/v2/session') as current:
        page.locator('[data-pool-change]').first.click()
    expect(page.locator('#diff')).to_contain_text('적용 완료')
    assert int(reply.headers['x-access-revision']) < current.value.json()['revision']
    page.locator('#close').click()
    expect(ticket).to_have_value('IP-KEEP')
    route.fulfill(response=reply)
    expect(page.locator('#message')).to_contain_text('대역 구성이 바뀌었습니다')
    old.evaluate('button => button.click()')
    expect(page.locator('#pools')).to_be_empty()
    page.locator('#refresh').click()
    expect(page.locator('#pool-action')).to_have_value('POOL_UNHOLD')
    expect(page.locator('#pool-cidr')).to_have_value(recommended)
    apply('예비 해제', sibling)
    sibling.close()
    edit_directory('after-unhold')
    page.locator('#pool-suggest').click()
    expect(page.locator('#message')).to_contain_text('대역 구성이 바뀌었습니다')
    expect(page.locator('#pools')).to_be_empty()
    page.unroute(pools, directory)
    page.reload()
    expect(page.locator('#pool-allocate')).to_be_enabled()


def exercise(base):
    from playwright.sync_api import expect, sync_playwright

    if not __debug__ or os.getenv('IPAM_DISPOSABLE') != 'yes' or not re.fullmatch(r'http://127\.0\.0\.1:\d+', base):
        raise RuntimeError('isolated loopback test only')
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        errors = []
        manager, approver = browser.new_page(), browser.new_page()
        for page in manager, approver:
            page.set_default_timeout(8000)
            page.on('pageerror', errors.append)
            page.goto(base)
            expect(page.locator('#show-pools')).to_be_visible()
        # An unrestricted legacy address can target any active department,
        # including those with no addresses yet on the current map.
        manager.locator('#map button.FREE').first.click()
        with manager.expect_response('**/api/v2/pools?vrf=core') as directory:
            manager.locator('#request').click()
        codes = [d['code'] for d in directory.value.json()['departments']]
        assert codes
        expect(manager.locator('#targets option')).to_have_count(len(codes))
        assert manager.locator('#targets option').evaluate_all('options=>options.map(o=>o.value)') == codes
        manager.keyboard.press('Escape')
        approver.locator('#actor').select_option('approver')
        expect(approver.locator('#show-pools')).to_be_visible()
        manager.get_by_role('button', name='IP 자원 관리로 이동', exact=True).press('Enter')
        expect(manager.locator('#pool-cidr')).to_have_value(AREA)
        expect(manager.locator('#show-pools')).to_be_focused()
        steps = manager.get_by_role('group', name='IP 관리 순서')
        expect(steps).to_be_visible(timeout=1400)
        expect(steps.get_by_role('button', name='부서 배정')).to_be_disabled()
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        steps.get_by_role('button', name='관리 대역 추가').press('Enter')
        expect(manager.locator('#pool-cidr')).to_be_focused()
        expect(manager.locator('#pool-form-help')).to_contain_text('개별 IP')

        def apply(title, manager=manager):
            manager.locator('#pool-ticket').fill('NET-500')
            manager.locator('#pool-reason').fill('신규 서비스 주소 계획')
            manager.locator('#pool-preview').click()
            expect(manager.locator('#diff')).to_contain_text(title)
            manager.locator('#submit-change').click()
            expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
            key = manager.locator('#receipt').inner_text()
            manager.locator('#close').click()
            approver.locator('#show-pools').click()
            expect(approver.locator('#pool-preview')).not_to_be_visible()
            expect(approver.locator('#pool-steps')).to_be_hidden()
            expect(approver.locator('#pool-approval-help')).to_contain_text('승인')
            approver.locator(f'[data-pool-change="{key}"]').click()
            expect(approver.locator('#diff')).to_contain_text(title)
            approver.locator('#approve').click()
            expect(approver.locator('#diff')).to_contain_text('적용 완료')
            approver.locator('#close').click()
            approver.locator('#show-map').click()
            manager.reload()
            expect(manager.locator(f'[data-pool-change="{key}"]')).to_contain_text('적용 완료')

        manager.locator('#pool-name').fill('본사 서비스망')
        apply('상위 대역 등록')
        admin = browser.new_page()
        admin.set_default_timeout(8000)
        admin.on('pageerror', errors.append)
        admin.goto(base)
        admin.locator('#actor').select_option('access')
        expect(admin.locator('#acl-groups')).to_be_visible()
        check_directory_refresh(manager, admin, apply)
        admin.close()
        expect(steps.get_by_role('button', name='관리 대역 추가')).to_be_disabled()
        expect(steps.get_by_role('button', name='부서 배정')).to_be_enabled()
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        manager.locator('#pool-demand').fill('500')
        manager.locator('#pool-suggest').click()
        expect(manager.locator('#pool-result')).to_contain_text('510')
        obsolete = manager.locator('#pool-adopt').element_handle()
        manager.locator('#pool-demand').fill('501')
        before = manager.locator('#pool-cidr').input_value()
        obsolete.evaluate('b=>b.click()')
        expect(manager.locator('#pool-cidr')).to_have_value(before)
        manager.locator('#pool-demand').fill('500')
        manager.locator('#pool-suggest').click()
        manager.locator('#pool-adopt').click()
        net = manager.locator('#pool-cidr').input_value()
        assert net.endswith('/23')
        manager.locator('#pool-team').select_option('DEV')
        apply('부서 배정')
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        expect(steps.get_by_role('combobox', name='부서 배정 대역')).to_have_value(net)
        expect(steps.locator('[aria-current=step] button')).to_have_text('IP 사용 등록')
        expect(manager.locator('#pool-selected')).to_contain_text(net)
        expect(manager.locator('#pool-edit')).to_be_hidden()
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#pool-block')).to_be_focused()
        expect(manager.locator('#pool-block option')).to_have_count(2)
        expect(manager.locator('#pool-edit')).to_be_hidden()
        first, second = manager.locator('#pool-block option').all_text_contents()
        assert first == net.split('/')[0] + '/24' and first != second
        manager.locator('#pool-block').select_option(second)
        manager.locator('#pool-maintain').click()
        manager.locator('#pool-action').select_option('POOL_MOVE')
        manager.locator('#pool-destination').fill('10.10.64.0/23')
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#pool-block')).to_be_focused()
        expect(manager.locator('#pool-block')).to_have_value(second)
        expect(manager.locator('#pool-maintain')).to_have_attribute('aria-expanded', 'false')
        expect(manager.locator('#pool-edit')).to_be_hidden()
        manager.locator('#pool-maintain').click()
        expect(manager.locator('#pool-action')).to_have_value('POOL_MOVE')
        expect(manager.locator('#pool-destination')).to_have_value('10.10.64.0/23')
        manager.locator('#pool-explore').click()
        expect(manager.locator('#scope')).to_have_text(second)
        manager.go_back()
        expect(manager.locator('#pool-block')).to_have_value(first)
        manager.locator('#pool-tree [data-pool-cidr="' + net + '"]').first.click()
        expect(manager.locator('#pool-selected')).to_contain_text(net)
        manager.locator('#pool-maintain').click()
        manager.locator('#pool-action').select_option('POOL_MOVE')
        expect(manager.locator('#pool-destination')).to_be_visible()
        for width in (1366, 768, 390, 360, 320):
            manager.set_viewport_size({'width': width, 'height': 840})
            assert manager.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
            assert steps.evaluate('e=>[...e.querySelectorAll("button,select")].every(n=>n.scrollWidth<=n.clientWidth)')
        manager.locator('#pool-explore').click()
        expect(manager.locator('#query')).to_have_value(net.split('/')[0] + '/24')
        manager.locator('#map button.FREE').first.click()
        manager.locator('#request').click()
        expect(manager.locator('#target-department')).to_have_value('DEV')
        expect(manager.locator('#target-department')).not_to_be_editable()
        expect(manager.locator('#action option[value=DELEGATE]')).to_be_disabled()
        manager.locator('#close').click()
        manager.locator('#map button.BLOCKED').first.click()
        expect(manager.locator('#request')).to_be_hidden()
        manager.go_back()
        manager.go_back()
        manager.go_back()
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        # Reject bad totals rather than displaying an impossible capacity or
        # preparing a change from the last successful snapshot.
        def corrupt(route):
            reply = route.fetch()
            body = reply.json()
            assigned, = [leaf for leaf in body['pools'][0]['leaves'] if leaf['state'] == 'DELEGATED']
            assigned['assigned'] = assigned['registered'] + 1
            route.fulfill(response=reply, json=body)

        manager.route('**/api/v2/pools?*', corrupt)
        manager.reload()
        expect(manager.locator('#message')).to_contain_text('대역 원장 응답을 확인할 수 없습니다')
        expect(manager.locator('#pools')).to_be_empty()
        manager.unroute('**/api/v2/pools?*', corrupt)
        # A historical owner can leave the active directory. Keep the ledger
        # available for recovery but never offer another delegation to it.
        def expired(route):
            reply = route.fetch()
            body = reply.json()
            body['departments'] = [d for d in body['departments'] if d['code'] != 'DEV']
            route.fulfill(response=reply, json=body)

        manager.route('**/api/v2/pools?*', expired)
        manager.reload()
        manager.locator(f'#pool-tree [data-pool-cidr="{net}"]').first.click()
        expect(manager.locator('#pool-info')).to_contain_text('현재 부서 목록에 없음')
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        expect(manager.locator('#pool-action option')).to_have_text(['부서 이관', '대역 회수'])
        expect(manager.locator('#pool-team option[value="DEV"]')).to_have_count(0)
        manager.unroute('**/api/v2/pools?*', expired)

        def no_teams(route):
            reply = route.fetch()
            route.fulfill(response=reply, json={**reply.json(), 'departments': []})

        manager.route('**/api/v2/pools?*', no_teams)
        manager.reload()
        expect(manager.locator('#pool-allocate')).to_be_disabled()
        manager.locator('#pool-free').select_option(index=1)
        expect(manager.locator('#pool-preview')).to_be_disabled()
        expect(manager.locator('#pool-impact')).to_contain_text('부서 등록')
        manager.locator('#pool-action').select_option('POOL_HOLD')
        expect(manager.locator('#pool-preview')).to_be_enabled()
        manager.locator('#pool-demand').fill('1')
        manager.locator('#pool-suggest').click()
        expect(manager.locator('#pool-result')).to_contain_text('/32')
        expect(manager.locator('#pool-adopt')).to_have_count(0)
        manager.unroute('**/api/v2/pools?*', no_teams)
        manager.reload()
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        # Never adopt a recommendation from an outdated owner directory.
        manager.route('**/api/v2/pools?*', expired, times=1)
        manager.locator('#pool-suggest').click()
        expect(manager.locator('#message')).to_contain_text('부서 정보가 바뀌었습니다')
        expect(manager.locator('#pool-adopt')).to_have_count(0)
        expect(manager.locator('#pools')).to_be_empty()
        manager.reload()
        expect(manager.locator('#pool-tree')).to_contain_text('DEV')
        # A second department must not inherit the previous drill-down or destination.
        free = steps.get_by_role('combobox', name='미배정 구간')
        free.select_option(index=1)
        source = free.input_value()
        steps.get_by_role('button', name='부서 배정').press('Enter')
        expect(manager.locator('#pool-cidr')).to_have_value(source)
        other = source.split('/')[0] + '/32'
        assert other != source
        manager.locator('#pool-cidr').fill(other)
        manager.locator('#pool-team').select_option('SEC')
        manager.locator('#pool-ticket').fill('NET-501')
        # Switching operations must not silently widen a single-host draft.
        action = manager.locator('#pool-action')
        action.select_option('POOL_HOLD')
        expect(manager.locator('#pool-cidr')).to_have_value(other)
        action.select_option('POOL_SPLIT')
        expect(manager.locator('#pool-cidr')).to_have_value(source)
        expect(manager.locator('#pool-cidr')).not_to_be_editable()
        action.select_option('POOL_HOLD')
        steps.get_by_role('button', name='부서 배정').click()
        expect(action).to_have_value('POOL_ALLOCATE')
        expect(manager.locator('#pool-cidr')).to_have_value(other)
        expect(manager.locator('#pool-team')).to_have_value('SEC')
        manager.locator(f'#pool-tree [data-pool-cidr="{source}"]').click()
        expect(manager.locator('#pool-cidr')).to_have_value(other)
        expect(manager.locator('#pool-ticket')).to_have_value('NET-501')
        free.select_option(index=0)
        expect(manager.locator('#pool-cidr')).to_have_value(free.input_value())
        expect(manager.locator('#pool-team')).to_have_value('')
        expect(manager.locator('#pool-ticket')).to_have_value('')
        free.select_option(source)
        manager.locator('#pool-cidr').fill(other)
        manager.locator('#pool-team').select_option('SEC')
        apply('부서 배정')
        assigned = steps.get_by_role('combobox', name='부서 배정 대역')
        expect(assigned.locator('option')).to_have_count(2)
        assigned.select_option(net)
        expect(manager.locator('#pool-owner')).to_contain_text('DEV')
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#pool-block option')).to_have_count(2)
        assigned.select_option(other)
        expect(manager.locator('#pool-owner')).to_contain_text('SEC')
        expect(manager.locator('#pool-selected')).to_contain_text(other)
        expect(manager.locator('#pool-block option')).to_have_count(1)
        steps.get_by_role('button', name='IP 사용 등록').press('Enter')
        expect(manager.locator('#query')).to_have_value(other)
        expect(manager.locator('#map button:enabled')).to_have_count(1)
        expect(manager.locator('#ip')).to_have_text(other.split('/')[0])
        manager.go_back()
        expect(assigned.locator('option')).to_have_count(2)
        # Review the actual post-approval leaf, not a different department's first range.
        manager.locator('#pool-maintain').click()
        expect(action).to_have_value('POOL_TRANSFER')
        expect(manager.locator('#pool-team option[value="SEC"]')).to_have_count(0)
        manager.locator('#pool-team').select_option('DEV')
        apply('부서 이관')
        expect(assigned).to_have_value(other)
        expect(manager.locator('#pool-owner')).to_contain_text('DEV')
        manager.locator('#pool-maintain').click()
        action.select_option('POOL_MOVE')
        destination = other.replace('.0/32', '.1/32')
        assert destination != other
        manager.locator('#pool-destination').fill(destination)
        apply('대역 재배치')
        expect(assigned).to_have_value(destination)
        expect(free.locator(f'option[value="{other}"]')).to_have_count(1)
        manager.locator('#pool-maintain').click()
        action.select_option('POOL_RECLAIM')
        apply('대역 회수')
        expect(assigned.locator('option')).to_have_count(1)
        expect(manager.locator('#pool-selected')).to_contain_text(destination)
        expect(action).to_have_value('POOL_ALLOCATE')
        expect(free).to_have_value(destination)
        action.select_option('POOL_MERGE')
        merged = manager.locator('#pool-cidr').input_value()
        assert merged.endswith('/31')
        apply('형제 구간 병합')
        expect(free).to_have_value(merged)
        action.select_option('POOL_SPLIT')
        apply('균등 분할')
        expect(free).to_have_value(other)
        action.select_option('POOL_HOLD')
        apply('예비 지정')
        expect(action).to_have_value('POOL_UNHOLD')
        apply('예비 해제')
        expect(free).to_have_value(other)
        check_pool_styles(manager)
        old = steps.get_by_role('button', name='IP 사용 등록').element_handle()
        manager.locator('#vrf').select_option('lab')
        expect(manager.locator('#pool-cidr')).to_have_value(AREA)
        old.evaluate('b=>b.click()')
        expect(steps.get_by_role('button', name='IP 사용 등록')).to_be_disabled()
        expect(manager.locator('#pool-meta')).to_contain_text('lab')
        expect(manager.locator('#pools')).not_to_contain_text('본사 서비스망')
        manager.locator('#actor').select_option('security')
        expect(manager.locator('#show-pools')).to_be_hidden()
        expect(manager.locator('#pools')).to_be_empty()
        assert not errors, errors
        browser.close()
        print('PASS: administrator registration → 500-host recommendation → department allocation → live address map')


if __name__ == '__main__':
    import psycopg

    from ops.http_test import serve

    if not unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PoolScopes)).wasSuccessful():
        raise SystemExit(1)

    with sandbox():
        # Newly delegated addresses need evidence too, just like the integrated demo.
        with psycopg.connect() as db:
            db.execute("""INSERT INTO ipam.observation_scope(scope_id,source,vrf,network,freshness_seconds)
                          VALUES ('pool-test','TEST','core',%s,300)""", (AREA,))
            db.execute("""INSERT INTO ipam.coverage_interval(scope_id,start_at,end_at,completed_at,quality,reason)
                          VALUES ('pool-test',now()-interval '31 days',now(),now(),'COMPLETE','OK')""")
        with serve(writes=True) as url:
            exercise(url)
