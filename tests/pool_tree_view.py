"""Offline Chromium tests for the read-only CIDR explorer."""
import os
import unittest
from ipaddress import ip_network
from pathlib import Path

from playwright.sync_api import sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'


def leaf(cidr, state, registered=0, assigned=0, reserved=0, blocked=0, code=None):
    return {'cidr': cidr, 'state': state, 'department_code': code, 'registered': registered,
            'assigned': assigned, 'reserved': reserved, 'blocked': blocked}


def pool(cidr, name, leaves):
    return {'cidr': cidr, 'name': name, 'leaves': leaves}


def inventory():
    teams = [('B', '운영'), ('A', '<img src=x>'), ('C', '미위임')]
    return {
        'vrf': 'core', 'scope': '10.10.0.0/16',
        'departments': [{'code': code, 'name': name} for code, name in teams],
        'pools': [
            pool('10.10.0.0/24', '본사', [
                leaf('10.10.0.128/25', 'FREE'), leaf('10.10.0.64/26', 'HELD', 64, 0, 1, 1),
                leaf('10.10.0.32/27', 'DELEGATED', 25, 3, 1, 2, 'B'),
                leaf('10.10.0.0/27', 'DELEGATED', 32, 5, 2, 0, 'A')]),
            pool('10.10.1.0/24', '<svg>', [leaf('10.10.1.0/24', 'DELEGATED', 252, 6, 1, 3, 'A')]),
            pool('10.10.2.0/24', '지사', [leaf('10.10.2.0/24', 'LEGACY', 100, 16, 1, 4)])],
        'legacy': [leaf('10.10.3.0/24', 'LEGACY', 256, 9, 1, 3)]}


class PoolTreeView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        cls.addClassCleanup(browser.close)
        cls.page = browser.new_page(offline=True, viewport={'width': 1366, 'height': 720})
        cls.page.set_default_timeout(2000)
        cls.errors = []
        cls.page.on('pageerror', cls.errors.append)
        cls.page.on('request', lambda r: cls.errors.append(r.url) if not r.url.startswith('blob:') else None)
        for css in ('live', 'access', 'operations', 'planning', 'followup', 'dashboard', 'pool_tree'):
            cls.page.add_style_tag(path=PORTAL / f'{css}.css')
        cls.page.evaluate('''async source => {
            const url = URL.createObjectURL(new Blob([source], {type: 'text/javascript'}));
            const {renderTree} = await import(url);
            URL.revokeObjectURL(url);
            document.documentElement.lang = 'ko';
            const outer = document.createElement('section');
            outer.id = 'pools';
            window.host = document.createElement('div');
            outer.append(host);
            document.body.append(outer);
            window.draw = data => {
                host.style.width = '800px';
                window.calls = [];
                const originals = [...data.pools.flatMap(p => p.leaves), ...data.legacy];
                window.mark = renderTree(host, data, l => calls.push(originals.includes(l) && l.cidr));
                return data;
            };
        }''', (PORTAL / 'pool_tree.js').read_text(encoding='utf-8'))

    def draw(self, data):
        self.page.evaluate('window.scrollTo(0, 0)')
        self.assertEqual(self.page.evaluate('draw', data), data)
        return self.page.locator('#pools').inner_text()

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def test_inventory_vs_capacity(self):
        self.draw(inventory())
        summary = self.page.get_by_role('region', name='주소 현황')
        text = ' '.join(summary.inner_text().split())
        for item in ('core', '10.10.0.0/16', '등록 IP 729', '개별 할당 39', '미할당 670', '예약 7',
                     '할당 제외 13', '1,024개 주소', '부서 배정 320', '예비 64', '미배정 128', '기존 원장 512'):
            self.assertIn(item, text)
        widths = summary.locator('.ptree-track').evaluate('''t => Array.from(t.children,
            c => Math.round(1024 * c.getBoundingClientRect().width / t.getBoundingClientRect().width))''')
        self.assertEqual(widths, [320, 64, 128, 512])

    def test_only_delegated_capacity_and_assigned_within_it(self):
        self.draw(inventory())
        comparison = self.page.get_by_role('region', name='부서별 배정 비교')
        rows = comparison.get_by_role('listitem')
        self.assertEqual(rows.count(), 2)
        for row, label, blocks, size, assigned in ((rows.first, '<img src=x> · A', 2, 288, 11),
                                                   (rows.last, '운영 · B', 1, 32, 3)):
            text = row.inner_text()
            for item in (label, f'블록 {blocks}개', f'배정 {size}', f'개별 할당 {assigned}'):
                self.assertIn(item, text)
        self.assertIn('미할당 267', rows.first.inner_text())
        self.assertIn('미할당 19', rows.last.inner_text())
        self.assertLess(comparison.evaluate('e => e.offsetTop'),
                        self.page.get_by_role('region', name='대역 트리').evaluate('e => e.offsetTop'))
        bars = rows.locator('.ptree-track').evaluate_all('els => els.map(e => e.getBoundingClientRect().width)')
        self.assertAlmostEqual(bars[0] / bars[1], 288 / 32, places=2)
        self.assertIn('사용 부서', comparison.aria_snapshot())

    def test_imported_only_and_empty(self):
        data = inventory()
        data.update(pools=[], legacy=[leaf(f'10.10.{i}.0/24', 'LEGACY', 100, 15, 2, 3) for i in range(10)])
        text = ' '.join(self.draw(data).split())
        for item in ('상위 대역이 없습니다', '기존 원장 2,560', '등록 IP 1,000', '개별 할당 150',
                     '미할당 800', '미배정 0', '부서 배정 0', '등록 대역 밖', '미등록'):
            self.assertIn(item, text)
        buttons = self.page.get_by_role('region', name='기존 대역').get_by_role('button')
        self.assertEqual(buttons.count(), 10)
        self.assertIn('등록 100 / 256', buttons.last.aria_snapshot())
        self.assertEqual(self.page.evaluate('calls'), [])
        buttons.last.click()
        self.assertEqual(self.page.evaluate('calls'), ['10.10.9.0/24'])
        self.page.evaluate('mark(null)')
        self.assertEqual(self.page.locator('[aria-pressed=true]').count(), 0)
        data['legacy'] = []
        empty = ' '.join(self.draw(data).split())
        self.assertIn('등록 IP 0', empty)
        self.assertIn('상위 대역이 없습니다', empty)
        self.assertNotIn('NaN', empty)
        self.assertEqual(self.page.locator('button').count(), 0)

    def test_paging_keeps_full_counts_and_every_block_reachable(self):
        data = inventory()
        teams = [{'code': f'D{i}', 'name': f'부서 {i}'} for i in range(512)]
        leaves = [leaf(f'10.10.{i // 256}.{i % 256}/32', 'DELEGATED', 1, 1, code=d['code'])
                  for i, d in enumerate(teams)]
        imported = [leaf(f'10.10.{i}.0/24', 'LEGACY', 1) for i in range(2, 256)]
        data.update(departments=teams, pools=[pool('10.10.0.0/23', '전체', leaves)], legacy=imported)
        page = self.page
        summary = ' '.join(self.draw(data).split())
        self.assertIn('등록 IP 766', summary)
        self.assertIn('65,536개 주소', summary)
        self.assertLess(page.locator('#pools *').count(), 600)
        for title, selector, expected in (
            ('대역 트리', 'button code', [l['cidr'] for l in leaves]),
            ('부서별 배정 비교', 'li b', [f"{d['name']} · {d['code']}" for d in teams]),
            ('기존 대역', 'button code', [l['cidr'] for l in imported])):
            section = page.get_by_role('region', name=title)
            forward = section.get_by_role('button', name='다음')
            seen = []
            for _ in expected:
                seen.extend(section.locator(selector).all_inner_texts())
                self.assertLessEqual(len(seen), len(expected))
                self.assertLess(page.locator('#pools *').count(), 600)
                if forward.is_disabled():
                    break
                forward.press('Enter')
            self.assertTrue(forward.is_disabled())
            self.assertEqual(seen, expected)
            section.get_by_role('button', name='이전').click()
        for cidr in (leaves[0]['cidr'], imported[-1]['cidr'], leaves[-1]['cidr']):
            page.evaluate('id => mark(id)', cidr)
            active = page.locator('[aria-pressed=true]')
            self.assertTrue(active.is_visible())
            self.assertEqual(active.get_attribute('data-pool-cidr'), cidr)
        self.assertEqual(page.evaluate('calls'), [])
        active.click()
        self.assertEqual(page.evaluate('calls'), [leaves[-1]['cidr']])
        data.update(pools=[], legacy=[leaf(f'10.10.{i}.0/24', 'LEGACY') for i in range(256)])
        self.draw(data)
        page.evaluate('mark("10.10.255.0/24")')
        self.assertEqual(active.get_attribute('data-pool-cidr'), '10.10.255.0/24')

    def test_container_reflow_to_host_routes(self):
        data = inventory()
        data['legacy'].append(leaf('10.10.255.0/24', 'LEGACY', 1))
        self.draw(data)
        cards = self.page.get_by_role('region', name='기존 대역').get_by_role('button')
        self.assertEqual(cards.first.bounding_box()['y'], cards.last.bounding_box()['y'])
        self.page.evaluate("host.style.width = '280px'")
        self.assertGreater(cards.last.bounding_box()['y'], cards.first.bounding_box()['y'])
        space, target = ip_network(data['scope']), ip_network('10.10.255.255/32')
        leaves = [leaf(str(n), 'DELEGATED', n.num_addresses, n.num_addresses, code='A')
                  for n in space.address_exclude(target)] + [leaf(str(target), 'FREE')]
        data['departments'][1]['name'] = 'A'*256
        data.update(pools=[pool(data['scope'], 'x'*128, leaves)], legacy=[])
        self.draw(data)
        self.page.get_by_role('combobox', name='대역 트리 표시 범위').press('End')
        self.assertTrue(self.page.locator('[data-pool-cidr="10.10.255.255/32"]').is_visible())
        for width in (280, 320, 400, 540, 640, 800, 920):
            overflow = self.page.evaluate('''width => {
                host.style.width = `${width}px`;
                return [host, ...host.querySelectorAll('section,summary,button,select,li,dt,dd,code')]
                    .filter(e => e.scrollWidth > e.clientWidth || e.getBoundingClientRect().right > width + .1
                        || (e.tagName === 'CODE' && e.offsetHeight > 25))
                    .map(e => [e.tagName, e.textContent.slice(0, 22)]);
            }''', width)
            self.assertEqual(overflow, [], width)
            heights = self.page.locator('.ptree-hero .ptree-legend span').evaluate_all('xs => xs.map(x => x.offsetHeight)')
            self.assertEqual(len(set(heights)), 1, (width, heights))

    def test_hierarchy_selection_and_safe_labels(self):
        page = self.page
        text = self.draw(inventory())
        self.assertIn('본사', text)
        self.assertIn('<svg>', text)
        self.assertIn('<img src=x>', text)
        self.assertEqual(page.locator('#pools :is(img,svg,form,input,[aria-pressed=true])').count(), 0)
        tree = page.get_by_role('region', name='대역 트리')
        self.assertEqual(tree.locator('summary code').all_inner_texts(),
                         [f'10.10.0.0/{size}' for size in (24, 25, 26)])
        first = tree.locator('[data-pool-cidr]').first
        self.assertIn('10.10.0.0/27', first.aria_snapshot())
        self.assertIn('기존 원장', tree.locator('[data-pool-cidr]').last.inner_text())
        inner = tree.locator('summary').last
        inner.press('Enter')
        self.assertFalse(first.is_visible())
        self.assertTrue(tree.locator('[data-pool-cidr="10.10.0.64/26"]').is_visible())
        tree.locator('summary').first.click()
        page.evaluate('window.before = scrollY; mark("10.10.0.0/27")')
        self.assertEqual(page.evaluate('[calls, scrollY - before]'), [[], 0])
        self.assertTrue(first.is_visible())
        self.assertEqual(first.get_attribute('aria-pressed'), 'true')
        second = tree.locator('[data-pool-cidr="10.10.0.32/27"]')
        second.press('Space')
        self.assertEqual(page.evaluate('calls'), ['10.10.0.32/27'])
        self.assertEqual(first.get_attribute('aria-pressed'), 'false')
        self.assertEqual(second.get_attribute('aria-pressed'), 'true')
        old = second.element_handle()
        self.draw(inventory())
        old.evaluate('b => b.click()')
        self.assertEqual(page.evaluate('calls'), [])
