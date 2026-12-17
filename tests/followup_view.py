"""Offline Chromium test of the follow-up renderer, independent of the router/API."""
import os
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from playwright.sync_api import sync_playwright

PORTAL = Path(__file__).resolve().parents[1] / 'portal'


def at(hours):
    start = datetime(2024, 2, 28, 16, 0, 0, 123456, UTC)
    return (start + timedelta(hours=hours)).isoformat().replace('+00:00', 'Z')


def report(hours=192):
    points = []
    for key, h in [('baseline', 0), ('day', 24), ('week', 168), ('current', hours)]:
        assigned = 4 if h < 168 else 6
        row = {'code': 'D1', 'name': '운영팀', 'total': 16, 'assigned': assigned, 'blocked': 1, 'reserved': 2,
               'free': 13-assigned, 'assigned_seen': assigned-3, 'assigned_quiet': 2, 'assigned_unknown': 1,
               'free_seen': 2, 'uncovered': 3}
        feedback = {'inquiries': 3, 'misjudgments': 2, 'open': 1} if h else None
        snapshot = {'departments': [row], 'feedback': feedback} if h <= hours else None
        points.append({'key': key, 'at': at(h), 'snapshot': snapshot})
    pub = {'generation': 7, 'as_of': at(hours-1), 'lag_seconds': 3600, 'matches': False}
    return {'vrf': 'lab', 'cidr': '10.10.10.128/28', 'profile': 'synthetic-history', 'phase': 'SIMULATED',
            'decision': 'HOLD', 'production_ready': False, 'as_of': at(hours), 'started_at': at(0),
            'publication': pub, 'checkpoints': points}


class FollowupView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'))
        cls.addClassCleanup(browser.close)
        cls.page = browser.new_page(offline=True, viewport={'width': 1366, 'height': 800})
        cls.page.set_default_timeout(2000)
        for css in ['live.css', 'planning.css', 'followup.css']:
            cls.page.add_style_tag(path=PORTAL / css)
        module = PORTAL / 'followup.js'
        cls.page.evaluate('''async source => {
            const url = URL.createObjectURL(new Blob([source], {type: 'text/javascript'}));
            const {renderFollowup} = await import(url);
            URL.revokeObjectURL(url);
            const node = (tag, text = '', className = '') =>
                Object.assign(document.createElement(tag), {textContent: text, className});
            const stamp = s => new Date(Date.parse(s) + 9*3600000).toISOString()
                .slice(0, 19).replace('T', ' ') + ' KST';
            const root = node('section', '', 'wrap');
            root.id = 'followup';
            document.documentElement.lang = 'ko';
            document.body.append(root);
            window.opens = 0;
            window.draw = data => renderFollowup(root, data, {node, stamp, inspect: () => ++opens});
        }''', module.read_text(encoding='utf-8'))

    def draw(self, data):
        self.page.evaluate('data => draw(data)', data)
        return self.page.locator('#followup').inner_text()

    def test_rejects_invalid_response_before_rendering(self):
        self.draw(report())
        invalid = self.page.evaluate('''data => {
            const root = document.querySelector('#followup'), previous = root.firstChild;
            const failures = [];
            const cases = {
                '': [null, false, []], vrf: ['core', ['lab']], cidr: ['10.10.10.128/29'],
                unknown: [true], decision: ['GO'], production_ready: [0, null, true],
                phase: [['SIMULATED'], 'constructor', 'ATLAS'], profile: [null, ['synthetic-history'], 'rehearsal'],
                started_at: [data.as_of, '2024-02-30T16:00:00Z'], as_of: [null, [data.as_of]],
                publication: [false, []], 'publication.generation': [0, 1.5, true, 2**53],
                'publication.lag_seconds': ['0', false, -1, Infinity, NaN, 0], 'publication.matches': [0, null],
                'publication.as_of': ['2024-02-30T11:12:13Z', '2024-02-28T24:00:00Z', '0000-01-01T00:00:00Z',
                    '2024-02-27', '2024-02-27T16:00:00.1234567Z', '2024-02-27T16:00:00+00:00'],
                checkpoints: [[], data.checkpoints.slice(0, 3), data.checkpoints.toReversed()],
                'checkpoints.0.key': [['baseline']], 'checkpoints.1.at': [data.started_at],
                'checkpoints.2.at': [data.checkpoints[2].at.replace('123456', '123457')],
                'checkpoints.3.at': [data.started_at], 'checkpoints.2.snapshot': [null, false, []],
                'snapshot.feedback': [false, 0, '', [], undefined], 'snapshot.feedback.open': [-1, '1', 6],
                'snapshot.feedback.inquiries': [1.1, 64], 'snapshot.feedback.misjudgments': [false],
                'snapshot.departments': [[], 0, [null]], 'row.total': [0, 15, '16'], 'row.assigned': [5],
                'row.code': [0, ['D1'], '', 'A'.repeat(65)], 'row.name': [false, {}, undefined], 'row.blocked': [true],
                'row.reserved': [null], 'row.free': [-1], 'row.free_seen': [8], 'row.uncovered': [17],
                'row.assigned_quiet': [3], 'row.assigned_unknown': ['1'], 'row.assigned_seen': [-1],
            };
            for (const [path, values] of Object.entries(cases)) for (const value of values) {
                const copy = structuredClone(data);
                const keys = path.replace(/^row\\./, 'snapshot.departments.0.')
                    .replace(/^snapshot\\./, 'checkpoints.3.snapshot.').split('.');
                const field = keys.pop();
                if (path) keys.reduce((obj, key) => obj[key], copy)[field] = value;
                try { draw(path ? copy : value); failures.push(path); }
                catch (e) { if (e.message !== 'Invalid followup') failures.push([path, e.message]); }
                if (root.firstChild !== previous) return [...failures, 'replaced DOM'];
            }
            return failures;
        }''', report())
        self.assertEqual(invalid, [])

    def test_checkpoints_counts_and_feedback(self):
        data = report()
        data['checkpoints'][1]['snapshot']['feedback'] = {'inquiries': 0, 'misjudgments': 0, 'open': 0}
        text = self.draw(data)
        self.assertIn('미관측 ≠ 수거 확정', text)
        self.assertIn('관측과 겹칠 수 있습니다', text)
        points = self.page.locator('[data-checkpoint]')
        self.assertEqual(points.evaluate_all('nodes => nodes.map(n => n.dataset.checkpoint)'),
                         ['baseline', 'day', 'week', 'current'])
        baseline, day, week, current = points.all_inner_texts()
        self.assertIn('할당 4 / 16', baseline)
        self.assertIn('자료 없음', baseline)
        self.assertNotIn('0건', baseline)
        self.assertIn('문의 0건', day)
        self.assertIn('7일 후', week)
        for label in ('할당 6 / 16', '기준 대비 +2', '예약 2', '할당 제외 1', '미할당 7',
                      '할당 중 관측 3', '미관측 2', '판정 불가 1', '미할당 중 관측 2',
                      '수집 범위 13 / 16', '수집 공백 3', '누적', '문의 3건', '오판 2건', '미해결 1건'):
            self.assertIn(label, current)

    def test_pending_is_not_zero(self):
        for hours, waiting in [(0, ['day', 'week']), (24, ['week']), (168, [])]:
            data = report(hours)
            data.update(profile='rehearsal', phase='ATLAS')
            self.draw(data)
            pending = self.page.locator('[data-checkpoint]').filter(has_text='미도래')
            self.assertEqual(pending.evaluate_all('els => els.map(e => e.dataset.checkpoint)'), waiting)
            disabled = self.page.locator('#followup option:disabled')
            self.assertEqual(disabled.evaluate_all('els => els.map(e => e.value)'), waiting)
            for text in pending.all_inner_texts():
                self.assertIn('KST', text)
                self.assertNotIn('할당', text)
                self.assertNotIn('0건', text)
            if waiting:
                data['checkpoints'][2]['snapshot'] = data['checkpoints'][0]['snapshot']
                self.assertTrue(self.page.evaluate('''data => {
                    try { draw(data); return false; } catch (e) { return e.message === 'Invalid followup'; }
                }''', data))

    def test_effective_departments_and_safe_labels(self):
        data = report()
        rows = data['checkpoints'][-1]['snapshot']['departments']
        rows[0].update(free=2, total=11, name='<img src=x>')
        rows.insert(0, {'code': None, 'name': None, 'total': 5, 'assigned': 1, 'assigned_seen': 1,
                        'assigned_quiet': 0, 'assigned_unknown': 0, 'free': 4, 'reserved': 0,
                        'blocked': 0, 'free_seen': 1, 'uncovered': 5})
        text = self.draw(data)
        self.assertIn('할당 7 / 16', text)
        self.assertIn('기준 대비 +3', text)
        self.assertIn('수집 공백 8', text)
        self.assertIn('유효 담당 부서별 비교', text)
        self.assertEqual(self.page.locator('#followup img').count(), 0)
        table = self.page.get_by_role('table', name='유효 담당 부서별 비교')
        self.assertTrue(table.is_visible())
        self.assertIn('미지정', table.inner_text())
        row = table.locator('tbody tr').filter(has_text='D1')
        self.assertIn('<img src=x>', row.inner_text())
        self.assertEqual(row.locator('td').all_inner_texts(),
                         ['11', '4', '6', '+2', '2', '1', '2', '3', '2', '1', '2', '3'])
        self.page.get_by_role('combobox', name='비교 시점').select_option('day')
        self.assertIn('운영팀', table.inner_text())
        self.assertNotIn('미지정', table.inner_text())
        self.assertEqual(row.locator('td').all_inner_texts()[:4], ['16', '4', '4', '0'])
        rows[1]['code'] = rows[0]['code']
        self.assertTrue(self.page.evaluate('''data => {
            try { draw(data); return false; } catch (e) { return e.message === 'Invalid followup'; }
        }''', data))

    def test_reflow_and_departments_ending_after_cutover(self):
        self.addCleanup(self.page.set_viewport_size, {'width': 1366, 'height': 800})
        data = report()
        data['checkpoints'][-1]['snapshot']['departments'] = [
            {'code': f'ORG{i}', 'name': 'A'*256, 'total': 1, 'assigned': 0, 'assigned_seen': 0, 'assigned_quiet': 0,
             'assigned_unknown': 0, 'free': 1, 'reserved': 0, 'blocked': 0, 'free_seen': 1, 'uncovered': 1}
            for i in range(16)]
        self.draw(data)
        self.assertEqual(self.page.locator('#followup tbody tr').count(), 17)
        self.assertIn('기준 대비 -4', self.page.locator('[data-checkpoint=current]').inner_text())
        self.assertIn('-4', self.page.locator('tbody tr').filter(has_text='D1').inner_text())
        for width in (360, 768, 1200, 1366):
            self.page.set_viewport_size({'width': width, 'height': 640})
            self.assertEqual(self.page.evaluate('document.documentElement.scrollWidth'), width)
            overflow = self.page.locator('#followup, #followup :is(article, section, td, tbody th, button, select)').evaluate_all(
                'els => els.filter(e => e.scrollWidth > e.clientWidth).map(e => e.tagName)')
            self.assertEqual(overflow, [], width)
            self.assertEqual(self.page.get_by_role('columnheader').count(), 13)
            self.assertLess(self.page.locator('#followup-verdict').bounding_box()['y'], 640)
            if width == 360:
                self.assertIn('할당 중 판정 불가 0', self.page.locator('tbody tr').first.aria_snapshot())

    def test_publication_threshold_and_missing_feedback(self):
        for phase, lag, status in [('STOPPED', 300, '5분 이내'), ('REPLAYED', 300.01, '5분 초과')]:
            data = report(0)
            data.update(profile='rehearsal', phase=phase)
            data['publication'].update(as_of=at(-lag/3600), lag_seconds=lag, matches=True)
            text = self.draw(data)
            self.assertIn(f'지연 {lag}초 · {status}', text)
            self.assertIn('집계 일치', text)
            self.assertIn('확대 보류', text)
            self.assertIn('문의·오판 자료 없음', text)
            self.assertIn('수집 범위가 확인되지 않으면', text)
            self.assertNotIn('문의 0건', text)

    def test_verdict_and_inspect(self):
        text = self.draw(report())
        for label in ('합성 이력 재구성', 'lab', '10.10.10.128/28', '2024-02-29 01:00:00 KST',
                      '세대 7', '지연 3600초', '5분 초과', '불일치'):
            self.assertIn(label, text)
        verdict = self.page.locator('#followup-verdict').inner_text()
        for label in ('HOLD', '확대 보류', '자동 확대 차단', '운영 인수·장시간 시험 필요'):
            self.assertIn(label, verdict)
        self.page.keyboard.press('Tab')
        self.assertEqual(self.page.evaluate('document.activeElement.id'), 'followup-inspect')
        self.page.keyboard.press('Enter')
        self.assertEqual(self.page.evaluate('opens'), 1)
        previous = self.page.locator('#followup-inspect').element_handle()
        data = report()
        data.update(profile='rehearsal', phase='RETURNED')
        data['publication'].update(as_of=at(192), lag_seconds=0, matches=True)
        text = self.draw(data)
        for label in ('전환 훈련', '복귀 후 신규 원장은 기준 원장이 아닙니다', '지연 0초', '일치'):
            self.assertIn(label, text)
        for label in ('합성 이력 재구성', '불일치', '5분 초과'):
            self.assertNotIn(label, text)
        self.assertEqual(self.page.get_by_role('button', name='현재 대역 보기').count(), 1)
        previous.evaluate('el => el.click()')
        self.assertEqual(self.page.evaluate('opens'), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
