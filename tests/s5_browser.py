"""Optional Chromium assignment drill for the disposable S5 server."""
import os
import re

IP = '10.10.10.132'
TARGET = f'/?vrf=lab&cidr=10.10.10.128%2F28&ip={IP}'


def exercise(base: str) -> dict:
    if not __debug__ or os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise RuntimeError('S5 requires a disposable database and assertions')
    origin = re.fullmatch(r'http://127\.0\.0\.1:([1-9][0-9]{0,4})', base)
    if not origin or int(origin[1]) > 65535:
        raise ValueError('S5 requires the loopback test server')

    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv('IPATLAS_CHROMIUM'), timeout=15000)
        try:
            errors = []
            manager, approver = browser.new_page(), browser.new_page()
            for page in (manager, approver):
                page.set_default_timeout(8000)
                page.on('pageerror', errors.append)
                page.goto(base + TARGET)
                expect(page.locator('#ip')).to_have_text(IP)
                expect(page.locator('#vrf')).to_have_value('lab')

            expect(manager.locator('#actor')).to_have_value('manager')
            expect(manager.locator('#access')).to_contain_text('제한 할당')
            expect(manager.locator('#evidence .FREE')).to_be_visible()
            manager.locator('#request').click()
            expect(manager.locator('#action option:enabled')).to_have_text(['할당'])
            manager.locator('#action').select_option('ASSIGN')
            manager.locator('#target-department').fill('DEV')
            manager.locator('#purpose').fill('S5 browser')
            manager.locator('#ticket').fill('S5-132')
            manager.locator('#reason').fill('합성 전환 훈련')
            manager.locator('#preview').click()
            expect(manager.locator('#diff')).to_contain_text('미리보기 · 영향 1개')
            expect(manager.locator('#diff')).to_contain_text(f'lab · {IP}')
            manager.locator('#submit-change').click()
            expect(manager.locator('#diff')).to_contain_text('본인 승인 불가')
            change_id = manager.locator('#receipt').inner_text()
            manager.locator('#close').click()

            with approver.expect_response(base + '/api/v2/session') as session:
                approver.locator('#actor').select_option('approver')
            assert session.value.json()['subject'] == 'approver'
            approver.locator('#review').click()
            approver.locator('#change-id').fill(change_id)
            approver.locator('#lookup').click()
            for text in ('승인 대기', f'lab · {IP}', 'S5-132', 'S5 browser', 'DEV', '합성 전환 훈련'):
                expect(approver.locator('#diff')).to_contain_text(text)
            with approver.expect_response(f'{base}/api/v2/changes/{change_id}/approve') as approval:
                approver.locator('#approve').click()
            assert approval.value.status == 200
            result = approval.value.json()
            assert result['status'] == 'APPLIED' and result['change_id'] == change_id
            assert result['requester'] == 'manager' and result['affected_count'] == 1
            payload = result['payload']
            assert (payload['action'], payload['vrf'], payload['ip']) == ('ASSIGN', 'lab', IP)
            assert payload['department_code'] == 'DEV' and 'valid_to' not in payload
            assert (payload['purpose'], payload['ticket'], payload['reason']) == ('S5 browser', 'S5-132', '합성 전환 훈련')
            expect(approver.locator('#diff')).to_contain_text('적용 완료')
            expect(approver.locator('#diff')).to_contain_text(f"감사 번호 {result['audit_id']}")

            manager.reload()
            expect(manager.locator('#vrf')).to_have_value('lab')
            expect(manager.locator('#scope')).to_have_text('10.10.10.128/28')
            expect(manager.locator('#ip')).to_have_text(IP)
            expect(manager.locator('#evidence .ASSIGNED')).to_be_visible()
            expect(manager.locator('#request')).to_be_hidden()
            expect(manager.locator('#evidence')).to_contain_text('DEV')
            expect(manager.locator('#evidence')).to_contain_text('S5 browser')
            expect(manager.locator('#show-followup')).to_be_visible(timeout=1500)
            with manager.expect_response(base + '/api/v2/followup') as review:
                manager.locator('#show-followup').click()
            report = review.value.json()
            assert report['phase'] == 'ATLAS' and not report['publication']['matches']
            assert all(p['snapshot'] is None for p in report['checkpoints'][1:3])
            expect(manager.locator('#followup-verdict')).to_contain_text('보류')
            expect(manager.locator('#followup')).to_contain_text('24시간')
            expect(manager.locator('#followup')).to_contain_text('7일')
            assert not errors, 'Uncaught browser error during S5'
            return result
        finally:
            browser.close()
