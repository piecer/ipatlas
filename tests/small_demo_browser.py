"""Run the small-office picker and a two-person approval on a fresh local DB."""
import json
import os
from ipaddress import IPv4Network
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from ops import local, small_demo
from ops.http_test import serve
from ops.simulation import tick
from tests.test_live_read import Client


def check(browser, base):
    client = Client()
    client.url = base
    page = browser.new_page()
    errors = []
    page.on('pageerror', lambda e: errors.append(e.name))
    page.set_default_timeout(7000)
    page.goto(base)
    picker = page.locator('#actor')
    expect(picker).to_have_value('maker')
    expect(page.locator('#actor option:enabled')).to_have_count(10)
    expect(page.locator('.demo').first).to_contain_text('합성')
    expect(page.locator('#vrf')).to_have_value('branch')
    expect(page.locator('#map button:enabled')).to_have_count(256)
    expect(page.locator('#ip')).to_have_text('10.34.32.1')
    expect(page.locator('#practice-guide')).to_be_hidden()
    assert client.call('rollups', {'vrf': 'branch', 'group_by': 'total'}, role='maker')['total'] == 2560
    plan = json.loads((local.ROOT / 'docs/Small-Site-Example.json').read_bytes())
    for subject, blocks in plan['readers'].items():
        with page.expect_response('**/api/v2/session') as session:
            picker.select_option(subject)
        profile = session.value.json()
        assert profile['subject'] == subject and profile['actions'] == ['read']
        grants = [(g['vrf'], g['cidr']) for g in profile['grants']]
        assert sorted(grants) == sorted((plan['vrf'], cidr) for cidr in blocks), (subject, grants, blocks)
        expect(page.locator('#access')).to_have_text('읽기 전용')
        expect(page.locator('#request')).to_be_hidden()
        expect(page.locator('#map button:enabled')).to_have_count(256)
        first = IPv4Network(blocks[0])[1]
        expect(page.locator(f'#map button[data-ip="{first}"]')).to_be_visible()
        assert client.call('rollups', {'vrf': 'branch', 'group_by': 'total'}, role=subject)['total'] == 256 * len(blocks)
    picker.select_option('access')
    expect(page.locator('#access-console')).to_be_visible()
    picker.select_option('maker')
    ip = '10.34.32.50'
    page.locator(f'#map button[data-ip="{ip}"]').click()
    expect(page.locator('#ip')).to_have_text(ip)
    page.locator('#request').click()
    page.locator('#action').select_option('ASSIGN')
    if not page.locator('#target-department').is_editable():
        expect(page.locator('#target-department')).to_have_value('NET')
    else:
        page.locator('#target-department').fill('NET')
    page.locator('#purpose').fill('회의실 노트북')
    page.locator('#reason').fill('소규모 체험')
    page.locator('#ticket').fill('DEMO-50')
    page.locator('#preview').click()
    expect(page.locator('#diff')).to_contain_text('DEMO-50')
    page.locator('#submit-change').click()
    expect(page.locator('#receipt')).not_to_be_empty()
    change = page.locator('#receipt').inner_text()
    expect(page.locator('#approve')).to_be_hidden()
    page.locator('#close').click()
    picker.select_option('checker')
    page.locator('#review').click()
    page.locator('#inbox-review').click()
    page.locator('#inbox-items button').filter(has_text=change).click()
    expect(page.locator('#diff')).to_contain_text('DEMO-50')
    page.locator('#approve').click()
    expect(page.locator('#diff')).to_contain_text('감사 번호')
    page.locator('#close').click()
    page.reload()
    expect(picker).to_have_value('maker')
    page.locator(f'#map button[data-ip="{ip}"]').click()
    expect(page.locator('#ip')).to_have_text(ip)
    expect(page.locator('#main')).to_contain_text('회의실 노트북')
    row = client.call('addresses', {'vrf': 'branch', 'ip': ip}, role='reader1')['items'][0]
    assert row['allocation'] == 'ASSIGNED' and row['purpose'] == '회의실 노트북'

    page.locator('#show-requests').click()
    expect(page.locator('#requests-review')).to_be_hidden()
    mine = page.locator('#requests-items button').filter(has_text=change)
    expect(mine).to_contain_text('승인자 checker')
    decision = client.call('changes', {'vrf': 'branch', 'box': 'mine', 'ip': ip}, role='maker')['items'][0]['decision']
    expect(mine).to_contain_text(f"감사 번호 {decision['audit_id']}")
    picker.select_option('checker')
    page.locator('#show-requests').click()
    expect(page.locator('#requests-new')).to_be_hidden()
    page.locator('#requests-approved').click()
    expect(page.locator('#requests-items button').filter(has_text=change)).to_contain_text(f"감사 번호 {decision['audit_id']}")
    picker.select_option('reader1')
    expect(page.locator('#show-requests')).to_be_hidden()
    expect(page.locator('#requests')).to_be_empty()

    # A disabled default must not silently switch to a different identity on reload.
    picker.select_option('access')
    page.locator('#acl-users').click()
    page.locator('[data-user=maker]').click()
    page.locator('#acl-edit-user').click()
    page.locator('#acl-enabled').uncheck()
    page.locator('#acl-reason').fill('실습 신청자 일시 중지')
    page.once('dialog', lambda dialog: dialog.accept())
    with page.expect_response(lambda r: r.url.endswith('/api/v2/access') and r.request.method == 'POST') as saved:
        page.locator('#acl-save').click()
    assert saved.value.ok and saved.value.json()['audit'][0]['op'] == 'update_user'
    expect(picker.locator('option[value=maker]')).to_be_disabled()
    reads = []
    page.on('request', lambda r: reads.append(r.method) if '/api/' in r.url else None)
    page.reload()
    expect(picker.locator('option[value=maker]')).to_be_disabled()
    expect(picker).to_have_value('')
    expect(page.locator('#message')).to_contain_text('신청자 (maker)')
    expect(page.locator('#message')).to_contain_text('체험 사용자')
    assert not reads, reads
    picker.select_option('reader1')
    expect(page.locator('#access')).to_have_text('읽기 전용')
    expect(page.locator('#map button:enabled')).to_have_count(256)
    assert not errors, errors
    page.close()
    print('PASS synthetic office: ten identities, scoped totals, separate approval and readback')


def main():
    with local.private_engine(), local.private_postgres() as config, patch.dict(os.environ, config):
        local.install(config)
        small_demo.seed(config)
        with serve(writes=True) as base, sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                check(browser, base)
            finally:
                browser.close()
        assert tick() == 2


if __name__ == '__main__':
    main()
