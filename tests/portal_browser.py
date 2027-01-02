"""Chromium checks: private route fixtures by default, real v2 demo with --base-url."""

import argparse
import os
import re
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from playwright.sync_api import expect, sync_playwright

ASSETS = Path(__file__).resolve().parents[1] / "portal"
NOW = "2026-12-15T23:00:00Z"
SUBNET = "10.10.10.0/24"


def address(vrf, index):
    assigned = index in (2, 3)
    code = "LAB" if vrf == "lab" else {2: "SEC", 3: "DEV"}.get(index, "IDC")
    name = {"LAB": "연구소", "SEC": "보안팀", "DEV": "개발팀", "IDC": "운영팀"}[code]
    seen = index in (2, 4, 5)
    gap = index == 112
    return {
        "vrf": vrf, "ip": f"10.10.10.{index}", "address_version": 7, "policy_version": 2,
        "managing_department_code": "IDC", "managing_department_name": "운영팀",
        "using_department_code": code if assigned else None,
        "using_department_name": name if assigned else None,
        "department_code": code, "department": name,
        "origin": "override" if assigned else "prefix", "matched_prefix": SUBNET,
        "allocation": "ASSIGNED" if assigned else "FREE",
        "purpose": "<img src=x>" if assigned else None,
        "valid_from": "2026-12-01T00:00:00Z" if assigned else None, "valid_to": None,
        "last_seen": "2026-12-14T13:12:00Z" if seen else None,
        "source": "IPFIX" if seen else None, "covered": not gap,
        "activity": "SEEN" if seen else "UNKNOWN" if gap else "QUIET",
        "coverage_reason": "SOURCE_DOWN" if gap else None,
        "reason": {3: "ASSIGNED_QUIET", 4: "UNALLOCATED_SEEN", 5: "PREVIOUS_ALLOCATION",
                   112: "COVERAGE_GAP"}.get(index),
        "seen_during_assignment": assigned and seen, "future_reserved": False,
    }


class Fixture:
    change: dict[str, Any] | None = None
    retry_key = None

    def __call__(self, route):
        request = route.request
        url = urlsplit(request.url)
        if url.path in ("/", "/live.css", "/live.js", "/inbox.js", "/change_receipt.js",
                        "/access.css", "/access.js", "/access_history.js",
                        "/operations.css", "/operations.js",
                        "/planning.css", "/planning.js", "/metrics.js", "/inspection.js", "/followup.css", "/followup.js",
                        "/dashboard.js", "/dashboard.css", "/pools.js", "/pools.css", "/pool_tree.js", "/pool_tree.css"):
            asset = ASSETS / (url.path[1:] or "live.html")
            if asset.is_file():
                return route.fulfill(path=asset)
            return route.fulfill(status=404, body="Missing asset")
        assert url.path.startswith("/api/v2/"), url
        role = request.headers["authorization"].removeprefix("Bearer demo-")
        args = dict(parse_qsl(url.query))
        vrf = args.get("vrf")

        def reply(http=200, **fields):
            headers = {'X-Approval-Remaining-Ms': '840000'} if fields.get('status') == 'PENDING' else {}
            route.fulfill(status=http, headers=headers, json={"as_of": NOW, **fields})

        if url.path == "/api/v2/session":
            actions = ["read"]
            if role != "viewer":
                actions.append("history")
            if role in ("approver", "manager"):
                actions.append("approve")
            if role == "manager":
                actions.append("request")
            vrfs = {"viewer": ["lab"], "soc": ["core"], "security": ["core"]}
            visible = vrfs.get(role, ["core", "lab"])
            return reply(subject=role, actions=actions, vrfs=visible,
                         vrf_scopes=dict.fromkeys(visible, "10.10.0.0/16"), write_enabled=True)
        if url.path == "/api/v2/addresses":
            assert vrf in ("core", "lab")
            network = ip_network(args.get("cidr", args.get("ip")))
            rows = [address(vrf, i) for i in reversed(range(256)) if i != 1]
            rows = [r for r in rows if ip_address(r["ip"]) in network]
            if self.change and self.change["status"] == "APPLIED":
                for row in rows:
                    if row["ip"] == self.change["payload"]["ip"]:
                        row.update(allocation="ASSIGNED", purpose=self.change["payload"]["purpose"],
                                   using_department_code="DEV", department_code="DEV", address_version=8)
            if role == "viewer":
                assert vrf == "lab" and "as_of" not in args
                rows = [r for r in rows if ip_address(r["ip"]) in ip_network("10.10.10.128/25")]
            if role == "security":
                rows = [r for r in rows if r["department_code"] == "SEC"]
            for key in ("allocation", "activity", "department_code"):
                if key in args:
                    rows = [r for r in rows if r[key] == args[key]]
            if "ip" in args and not rows:
                return reply(404, code="NOT_FOUND", request_id="a8553060-3c8f-4525-921b-f90170f00131")
            if args.get("as_of"):
                assert args["as_of"] == "2026-12-14T23:00:00Z"
            return reply(vrf=vrf, items=rows, next_cursor=None, as_of=args.get("as_of", NOW))
        if url.path == "/api/v2/history":
            assert role == "manager" and args["ip"] == "10.10.10.2"
            split = "2026-12-14T23:00:00Z"
            return reply(vrf=vrf, ip=args["ip"], items=[
                {"from": args["from"], "to": split, "item": None, "code": "HISTORY_INCOMPLETE"},
                {"from": split, "to": args["to"], "item": address(vrf, 2), "code": None},
            ])
        if url.path == "/api/v2/rollups":
            assert vrf == "core" and args.get("cidr") == "10.10.0.0/16"
            group = args["group_by"]
            keys = [SUBNET, SUBNET] if group == "block" else ["SEC", None]
            records: list[dict[str, Any]] = [
                {"key": keys[0], "allocation": "ASSIGNED", "activity": "SEEN", "count": 1},
                {"key": keys[1], "allocation": "FREE", "activity": "UNKNOWN", "count": 8},
            ]
            if args.get("department_code") == "SEC":
                records = records[:1]
            return reply(vrf=vrf, generation=32, lag_seconds=312.1, group_by=group,
                         total=sum(r["count"] for r in records), groups=records)
        if url.path.startswith("/api/v2/changes"):
            path = url.path.removeprefix("/api/v2/changes")
            change_id = "617157b7-3c5c-4e79-970e-f01fa711071f"
            if path in ("/preview", ""):
                assert role == "manager" and request.method == "POST"
                payload = request.post_data_json
                assert payload["vrf"] == "core" and payload["policy_version"] == 2
                delegation = payload["action"] == "DELEGATE"
                if delegation:
                    assert payload["cidr"] == SUBNET
                    assert not {"address_version", "ip", "purpose"}.intersection(payload)
                else:
                    assert payload["address_version"] == 7
                if payload["action"] == "RELEASE":
                    assert "department_code" not in payload and "purpose" not in payload
                    assert payload['checks'] == 'ASSET_DNS_SECURITY'
                if payload["action"] == "RESERVE":
                    assert payload["valid_to"] == "2026-12-16T14:00:00Z"
                    assert payload['valid_from'] == '2026-12-16T01:00:00Z'
                result = {"change_id": None, "status": "PREVIEW", "diff_hash": "a" * 64,
                          "payload": payload, "affected_count": 126 if delegation else 1,
                          "requester": role, "expires_at": None, "audit_id": None}
                if path:
                    return reply(**result)
                key = UUID(request.headers["idempotency-key"])
                if not self.retry_key:
                    self.retry_key = key
                    return reply(503, code="UNAVAILABLE", request_id=change_id)
                assert self.retry_key == key
                self.change = {**result, "change_id": change_id, "status": "PENDING",
                               "expires_at": "2026-12-15T23:15:00Z"}
                return reply(202, **self.change)
            assert self.change
            if path == f"/{change_id}/approve":
                assert role == "approver" and request.method == "POST"
                assert request.post_data_json == {"diff_hash": self.change["diff_hash"]}
                self.change.update(status="APPLIED", audit_id=814)
                return reply(**self.change)
            assert path == f"/{change_id}" and request.method == "GET"
            return reply(**self.change)
        raise AssertionError(request.url)


def cell(page, n):
    return page.locator("#map button").nth(n)


def check_map(page, fixture):
    expect(page.get_by_role("group", name="IP 주소 선택")).to_be_visible()
    expect(page.locator("#map button")).to_have_count(256)
    expect(page.locator("#ip")).to_have_text("10.10.10.2")
    assert cell(page, 2).evaluate("el => getComputedStyle(el).backgroundColor") != \
        cell(page, 4).evaluate("el => getComputedStyle(el).backgroundColor")
    assert cell(page, 2).bounding_box()['height'] >= 28
    assert page.locator('#details').bounding_box()['x'] > page.locator('#map').bounding_box()['x']
    expect(page.locator("#details")).to_contain_text("SEC")
    expect(page.locator("#details")).to_contain_text("관리 부서")
    expect(page.locator("#details")).to_contain_text("사용 부서")
    expect(page.locator("#as-of")).to_contain_text("KST")
    expect(cell(page, 2)).to_have_accessible_name(re.compile(r"10\.10\.10\.2 .+"))
    if fixture:
        expect(page.locator("#as-of")).to_contain_text("2026-12-16 08:00:00")
        expect(page.locator("#scope-count")).to_contain_text("255")
        expect(cell(page, 1)).to_be_disabled()
        assert "미할당" not in cell(page, 1).get_attribute("aria-label")
        expect(page.locator("#details")).to_contain_text("<img src=x>")
        expect(page.locator("#details img")).to_have_count(0)
    cell(page, 2).focus()
    page.keyboard.press("ArrowRight")
    expect(cell(page, 3)).to_be_focused()
    expect(page.locator("#details")).to_contain_text("DEV")
    page.keyboard.press("ArrowDown")
    expect(cell(page, 19)).to_be_focused()
    cell(page, 4).click()
    expect(page.locator("#details")).to_contain_text("미할당 관측")
    cell(page, 112).click()
    expect(page.locator("#details")).to_contain_text("판정 불가")
    expect(page.locator('#coverage-handoff')).to_have_count(0)
    if fixture:
        expect(page.locator("#details")).to_contain_text("SOURCE_DOWN")
        cell(page, 5).click()
        expect(page.locator("#details")).to_contain_text("반납 이전")
        cell(page, 3).click()
        expect(page.locator("#details")).to_contain_text("미관측")
    cell(page, 2).click()


def search(page, query):
    field = page.get_by_role("searchbox")
    field.fill(query)
    field.press("Enter")


def check_navigation(page, fixture):
    vrf = page.get_by_label("VRF", exact=True)
    expect(vrf).to_have_value("core")
    vrf.select_option("lab")
    expect(page.locator("#vrf-name")).to_contain_text("lab")
    expect(page.locator("#ip")).to_have_text("10.10.10.2")
    if fixture:
        expect(page.locator("#details")).to_contain_text("LAB")
    page.go_back()
    expect(page.locator("#details")).to_contain_text("SEC")
    search(page, "10.10.10.128/25")
    expect(page.locator("#scope")).to_have_text("10.10.10.128/25")
    expect(cell(page, 2)).to_be_disabled()
    expect(cell(page, 128)).to_be_enabled()
    search(page, "10.10.10.1/24")
    expect(page.locator("#search-error")).to_contain_text("CIDR")
    expect(cell(page, 128)).to_be_enabled()
    with page.expect_request(re.compile(r"/addresses\?.*\bip=")):
        search(page, "10.10.10.3")
    expect(page.locator("#ip")).to_have_text("10.10.10.3")
    page.get_by_role("button", name="관측 기준").click()
    if fixture:
        expect(cell(page, 3)).to_have_class("QUIET")
    page.locator("#department").fill("SEC")
    page.locator("#allocation").select_option("ASSIGNED")
    if fixture:
        page.locator("#activity").select_option("SEEN")
    with page.expect_request(re.compile(r"/addresses\?.*department_code=SEC")):
        page.get_by_role("button", name="필터 적용").click()
    expect(page.locator("#ip")).to_have_text("10.10.10.2")
    expect(cell(page, 3)).to_be_disabled()
    shared = dict(parse_qsl(urlsplit(page.url).query))
    assert shared["ip"] == "10.10.10.2" and shared["department_code"] == "SEC"
    assert shared["mode"] == "activity" and "demo-" not in page.url
    page.reload()
    expect(page.locator("#department")).to_have_value("SEC")
    expect(cell(page, 3)).to_be_disabled()
    expect(page.locator("#details")).to_contain_text("SEC")
    page.get_by_role("button", name="필터 초기화").click()
    expect(cell(page, 3)).to_be_enabled()
    if fixture:
        page.locator("#department").fill("QA")
        page.get_by_role("button", name="필터 적용").click()
        expect(page.locator("#message")).to_contain_text("조회 결과가 없")
        expect(page.locator("#map button:enabled")).to_have_count(0)
        page.get_by_role("button", name="필터 초기화").click()
        expect(cell(page, 2)).to_be_enabled()
    page.locator("#actor").select_option("viewer")
    expect(vrf).to_have_value("lab")
    expect(cell(page, 2)).to_be_disabled()
    expect(cell(page, 128)).to_be_enabled()
    expect(page.locator("#details")).not_to_contain_text("SEC")
    search(page, "2")
    expect(page.locator("#message")).to_contain_text("NOT_FOUND")
    expect(page.locator("#map button")).to_have_count(0)
    page.locator("#actor").select_option("manager")
    expect(vrf).to_have_value("core")
    expect(page.locator("#ip")).to_have_text("10.10.10.2")


def check_history(page, fixture):
    expect(page.locator("#ip")).to_have_text("10.10.10.2")
    with page.expect_response(re.compile(r"/history\?")) as event:
        page.get_by_role("button", name="이력 보기").click()
    assert event.value.ok, event.value.status
    expect(page.locator("#timeline")).to_contain_text("KST")
    if fixture:
        expect(page.locator("#timeline")).to_contain_text("이력 불완전")
        expect(page.locator("#timeline")).to_contain_text("2026-12-15 08:00:00")
        page.get_by_role("button", name="이 시점으로 조회").click()
        expect(page.locator("#as-of")).to_contain_text("2026-12-15 08:00:00")
        expect(page.locator("#request")).to_be_hidden()
        expect(page.locator("#ip")).to_have_text("10.10.10.2")
        page.reload()
        expect(page.locator("#as-of")).to_contain_text("2026-12-15 08:00:00")
        page.get_by_role("button", name="현재로 복귀").click()
        expect(page.locator("#as-of")).to_contain_text("2026-12-16 08:00:00")
    cell(page, 3).click()
    expect(page.locator("#timeline")).to_be_empty()
    page.locator("#actor").select_option("viewer")
    expect(page.locator("#vrf-name")).to_contain_text("lab")
    expect(page.get_by_role("button", name="이력 보기")).to_have_count(0)
    expect(page.locator("#as-of-input")).to_be_hidden()
    page.locator("#actor").select_option("manager")
    expect(page.locator("#vrf-name")).to_contain_text("core")


def check_stats(page, fixture):
    expect(page.locator("#ip")).to_have_text("10.10.10.2")
    with page.expect_request(re.compile(r"/rollups\?.*group_by=block")):
        search(page, "10.10.0.0/16")
    expect(page.locator("#generation")).to_contain_text("세대")
    expect(page.locator("#generation")).to_contain_text("KST")
    expect(page.locator("#rollups")).to_contain_text(SUBNET)
    expect(page.locator("#workspace")).to_be_hidden()
    if fixture:
        expect(page.locator("#generation")).to_contain_text("5분 초과")
        expect(page.locator("#rollups tfoot td").first).to_have_text("9")
        expect(page.locator("#rollups tbody tr")).to_have_count(1)
    page.locator("#group-by").select_option("department")
    expect(page.locator("#rollups tbody")).to_contain_text("SEC")
    if fixture:
        expect(page.locator("#rollups tbody")).to_contain_text("미지정")
        page.reload()
        expect(page.locator("#group-by")).to_have_value("department")
        with page.expect_request(re.compile(r"/rollups\?.*department_code=SEC")):
            page.get_by_role("button", name="SEC", exact=True).click()
    else:
        page.locator("#group-by").select_option("block")
    page.get_by_role("button", name=SUBNET, exact=True).click()
    expect(page.locator("#scope")).to_have_text(SUBNET)
    if fixture:
        expect(page.locator("#details")).to_contain_text("SEC")
        expect(cell(page, 3)).to_be_disabled()
        page.locator("#clear-filters").click()
        expect(cell(page, 3)).to_be_enabled()


def check_changes(page, fixture, write_ip, delegation):
    def draft(action):
        page.locator("#request").click()
        page.locator("#action").select_option(action)
        if action != "RELEASE":
            page.locator("#target-department").fill("DEV")
        if action in ("ASSIGN", "RESERVE"):
            page.locator("#purpose").fill("IPAtlas 브라우저 검증")
        if action == "RESERVE":
            page.locator('#valid-from').fill('2026-12-16T10:00:00')
            page.locator("#valid-to").fill("2026-12-16T23:00:00")
        if action == 'RELEASE':
            expect(page.locator('#release-checks')).to_be_visible()
            assert not page.locator('#release-checks').evaluate('el => el.checkValidity()')
            page.locator('#release-checks').check()
        page.locator("#reason").fill("합성 데이터 승인 경로 검증")
        page.locator("#ticket").fill("IPAM-2412")
        page.locator("#preview").click()
        expect(page.locator("#diff")).to_contain_text("126개" if action == "DELEGATE" else "1개")

    if fixture or delegation:
        draft("DELEGATE")
        page.locator("#reason").fill("사유 변경 시 새 미리보기 필요")
        expect(page.locator("#submit-change")).to_be_hidden()
        page.keyboard.press("Escape")
    if fixture:
        draft("RELEASE")
        page.keyboard.press("Escape")
        cell(page, 7).click()
        draft("RESERVE")
        page.keyboard.press("Escape")
        write_ip = "10.10.10.6"
    if not write_ip:
        return
    search(page, write_ip)
    expect(page.locator("#ip")).to_have_text(write_ip)
    draft("ASSIGN")
    page.locator("#submit-change").click()
    if fixture:
        expect(page.locator("#change-error")).to_contain_text("UNAVAILABLE")
        page.locator("#submit-change").click()
    expect(page.locator("#diff")).to_contain_text("승인 대기")
    expect(page.locator("#approve")).to_be_hidden()
    key = page.locator("#receipt").inner_text()
    UUID(key)
    assert key not in page.url
    page.keyboard.press("Escape")
    page.locator("#actor").select_option("approver")
    expect(page.locator("#request")).to_be_hidden()
    page.locator("#review").click()
    expect(page.locator("#change-id")).to_have_value("")
    page.locator("#change-id").fill(key)
    with page.expect_request(re.compile(f"/changes/{key}$")):
        page.locator("#lookup").click()
    expect(page.locator("#diff")).to_contain_text("IPAM-2412")
    expect(page.locator("#diff")).to_contain_text(write_ip)
    page.locator("#approve").click()
    expect(page.locator("#diff")).to_contain_text("적용 완료")
    expect(page.locator("#diff")).to_contain_text("감사 번호")
    expect(page.locator("#approve")).to_be_hidden()
    page.keyboard.press("Escape")
    search(page, write_ip)
    expect(page.locator("#details")).to_contain_text("IPAtlas 브라우저 검증")


def check_inbox(browser):
    page = browser.new_page(viewport={'width': 320, 'height': 730})
    page.set_default_timeout(4000)
    errors, requests = [], []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.route('**/*', Fixture())
    cursor = 'A' * 43
    entries = [{'change_id': str(UUID(int=i)), 'requested_at': NOW, 'expires_at': '2026-12-15T23:15:00Z',
                'status': 'PENDING', 'ip': f'10.10.10.{i}', 'action': 'ASSIGN', 'requester': 'a' * 32}
               for i in range(21, 0, -1)]
    stale = True

    def reply(route):
        nonlocal stale
        requests.append(route.request.method)
        params = dict(parse_qsl(urlsplit(route.request.url).query))
        more = params.pop('cursor', None)
        assert params == {'vrf': 'core', 'box': 'review'} and more in (None, cursor)
        if stale and more:
            stale = False
            return route.fulfill(status=409, json={'as_of': NOW, 'code': 'CURSOR_STALE', 'request_id': 'fixture'})
        route.fulfill(json={**params, 'as_of': NOW, 'items': entries[20:] if more else entries[:20],
                            'next_cursor': None if more else cursor})

    page.route('**/api/v2/changes?*', reply)
    page.goto('http://127.0.0.1/')
    page.locator('#review').click()
    review = page.get_by_role('button', name='승인 대기', exact=True)
    review.press('Enter')
    buttons = page.locator('#inbox-items button')
    expect(buttons).to_have_count(20)
    assert '10.10.10.21' in page.locator('#inbox').aria_snapshot()
    assert page.locator('#change, #inbox, #inbox-items button').evaluate_all(
        'els => els.every(e => e.scrollWidth <= e.clientWidth + 1)')
    page.locator('#inbox-next').click()
    expect(page.locator('#inbox-status')).to_contain_text('처음부터')
    expect(buttons).to_have_count(20)
    page.locator('#inbox-next').click()
    expect(buttons).to_have_count(1)
    expect(buttons).to_contain_text(entries[-1]['change_id'])
    expect(page.locator('#inbox-next')).to_be_hidden()
    assert requests == ['GET'] * 4
    # A same-ID reply for another address must not open the approval action.
    last = entries[-1]
    page.route('**/changes/' + last['change_id'], lambda r: r.fulfill(
        headers={'X-Approval-Remaining-Ms': '900000'}, json={**last, 'as_of': NOW, 'affected_count': 1,
            'diff_hash': 'b' * 64, 'payload': {'action': 'ASSIGN', 'vrf': 'core', 'ip': '10.10.10.91'}}))
    buttons.click()
    expect(page.locator('#change-error')).not_to_be_empty()
    expect(page.locator('#approve')).to_be_hidden()
    expect(page.locator('#receipt')).to_have_count(0)
    # Retire the pending list before the body arrives, even for an aborted fetch.
    page.evaluate('''() => {
        const original = Response.prototype.json;
        Response.prototype.json = async function() {
            const data = await original.call(this);
            if (!this.url.includes('/changes?')) return data;
            Response.prototype.json = original;
            document.body.dataset.list = 'held';
            await new Promise(resolve => { window.finishList = resolve; });
            document.body.dataset.list = 'done';
            return data;
        };
    }''')
    review.click()
    expect(page.locator('body')).to_have_attribute('data-list', 'held')
    page.locator('#inbox-vrf').select_option('lab')
    page.evaluate('finishList()')
    expect(page.locator('body')).to_have_attribute('data-list', 'done')
    expect(buttons).to_have_count(0)
    page.keyboard.press('Escape')
    expect(page.locator('#inbox')).to_be_hidden()
    assert not errors, errors
    page.close()


def check_request_center(browser):
    page = browser.new_page(viewport={'width': 320, 'height': 740})
    page.set_default_timeout(3000)
    errors, queries = [], []
    page.on('pageerror', lambda exc: errors.append(exc.name))
    page.route('**/*', Fixture())
    cursor = 'C' * 43
    rows = [{'change_id': str(UUID(int=i)), 'requested_at': NOW, 'expires_at': '2026-12-16T23:00:00Z',
             'status': 'PENDING', 'ip': f'10.10.10.{i}', 'action': 'ASSIGN', 'requester': 'manager'}
            for i in range(21, 0, -1)]

    def reply(route):
        assert route.request.method == 'GET'
        params = dict(parse_qsl(urlsplit(route.request.url).query))
        queries.append(params)
        entries = rows[20:] if params.get('cursor') == cursor else rows[:20]
        if params.get('ip') or params['box'] != 'mine':
            entries = []
        route.fulfill(json={'as_of': NOW, 'box': params['box'], 'vrf': params['vrf'], 'items': entries,
                            'next_cursor': cursor if len(entries) == 20 else None})

    page.route('**/changes?*', reply)
    page.goto('http://127.0.0.1/')
    page.locator('#show-requests').click()
    items = page.locator('#requests-items button')
    expect(items).to_have_count(20)
    expect(items.first).to_contain_text('승인 기한')
    page.locator('#requests-rules summary').press('Enter')
    rules = page.locator('#requests-rules')
    for phrase in ('720시간', '자동 해제되지 않습니다', '최소 24시간', '보상 변경', '수동 확인', '의존'):
        expect(rules).to_contain_text(phrase)
    page.locator('#requests-rules summary').click()
    assert 'view=requests' in page.url and 'vrf=core' in page.url
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert items.evaluate_all('buttons => buttons.every(b => b.scrollWidth <= b.clientWidth + 1)')
    page.locator('#requests-next').press('Enter')
    expect(items).to_have_count(1)
    expect(items).to_contain_text(rows[-1]['change_id'])
    expect(page.locator('#requests-next')).to_be_hidden()
    page.locator('#requests-from').fill('2026-12-16')
    expect(items).to_have_count(0)
    page.locator('#requests-to').fill('2026-12-16')
    page.locator('#requests-ip').fill('10.10.10.64')
    page.locator('#requests-search').click()
    expect(page.locator('#requests-status')).to_contain_text('없습니다')
    assert queries[-1] == {'vrf': 'core', 'box': 'mine', 'ip': '10.10.10.64',
                           'from': '2026-12-15T15:00:00Z', 'to': '2026-12-16T15:00:00Z'}
    page.locator('#requests-ip').fill('10.10.10.999')
    page.locator('#requests-search').click()
    expect(page.locator('#requests-status')).to_contain_text('IPv4')
    assert len(queries) == 3
    page.locator('#requests-reset').click()
    expect(items).to_have_count(20)
    # Rows from another actor or an incomplete decision must not become actionable.
    for bad in (dict(rows[0], requester='other'), dict(rows[0], status='APPLIED')):
        page.route('**/changes?*', lambda route, *, item=bad: route.fulfill(json={
            'as_of': NOW, 'box': 'mine', 'vrf': 'core', 'items': [item], 'next_cursor': None}), times=1)
        page.locator('#requests-search').click()
        expect(page.locator('#requests-status')).to_contain_text('다시 조회')
        expect(items).to_have_count(0)
    page.evaluate('''() => {
        const consume = Response.prototype.json;
        Response.prototype.json = async function() {
            const data = await consume.call(this);
            if (!this.url.includes('/changes?')) return data;
            Response.prototype.json = consume;
            document.body.dataset.list = 'held';
            await new Promise(resolve => { window.resumeList = resolve; });
            document.body.dataset.list = 'done';
            return data;
        };
    }''')
    page.locator('#requests-search').click()
    expect(page.locator('body')).to_have_attribute('data-list', 'held')
    page.locator('#requests-review').click()
    expect(page.locator('#requests-status')).to_contain_text('없습니다')
    page.evaluate('resumeList()')
    expect(page.locator('body')).to_have_attribute('data-list', 'done')
    expect(items).to_have_count(0)
    page.locator('#vrf').select_option('lab')
    expect(page.locator('#requests-status')).to_contain_text('lab')
    page.locator('#actor').select_option('viewer')
    expect(page.locator('#show-requests')).to_be_hidden()
    expect(page.locator('#requests')).to_be_empty()
    assert not errors, errors
    page.close()


def check_changed_review(browser, scenario):
    page = browser.new_page()
    page.set_default_timeout(3000)
    page.route('**/*', Fixture())
    key = str(UUID(int=42))
    row = {'change_id': key, 'requester': 'manager', 'requested_at': NOW, 'expires_at': '2026-12-16T23:00:00Z',
           'status': 'PENDING', 'ip': '10.10.10.8', 'action': 'ASSIGN'}
    receipt = {'as_of': NOW, 'change_id': key, 'requester': 'manager', 'expires_at': row['expires_at'],
               'status': 'PENDING', 'diff_hash': 'a' * 64, 'affected_count': 1, 'audit_id': None,
               'payload': {'action': 'ASSIGN', 'vrf': 'core', 'ip': row['ip'], 'purpose': '회의실',
                           'address_version': 0, 'policy_version': 1, 'reason': '교체', 'ticket': 'EX-8'}}
    calls = []

    def respond(route):
        post = route.request.method == 'POST'
        calls.append(route.request.method)
        if scenario == 'denied-read' or (post and scenario == 'denied-write'):
            return route.fulfill(status=404, json={'as_of': NOW, 'code': 'NOT_FOUND', 'request_id': key})
        if post:
            return route.fulfill(status=409, json={'as_of': NOW, 'code': 'APPROVAL_EXPIRED', 'request_id': key})
        remaining = '0' if scenario == 'expired-read' else '50000'
        route.fulfill(headers={'X-Approval-Remaining-Ms': remaining}, json=receipt)

    page.route('**/changes?*', lambda r: r.fulfill(json={'as_of': NOW, 'vrf': 'core', 'box': 'review',
               'items': [] if calls else [row], 'next_cursor': None}))
    page.route('**/changes/**', respond)
    try:
        page.goto('http://127.0.0.1/')
        page.locator('#actor').select_option('approver')
        expect(page.locator('#access')).to_contain_text('변경 허용')
        page.locator('#show-requests').click()
        entry = page.locator('#requests-items button').filter(has_text=key)
        entry.click()
        if scenario.endswith('write'):
            expect(page.locator('#diff')).to_contain_text('EX-8')
            page.locator('#approve').click()
        if scenario.startswith('denied'):
            expect(page.locator('#change-error')).to_contain_text('NOT_FOUND')
            expect(page.locator('#diff')).to_be_empty()
            expect(page.locator('#change-id')).to_have_value('')
        else:
            expect(page.locator('#approval-time')).to_contain_text('기한 만료')
        expect(page.locator('#approve')).to_be_hidden()
        page.locator('#close').click()
        expect(entry).to_have_count(0)
        assert calls == (['GET', 'POST'] if scenario.endswith('write') else ['GET'])
    finally:
        page.close()


def check_approval_time(browser):
    page = browser.new_page(viewport={'width': 320, 'height': 800})
    page.set_default_timeout(4000)
    page.clock.install(time='2031-05-01T00:00:00Z')  # Deliberately not the server's clock.
    page.clock.pause_at('2031-05-01T00:00:10Z')
    calls, errors = [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route('**/*', Fixture())
    key = '617157b7-3c5c-4e79-970e-f01fa711071f'
    receipt = {'as_of': NOW, 'change_id': key, 'requester': 'manager', 'expires_at': '2026-12-15T23:15:00Z',
               'status': 'PENDING', 'diff_hash': 'a' * 64, 'affected_count': 1, 'audit_id': None,
               'payload': {'action': 'RELEASE', 'vrf': 'core', 'ip': '10.10.10.3', 'address_version': 7,
                           'policy_version': 2, 'reason': '시험 반납', 'ticket': 'IP-27', 'checks': 'ASSET_DNS_SECURITY'}}
    remaining = '1250'

    def respond(route):
        calls.append(route.request.method)
        if route.request.method == 'POST':
            return route.fulfill(status=409, json={'as_of': NOW, 'code': 'APPROVAL_EXPIRED', 'request_id': key})
        headers = {} if remaining is None else {'X-Approval-Remaining-Ms': remaining}
        route.fulfill(headers=headers, json=receipt)

    page.route('**/api/v2/changes/**', respond)
    page.goto('http://127.0.0.1/')
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    page.locator('#actor').select_option('approver')
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    page.locator('#review').click()
    page.locator('#change-id').fill(key)
    lookup = page.locator('#lookup')
    approve = page.locator('#approve')
    clock = page.locator('#approval-time')
    page.locator('#change-id').fill(key.upper())
    receipt['change_id'] = '717157b7-3c5c-4e79-970e-f01fa711071f'
    lookup.click()
    expect(page.locator('#change-error')).to_contain_text('응답을 확인하지 못했습니다')
    expect(approve).to_be_hidden()
    expect(page.locator('#receipt')).to_have_count(0)
    assert calls == ['GET']
    calls.clear()
    receipt['change_id'] = key
    lookup.click()
    expect(page.locator('#receipt')).to_have_text(key)
    expect(clock).to_contain_text('00:02', timeout=1200)
    expect(clock).to_have_attribute('data-state', 'soon')
    expect(approve).to_be_visible()
    assert page.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth')
    page.clock.run_for(1249)
    expect(clock).to_contain_text('00:01')
    expect(approve).to_be_visible()
    page.clock.run_for(1)
    expect(approve).to_be_hidden()
    expect(clock).to_contain_text('다시 조회')
    expect(page.locator('#receipt')).to_have_text(key)
    assert calls == ['GET']

    remaining = '0'
    lookup.click()
    expect(clock).to_contain_text('승인 기한 만료')
    expect(approve).to_be_hidden()
    expect(page.locator('#diff')).not_to_contain_text('승인 대기')
    for remaining in (None, '1e3', '-1', '2, 3', '900001'):
        page.locator('#change-id').fill(key)
        expect(clock).to_have_count(0)
        lookup.click()
        expect(clock).to_contain_text('기한을 확인할 수 없습니다')
        expect(approve).to_be_hidden()
        expect(page.locator('#receipt')).to_have_text(key)

    # Hold the body past the entire budget. Rendering must not start a new clock.
    page.evaluate('''() => {
        const consume = Response.prototype.json;
        Response.prototype.json = async function() {
            const data = await consume.call(this);
            if (!this.url.includes('/api/v2/changes/')) return data;
            Response.prototype.json = consume;
            return new Promise(resolve => {
                window.finishReview = () => resolve(data);
                document.body.dataset.held = 'approval';
            });
        };
    }''')
    remaining = '500'
    lookup.click()
    expect(page.locator('body')).to_have_attribute('data-held', 'approval')
    page.clock.run_for(500)
    page.evaluate('finishReview()')
    expect(clock).to_contain_text('다시 조회')
    expect(approve).to_be_hidden()

    # Simulate a suspended process: no timer tick or visibility event before click.
    remaining = '30000'
    lookup.click()
    expect(approve).to_be_visible()
    page.clock.set_system_time('2031-05-01T00:40:00Z')
    approve.evaluate('button => button.click()')
    expect(clock).to_contain_text('다시 조회', timeout=1000)
    expect(approve).to_be_hidden()

    # A clock rollback observed on one tick must not mask sleep before the next click.
    lookup.click()
    expect(clock).to_contain_text('00:30')
    page.clock.set_system_time('2031-04-30T23:40:00Z')
    page.clock.run_for(1000)
    expect(clock).to_contain_text('00:29')
    expect(approve).to_be_visible()
    page.clock.set_system_time('2031-04-30T23:40:32Z')
    approve.evaluate('button => button.click()')
    expect(clock).to_contain_text('다시 조회', timeout=1000)
    expect(approve).to_be_hidden()
    assert 'POST' not in calls

    receipt['expires_at'] = '2026-12-16T23:00:00Z'
    remaining = '86400001'
    lookup.click()
    expect(clock).to_contain_text('기한을 확인할 수 없습니다')
    expect(approve).to_be_hidden()
    remaining = '86400000'
    lookup.click()
    expect(clock).to_contain_text('24:00:00')
    expect(approve).to_be_visible()
    page.clock.run_for(1000)
    expect(clock).to_contain_text('23:59:59')
    assert page.locator('#change').evaluate('el => el.scrollWidth <= el.clientWidth')
    # Existing receipts still use their original, shorter deadline.
    receipt['expires_at'] = '2026-12-15T23:15:00Z'
    remaining = '900000'
    lookup.click()
    expect(clock).to_contain_text('15:00')
    expect(clock).to_have_attribute('data-state', 'open')
    page.clock.set_system_time('2030-01-01T01:00:00Z')
    page.clock.run_for(1000)
    expect(clock).to_contain_text('14:59')
    expect(approve).to_be_visible()
    assert 'POST' not in calls
    approve.click()
    expect(page.locator('#change-error')).to_contain_text('APPROVAL_EXPIRED')
    expect(clock).to_contain_text('승인 기한 만료')
    page.clock.fast_forward(1000)
    expect(approve).to_be_hidden()
    assert calls.count('POST') == 1
    lookup.click()
    expect(approve).to_be_visible()
    page.route('**/api/v2/changes/*/approve', lambda route: route.fulfill(
        status=503, json={'as_of': NOW, 'code': 'CLOCK_SKEW', 'request_id': key}), times=1)
    approve.click()
    expect(page.locator('#change-error')).to_contain_text('DB 시각')
    expect(page.locator('#change-error')).to_contain_text('다시 조회')
    expect(approve).to_be_hidden()
    expect(clock).to_have_count(0)
    expect(page.locator('#receipt')).to_have_text(key)
    remaining = '1250'
    lookup.click()
    expect(approve).to_be_visible()
    page.keyboard.press('Escape')
    expect(clock).to_have_count(0)
    expect(page.locator('#diff')).to_be_empty()
    remaining = '30000'
    receipt['change_id'] = 'af5cfb6c-acba-4007-b47a-495bfbcedbde'
    page.locator('#review').click()
    page.locator('#change-id').fill(receipt['change_id'])
    lookup.click()
    expect(page.locator('#receipt')).to_have_text(receipt['change_id'])
    page.clock.run_for(2000)
    expect(clock).to_contain_text('00:28')
    expect(approve).to_be_visible()
    page.keyboard.press('Escape')
    page.locator('#actor').select_option('viewer')
    expect(page.locator('#review')).to_be_hidden()
    page.clock.fast_forward(901000)
    expect(clock).to_have_count(0)
    expect(page.locator('#diff')).to_be_empty()
    assert not errors, errors
    page.close()
    print('PASS approval clock: skewed browser, exact deadline, missing metadata, server refusal, cleanup')


def check_receipt_owner(browser):
    """A cancelled detail cannot own a later lookup of the same request ID."""
    page = browser.new_page()
    page.set_default_timeout(4000)
    page.clock.install(time='2031-05-01T00:00:00Z')
    page.clock.pause_at('2031-05-01T00:00:10Z')
    errors, calls = [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route('**/*', Fixture())
    first, second = (str(UUID(int=i)) for i in (31, 32))

    def respond(route):
        request = route.request
        path = urlsplit(request.url).path.removeprefix('/api/v2/changes/')
        applied = request.method == 'POST'
        calls.append((request.method, path, request.post_data_json if applied else None))
        key = path.split('/')[0]
        ticket = 'old' if len(calls) == 1 else 'current'
        route.fulfill(headers={} if applied else {'X-Approval-Remaining-Ms': '61000'}, json={
            'as_of': NOW, 'change_id': key, 'requester': 'manager', 'expires_at': '2026-12-15T23:15:00Z',
            'status': 'APPLIED' if applied else 'PENDING', 'diff_hash': ticket, 'affected_count': 1,
            'audit_id': 57 if applied else None, 'payload': {'action': 'ASSIGN', 'vrf': 'core', 'ip': '10.10.10.7',
                'department_code': 'DEV', 'address_version': 7, 'policy_version': 2, 'purpose': '<b>시험</b>',
                'reason': '영수증 확인', 'ticket': ticket}})

    page.route('**/api/v2/changes/**', respond)
    page.goto('http://127.0.0.1/')
    page.locator('#actor').select_option('approver')
    expect(page.locator('#ip')).to_have_text('10.10.10.2')
    page.locator('#review').click()
    page.evaluate('''() => {
        const add = document.addEventListener, remove = document.removeEventListener;
        window.clocks = new Set();
        document.addEventListener = function(name, cb, ...rest) {
            if (name === 'visibilitychange') clocks.add(cb);
            return add.call(this, name, cb, ...rest);
        };
        document.removeEventListener = function(name, cb, ...rest) {
            if (name === 'visibilitychange') clocks.delete(cb);
            return remove.call(this, name, cb, ...rest);
        };
        const send = window.fetch, json = Response.prototype.json;
        window.fetch = (url, options) => {
            if (url.includes('/changes/') && !window.firstSignal) window.firstSignal = options.signal;
            return send(url, options);
        };
        Response.prototype.json = async function() {
            const data = await json.call(this);
            if (data.diff_hash !== 'old' && data.status !== 'APPLIED') return data;
            return new Promise(resolve => {
                window.release = () => resolve(data);
                document.body.dataset.held = data.status;
            });
        };
    }''')
    field, lookup = page.locator('#change-id'), page.locator('#lookup')
    diff, approve = page.locator('#diff'), page.locator('#approve')
    field.fill(first)
    lookup.click()
    expect(page.locator('body')).to_have_attribute('data-held', 'PENDING')
    field.fill(second)
    assert page.evaluate('firstSignal.aborted && clocks.size === 0')
    lookup.click()
    expect(page.locator('#receipt')).to_have_text(second)
    assert page.evaluate('clocks.size === 1')
    field.fill(first)
    expect(diff).to_be_empty()
    assert page.evaluate('clocks.size === 0')
    lookup.click()
    expect(page.locator('#receipt')).to_have_text(first)
    expect(diff).to_be_focused()
    expect(diff).to_contain_text('<b>시험</b>')
    expect(diff.locator('b')).to_have_count(0)
    page.evaluate('release()')
    page.clock.run_for(1000)
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(diff.get_by_role('timer')).to_contain_text('01:00')
    expect(page.locator('#approval-time')).to_have_attribute('data-state', 'soon')
    expect(diff).not_to_contain_text('old')
    assert page.evaluate('clocks.size === 1')
    expect(approve).to_be_visible()
    approve.evaluate('button => { button.click(); button.click(); }')
    expect(page.locator('body')).to_have_attribute('data-held', 'APPLIED')
    assert page.evaluate('clocks.size === 0')
    expect(page.locator('#approval-time, .change-next')).to_have_count(0)
    expect(page.locator('#close')).to_be_disabled()
    page.keyboard.press('Escape')
    expect(page.locator('#change')).to_be_visible()
    page.evaluate('release()')
    expect(diff).to_contain_text('감사 번호 57')
    expect(page.locator('#receipt')).to_have_text(first)
    expect(approve).to_be_hidden()
    page.clock.fast_forward(65000)
    expect(diff).to_contain_text('적용 완료')
    expect(page.locator('#approval-time')).to_have_count(0)
    assert calls == [('GET', first, None), ('GET', second, None), ('GET', first, None),
                     ('POST', first + '/approve', {'diff_hash': 'current'})], calls
    assert not errors, errors
    page.close()
    print('PASS receipt owner: cancelled A → B → A, one clock, single approval, retained audit')


def check_mobile(page, fixture):
    expect(page.locator("#map button")).to_have_count(256)
    expect(page.locator("#map tr")).to_have_count(16)
    for row in page.locator("#map tr").all():
        assert row.locator("button").count() == 16
    page.set_viewport_size({"width": 360, "height": 780})
    search(page, "112")
    expect(page.locator("#ip")).to_have_text("10.10.10.112")
    expect(page.locator("#details")).to_contain_text("판정 불가")
    page.locator("#to-detail").click()
    expect(page.locator("#details")).to_be_focused()
    page.locator("#back").click()
    expect(cell(page, 112)).to_be_focused()
    page.keyboard.press("Home")
    expect(cell(page, 0)).to_be_focused()
    if fixture:
        page.keyboard.press("ArrowRight")
        expect(cell(page, 2)).to_be_focused()
    page.keyboard.press("End")
    expect(cell(page, 255)).to_be_focused()
    expect(page.locator("#map button[tabindex='0']")).to_have_count(1)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1366, "height": 930})
    cell(page, 2).click()


def check_isolation(page, fixture):
    expect(page.locator("#details")).to_contain_text("SEC")
    page.locator("#actor").select_option("security")
    expect(cell(page, 3)).to_be_disabled()
    expect(cell(page, 2)).to_be_enabled()
    expect(page.locator("#request")).to_be_hidden()
    expect(page.locator("#review")).to_be_hidden()
    assert "DEV" not in page.locator("#main").text_content()
    assert "demo-" not in page.url
    if fixture:
        page.route("**/addresses?*", lambda route: route.fulfill(json={
            "as_of": NOW, "vrf": "core", "items": [address("lab", 3)], "next_cursor": None,
        }), times=1)
        page.locator("#refresh").click()
        expect(page.locator("#message")).to_contain_text("응답을 확인하지 못했습니다")
        expect(page.locator("#details")).not_to_contain_text("SEC")
        expect(page.locator("#map button")).to_have_count(0)
        page.locator("#refresh").click()
        expect(cell(page, 2)).to_be_enabled()
    page.locator("#actor").select_option("manager")
    expect(cell(page, 3)).to_be_enabled()
    expect(page.locator("#ip")).to_have_text("10.10.10.2")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?")
    parser.add_argument("--base-url")
    parser.add_argument("--only", choices=["map", "navigation", "history", "stats", "mobile", "isolation", "changes"])
    parser.add_argument("--write-ip", help="Apply one approved assignment on a disposable core demo")
    parser.add_argument("--preview-delegation", action="store_true")
    args = parser.parse_args()
    base = args.base_url or args.url or os.getenv("IPATLAS_BASE_URL")
    if args.write_ip and (not args.base_url or ip_address(args.write_ip) not in ip_network(SUBNET)):
        parser.error("--write-ip requires --base-url and a disposable 10.10.10.0/24 demo address")
    if args.only == "changes" and base and not (args.write_ip or args.preview_delegation):
        parser.error("Specify --preview-delegation or --write-ip with a real demo")
    if base and urlsplit(base).hostname not in ("127.0.0.1", "localhost", "::1"):
        parser.error("Use the local synthetic v2 demo only")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("IPATLAS_CHROMIUM"))
        page = browser.new_page(viewport={"width": 1366, "height": 930}, timezone_id="UTC")
        page.set_default_timeout(8000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        if not base:
            page.route("**/*", Fixture())
        try:
            page.goto((base or "http://127.0.0.1").rstrip("/") + "/")
            for name, check in [("map", check_map), ("navigation", check_navigation),
                                ("history", check_history), ("stats", check_stats), ("mobile", check_mobile),
                                ("isolation", check_isolation)]:
                if not args.only or args.only == name:
                    check(page, not base)
            if args.only in (None, "changes") and (not base or args.preview_delegation or args.write_ip):
                check_changes(page, not base, args.write_ip, args.preview_delegation)
                if not base:
                    check_approval_time(browser)
                    check_receipt_owner(browser)
                    check_inbox(browser)
                    check_request_center(browser)
                    for scenario in ('expired-read', 'expired-write', 'denied-read', 'denied-write'):
                        check_changed_review(browser, scenario)
            assert not errors, errors
            print("PASS", "real v2" if base else "route fixtures", "Chromium", browser.version)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
