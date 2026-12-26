"""Read-only integrated portal checks. Local routes unless --base-url is given."""

import argparse
import os
import re
from datetime import datetime, timedelta
from urllib.parse import parse_qsl, urlsplit

from playwright.sync_api import expect, sync_playwright

if __package__:
    from .portal_browser import NOW, SUBNET, Fixture, address, cell
else:
    from portal_browser import NOW, SUBNET, Fixture, address, cell

VRFS = ["core", "dr", "edge", "lab"]
BLOCKS = {f"10.10.{n}.0/24": 256 if n < 19 else 37 for n in range(10, 20)}
PARTIAL = "10.10.19.0/24"
ROLLUP = re.compile(r"/api/v2/rollups\?")


class IntegratedFixture(Fixture):
    def __call__(self, route):
        request = route.request
        url = urlsplit(request.url)
        role = request.headers.get("authorization", "").removeprefix("Bearer demo-")
        if role not in ("manager", "approver"):
            return super().__call__(route)
        query = dict(parse_qsl(url.query))
        vrf = query.get("vrf")
        if url.path == "/api/v2/session":
            actions = ["read", "history", "approve"] + (["request"] if role == "manager" else [])
            return route.fulfill(json={'as_of': NOW, 'subject': role, 'actions': actions, 'vrfs': VRFS,
                                       'vrf_scopes': dict.fromkeys(VRFS, '10.10.0.0/16'),
                                       'write_enabled': False, 'integrated': True})
        assert request.method == "GET" and vrf in VRFS
        if url.path == "/api/v2/rollups":
            # Unsorted and split: the selector must sum all categories per block.
            groups = [{'key': key, 'allocation': a, 'activity': 'UNKNOWN', 'count': count}
                      for key, size in reversed(BLOCKS.items())
                      for a, count in [("FREE", size - 1), ("ASSIGNED", 1)]]
            return route.fulfill(json={'as_of': NOW, 'generation': 10 + VRFS.index(vrf), 'lag_seconds': 0,
                                       'vrf': vrf, 'group_by': 'block', 'groups': groups, 'total': sum(BLOCKS.values())})
        assert url.path == "/api/v2/addresses"
        cidr = query["cidr"]
        items = [dict(address(vrf, i), ip=cidr[:-4] + str(i), matched_prefix=cidr)
                 for i in range(BLOCKS[cidr])]
        route.fulfill(json={'as_of': NOW, 'vrf': vrf, 'items': items, 'next_cursor': None})


def check_selector(page, response, role, vrf, cidr):
    assert response.ok and response.request.headers["authorization"] == "Bearer demo-" + role
    assert dict(parse_qsl(urlsplit(response.url).query)) == {'vrf': vrf, 'cidr': '10.10.0.0/16', 'group_by': 'block'}
    data = response.json()
    kst = datetime.fromisoformat(data["as_of"]) + timedelta(hours=9)
    selector = page.get_by_role("combobox", name="관리 대역 /24", exact=True)
    expect(selector).to_have_value(cidr)
    expect(selector).to_have_accessible_description(re.compile(f"{kst:%Y-%m-%d %H:%M:%S} KST 기준 · 세대 {data['generation']}"))
    expect(selector.locator("option")).to_have_text([f"{key} · 관리 {size}개" for key, size in BLOCKS.items()])
    return selector


def check_navigation(page, base):
    with page.expect_response(ROLLUP) as initial:
        page.goto(base.rstrip("/") + "/")
    expect(page.locator("#ip")).to_have_text("10.10.10.2")
    selector = check_selector(page, initial.value, "manager", "core", SUBNET)
    selector.press("End")
    expect(page.locator("#scope")).to_have_text(PARTIAL)
    expect(selector).to_be_focused()
    expect(page.locator("#map button:enabled")).to_have_count(37)
    expect(cell(page, 0)).to_be_enabled()
    expect(cell(page, 36)).to_be_enabled()
    expect(cell(page, 37)).to_be_disabled()
    assert dict(parse_qsl(urlsplit(page.url).query))["cidr"] == PARTIAL
    with page.expect_response(ROLLUP) as edge:
        page.get_by_label("VRF", exact=True).select_option("edge")
    expect(page.locator("#vrf-name")).to_contain_text("edge")
    check_selector(page, edge.value, "manager", "edge", PARTIAL)
    page.set_viewport_size({"width": 360, "height": 780})
    selector.select_option(SUBNET)
    expect(page.locator("#map button:enabled")).to_have_count(256)
    selector.select_option(PARTIAL)
    expect(page.locator("#map button:enabled")).to_have_count(37)
    cell(page, 0).press("End")
    expect(cell(page, 36)).to_be_focused()
    expect(page.locator("#ip")).to_have_text("10.10.19.36")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert selector.evaluate("e => e.getBoundingClientRect().right <= innerWidth && e.clientWidth >= e.scrollWidth")
    page.locator("#actor").select_option("viewer")
    expect(page.locator("#vrf-name")).to_contain_text("lab")
    expect(page.locator("#scope")).to_have_text(SUBNET)
    expect(cell(page, 2)).to_be_disabled()
    expect(cell(page, 128)).to_be_enabled()
    expect(selector).to_have_count(0)
    expect(page.locator("#block option")).to_have_count(0)
    expect(page.locator("#block-info")).to_be_empty()
    assert "10.10.19." not in page.locator("#main").text_content()
    assert PARTIAL not in dict(parse_qsl(urlsplit(page.url).query)).values()
    with page.expect_response(ROLLUP) as approver:
        page.locator("#actor").select_option("approver")
    check_selector(page, approver.value, "approver", "core", SUBNET)
    expect(page.locator("#ip")).to_have_text("10.10.10.2")


def hold_rollup(page, trigger):
    # Pause after parsing the next rollup, beyond the point fetch abort can protect.
    page.evaluate("""() => {
        const read = Response.prototype.json;
        Response.prototype.json = async function () {
            const data = await read.call(this);
            if (!this.url.includes('/api/v2/rollups?')) return data;
            Response.prototype.json = read;
            return new Promise(resolve => {
                window.release = patch => { delete window.release; resolve({...data, ...patch}); };
            });
        };
    }""")
    trigger()
    page.wait_for_function("typeof window.release === 'function'")
    expect(page.locator("#blocks")).to_be_hidden()
    expect(page.locator("#block option")).to_have_count(0)
    expect(page.locator("#block-info")).to_be_empty()


def check_faults(page):
    # An old VRF reply must not clear the new one; an old actor must not repopulate it.
    vrf = page.locator("#vrf")
    hold_rollup(page, lambda: vrf.select_option("edge"))
    vrf.select_option("core")
    expect(page.locator("#block")).to_be_visible()
    page.evaluate("release({generation: 999})")
    expect(page.locator("#block-info")).to_contain_text("세대 10")
    hold_rollup(page, page.locator("#refresh").click)
    page.locator("#actor").select_option("viewer")
    expect(page.locator("#vrf-name")).to_contain_text("lab")
    page.evaluate("release({})")
    expect(page.locator("#block option")).to_have_count(0)
    page.locator("#actor").select_option("manager")
    expect(page.locator("#block")).to_be_visible()
    row = {'key': PARTIAL, 'allocation': 'FREE', 'activity': 'UNKNOWN', 'count': 1}
    for fault in [{'generation': 0}, {'as_of': '2026-02-30T10:00:00Z'}, {'total': 1},
                  {'groups': [row, row], 'total': 2}]:
        hold_rollup(page, page.locator("#refresh").click)
        page.evaluate("fault => release(fault)", fault)
        expect(page.locator("#ip")).to_have_text("10.10.10.2")
        expect(page.locator("#blocks")).to_be_hidden()
        expect(page.locator("#block option")).to_have_count(0)
    page.locator("#refresh").click()
    expect(page.locator("#block")).to_be_visible()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url")
    base = parser.parse_args().base_url
    if base and not re.fullmatch(r"http://127\.0\.0\.1:\d{1,5}/?", base):
        parser.error("Use http://127.0.0.1:PORT for the local synthetic demo")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("IPATLAS_CHROMIUM"))
        try:
            page = browser.new_page(viewport={"width": 1366, "height": 930}, timezone_id="UTC")
            page.set_default_timeout(8000)
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            if not base:
                page.route("**/*", IntegratedFixture())
            roles = []
            page.on("request", lambda req: roles.append(req.headers["authorization"]) if ROLLUP.search(req.url) else None)
            check_navigation(page, base or "http://127.0.0.1")
            assert roles == ["Bearer demo-manager", "Bearer demo-manager", "Bearer demo-approver"], roles
            if not base:
                check_faults(page)
            assert not errors, errors
            print("PASS integrated", "real v2" if base else "route fixtures", "Chromium", browser.version)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
