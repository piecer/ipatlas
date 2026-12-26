"""Shared single-receipt checks in account and practice browser sessions."""
from playwright.sync_api import expect


def check_lookup(page, key, *, own):
    requests = []
    observe = requests.append
    page.on('request', observe)
    field = page.locator('#change-id')
    lookup = page.locator('#lookup')
    approve = page.locator('#approve')
    field.fill(key[:-1])
    lookup.click()
    expect(page.locator('#change-error')).to_contain_text('형식')
    expect(approve).to_be_hidden()
    assert not any('/changes/' in r.url for r in requests)

    for value in (key, key.upper(), key[:18].upper() + key[18:]):
        field.fill(value)
        with page.expect_response('**/changes/*') as response:
            lookup.click()
        assert response.value.ok
        result = response.value.json()
        expect(page.locator('#receipt')).to_have_text(key)
        if value == key:
            first = result
        assert result == first and result['change_id'] == key
        assert response.value.url.endswith('/changes/' + key)
        expect(page.locator('#diff')).to_contain_text(result['requester'])
        expect(page.locator('#diff')).to_contain_text(result['payload']['ip'])
        expect(page.locator('#approval-time')).to_contain_text('승인 기한')
        if own:
            expect(approve).to_be_hidden()
        else:
            expect(approve).to_be_visible()
    page.remove_listener('request', observe)
    assert not any(r.method == 'POST' for r in requests)
