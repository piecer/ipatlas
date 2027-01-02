import runpy
import subprocess
import sys
import unittest
from copy import deepcopy
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch as mock_patch

if not (find_spec("yaml") and find_spec("jsonschema")):
    raise unittest.SkipTest("v2 계약 검사는 requirements-test.txt가 필요합니다")

import jsonschema
from jsonschema import ValidationError

if not hasattr(jsonschema, "Draft202012Validator"):
    raise unittest.SkipTest("v2 계약 검사는 JSON Schema 2020-12 지원이 필요합니다")

from contracts.check_v2 import SPEC, check, validate, validate_request

ADDRESSES = "/api/v2/addresses"
CHANGES = "/api/v2/changes"
PREVIEW = CHANGES + "/preview"
REVIEW = CHANGES + "/{id}"
APPROVE = REVIEW + "/approve"
AT = "2026-12-15T23:00:00.123456Z"
ID = "19bf7aca-88aa-4825-b06e-b7f0a90c5454"


class ContractTest(unittest.TestCase):
    def test_pool_history_is_a_separate_closed_response(self):
        path = '/api/v2/pools'
        common = {'as_of': AT, 'vrf': 'core', 'scope': '10.10.0.0/16', 'policy_version': 1,
                  'departments': [], 'history': [], 'next_before': None}
        full = dict(common, pools=[], legacy=[], demand=None, recommendation=None)
        page = dict(common, view='history')
        for valid in (full, page, dict(page, scope='0.0.0.0/0'), dict(full, scope='192.0.2.1/32')):
            validate(path, 'get', 200, valid)
            for key in valid:
                with self.subTest(missing=key), self.assertRaises(ValidationError):
                    validate(path, 'get', 200, {k: v for k, v in valid.items() if k != key})
        for invalid in (dict(full, view='history'), dict(page, pools=[]), dict(page, demand=1),
                        dict(page, view='full'), dict(page, next_before='bad'), dict(page, scope='10.10.0.1/24'),
                        dict(page, departments=[{'code': 'DEV', 'name': '팀', 'extra': True}]),
                        dict(page, departments=[{'code': 'DEV', 'name': '팀'}] * 257)):
            with self.subTest(fields=list(invalid)), self.assertRaises(ValidationError):
                validate(path, 'get', 200, invalid)

    def test_authenticated_session(self):
        self.assertTrue(SPEC["openapi"].startswith("3.1."))
        self.assertEqual(SPEC["security"], [{"bearerAuth": []}, {"sessionCookie": []}])
        self.assertEqual(SPEC['components']['securitySchemes']['sessionCookie'],
                         {'type': 'apiKey', 'in': 'cookie', 'name': '__Host-ipatlas'})
        bearer = SPEC["components"]["securitySchemes"]["bearerAuth"]
        self.assertEqual((bearer["type"], bearer["scheme"]), ("http", "bearer"))

        session = dict(as_of=AT, subject="alice", actions=["read"], vrfs=["core"], write_enabled=False)
        validate("/api/v2/session", "get", 200, session)
        for patch in (dict(as_of="2026-02-30T00:00:00Z"), dict(as_of="2026-01-01T00:00:00+00:00"),
                      dict(write_enabled=1), dict(token="private")):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate("/api/v2/session", "get", 200, session | patch)
        error = dict(code="UNAUTHENTICATED", request_id=ID, as_of=AT)
        validate("/api/v2/session", "get", 401, error)
        for patch in (dict(request_id="123"), dict(detail="private")):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate("/api/v2/session", "get", 401, error | patch)
        with self.assertRaises(KeyError):
            validate("/api/v2/session", "get", 202, session)

    def test_address_examples_and_partial_visibility(self):
        self.assertIn(ADDRESSES, SPEC["paths"])
        examples = SPEC["components"]["examples"]
        for name, status in (("normal", 200), ("unassigned", 200), ("partial_block", 200),
                             ("out_of_scope", 404), ("history_incomplete", 409)):
            validate(ADDRESSES, "get", status, examples[name]["value"])
        self.assertEqual(examples["out_of_scope"]["value"]["code"], "NOT_FOUND")
        self.assertEqual(examples["history_incomplete"]["value"]["code"], "HISTORY_INCOMPLETE")
        normal = examples["normal"]["value"]
        row, = normal["items"]
        self.assertEqual((row["managing_department_code"], row["using_department_code"]), ("IDC", "SEC"))
        self.assertIsNone(examples["unassigned"]["value"]["items"][0]["department_code"])
        partial = examples["partial_block"]["value"]
        self.assertEqual([r["ip"] for r in partial["items"]], ["10.10.10.128", "10.10.10.201"])
        self.assertIsNone(partial["next_cursor"])
        for key in row:
            incomplete = row.copy()
            del incomplete[key]
            with self.subTest(key=key), self.assertRaises(ValidationError):
                validate(ADDRESSES, "get", 200, normal | {"items": [incomplete]})
        for patch in (dict(ip="::1"), dict(covered=1), dict(allocation="UNKNOWN"),
                      dict(activity="FREE"), dict(last_seen="yesterday"), dict(id=1)):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate(ADDRESSES, "get", 200, normal | {"items": [row | patch]})
        for patch in (dict(items=[row] * 501), dict(hidden_count=1)):
            with self.assertRaises(ValidationError):
                validate(ADDRESSES, "get", 200, normal | patch)
        validate(ADDRESSES, "get", 200, normal | {"items": [], "next_cursor": "opaque"})
        validate(ADDRESSES, "get", 409, dict(as_of=AT, code="CURSOR_STALE", request_id=ID))

    def test_history_distinguishes_authorized_gap_from_actual_address(self):
        path = "/api/v2/history"
        self.assertIn(path, list(SPEC["paths"]))
        row = SPEC["components"]["examples"]["normal"]["value"]["items"][0]
        gap = {"from": "2026-08-31T10:00:00Z", "to": "2026-09-01T00:00:00Z",
               "item": None, "code": "HISTORY_INCOMPLETE"}
        known = {"from": gap["to"], "to": AT, "item": row, "code": None}
        history = dict(as_of=AT, ip=row["ip"], vrf=row["vrf"], items=[gap, known])
        validate(path, "get", 200, history)
        for interval in (gap | {"code": None}, known | {"code": "HISTORY_INCOMPLETE"},
                         known | {"item": {}}, known | {"from": None}):
            with self.subTest(interval=interval), self.assertRaises(ValidationError):
                validate(path, "get", 200, history | {"items": [interval]})

    def test_rollup_dimensions_and_generation(self):
        path = "/api/v2/rollups"
        self.assertIn(path, list(SPEC["paths"]))
        group = dict(key=None, allocation="FREE", activity="QUIET", count=1)
        body = dict(as_of=AT, vrf="lab", generation=3, lag_seconds=0.1,
                    total=1, group_by="department", groups=[group])
        for axis, key in (("department", None), ("managing", "QA"), ("using", None),
                          ("total", None), ("block", "10.10.10.0/24")):
            validate(path, "get", 200, body | {"group_by": axis, "groups": [group | {"key": key}]})
        for patch in (dict(generation=None), dict(lag_seconds="1"), dict(group_by="ip"),
                      dict(groups=[group | {"count": True}]), dict(groups=[group | {"activity": "FREE"}])):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate(path, "get", 200, body | patch)

    def test_inbox_filter_precision(self):
        params = SPEC['paths'][CHANGES]['get']['parameters']
        for name in ('from', 'to'):
            schema, = (p['schema'] for p in params if p.get('name') == name)
            validator = jsonschema.Draft202012Validator({'components': SPEC['components'], **schema})
            with self.subTest(name=name):
                validator.validate('2027-01-01T00:00:00Z')
                validator.validate('2027-01-01T00:00:00.123456Z')
                with self.assertRaises(ValidationError):
                    validator.validate('2027-01-01T00:00:00.1234567Z')

    def test_change_inbox(self):
        self.assertIn('get', SPEC['paths'][CHANGES])
        row = {'change_id': ID, 'requester': 'manager', 'action': 'ASSIGN', 'ip': '10.10.10.8',
               'requested_at': AT, 'expires_at': '2026-12-15T23:15:00Z', 'status': 'PENDING'}
        page = {'as_of': AT, 'vrf': 'core', 'box': 'mine', 'items': [row], 'next_cursor': None}
        for status in ('PENDING', 'EXPIRED'):
            validate(CHANGES, 'get', 200, page | {'items': [row | {'status': status}]})
        validate(CHANGES, 'get', 200, page | {'box': 'review'})
        decision = {'approver': 'reviewer', 'approved_at': AT, 'audit_id': 3}
        done = row | {'status': 'APPLIED', 'decision': decision}
        validate(CHANGES, 'get', 200, page | {'items': [done]})
        with self.assertRaises(ValidationError):
            validate(CHANGES, 'get', 200, page | {'items': [row | {'status': 'APPLIED'}]})
        approved = page | {'box': 'approved', 'items': [done]}
        validate(CHANGES, 'get', 200, approved)
        for bad in (row, row | {'status': 'APPLIED'}, done | {'decision': decision | {'audit_id': 0}},
                    done | {'decision': decision | {'reason': 'private'}}, done | {'decision': None}):
            with self.assertRaises(ValidationError):
                validate(CHANGES, 'get', 200, approved | {'items': [bad]})
        with self.assertRaises(ValidationError):
            validate(CHANGES, 'get', 200, page | {'items': [row | {'decision': decision}]})
        for extra in ({'request_key': ID}, {'reason': '비공개'}, {'payload': {}}, {'action': 'DELEGATE'},
                      {'action': 'POOL_ALLOCATE'}, {'ip': '10.0.0.999'}, {'status': 'PREVIEW'}):
            with self.assertRaises(ValidationError):
                validate(CHANGES, 'get', 200, page | {'items': [row | extra]})
        for patch in ({'total': 3}, {'items': [row] * 21}, {'next_cursor': ''}, {'box': 'all'},
                      {'box': 'review', 'items': [row | {'status': 'EXPIRED'}]}):
            with self.assertRaises(ValidationError):
                validate(CHANGES, 'get', 200, page | patch)

    def test_change_lifecycle(self):
        self.assertIn(PREVIEW, list(SPEC["paths"]))
        payload = dict(action="DELEGATE", vrf="core", cidr="10.10.10.0/24", department_code="NET",
                       policy_version=4, reason="조직 이동", ticket="req #42")
        preview = dict(as_of=AT, status="PREVIEW", change_id=None, diff_hash="opaque-diff",
                       affected_count=126, payload=payload, requester="manager", expires_at=None, audit_id=None)
        pending = preview | dict(status="PENDING", change_id=ID, expires_at="2026-12-16T23:00:00Z")
        applied = pending | dict(status="APPLIED", audit_id=8)
        validate_request(PREVIEW, payload)
        validate(PREVIEW, "post", 200, preview)
        validate_request(CHANGES, payload)
        validate(CHANGES, "post", 202, pending)
        validate(REVIEW, "get", 200, pending)
        validate_request(APPROVE, {"diff_hash": "opaque-diff"})
        validate(APPROVE, "post", 200, applied)
        validate(REVIEW, "get", 200, applied)
        validate(CHANGES, "post", 409, SPEC["components"]["examples"]["conflict"]["value"])
        with self.assertRaises(KeyError):
            validate(CHANGES, "post", 200, pending)
        with self.assertRaises(ValidationError):
            validate_request(APPROVE, dict(diff_hash="opaque-diff", requester="manager"))
        for patch in (dict(status="NO"), dict(change_id="bad"), dict(payload=payload | {"ip": "10.0.0.1"}),
                      dict(payload=payload | {"cidr": "10.10.10.1/24"}), dict(payload=payload | {"cidr": "10.0.0.0/16"})):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate(CHANGES, "post", 202, pending | patch)

    def test_action_specific_change_requests(self):
        self.assertIn(CHANGES, list(SPEC["paths"]))
        release = dict(action="RELEASE", vrf="core", ip="10.10.10.2", policy_version=2,
                       address_version=3, reason="변경", ticket="01", checks="ASSET_DNS_SECURITY")
        assign = release | dict(action="ASSIGN", department_code="SEC", purpose="장비")
        del assign["checks"]
        reserve = assign | dict(action="RESERVE", valid_to="2027-03-01T00:00:00Z")
        delegate = dict(action="DELEGATE", vrf="lab", cidr="10.10.10.128/25", policy_version=1,
                        reason="이관", ticket="02", department_code="QA")
        for path in (CHANGES, PREVIEW):
            for body in (release, assign, reserve, delegate):
                validate_request(path, body)
                for key in body:
                    with self.subTest(path=path, action=body["action"], key=key), self.assertRaises(ValidationError):
                        validate_request(path, {k: v for k, v in body.items() if k != key})
            for patch in (dict(action="BAD"), dict(valid_to="2026-01-01"), dict(ip="bad"), dict(policy_version=True)):
                with self.subTest(patch=patch), self.assertRaises(ValidationError):
                    validate_request(path, reserve | patch)

    def test_cli_validates_all_bound_examples_including_k01(self):
        result = subprocess.run([sys.executable, "-B", "-m", "contracts.check_v2"],
                                cwd=Path(__file__).resolve().parents[1], check=True,
                                capture_output=True, text=True, timeout=15)
        self.assertIn("PASS", result.stdout)
        self.assertLessEqual({
            "normal", "unassigned", "out_of_scope", "history_incomplete", "conflict", "partial_block",
        }, SPEC["components"]["examples"].keys())
        for name in SPEC["components"]["examples"]:
            self.assertIn(name, result.stdout)

    def test_check_rejects_dangling_references_even_without_examples(self):
        stamp = SPEC["components"]["schemas"]["History"]["properties"]["as_of"]
        with mock_patch.dict(stamp, {"$ref": "#/components/schemas/Missing"}), self.assertRaises(KeyError):
            check()
        case = SPEC["components"]["examples"]["partial_block"]["value"]
        with mock_patch.dict(case, {"hidden_count": 12}), self.assertRaises(ValidationError):
            check()

    def test_load_rejects_duplicate_yaml_keys_before_they_are_overwritten(self):
        checker = Path(__file__).resolve().parents[1] / "contracts" / "check_v2.py"
        for duplicate in ("components:\n  examples:\n    normal: {value: 1}\n    'normal': {value: 2}\n",
                          "paths: {<<: {one: {}}, <<: {two: {}}}"):
            with (self.subTest(duplicate=duplicate), mock_patch.object(Path, "read_text", return_value=duplicate),
                  self.assertRaisesRegex(ValueError, "중복")):
                runpy.run_path(str(checker))


class ContractCheckTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock_patch.dict(SPEC, deepcopy(SPEC)))
        self.paths = SPEC["paths"]
        self.examples = SPEC["components"]["examples"]
        self.addresses = self.paths[ADDRESSES]["get"]["responses"]
        self.links = self.addresses["200"]["content"]["application/json"]["examples"]

    def test_extra_example_uses_its_operation_schema(self):
        media = self.paths["/api/v2/session"]["get"]["responses"]["200"]["content"]["application/json"]
        media.setdefault("examples", {})["reader"] = {"$ref": "#/components/examples/reader"}
        self.examples["reader"] = {"value": {"as_of": AT, "subject": "alice", "actions": ["read"],
                                             "vrfs": ["west"], "vrf_scopes": {"west": "172.20.0.0/16"},
                                             "write_enabled": False}}
        self.assertCountEqual(check(), self.examples.keys())
        self.examples["reader"]["value"]["vrfs"] = ["core"]
        with self.assertRaises(ValidationError):
            check()
        self.examples["reader"] = self.examples["normal"]
        with self.assertRaises(ValidationError):
            check()

    def test_renaming_a_required_example_does_not_preserve_k01(self):
        self.examples["replacement"] = self.examples.pop("normal")
        del self.links["normal"]
        self.links["replacement"] = {"$ref": "#/components/examples/replacement"}
        with self.assertRaises(ValueError):
            check()

    def test_required_example_cannot_move_to_another_compatible_operation(self):
        self.paths["/api/v2/history"]["get"]["responses"]["404"] = self.addresses.pop("404")
        with self.assertRaises(ValueError):
            check()

    def test_same_schema_example_refs_cannot_be_swapped(self):
        self.links["normal"], self.links["unassigned"] = self.links["unassigned"], self.links["normal"]
        with self.assertRaises(ValueError):
            check()

    def test_inline_copy_does_not_link_a_component(self):
        self.links["normal"] = deepcopy(self.examples["normal"])
        with self.assertRaises(ValueError):
            check()

    def test_disconnected_extra_example(self):
        self.examples["unused"] = self.examples["normal"]
        with self.assertRaises(ValueError):
            check()

    def test_example_cannot_be_linked_twice(self):
        self.paths["/api/v2/history"]["get"]["responses"]["404"] = self.addresses["404"]
        with self.assertRaises(ValueError):
            check()

    def test_missing_registered_operation_in_each_profile(self):
        for path, method in (("/api/v2/access", "post"), ("/api/v2/auth/me", "get"), ("/api/v2/pilot/ticket", "post")):
            with self.subTest(path=path), mock_patch.dict(self.paths[path]):
                del self.paths[path][method]
                with self.assertRaisesRegex(ValueError, path):
                    check()

    def test_empty_path_is_not_an_application_route(self):
        self.paths['/api/v2/unregistered'] = {}
        with self.assertRaisesRegex(ValueError, 'unregistered'):
            check()

    def test_unnamed_example_cannot_skip_schema_validation(self):
        media = self.paths['/api/v2/session']['get']['responses']['200']['content']['application/json']
        media['example'] = {'bad': True}
        with self.assertRaises(ValueError):
            check()

    def test_method_and_literal_path_segments_are_significant(self):
        with mock_patch.dict(self.paths[REVIEW]):
            self.paths[REVIEW]["post"] = self.paths[REVIEW].pop("get")
            with self.assertRaisesRegex(ValueError, "changes"):
                check()
        self.paths[REVIEW + "/confirm"] = self.paths.pop(APPROVE)
        with self.assertRaisesRegex(ValueError, "confirm"):
            check()

    def test_new_operation_needs_registration_but_template_names_can_differ(self):
        from api import live

        create_app = live.create_app

        def extended(**options):
            app = create_app(**options)
            app.get("/api/v2/extra/{item_id}")(lambda item_id: item_id)
            return app

        self.paths["/api/v2/extra/{id}"] = {"get": self.paths[REVIEW]["get"] | {"operationId": "getExtra"}}
        with self.assertRaisesRegex(ValueError, "extra"):
            check()
        with mock_patch.object(live, "create_app", extended), mock_patch.object(live.ConnectionPool, "open") as opened:
            self.assertCountEqual(check(), self.examples.keys())
            opened.assert_not_called()

    def test_pilot_registers_common_routes_even_when_not_authorized(self):
        from api import live

        create_app = live.create_app

        def without_pilot_access(**options):
            app = create_app(**options)
            if options.get("pilot"):
                app.routes[:] = [r for r in app.routes if r.path != "/api/v2/access"]
            return app

        with (mock_patch.object(live, "create_app", without_pilot_access),
              self.assertRaisesRegex(ValueError, "pilot.*access")):
            check()
