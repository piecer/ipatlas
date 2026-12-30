"""권한 관리와 세션의 공개 JSON 계약을 실제 경로로 검증한다."""
import unittest
from importlib.util import find_spec

if not (find_spec("yaml") and find_spec("jsonschema")):
    raise unittest.SkipTest("v2 계약 검사는 requirements-test.txt가 필요합니다")

import jsonschema
from jsonschema import ValidationError

if not hasattr(jsonschema, "Draft202012Validator"):
    raise unittest.SkipTest("v2 계약 검사는 JSON Schema 2020-12 지원이 필요합니다")

from contracts.check_v2 import SPEC, validate, validate_request

SESSION = "/api/v2/session"
ACCESS = "/api/v2/access"
AT = "2026-12-15T23:00:00.123456Z"
GROUP = dict(id="net-1", name="망 관리")
GRANT = dict(group_id=GROUP["id"], vrf="core", cidr="10.10.10.0/24", department_code=None,
             actions=["history", "read", "request", "approve"])
GRANT_EDIT = {"id": 1, "vrf": "west", "cidr": "172.20.8.0/24", "department_code": "SEC", "actions": ["read"]}


def invalid_shapes(row):
    yield row | {"token": "private"}
    for key in row:
        yield {k: v for k, v in row.items() if k != key}


def validate_event(op, target, before, after):
    event = {"revision": 2, "actor": "access", "op": op, "target": target, "reason": "조직 개편", "at": AT,
             "request_id": "aa2555a8-8775-4cd4-b118-92c8604b3f7b", "before": before, "after": after}
    validate(ACCESS + "/history", "get", 200, {"as_of": AT, "revision": 2, "items": [event], "next_before": None})


class AccessContractTest(unittest.TestCase):
    def test_access_history_closed_snapshots_and_direction(self):
        path = ACCESS + '/history'
        self.assertIn(path, SPEC['paths'])
        self.assertEqual({'before', 'op', 'target'}, {p['name'] for p in SPEC['paths'][path]['get']['parameters']})
        group = GROUP | {'parent_id': None, 'protected': False}
        row = {'revision': 2, 'actor': 'access', 'op': 'create_group', 'target': group['id'], 'reason': '신설',
               'at': AT, 'request_id': 'aa2555a8-8775-4cd4-b118-92c8604b3f7b', 'before': None, 'after': group}
        page = {'as_of': AT, 'revision': 2, 'items': [row], 'next_before': None}
        validate(path, 'get', 200, page)
        validate(path, 'get', 200, page | {'items': []})
        department = row | {'op': 'create_department', 'target': 'QA', 'after': {'code': 'QA', 'name': '품질팀'}}
        validate(path, 'get', 200, page | {'items': [department]})
        grant = GRANT | {"id": 1, "vrf": "west", "cidr": "172.20.8.0/24"}
        for op, side in (("add_grant", "after"), ("revoke_grant", "before")):
            event = row | {"op": op, "target": "1", "after": None} | {side: grant}
            validate(path, "get", 200, page | {"items": [event]})
            for change in ({"scope": "172.20.0.0/16"}, {"cidr": "172.21.0.0/15"}, {"cidr": "172.20.8.1/24"}):
                with self.subTest(op=op, change=change), self.assertRaises(ValidationError):
                    validate(path, "get", 200, page | {"items": [event | {side: grant | change}]})
        with self.assertRaises(ValidationError):
            validate(path, 'get', 200, page | {'items': [department | {'after': {'code': 'QA\n', 'name': '품질팀'}}]})
        for bad in [*invalid_shapes(page), page | {'items': [row] * 21}, page | {'next_before': 0}]:
            with self.assertRaises(ValidationError):
                validate(path, 'get', 200, bad)
        for bad in [*invalid_shapes(row), row | {'request_id': 'not-a-uuid'}, row | {'op': 'delete_group'},
                    row | {'before': group}, row | {'after': None}, row | {'after': group | {'logins': []}},
                    row | {'op': 'create_user'}, row | {'op': 'update_group'}]:
            with self.subTest(row=bad), self.assertRaises(ValidationError):
                validate(path, 'get', 200, page | {'items': [bad]})

    def test_lifecycle_history_requires_full_snapshots_on_the_correct_sides(self):
        user = {"subject": "alice", "name": "사용자", "enabled": True, "groups": [GROUP["id"]]}
        department = {"code": "Qa-1", "name": "품질팀"}
        grant = GRANT | {"id": 1}
        cases = (("delete_user", "alice", user, None),
                 ("update_department", "Qa-1", department, department | {"name": "검증팀"}),
                 ("delete_department", "Qa-1", department, None),
                 ("update_grant", "1", grant, grant | GRANT_EDIT))
        for op, target, before, after in cases:
            with self.subTest(op=op):
                validate_event(op, target, before, after)
            for bad in (None, *invalid_shapes(before)):
                with self.subTest(op=op, before=bad), self.assertRaises(ValidationError):
                    validate_event(op, target, bad, after)
            for bad in ([before] if after is None else [None, *invalid_shapes(after)]):
                with self.subTest(op=op, after=bad), self.assertRaises(ValidationError):
                    validate_event(op, target, before, bad)
        admin = {"subject": "access", "name": "관리자", "enabled": True, "groups": ["access-admin"]}
        for bad in (("delete_user", "access", admin, None), ("delete_user", "alice", admin, None),
                    ("delete_department", "Qa-1", department | {"code": "Qa-1\n"}, None),
                    ("update_department", "Qa-1", department, department | {"code": "7"}),
                    ("update_grant", "ops", grant, grant | GRANT_EDIT),
                    ("update_grant", "1", grant, grant | {"group_id": "access-admin"})):
            with self.subTest(event=bad), self.assertRaises(ValidationError):
                validate_event(*bad)

    def test_dissolve_history_is_not_an_empty_group_deletion(self):
        group = GROUP | {"parent_id": "hq", "protected": False}
        grant = GRANT | {"id": 1}
        before = group | {"members": ["alice"], "children": ["west"], "grants": [grant]}
        target = group["id"]
        validate_event("delete_group", target, group, None)
        validate_event("dissolve_group", target, before, None)
        validate_event("dissolve_group", target, before | {"members": [], "children": [], "grants": []}, None)
        for op, old, new in (("delete_group", before, None), ("dissolve_group", group, None),
                             ("dissolve_group", None, before), ("dissolve_group", before, group)):
            with self.subTest(op=op, before=old, after=new), self.assertRaises(ValidationError):
                validate_event(op, target, old, new)
        for bad in invalid_shapes(before):
            with self.subTest(before=bad), self.assertRaises(ValidationError):
                validate_event("dissolve_group", target, bad, None)
        for change in ({"id": "access-admin"}, {"protected": True}, {"parent_id": "access-admin"},
                       {"members": ["access"]}, {"members": ["alice", "alice"]}, {"members": [1]},
                       {"children": ["access-admin"]}, {"children": ["west", "west"]}, {"children": [GROUP]},
                       {"grants": [1]}, {"grants": [grant, grant]}, {"grants": [grant | {"actions": []}]},
                       {"members": [f"u{i}" for i in range(129)]}, {"children": [f"g{i}" for i in range(65)]},
                       {"grants": [grant | {"id": i + 1, "cidr": f"10.10.10.{i}/32"} for i in range(129)]}):
            with self.subTest(field=list(change)), self.assertRaises(ValidationError):
                validate_event("dissolve_group", target, before | change, None)
        for bad in invalid_shapes(grant):
            with self.subTest(grant=bad), self.assertRaises(ValidationError):
                validate_event("dissolve_group", target, before | {"grants": [bad]}, None)

    def test_optional_session_extensions_and_closed_rows(self):
        base = dict(as_of=AT, subject="alice", actions=["read"], vrfs=["core"], write_enabled=False)
        grant = GRANT | dict(group_name=GROUP["name"])
        extra = dict(revision=1, name="사용자", groups=[GROUP], grants=[grant], vrf_scopes={"core": "10.10.0.0/16"})
        validate(SESSION, "get", 200, base)
        for key, value in extra.items():
            validate(SESSION, "get", 200, base | {key: value})
        validate(SESSION, "get", 200, base | extra | dict(integrated=True, actions=grant["actions"]))
        validate(SESSION, "get", 200, base | extra | dict(actions=[], vrfs=[], vrf_scopes={}, groups=[], grants=[]))
        validate(SESSION, "get", 200, base | dict(subject="access", actions=["manage_access"], vrfs=[], vrf_scopes={},
                 groups=[dict(id="access-admin", name="관리자")], grants=[]))
        for key, row in (("groups", GROUP), ("grants", grant)):
            for bad in invalid_shapes(row):
                with self.subTest(key=key, row=bad), self.assertRaises(ValidationError):
                    validate(SESSION, "get", 200, base | {key: [bad]})
        for change in (dict(revision=0), dict(name=None), dict(groups=None), dict(grants=[grant | dict(id=1)]),
                       dict(grants=[grant | dict(actions=[])]), dict(grants=[grant | dict(group_id="access-admin")])):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate(SESSION, "get", 200, base | extra | change)

    def test_scope_map_matches_exactly_the_listed_vrfs(self):
        state = {"as_of": AT, "revision": 1, "write_enabled": True, "groups": [], "users": [],
                 "grants": [], "departments": [], "audit": []}
        session = {"as_of": AT, "subject": "alice", "actions": ["read"], "write_enabled": False}
        scope = "172.20.0.0/16"
        full = {f"net-{i}": scope for i in range(128)}
        overflow = full | {"extra": scope}
        for path, method, base in ((ACCESS, "get", state), (ACCESS, "post", state), (SESSION, "get", session)):
            for scopes in ({}, {"core": "10.10.0.0/16", "west-hq": scope}, full):
                validate(path, method, 200, base | {"vrfs": sorted(scopes), "vrf_scopes": scopes})
            for vrfs, scopes in (([], {"hidden": scope}), (["core"], {}), (["core"], {"hidden": scope}),
                                 (["core"], {"core": scope, "hidden": scope}), (["core", "core"], {"core": scope}),
                                 ([""], {"": scope}), (list(overflow), overflow)):
                with self.subTest(path=path, method=method, vrfs=vrfs), self.assertRaises(ValidationError):
                    validate(path, method, 200, base | {"vrfs": vrfs, "vrf_scopes": scopes})
            for bad in (None, [scope], {"core": None}, {"core": {"scope": scope}}, {"core": "172.20.0.1/24"},
                        {"core": "172.20.0.1/16"}, {"core": "::/16"}):
                with self.subTest(path=path, method=method, scopes=bad), self.assertRaises(ValidationError):
                    validate(path, method, 200, base | {"vrfs": ["core"], "vrf_scopes": bad})

    def test_access_responses_are_closed_for_both_methods(self):
        self.assertIn(ACCESS, list(SPEC["paths"]))
        self.assertEqual(set(SPEC["paths"][ACCESS]), {"get", "post"})
        group = GROUP | dict(parent_id=None, protected=False)
        user = dict(subject="alice", name="사용자", enabled=True, groups=[GROUP["id"]])
        grant = GRANT | dict(id=1)
        audit = dict(revision=2, actor="access", op="add_grant", reason="업무", at=AT, target="1")
        rows = dict(groups=[group], users=[user], grants=[grant], vrfs=["core"],
                    departments=[dict(code="SEC", name="보안팀")], audit=[audit])
        state = dict(as_of=AT, revision=2, write_enabled=True, vrf_scopes={"core": "10.10.0.0/16"}, **rows)
        for method in ("get", "post"):
            validate(ACCESS, method, 200, state)
            validate(ACCESS, method, 200, state | dict(users=[user | dict(groups=[])], grants=[], audit=[]))
            for bad in invalid_shapes(state):
                with self.subTest(method=method, keys=list(bad)), self.assertRaises(ValidationError):
                    validate(ACCESS, method, 200, bad)
            for key in ("groups", "users", "grants", "departments", "audit"):
                for bad in invalid_shapes(rows[key][0]):
                    with self.subTest(method=method, key=key, bad=bad), self.assertRaises(ValidationError):
                        validate(ACCESS, method, 200, state | {key: [bad]})

        admin = dict(subject="access", name="권한 관리자", enabled=True, groups=["access-admin"])
        protected = dict(id="access-admin", name="관리자", parent_id=None, protected=True)
        validate(ACCESS, "get", 200, state | dict(groups=[group, protected], users=[user, admin]))
        for change in (dict(as_of="yesterday"), dict(revision=0), dict(write_enabled=1), dict(vrfs=[1]),
                       dict(groups=[group | dict(parent_id="access-admin")]),
                       dict(groups=[protected | dict(protected=False)]), dict(users=[admin | dict(groups=[])]),
                       dict(users=[user | dict(groups=["access-admin"])]), dict(users=[user | dict(enabled=1)]),
                       dict(grants=[grant | dict(id=0)]), dict(grants=[grant | dict(group_id="access-admin")]),
                       dict(grants=[grant | dict(actions=["approve"])]), dict(grants=[grant | dict(cidr="10.10.0.1/24")]),
                       dict(audit=[audit | dict(at="2026-12-15T23:00:00+00:00")]), dict(audit=[audit | dict(revision=0)])):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate(ACCESS, "get", 200, state | change)
        for key, limit in (("groups", 64), ("users", 128), ("grants", 128), ("audit", 20),
                           ("vrfs", 128), ("departments", 256)):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                validate(ACCESS, "get", 200, state | {key: rows[key] * (limit + 1)})

    def test_access_errors_and_existing_backpressure_responses(self):
        self.assertIn(ACCESS, list(SPEC["paths"]))
        codes = {401: "UNAUTHENTICATED", 403: "FORBIDDEN", 404: "NOT_FOUND", 409: "VERSION_CONFLICT",
                 422: "INVALID_INPUT", 429: "BUSY", 503: "DATABASE_UNAVAILABLE"}
        for path, methods in SPEC["paths"].items():
            for method, operation in methods.items():
                self.assertTrue({"429", "503"} <= operation["responses"].keys(), (path, method))
                if path not in (ACCESS, SESSION):
                    continue
                self.assertEqual(set(operation["responses"]), {"200", *map(str, codes)})
                for status, code in codes.items():
                    error = dict(as_of=AT, code=code, request_id="aa2555a8-8775-4cd4-b118-92c8604b3f7b")
                    validate(path, method, status, error)
                    with self.subTest(path=path, method=method, status=status), self.assertRaises(ValidationError):
                        validate(path, method, status, error | dict(token="private"))

    def test_lifecycle_conflict_examples_are_bound_to_access_post(self):
        conflict = SPEC["paths"][ACCESS]["post"]["responses"]["409"]
        links = conflict.get("content", {}).get("application/json", {}).get("examples", {})
        examples = [SPEC["components"]["examples"][key]["value"] for key in links]
        required = {"RETIRED_ID", "DEPARTMENT_IN_USE", "ALREADY_EXISTS", "NO_CHANGE"}
        self.assertLessEqual(required, {body["code"] for body in examples})
        for body in examples:
            validate(ACCESS, "post", 409, body)
            with self.subTest(code=body["code"]), self.assertRaises(ValidationError):
                validate(ACCESS, "post", 422, body)

    def test_access_requires_exact_operation_fields(self):
        self.assertTrue(SPEC["paths"][ACCESS]["post"].get("requestBody", {}).get("required"))
        common = dict(revision=1, reason="조직 개편")
        group = GROUP | dict(parent_id=None)
        user = dict(subject="user_1", name="사용자", enabled=True, groups=[GROUP["id"]])
        cases = {"create_vrf": {"vrf": "west-hq", "scope": "172.20.0.0/16"},
                 "delete_vrf": {"vrf": "west-hq", "scope": "172.20.0.0/16", "policy_version": 1},
                 "expand_vrf": {"vrf": "west-hq", "scope": "172.16.0.0/12", "policy_version": 1},
                 "create_pool": {"vrf": "west-hq", "cidr": "172.20.32.0/20", "name": "본사망",
                                 "policy_version": 1, "ticket": "HQ-201"},
                 "create_department": {"code": "HQ-ENG", "name": "개발팀"},
                 "update_department": {"code": "HQ-ENG", "name": "플랫폼팀"},
                 "delete_department": {"code": "HQ-ENG"},
                 "create_group": group, "update_group": group | dict(parent_id="ops"),
                 "delete_group": {"id": GROUP["id"]}, "dissolve_group": {"id": GROUP["id"]},
                 "create_user": user, "update_user": user | dict(enabled=False, groups=[]),
                 "delete_user": {"subject": "alice"},
                 "add_grant": GRANT, "update_grant": GRANT_EDIT, "revoke_grant": dict(id=1)}
        fields = set().union(*(row.keys() for row in cases.values()))
        for op, row in cases.items():
            body = common | dict(op=op) | row
            with self.subTest(op=op):
                validate_request(ACCESS, body)
            for bad in invalid_shapes(body):
                with self.subTest(op=op, keys=list(bad)), self.assertRaises(ValidationError):
                    validate_request(ACCESS, bad)
            for key in fields - row.keys():
                with self.subTest(op=op, extra=key), self.assertRaises(ValidationError):
                    validate_request(ACCESS, body | {key: next(r[key] for r in cases.values() if key in r)})
        with self.assertRaises(ValidationError):
            validate_request(ACCESS, common | {"op": "disable_user", "subject": "alice"})
        parameters = SPEC["paths"][ACCESS + "/history"]["get"]["parameters"]
        op_filter = next(p["schema"] for p in parameters if p["name"] == "op")
        self.assertEqual(op_filter, {"$ref": "#/components/schemas/AccessOperation"})
        self.assertCountEqual(SPEC["components"]["schemas"]["AccessOperation"]["enum"], cases)

    def test_department_operations_keep_registration_strict_but_admit_imported_targets(self):
        for op in ("create_department", "update_department", "delete_department"):
            body = {"op": op, "revision": 1, "reason": "조직 개편", "code": "Qa_7-" + "a" * 27}
            if op != "delete_department":
                body["name"] = "나" * 60
                for name in (None, "", "나" * 61):
                    with self.subTest(op=op, name=name), self.assertRaises(ValidationError):
                        validate_request(ACCESS, body | {"name": name})
            with self.subTest(op=op):
                validate_request(ACCESS, body)
            for code in (None, "", ".QA", "QA\n", "a" * 65):
                with self.subTest(op=op, code=code), self.assertRaises(ValidationError):
                    validate_request(ACCESS, body | {"code": code})
            for code in ("7QA", "Q.A", "Q:" + "a" * 62):
                with self.subTest(op=op, code=code):
                    if op == 'create_department':
                        with self.assertRaises(ValidationError):
                            validate_request(ACCESS, body | {"code": code})
                    else:
                        validate_request(ACCESS, body | {"code": code})
        old = {'code': 'QA.1', 'name': '가' * 128}
        validate_event('delete_department', 'QA.1', old, None)
        validate_event('update_department', 'QA.1', old, old | {'name': '팀'})
        for bad in [('create_department', 'QA.1', None, old | {'name': '팀'}),
                    ('update_department', 'QA.1', old, old | {'name': '가' * 61}),
                    ('delete_department', 'QA.1', old | {'name': '가' * 129}, None)]:
            with self.subTest(op=bad[0]), self.assertRaises(ValidationError):
                validate_event(*bad)

    def test_lifecycle_receipts_bind_keys_and_owners(self):
        grant = GRANT | {'id': 1}
        group = GROUP | {'protected': False, 'parent_id': None, 'members': [], 'children': [], 'grants': [grant]}
        for bad in [('delete_user', 'bob', {'subject': 'alice', 'name': '이름', 'enabled': True, 'groups': []}, None),
                    ('dissolve_group', GROUP['id'], group | {'grants': [grant | {'group_id': 'another'}]}, None),
                    ('dissolve_group', GROUP['id'], group | {'children': [GROUP['id']]}, None),
                    ('update_grant', '2', grant, grant | GRANT_EDIT),
                    ('update_grant', '1', grant, grant | GRANT_EDIT | {'group_id': 'another'})]:
            with self.subTest(op=bad[0]), self.assertRaises(ValidationError):
                validate_event(*bad)

    def test_direct_pool_receipt_matches_directory(self):
        saved = {'vrf': 'west', 'cidr': '172.20.32.0/20', 'name': '서부', 'ticket': 'HQ-201', 'policy_version': 2}
        state = {'as_of': AT, 'revision': 3, 'write_enabled': True, 'groups': [], 'users': [], 'grants': [],
                 'vrfs': ['west'], 'vrf_scopes': {'west': '172.20.0.0/16'}, 'departments': [], 'audit': [],
                 'pool_versions': {'west': 2}, 'registered_pool': saved}
        validate(ACCESS, 'post', 200, state)
        with self.assertRaises(ValidationError):
            validate(ACCESS, 'get', 200, state)
        for versions in ({}, {'west': 1}, {'west': 2, 'extra': 1}, {'west': True}):
            with self.subTest(versions=versions), self.assertRaises(ValidationError):
                validate(ACCESS, 'post', 200, state | {'pool_versions': versions})
        for bad in [*invalid_shapes(saved), saved | {'vrf': 'east'}, saved | {'cidr': '172.21.0.0/16'},
                    saved | {'cidr': '172.20.0.0/15'}, saved | {'cidr': '172.20.1.0/20'}, saved | {'ticket': ''}]:
            with self.subTest(row=bad), self.assertRaises(ValidationError):
                validate(ACCESS, 'post', 200, state | {'registered_pool': bad})

    def test_delete_vrf_preserves_only_a_complete_before_snapshot(self):
        item = {'vrf': 'retired', 'scope': '192.0.2.0/24', 'policy_version': 2}
        validate_event('delete_vrf', 'retired', item, None)
        for bad in [*invalid_shapes(item), item | {'vrf': 'other'}, item | {'policy_version': True},
                    item | {'scope': '192.0.2.1/24'}]:
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                validate_event('delete_vrf', 'retired', bad, None)
        with self.assertRaises(ValidationError):
            validate_event('delete_vrf', 'retired', None, item)
        with self.assertRaises(ValidationError):
            validate_event('delete_vrf', 'retired', item, item)

    def test_create_vrf_scope_required_except_in_legacy_history(self):
        body = {"op": "create_vrf", "revision": 1, "reason": "신규 망", "vrf": "west-hq"}
        legacy = {"vrf": body["vrf"], "policy_version": 1}
        event = {"op": body["op"], "revision": 2, "reason": body["reason"], "target": body["vrf"], "actor": "access",
                 "at": AT, "request_id": "aa2555a8-8775-4cd4-b118-92c8604b3f7b", "before": None, "after": legacy}
        page = {"as_of": AT, "revision": 2, "items": [event], "next_before": None}
        path = ACCESS + "/history"

        def check_history(after):
            validate(path, "get", 200, page | {"items": [event | {"after": after}]})

        validate(path, "get", 200, page)
        with self.assertRaises(ValidationError):
            validate_request(ACCESS, body)
        for scope in ("10.10.0.0/16", "172.20.0.0/16", "8.8.0.0/16", "0.0.0.0/16", "255.255.0.0/16",
                      "0.0.0.0/0", "10.0.0.0/8", "172.20.0.0/15", "172.20.0.0/17", "255.255.255.255/32"):
            validate_request(ACCESS, body | {"scope": scope})
            validate_request(ACCESS, dict(body, op='create_pool', cidr=scope, policy_version=1, name='망', ticket='T'))
            check_history(legacy | {"scope": scope})
        for scope in (None, 16, "::/16", "172.21.0.0/15", "172.20.0.0/0", "172.20.1.0/16", "172.20.0.1/16",
                      "172.020.0.0/16", "256.20.0.0/16", "172.20.0.0/255.255.0.0", "172.20.0.0/16\n"):
            with self.subTest(scope=scope), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | {"scope": scope})
            with self.subTest(history=scope), self.assertRaises(ValidationError):
                check_history(legacy | {"scope": scope})
        for after in (legacy | {"token": "private"}, legacy | {"scope": "8.8.0.0/16", "policy_version": 2},
                      {"vrf": "west-hq", "scope": "8.8.0.0/16"}):
            with self.subTest(after=after), self.assertRaises(ValidationError):
                check_history(after)

    def test_expansion_history_is_bound_to_the_same_vrf_and_a_strict_parent(self):
        before = {'vrf': 'core', 'scope': '10.10.0.0/16', 'policy_version': 1}
        after = dict(before, scope='10.0.0.0/8', policy_version=2)
        row = {'revision': 4, 'actor': 'access', 'op': 'expand_vrf', 'target': 'core', 'reason': '확장',
               'at': AT, 'request_id': 'aa2555a8-8775-4cd4-b118-92c8604b3f7b', 'before': before, 'after': after}
        page = {'as_of': AT, 'revision': 4, 'items': [row], 'next_before': None}
        path = ACCESS + '/history'
        validate(path, 'get', 200, page)
        for bad in [None, *invalid_shapes(after), dict(after, vrf='elsewhere'), dict(after, policy_version=3),
                    dict(after, scope=before['scope']), dict(after, scope='10.10.0.0/17'), dict(after, scope='11.0.0.0/8')]:
            with self.subTest(after=bad), self.assertRaises(ValidationError):
                validate(path, 'get', 200, dict(page, items=[dict(row, after=bad)]))

    def test_access_mutation_limits_and_protected_principals(self):
        common = dict(revision=1, reason="가" * 200)
        group = common | dict(op="create_group", id="g" * 32, name="가" * 60, parent_id=None)
        user = common | dict(op="create_user", subject="u", name="나", enabled=True, groups=[f"g{i}" for i in range(8)])
        validate_request(ACCESS, group)
        validate_request(ACCESS, user)
        for change in (dict(revision=0), dict(revision=True), dict(reason=""), dict(reason="a" * 201),
                       dict(id="1a"), dict(id="a\n"), dict(id="a" * 33), dict(name=""), dict(name="가" * 61),
                       dict(parent_id="Ops"), dict(parent_id="access-admin")):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate_request(ACCESS, group | change)
        for change in (dict(subject="a.b"), dict(enabled=1), dict(groups=["g", "g"]), dict(groups=["access-admin"]),
                       dict(groups=[1]), dict(groups=user["groups"] + ["ops"])):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate_request(ACCESS, user | change)
        for op in ("create_group", "update_group", "delete_group", "dissolve_group"):
            body = common if op in ("delete_group", "dissolve_group") else group
            with self.subTest(op=op), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | dict(op=op, id="access-admin"))
        for op in ("create_user", "update_user", "delete_user"):
            body = common if op == "delete_user" else user
            with self.subTest(op=op), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | {"op": op, "subject": "access"})
        for bad_id in (0, -1, True, "1", 1.5):
            with self.subTest(id=bad_id), self.assertRaises(ValidationError):
                validate_request(ACCESS, common | dict(op="revoke_grant", id=bad_id))

    def test_update_grant_replaces_scope_but_cannot_reassign_the_group(self):
        body = GRANT_EDIT | {"op": "update_grant", "revision": 2, "reason": "범위 조정"}
        with self.subTest(scope="all"):
            validate_request(ACCESS, body | {"id": 2**53 - 1, "cidr": "0.0.0.0/0", "department_code": None,
                                             "actions": ["export", "read", "audit"]})
        for change in ({"group_id": GROUP["id"]}, {"id": 0}, {"id": True}, {"id": "1"}, {"id": 2**53},
                       {"vrf": ""}, {"department_code": ""}, {"department_code": 1}, {"cidr": "172.20.8.1/24"},
                       {"actions": ["approve"]}, {"actions": ["read", "read"]}, {"actions": ["read", "manage_access"]}):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | change)

    def test_response_grants_belong_to_their_own_vrf_scope(self):
        scopes = {"core": "10.10.0.0/16", "west": "172.20.0.0/16"}
        base = {"as_of": AT, "revision": 2, "write_enabled": True, "vrfs": list(scopes), "vrf_scopes": scopes}
        state = base | {"groups": [GROUP | {"parent_id": None, "protected": False}], "users": [], "audit": [],
                        "departments": [{"code": "SEC", "name": "보안팀"}]}
        session = base | {"subject": "alice", "actions": GRANT["actions"], "groups": [GROUP]}
        for path, method, body in ((ACCESS, "get", state), (ACCESS, "post", state), (SESSION, "get", session)):
            core = GRANT | ({"id": 1} if path == ACCESS else {"group_name": GROUP["name"]})
            west = GRANT | ({"id": 2} if path == ACCESS else {"group_name": GROUP["name"]})
            west = west | {"vrf": "west", "cidr": "172.20.255.255/32", "department_code": "SEC"}
            validate(path, method, 200, body | {"grants": [core, west]})
            for change in ({"vrf": "hidden"}, {"vrf": "core"}, {"cidr": "10.10.0.0/16"},
                           {"cidr": "172.21.0.0/32"}, {"scope": scopes["west"]}):
                with self.subTest(path=path, method=method, change=change), self.assertRaises(ValidationError):
                    validate(path, method, 200, body | {"grants": [core, west | change]})

    def test_grant_scope_and_read_required_in_any_order(self):
        body = GRANT | dict(op="add_grant", revision=2, reason="조회")
        for cidr in ("10.10.0.0/16", "10.10.128.0/17", "10.10.255.255/32", "10.11.0.0/16",
                     "172.20.128.0/17", "8.8.8.8/32", "10.10.0.0/15", "0.0.0.0/0"):
            validate_request(ACCESS, body | dict(cidr=cidr, department_code="SEC", actions=["read"]))
        for cidr in ("10.11.0.0/15", "10.10.0.1/24", "10.10.0.0/33", "10.10.0.256/32", "::/32",
                     "172.20.0.0/016", "172.020.0.0/16", "172.20.0.0/255.255.0.0", "8.8.8.8/32\n"):
            with self.subTest(cidr=cidr), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | dict(cidr=cidr))
        for actions in ([], ["approve"], ["read", "read"], ["read", "manage_access"], ["read", "stats"], ["read", 1]):
            with self.subTest(actions=actions), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | dict(actions=actions))
        for change in (dict(group_id="access-admin"), dict(group_id="-ops"), dict(vrf=None), dict(department_code=1)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | change)
