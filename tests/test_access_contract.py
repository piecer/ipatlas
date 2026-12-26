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


def invalid_shapes(row):
    yield row | {"token": "private"}
    for key in row:
        yield {k: v for k, v in row.items() if k != key}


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

    def test_optional_session_extensions_and_closed_rows(self):
        base = dict(as_of=AT, subject="alice", actions=["read"], vrfs=["core"], write_enabled=False)
        grant = GRANT | dict(group_name=GROUP["name"])
        extra = dict(revision=1, name="사용자", groups=[GROUP], grants=[grant])
        validate(SESSION, "get", 200, base)
        for key, value in extra.items():
            validate(SESSION, "get", 200, base | {key: value})
        validate(SESSION, "get", 200, base | extra | dict(integrated=True, actions=grant["actions"]))
        validate(SESSION, "get", 200, base | extra | dict(actions=[], vrfs=[], groups=[], grants=[]))
        validate(SESSION, "get", 200, base | dict(subject="access", actions=["manage_access"], vrfs=[],
                 groups=[dict(id="access-admin", name="관리자")], grants=[]))
        for key, row in (("groups", GROUP), ("grants", grant)):
            for bad in invalid_shapes(row):
                with self.subTest(key=key, row=bad), self.assertRaises(ValidationError):
                    validate(SESSION, "get", 200, base | {key: [bad]})
        for change in (dict(revision=0), dict(name=None), dict(groups=None), dict(grants=[grant | dict(id=1)]),
                       dict(grants=[grant | dict(actions=[])]), dict(grants=[grant | dict(group_id="access-admin")])):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate(SESSION, "get", 200, base | extra | change)

    def test_access_responses_are_closed_for_both_methods(self):
        self.assertIn(ACCESS, list(SPEC["paths"]))
        self.assertEqual(set(SPEC["paths"][ACCESS]), {"get", "post"})
        group = GROUP | dict(parent_id=None, protected=False)
        user = dict(subject="alice", name="사용자", enabled=True, groups=[GROUP["id"]])
        grant = GRANT | dict(id=1)
        audit = dict(revision=2, actor="access", op="add_grant", reason="업무", at=AT, target="1")
        state = dict(as_of=AT, revision=2, write_enabled=True, groups=[group], users=[user], grants=[grant],
                     vrfs=["core"], departments=[dict(code="SEC", name="보안팀")], audit=[audit])
        for method in ("get", "post"):
            validate(ACCESS, method, 200, state)
            validate(ACCESS, method, 200, state | dict(users=[user | dict(groups=[])], grants=[], audit=[]))
            for bad in invalid_shapes(state):
                with self.subTest(method=method, keys=list(bad)), self.assertRaises(ValidationError):
                    validate(ACCESS, method, 200, bad)
            for key in ("groups", "users", "grants", "departments", "audit"):
                for bad in invalid_shapes(state[key][0]):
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
                validate(ACCESS, "get", 200, state | {key: state[key] * (limit + 1)})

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

    def test_access_requires_exact_operation_fields(self):
        self.assertTrue(SPEC["paths"][ACCESS]["post"].get("requestBody", {}).get("required"))
        common = dict(revision=1, reason="조직 개편")
        group = GROUP | dict(parent_id=None)
        user = dict(subject="user_1", name="사용자", enabled=True, groups=[GROUP["id"]])
        cases = {"create_vrf": {"vrf": "west-hq"}, "create_department": {"code": "HQ-ENG", "name": "개발팀"},
                 "create_group": group, "update_group": group | dict(parent_id="ops"),
                 "delete_group": dict(id=GROUP["id"]), "create_user": user,
                 "update_user": user | dict(enabled=False, groups=[]), "add_grant": GRANT,
                 "revoke_grant": dict(id=1)}
        fields = set().union(*(row.keys() for row in cases.values()))
        for op, row in cases.items():
            body = common | dict(op=op) | row
            validate_request(ACCESS, body)
            for bad in invalid_shapes(body):
                with self.subTest(op=op, keys=list(bad)), self.assertRaises(ValidationError):
                    validate_request(ACCESS, bad)
            for key in fields - row.keys():
                with self.subTest(op=op, extra=key), self.assertRaises(ValidationError):
                    validate_request(ACCESS, body | {key: next(r[key] for r in cases.values() if key in r)})
        with self.assertRaises(ValidationError):
            validate_request(ACCESS, common | dict(op="delete_user", subject="alice"))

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
        for op in ("create_group", "update_group", "delete_group"):
            body = common if op == "delete_group" else group
            with self.subTest(op=op), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | dict(op=op, id="access-admin"))
        for op in ("create_user", "update_user"):
            with self.subTest(op=op), self.assertRaises(ValidationError):
                validate_request(ACCESS, user | dict(op=op, subject="access"))
        for bad_id in (0, -1, True, "1", 1.5):
            with self.subTest(id=bad_id), self.assertRaises(ValidationError):
                validate_request(ACCESS, common | dict(op="revoke_grant", id=bad_id))

    def test_grant_scope_and_read_required_in_any_order(self):
        body = GRANT | dict(op="add_grant", revision=2, reason="조회")
        for cidr in ("10.10.0.0/16", "10.10.128.0/17", "10.10.255.255/32"):
            validate_request(ACCESS, body | dict(cidr=cidr, department_code="SEC", actions=["read"]))
        for cidr in ("10.10.0.0/15", "10.10.0.1/24", "10.10.0.0/33", "10.11.0.0/16", "10.10.0.256/32", "::/32"):
            with self.subTest(cidr=cidr), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | dict(cidr=cidr))
        for actions in ([], ["approve"], ["read", "read"], ["read", "manage_access"], ["read", "stats"], ["read", 1]):
            with self.subTest(actions=actions), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | dict(actions=actions))
        for change in (dict(group_id="access-admin"), dict(group_id="-ops"), dict(vrf=None), dict(department_code=1)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                validate_request(ACCESS, body | change)
