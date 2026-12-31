"""S3 변경·감사·내보내기의 공개 요청과 응답 계약."""
import unittest
from importlib.util import find_spec
from ipaddress import IPv4Network

if not (find_spec("yaml") and find_spec("jsonschema")):
    raise unittest.SkipTest("v2 계약 검사는 requirements-test.txt가 필요합니다")

import jsonschema
from jsonschema import ValidationError

if not hasattr(jsonschema, "Draft202012Validator"):
    raise unittest.SkipTest("v2 계약 검사는 JSON Schema 2020-12 지원이 필요합니다")

from contracts.check_v2 import SPEC, _resolve, _validator, validate, validate_request

AT = "2026-12-15T23:00:00.123456Z"
LATER = "2027-03-01T00:00:00Z"
ID = "19bf7aca-88aa-4825-b06e-b7f0a90c5454"
IP = "10.10.10.2"
CHANGES = "/api/v2/changes"
EXPORTS = "/api/v2/exports"
CURSOR = "aB0_-" + "x" * 38
BAD_CURSORS = ("", CURSOR[:-1], CURSOR + "x", CURSOR + "\n", CURSOR[:-1] + "=", 1)
BAD_IDENTIFIERS = ("", "_core", "a/b", "core\n", "a" * 65)
EXPORT_CIDRS = tuple(f"10.10.0.0/{prefix}" for prefix in range(16, 33))
BAD_EXPORT_CIDRS = ("10.10.0.0/15", "10.10.10.0/16", "10.10.11.0/23", IP + "/24", IP + "/33",
                    "::/32", IP, "10.10.0.0/016", "10.10.0.0/16\n")
JOB = EXPORTS + "/{id}"
DOWNLOAD = JOB + "/download"
AUDIT = "/api/v2/audit"
EXPORT_AUDIT = "/api/v2/export-audit"
ERRORS = {401: "UNAUTHENTICATED", 403: "FORBIDDEN", 404: "NOT_FOUND", 409: "VERSION_CONFLICT",
          422: "INVALID_INPUT", 429: "BUSY", 503: "DATABASE_UNAVAILABLE"}


def invalid_shapes(row):
    yield row | {"private": True}
    for key in row:
        yield {k: v for k, v in row.items() if k != key}


class S3ContractTest(unittest.TestCase):
    def test_extended_grants_require_read(self):
        grant = dict(op="add_grant", revision=1, reason="조회", group_id="ops", vrf="core",
                     cidr="10.10.10.0/24", department_code=None)
        actions = ["audit", "history", "export", "read", "request", "approve"]
        validate_request("/api/v2/access", grant | dict(actions=actions))
        for bad in (["audit", "export"], actions + ["audit"], actions + ["manage_access"]):
            with self.subTest(actions=bad), self.assertRaises(ValidationError):
                validate_request("/api/v2/access", grant | dict(actions=bad))

    def test_action_fields_on_requests_and_change_receipts(self):
        core = dict(vrf="core", ip=IP, policy_version=2, address_version=3, reason="변경", ticket="01")
        assignment = dict(department_code="SEC", purpose="장비")
        checks = dict(checks="ASSET_DNS_SECURITY")
        cases = {
            "ASSIGN": (assignment, dict(valid_to=LATER)),
            "RESERVE": (assignment | dict(valid_to=LATER), dict(valid_from=AT)),
            "RELEASE": (checks, {}),
            "FINALIZE": (checks | dict(release_id=ID), {}),
            "COMPENSATE": (dict(release_id=ID), {}),
        }
        fields = assignment | checks | dict(valid_from=AT, valid_to=LATER, release_id=ID)
        invalid = dict(valid_from="2026-02-30T00:00:00Z", valid_to=None, release_id="bad", checks="YES")
        for action, (required, optional) in cases.items():
            body = core | dict(action=action) | required
            full = body | optional
            receipt = dict(as_of=AT, change_id=ID, status="PENDING", diff_hash="diff", affected_count=1,
                           payload=full, requester="alice", expires_at=LATER, audit_id=None)
            with self.subTest(action=action):
                validate(CHANGES, "post", 202, receipt)
                with self.assertRaises(ValidationError):
                    validate(CHANGES, "post", 202, receipt | dict(payload=full | dict(extra=1)))
            for path in (CHANGES, CHANGES + "/preview"):
                with self.subTest(action=action, path=path):
                    validate_request(path, body)
                    validate_request(path, full)
                    for bad in invalid_shapes(body):
                        with self.assertRaises(ValidationError, msg=str(bad)):
                            validate_request(path, bad)
                    for key in (fields.keys() - full.keys()) | (invalid.keys() & full.keys()):
                        value = invalid[key] if key in full else fields[key]
                        with self.assertRaises(ValidationError, msg=key):
                            validate_request(path, full | {key: value})

    def test_force_only_on_return_and_reclaim_with_manual_confirmation(self):
        core = dict(vrf='core', policy_version=2, reason='담당자와 자산 반납 확인', ticket='NOC-1',
                    force='MANUAL_UNUSED', checks='ASSET_DNS_SECURITY')
        release = dict(core, ip=IP, address_version=3, action='RELEASE', confirm_target='core/' + IP)
        reclaim = dict(core, cidr='10.10.10.0/24', action='POOL_RECLAIM', from_department='OPS',
                       confirm_target='core/10.10.10.0/24')
        for path in (CHANGES, CHANGES + '/preview', '/api/v2/operator/apply'):
            for body in (release, dict(release, action='FINALIZE', release_id=ID), reclaim):
                validate_request(path, body)
                for invalid in (dict(body, force=True), dict(body, force='yes'), dict(body, reason=' '),
                                dict(body, checks='YES'), *invalid_shapes(body)):
                    with self.subTest(path=path, invalid=invalid), self.assertRaises(ValidationError):
                        validate_request(path, invalid)
            for body in (dict(release, action='ASSIGN', purpose='PC', department_code='OPS'),
                         dict(release, action='COMPENSATE', release_id=ID),
                         dict(reclaim, action='POOL_TRANSFER', department_code='DEV')):
                del body['checks']
                with self.subTest(path=path, body=body), self.assertRaises(ValidationError):
                    validate_request(path, body)
        with self.assertRaises(ValidationError):
            validate_request('/api/v2/practice/apply', release)
        approval = CHANGES + '/{id}/approve'
        validate_request(approval, {'diff_hash': 'a' * 64, 'force': 'MANUAL_UNUSED'})
        with self.assertRaises(ValidationError):
            validate_request(approval, {'diff_hash': 'a' * 64, 'force': True})

    def test_optional_release_hold_is_closed_and_non_null(self):
        path = "/api/v2/addresses"
        page = SPEC["components"]["examples"]["normal"]["value"]
        row, = page["items"]
        hold = dict(release_id=ID, eligible_at=AT)
        validate(path, "get", 200, page)
        blocked = row | dict(allocation='BLOCKED')
        validate(path, "get", 200, page | dict(items=[blocked | dict(release_hold=hold)]))
        with self.assertRaises(ValidationError):
            validate(path, "get", 200, page | dict(items=[row | dict(allocation='FREE', release_hold=hold)]))
        for bad in (None, *invalid_shapes(hold), hold | dict(release_id="bad"), hold | dict(eligible_at=None)):
            with self.subTest(hold=bad), self.assertRaises(ValidationError):
                validate(path, "get", 200, page | dict(items=[blocked | dict(release_hold=bad)]))

    def assert_operation(self, path, method, status, *, errors=ERRORS):
        self.assertIn(path, list(SPEC["paths"]))
        self.assertEqual(set(SPEC["paths"][path]), {"get", "post"} if path == EXPORTS else {method})
        op = SPEC["paths"][path][method]
        self.assertEqual(op.get("security", SPEC["security"]), [{"bearerAuth": []}, {"sessionCookie": []}])
        self.assertEqual(set(op["responses"]), {str(status), *map(str, errors)})
        if method == "post":
            self.assertTrue(op["requestBody"]["required"])
        for code, name in errors.items():
            error = dict(as_of=AT, request_id=ID, code=name)
            validate(path, method, code, error)
            with self.subTest(path=path, status=code), self.assertRaises(ValidationError):
                validate(path, method, code, error | dict(private=True))
        return {_resolve(p)["name"]: _resolve(p) for p in op["parameters"]}

    def test_export_parameters(self):
        for path, method, status in ((EXPORTS, "post", 202), (JOB, "get", 200), (DOWNLOAD, "post", 200)):
            with self.subTest(path=path):
                params = self.assert_operation(path, method, status)
                name, location = ("Idempotency-Key", "header") if path == EXPORTS else ("id", "path")
                self.assertEqual(set(params), {name, 'X-Access-Revision'} if method == 'post' else {name})
                self.assertEqual(params[name]["in"], location)
                self.assertTrue(params[name]["required"])
                validator = _validator(params[name]["schema"])
                validator.validate(ID)
                self.assertFalse(validator.is_valid("bad"))

    def test_export_list_query(self):
        params = self.assert_operation(EXPORTS, "get", 200, errors=ERRORS | {409: "CURSOR_STALE"})
        op = SPEC["paths"][EXPORTS]["get"]
        self.assertNotIn("requestBody", op)
        self.assertEqual(len(op["parameters"]), 2)
        self.assertEqual(set(params), {"vrf", "cursor"})
        for name, param in params.items():
            self.assertEqual(param["in"], "query")
            self.assertEqual(param.get("required", False), name == "vrf")
        vrf = _validator(params["vrf"]["schema"])
        vrf.validate("0")
        vrf.validate("A_.:-" + "b" * 59)
        for bad in (None, "-", *BAD_IDENTIFIERS):
            self.assertFalse(vrf.is_valid(bad), bad)
        cursor = _validator(params["cursor"]["schema"])
        cursor.validate(CURSOR)
        for bad in (None, *BAD_CURSORS):
            self.assertFalse(cursor.is_valid(bad), bad)
        for status, code in ((409, "INVALID_INPUT"), (422, "CURSOR_STALE")):
            with self.assertRaises(ValidationError):
                validate(EXPORTS, "get", status, {"as_of": AT, "request_id": ID, "code": code})

    def test_export_list_page(self):
        self.assertIn("get", SPEC["paths"][EXPORTS])
        response = _resolve(SPEC["paths"][EXPORTS]["get"]["responses"]["200"])
        self.assertNotIn("x-export-remaining-ms", {key.lower() for key in response.get("headers", {})})
        row = {"job_id": ID, "status": "QUEUED", "requested_at": AT, "expires_at": "2026-12-15T23:15:00.123456Z",
               "cidr": "10.10.10.0/24", "department_code": None, "allocation": None, "activity": None}
        page = {"as_of": AT, "vrf": "core", "items": [row], "next_cursor": None}
        validate(EXPORTS, "get", 200, page | {"items": []})
        validate(EXPORTS, "get", 200, page | {"items": [row] * 10, "next_cursor": CURSOR})
        for cidr in EXPORT_CIDRS:
            validate(EXPORTS, "get", 200, page | {"items": [row | {"cidr": cidr}]})
        for status in ("READY", "FAILED", "EXPIRED"):
            filtered = row | {"status": status, "cidr": IP + "/32", "department_code": "SEC",
                              "allocation": "ASSIGNED", "activity": "SEEN"}
            validate(EXPORTS, "get", 200, page | {"items": [filtered]})
        validate(EXPORTS, "get", 200, page | {"items": [row | {"department_code": "-"}]})
        for bad in (*invalid_shapes(page), page | {"items": [row] * 11}, page | {"as_of": "2026-01-01"},
                    *(page | {"vrf": v} for v in (None, "-", *BAD_IDENTIFIERS)),
                    *(page | {"next_cursor": v} for v in BAD_CURSORS)):
            with self.subTest(page=bad), self.assertRaises(ValidationError):
                validate(EXPORTS, "get", 200, bad)
        for bad in invalid_shapes(row):
            with self.subTest(row=bad), self.assertRaises(ValidationError):
                validate(EXPORTS, "get", 200, page | {"items": [bad]})
        for patch in ({"job_id": ID.upper()}, {"job_id": ID.replace("-", "")}, {"status": "DONE"},
                      {"requested_at": "2026-01-01T00:00:00+00:00"}, {"expires_at": None},
                      *({"cidr": v} for v in BAD_EXPORT_CIDRS),
                      {"allocation": "SEEN"}, {"activity": "FREE"}, *({"department_code": v} for v in BAD_IDENTIFIERS),
                      {"reason": "확인"}, {"request_key": ID}, {"content": "csv"}, {"owner": "alice"}, {"sha256": "a" * 64}):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate(EXPORTS, "get", 200, page | {"items": [row | patch]})

    def test_export_request_scope_and_filters(self):
        body = dict(vrf="core", cidr="10.10.10.0/24", reason="점")
        validate_request(EXPORTS, body)
        for cidr in EXPORT_CIDRS:
            validate_request(EXPORTS, body | dict(cidr=cidr))
        validate_request(EXPORTS, body | dict(department_code="-"))
        validate_request(EXPORTS, body | dict(cidr=IP + "/32", reason="가" * 200, department_code="SEC",
                                              allocation="ASSIGNED", activity="SEEN"))
        for bad in invalid_shapes(body):
            with self.subTest(body=bad), self.assertRaises(ValidationError):
                validate_request(EXPORTS, bad)
        for patch in (dict(reason=""), dict(reason="가" * 201), dict(vrf=None), dict(department_code=None),
                      dict(vrf="-"), *({key: v} for key in ("vrf", "department_code") for v in BAD_IDENTIFIERS),
                      dict(allocation="SEEN"), dict(activity="FREE"), *(dict(cidr=v) for v in BAD_EXPORT_CIDRS)):
            with self.subTest(patch=patch), self.assertRaises(ValidationError):
                validate_request(EXPORTS, body | patch)

    def test_export_receipt(self):
        for path, method, status in [(EXPORTS, 'post', '202'), (JOB, 'get', '200')]:
            response = _resolve(SPEC['paths'][path][method]['responses'][status])
            header = response.get('headers', {}).get('X-Export-Remaining-Ms')
            self.assertIsNotNone(header)
            self.assertTrue(header['required'])
            self.assertEqual(header['schema'], {'type': 'integer', 'minimum': 0, 'maximum': 900000})
        receipt = dict(as_of=AT, job_id=ID, status="QUEUED", expires_at=LATER, row_count=None, sha256=None)
        ready = receipt | dict(status="READY", row_count=0, sha256="a0" * 32)
        for path, method, status in ((EXPORTS, "post", 202), (JOB, "get", 200)):
            validate(path, method, status, receipt)
            for count in (0, 257, 65536):
                validate(path, method, status, ready | dict(row_count=count))
            for count in (None, -1, True, 1.5, "1", 65537):
                with self.subTest(path=path, count=count), self.assertRaises(ValidationError):
                    validate(path, method, status, ready | dict(row_count=count))
            for digest in (None, "a" * 63, "a" * 64 + "\n", "A" * 64, "g" * 64):
                with self.subTest(path=path, digest=digest), self.assertRaises(ValidationError):
                    validate(path, method, status, ready | dict(sha256=digest))
            for state in ("FAILED", "EXPIRED"):
                validate(path, method, status, receipt | dict(status=state))
            for bad in invalid_shapes(receipt):
                with self.subTest(path=path, body=bad), self.assertRaises(ValidationError):
                    validate(path, method, status, bad)
            for patch in (dict(as_of=None), dict(job_id="bad"), dict(expires_at="2027-01-01"),
                          dict(status="DONE"), dict(status='READY'), dict(row_count=0), dict(sha256='b' * 64)):
                with self.subTest(path=path, patch=patch), self.assertRaises(ValidationError):
                    validate(path, method, status, receipt | patch)

    def test_download_requires_empty_object_and_returns_csv_bytes(self):
        validate_request(DOWNLOAD, {})
        for body in (None, [], dict(job_id=ID)):
            with self.subTest(body=body), self.assertRaises(ValidationError):
                validate_request(DOWNLOAD, body)
        media = _resolve(SPEC["paths"][DOWNLOAD]["post"]["responses"]["200"])["content"]
        self.assertEqual(set(media), {"text/csv"})
        self.assertEqual(media["text/csv"]["schema"]["format"], "binary")
        validate(DOWNLOAD, "post", 200, b"ip\r\n10.10.10.2\r\n")
        for body in ("ip", {}, None, b'', bytearray(b"ip")):
            with self.subTest(body=body), self.assertRaises(ValidationError):
                validate(DOWNLOAD, "post", 200, body)
        with self.assertRaises(ValidationError):
            validate(DOWNLOAD, "post", 404, b"ip")

    def test_download_decoded_byte_limit_without_job_scope(self):
        for size in (1, 65536, 65537, 16777216):
            with self.subTest(size=size):
                validate(DOWNLOAD, "post", 200, b"a" * size)
        with self.assertRaises(ValidationError):
            validate(DOWNLOAD, "post", 200, b"a" * 16777217)

    def test_download_headers_and_binary_schema(self):
        response = _resolve(SPEC["paths"][DOWNLOAD]["post"]["responses"]["200"])
        headers = response.get("headers", {})
        self.assertIn("Content-Length", headers)
        self.assertFalse(headers["Content-Length"].get("required", False))
        self.assertTrue(headers["X-Access-Revision"]["required"])
        self.assertEqual(headers["X-Access-Revision"]["schema"], {"$ref": "#/components/schemas/AccessRevision"})
        schema = response["content"]["text/csv"]["schema"]
        self.assertEqual((schema["minLength"], schema["maxLength"]), (1, 16777216))

    def test_audit_query_parameters(self):
        for path, required in ((AUDIT, {"vrf", "ip"}), (EXPORT_AUDIT, {"vrf"})):
            with self.subTest(path=path):
                params = self.assert_operation(path, "get", 200)
                self.assertEqual(set(params), required | {"before"})
                for name, param in params.items():
                    self.assertEqual(param["in"], "query")
                    self.assertEqual(param.get("required", False), name in required)
                if path == AUDIT:
                    ip = _validator(params["ip"]["schema"])
                    ip.validate(IP)
                    self.assertFalse(ip.is_valid("::1"))
                before = _validator(params["before"]["schema"])
                before.validate(1)
                for bad in (0, -1, True, 1.5, "1", None):
                    self.assertFalse(before.is_valid(bad), bad)

    def assert_audit_page(self, path, page, invalid_fields):
        row, = page["items"]
        validate(path, "get", 200, page)
        validate(path, "get", 200, page | dict(items=[], next_before=None))
        validate(path, "get", 200, page | dict(items=[row] * 50))
        for bad in (*invalid_shapes(page), page | dict(next_before="1"), page | dict(items=[row] * 51),
                    page | dict(as_of="2026-01-01T00:00:00+00:00"), page | dict(vrf=None)):
            with self.subTest(path=path, keys=list(bad)), self.assertRaises(ValidationError):
                validate(path, "get", 200, bad)
        for bad in invalid_shapes(row):
            with self.subTest(path=path, keys=list(bad)), self.assertRaises(ValidationError):
                validate(path, "get", 200, page | dict(items=[bad]))
        for key, value in invalid_fields.items():
            with self.subTest(path=path, field=key), self.assertRaises(ValidationError):
                validate(path, "get", 200, page | dict(items=[row | {key: value}]))

    def test_address_audit(self):
        row = dict(audit_id=8, change_id=ID, action="RELEASE", requester="alice", approver="bob",
                   requested_at=AT, approved_at=LATER, ticket="01", reason="회수", version=3, policy_version=2,
                   before="ASSIGNED", after="BLOCKED", before_department="SEC", after_department=None,
                   published_at=None, release_id=ID)
        page = dict(as_of=LATER, vrf="core", ip=IP, items=[row], next_before=8)
        validate(AUDIT, 'get', 200, page | dict(items=[dict(row, force='MANUAL_UNUSED')]))
        for change in (dict(force=True), dict(action='ASSIGN', force='MANUAL_UNUSED')):
            with self.assertRaises(ValidationError):
                validate(AUDIT, 'get', 200, page | dict(items=[row | change]))
        self.assert_audit_page(AUDIT, page, dict(audit_id=True, change_id="bad", action=None, requester=0,
            approver=None, requested_at="yesterday", approved_at=None, ticket=1, reason=None, version="1",
            policy_version=False, before="QUIET", after="UNKNOWN", before_department=1, after_department=False,
            published_at="bad", release_id="bad"))
        reserved = row | dict(before="FREE", after="RESERVED", before_department=None, after_department="QA",
                              action="RESERVE", published_at=LATER, release_id=None)
        validate(AUDIT, "get", 200, page | dict(items=[reserved]))
        with self.assertRaises(ValidationError):
            validate(AUDIT, "get", 200, page | dict(ip="::1"))

    def test_export_audit(self):
        row = dict(id=7, job_id=ID, actor="alice", action="REQUESTED", at=AT, cidr="10.10.10.0/24",
                   reason="확인", row_count=None)
        page = dict(as_of=LATER, vrf="core", items=[row], next_before=7)
        self.assert_audit_page(EXPORT_AUDIT, page, dict(id=True, job_id="bad", actor=None, action="QUEUED",
            at="bad", cidr=IP + "/24", reason=None, row_count="1"))
        for cidr in EXPORT_CIDRS:
            validate(EXPORT_AUDIT, "get", 200, page | dict(items=[row | dict(cidr=cidr)]))
        for cidr in BAD_EXPORT_CIDRS:
            with self.subTest(cidr=cidr), self.assertRaises(ValidationError):
                validate(EXPORT_AUDIT, "get", 200, page | dict(items=[row | dict(cidr=cidr)]))
        validate(EXPORT_AUDIT, "get", 200, page | dict(items=[row | dict(action='FAILED')]))
        with self.assertRaises(ValidationError):
            validate(EXPORT_AUDIT, "get", 200, page | dict(ip=IP))

    def test_export_audit_row_count_follows_cidr(self):
        page = dict(as_of=LATER, vrf="core", next_before=None)
        for action in ("READY", "DOWNLOADED"):
            for cidr in EXPORT_CIDRS:
                row = dict(id=7, job_id=ID, actor="alice", action=action, at=AT, cidr=cidr, reason="확인")
                limit = IPv4Network(cidr).num_addresses
                with self.subTest(action=action, cidr=cidr):
                    for count in (0, limit):
                        validate(EXPORT_AUDIT, "get", 200, page | dict(items=[row | dict(row_count=count)]))
                    for count in (None, -1, True, limit + 1):
                        with self.assertRaises(ValidationError, msg=str(count)):
                            validate(EXPORT_AUDIT, "get", 200, page | dict(items=[row | dict(row_count=count)]))
