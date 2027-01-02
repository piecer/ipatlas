"""OpenAPI v2 계약의 경로 등록, JSON Schema 및 응답 예시 검사. 실행: python -m contracts.check_v2"""
import re
from collections import Counter
from datetime import datetime
from ipaddress import IPv4Network
from pathlib import Path
from unittest.mock import patch

import yaml
from jsonschema import Draft202012Validator, FormatChecker, ValidationError


class _UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        # SafeLoader는 병합 키(<<)를 펼치며 node.value를 변경한다.
        keys = [key.value for key, _ in node.value]
        mapping = super().construct_mapping(node, deep=deep)
        if len(keys) != len(set(keys)) or len(mapping) != len(node.value):
            raise ValueError(f"중복 YAML 키가 있는 매핑: {node.start_mark}")
        return mapping


SPEC = yaml.load(Path(__file__).with_name("openapi-v2.yaml").read_text(encoding="utf-8"), Loader=_UniqueLoader)
FORMATS = FormatChecker()
K01 = {
    "normal": ("get", "/api/v2/addresses", "200"),
    "unassigned": ("get", "/api/v2/addresses", "200"),
    "partial_block": ("get", "/api/v2/addresses", "200"),
    "out_of_scope": ("get", "/api/v2/addresses", "404"),
    "history_incomplete": ("get", "/api/v2/addresses", "409"),
    "conflict": ("post", "/api/v2/changes", "409"),
}


@FORMATS.checks("date-time", raises=ValueError)
def _date_time(value):
    # The optional rfc3339-validator package is not a test dependency.
    if isinstance(value, str):
        datetime.fromisoformat(value.removesuffix("Z"))
    return True


@FORMATS.checks("ipv4-cidr", raises=ValueError)
def _aligned_network(value):
    return not isinstance(value, str) or str(IPv4Network(value, strict=True)) == value


def _resolve(obj):
    if "$ref" not in obj:
        return obj
    section, name = obj["$ref"].removeprefix("#/components/").split("/")
    return SPEC["components"][section][name]


def _check_refs(node):
    # check_schema checks the syntax, not whether a local component exists.
    if isinstance(node, dict):
        if "$ref" in node:
            _resolve(node)
        for child in node.values():
            _check_refs(child)
    elif isinstance(node, list):
        for child in node:
            _check_refs(child)


def _validator(schema):
    # Preserve local JSON pointers, including references nested in oneOf branches.
    root = dict(schema, components=SPEC["components"])
    return Draft202012Validator(root, format_checker=FORMATS)


def validate_request(path: str, body) -> None:
    """POST의 JSON 본문 검증. 인증 및 헤더는 HTTP 계층에서 확인한다."""
    request = SPEC["paths"][path]["post"]["requestBody"]
    _validator(request["content"]["application/json"]["schema"]).validate(body)


def _response_media(response):
    # 각 응답은 JSON 한 건 또는 CSV 파일 하나만 반환한다.
    (mime, media), = _resolve(response)["content"].items()
    if mime not in ("application/json", "text/csv"):
        raise ValueError(f"지원하지 않는 응답 형식: {mime}")
    return mime, media


def validate(path: str, method: str, status: int, body) -> None:
    """경로 템플릿·메서드·상태별 응답 검증. 미등록 조합은 KeyError, 불일치는 ValidationError."""
    response = SPEC["paths"][path][method]["responses"][str(status)]
    mime, media = _response_media(response)
    if mime == "text/csv":
        # 본문만으로는 신청 CIDR을 알 수 없으므로 HTTP 압축 해제 후의 전체 바이트 한도를 검사한다.
        minimum, maximum = media["schema"]["minLength"], media["schema"]["maxLength"]
        if not isinstance(body, bytes) or not minimum <= len(body) <= maximum:
            raise ValidationError(f"CSV 응답은 {minimum:,}~{maximum:,}바이트여야 합니다")
        return
    _validator(media["schema"]).validate(body)
    if status == 200 and path == '/api/v2/probes':
        sites = [(s['id'], 'local_cidr' in s) for s in body['sites']]
        if len({key for key, _ in sites}) != len(sites) or (body['snapshot'] == 'invalid' and any(v for _, v in sites)):
            raise ValidationError('지점 ID가 중복되거나 무효 결과에 설치망이 포함됐습니다')
        for service in body['services']:
            if [(c['site'], 'source_check' in c) for c in service['observations']] != sites:
                raise ValidationError('지점 순서 또는 설치망과 출발지 대조 항목이 일치하지 않습니다')
    if status == 200 and path == '/api/v2/access/history':
        for item in body['items']:
            old, new = item['before'], item['after']
            kind = item['op'].split('_', 1)[1]
            key = {'user': 'subject', 'department': 'code', 'pool': 'vrf', 'vrf': 'vrf'}.get(kind, 'id')
            if any(str(row[key]) != item['target'] for row in (old, new) if row is not None):
                raise ValidationError('권한 이력의 대상이 일치하지 않습니다')
            if item['op'] == 'update_grant' and old['group_id'] != new['group_id']:
                raise ValidationError('권한 수정 이력의 소유 그룹이 다릅니다')
            if item['op'] == 'dissolve_group' and (old['id'] in old['children'] or
                    any(g['group_id'] != old['id'] for g in old['grants']) or
                    len({g['id'] for g in old['grants']}) != len(old['grants'])):
                raise ValidationError('그룹 정리 이력의 연결 정보가 일치하지 않습니다')
            if item['op'] == 'expand_vrf' and (old['policy_version'] + 1 != new['policy_version'] or
                    old['scope'] == new['scope'] or not IPv4Network(old['scope']).subnet_of(IPv4Network(new['scope']))):
                raise ValidationError('관리망 확장 이력이 일치하지 않습니다')
    # 동적 키 일치와 VRF별 대역 포함 관계는 응답 전체가 있어야 확인할 수 있다.
    if status == 200 and path in ("/api/v2/access", "/api/v2/session") and "vrf_scopes" in body:
        scopes, vrfs = body["vrf_scopes"], body["vrfs"]
        if len(scopes) != len(vrfs) or scopes.keys() != set(vrfs):
            raise ValidationError("vrf_scopes 키와 vrfs는 중복 없이 정확히 일치해야 합니다")
        if path == '/api/v2/session':
            delegated = [g for g in body.get('grants', []) if 'manage_probes' in g['actions']]
            if any(g['department_code'] is not None or scopes.get(g['vrf']) != g['cidr'] for g in delegated):
                raise ValidationError('Probe 관리 규칙이 현재 관리망 전체와 일치하지 않습니다')
            owned = set(vrfs) if body.get('single_operator') else {g['vrf'] for g in delegated}
            if (set(body.get('probe_vrfs', [])) != owned or
                    ('manage_probes' in body['actions']) != bool(delegated)):
                raise ValidationError('Probe 관리 범위와 위임 규칙이 다릅니다')
        if body.get('single_operator'):
            actions = ['audit', 'export', 'history', 'manage_access', 'read', 'request'] if vrfs else ['manage_access']
            if (body['actions'] != actions or body.get('pool_vrfs', []) != vrfs or
                    [(g['vrf'], g['cidr']) for g in body['grants']] != [(v, scopes[v]) for v in vrfs]):
                raise ValidationError('1인 운영의 임시 권한과 관리망이 다릅니다')
        versions = body.get('pool_versions', {})
        if not versions.keys() <= scopes.keys():
            raise ValidationError('미등록 VRF의 정책 버전입니다')
        if 'registered_pool' in body:
            saved = body['registered_pool']
            vrf = saved['vrf']
            if (method != 'post' or versions.get(vrf) != saved['policy_version']
                    or not IPv4Network(saved['cidr']).subnet_of(IPv4Network(scopes[vrf]))):
                raise ValidationError('등록 결과와 VRF 정책이 일치하지 않습니다')
        for grant in body.get("grants", []):
            scope = scopes.get(grant["vrf"])
            if scope is None or not IPv4Network(grant["cidr"]).subnet_of(IPv4Network(scope)):
                raise ValidationError("권한 대역은 해당 VRF의 관리 범위 안에 있어야 합니다")


def _route(method, path):
    return method, re.sub(r"\{[^{}:/]+\}", "{}", path)


def _check_routes():
    """프로필별 등록만 비교한다. 인가나 쓰기 허용 여부는 검사하지 않는다."""
    from api import live, pilot, signin

    for path, methods in SPEC["paths"].items():
        if not methods:
            raise ValueError(f"메서드가 없는 경로: {path}")

    # 실제 환경을 바꾸지 않고 앱만 구성한다. DB를 여는 lifespan은 실행하지 않는다.
    with patch.object(live, "os", environ={"IPAM_DISPOSABLE": "yes"}):
        demo = live.create_app()
        trial = live.create_app(pilot="soc")
        practice = live.create_app(writes=True, practice=True)
        quick = live.create_app(writes=True, practice=True, quick_apply=True)
    account = live.create_app(accounts=signin.Origin("https://contract.invalid"))
    operator = live.create_app(accounts=signin.Origin("https://contract.invalid"), writes=True, single_operator=True)
    quick_path = '/api/v2/practice/'
    operator_path = '/api/v2/operator/'
    for mode, app, excluded in (
        ("demo", demo, (signin.PREFIX, pilot.PREFIX, quick_path, operator_path)),
        ("account", account, (pilot.PREFIX, quick_path, operator_path)),
        ("operator", operator, (pilot.PREFIX, quick_path)),
        ("pilot", trial, (signin.PREFIX, quick_path, operator_path)),
        ("practice", practice, (signin.PREFIX, pilot.PREFIX, quick_path, operator_path)),
        ("quick", quick, (signin.PREFIX, pilot.PREFIX, operator_path)),
    ):
        declared = Counter(_route(method, path) for path, methods in SPEC["paths"].items()
                           if not path.startswith(excluded) for method in methods)
        registered = Counter(_route(method.lower(), route.path) for route in app.routes
                             if route.path.startswith("/api/v2/") for method in route.methods)
        if declared != registered:
            raise ValueError(f"{mode} 경로 불일치: 명세에만 {sorted((declared - registered).elements())}, "
                             f"앱에만 {sorted((registered - declared).elements())}")


def check() -> list[str]:
    """앱 등록 경로와 각 스키마의 문법, 경로·상태에 연결된 응답 예시를 검사한다."""
    _check_refs(SPEC)
    _check_routes()
    for schema in SPEC["components"]["schemas"].values():
        Draft202012Validator.check_schema(schema)
    checked = {}
    for path, routes in SPEC["paths"].items():
        for method, operation in routes.items():
            for parameter in operation.get("parameters", []):
                Draft202012Validator.check_schema(_resolve(parameter)["schema"])
            if "requestBody" in operation:
                request = operation["requestBody"]["content"]["application/json"]
                Draft202012Validator.check_schema(request["schema"])
            for status, response in operation["responses"].items():
                _, media = _response_media(response)
                Draft202012Validator.check_schema(media["schema"])
                if "example" in media:
                    raise ValueError(f"응답 예시는 이름이 있는 컴포넌트로 연결하세요: {method} {path} {status}")
                for name, example in media.get("examples", {}).items():
                    if example != {"$ref": f"#/components/examples/{name}"}:
                        raise ValueError(f"응답 예시 이름과 참조 불일치: {name}")
                    if name in checked:
                        raise ValueError(f"응답 예시 중복 연결: {name}")
                    validate(path, method, int(status), _resolve(example)["value"])
                    checked[name] = (method, path, status)
    if missing := K01.items() - checked.items():
        raise ValueError(f"K01 필수 응답 예시 연결 누락: {sorted(missing)}")
    if checked.keys() != SPEC["components"]["examples"].keys():
        raise ValueError("모든 응답 예시를 각각 한 번씩 연결해야 합니다")
    return list(checked)


if __name__ == "__main__":
    examples = check()
    print(f"PASS: OpenAPI 3.1, 경로 등록(인가 제외), JSON Schema, 응답 예시 {len(examples)}건: {', '.join(examples)}")
