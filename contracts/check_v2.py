"""OpenAPI v2 계약의 JSON Schema 및 응답 예시 검사. 실행: python -m contracts.check_v2"""
from datetime import datetime
from ipaddress import IPv4Network
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

SPEC = yaml.safe_load(Path(__file__).with_name("openapi-v2.yaml").read_text(encoding="utf-8"))
FORMATS = FormatChecker()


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
        if not isinstance(body, bytes) or not 1 <= len(body) <= 65536:
            raise ValidationError("CSV 응답은 1~65,536바이트여야 합니다")
        return
    _validator(media["schema"]).validate(body)


def check() -> list[str]:
    """각 스키마의 문법과 실제 경로·상태에 연결된 응답 예시를 검사한다."""
    _check_refs(SPEC)
    for schema in SPEC["components"]["schemas"].values():
        Draft202012Validator.check_schema(schema)
    checked = []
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
                for name, example in media.get("examples", {}).items():
                    validate(path, method, int(status), _resolve(example)["value"])
                    checked.append(name)
    if sorted(checked) != sorted(SPEC["components"]["examples"]) or len(checked) != 6:
        raise ValueError("K01 응답 예시 6종을 각각 한 번씩 연결해야 합니다")
    return checked


if __name__ == "__main__":
    examples = check()
    print(f"PASS: OpenAPI 3.1, JSON Schema, 응답 예시 {len(examples)}건: {', '.join(examples)}")
