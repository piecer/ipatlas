"""Test sample HTTP responses against OpenAPI response schemas."""
import json
from pathlib import Path
from threading import Thread
from urllib.request import build_opener, ProxyHandler
from urllib.error import HTTPError
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from api.server import Handler, ThreadingHTTPServer

spec = yaml.safe_load(Path(__file__).with_name("openapi.yaml").read_text(encoding='utf-8'))
opener = build_opener(ProxyHandler({}))
with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
    worker = Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    try:
        for path, route in spec["paths"].items():
            suffix = {"/api/v1/map": "&prefix=10.10.10.0%2F24",
                      "/api/v1/address": "&ip=10.10.10.2"}.get(path, "")
            for vrf, code in [("core",200),("lab",200),("",400),("missing",404)]:
                try:
                    response = opener.open(f"http://127.0.0.1:{httpd.server_port}{path}?vrf={vrf}{suffix}", timeout=3)
                except HTTPError as exc:
                    response = exc
                with response:
                    assert response.status == code
                    resp = route["get"]["responses"][str(code)]
                    if "$ref" in resp:
                        resp = spec["components"]["responses"][resp["$ref"].split("/")[-1]]
                    schema = dict(resp["content"]["application/json"]["schema"], components=spec["components"])
                    Draft202012Validator.check_schema(schema)
                    Draft202012Validator(schema, format_checker=FormatChecker()).validate(json.load(response))
    finally:
        httpd.shutdown()
        worker.join()
print("PASS: 12 HTTP status and response schema checks")
