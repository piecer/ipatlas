"""Offline HTTP demo bound to the loopback interface. No inventory writes."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from .sample import AS_OF, NETWORK, snapshot, summary

ROOT = Path(__file__).resolve().parents[1] / "portal"
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css")}
PARAMS = {"/api/v1/map": {"vrf", "prefix"}, "/api/v1/address": {"vrf", "ip"},
          "/api/v1/summary": {"vrf"}}
DATA = snapshot()


def query(path, raw):
    if path not in PARAMS:
        return 404, {"error": "not_found"}
    try:
        args = parse_qs(raw, strict_parsing=True, keep_blank_values=True, max_num_fields=3)
        if set(args) != PARAMS[path] or any(len(v) != 1 or not v[0] for v in args.values()):
            raise ValueError()
        vrf = args["vrf"][0]
        if vrf not in DATA:
            return 404, {"error": "not_found"}
        result = {"vrf": vrf, "as_of": AS_OF}
        if "ip" in args:
            ip = str(IPv4Address(args["ip"][0]))
            if ip not in DATA[vrf]:
                return 404, {"error": "not_found"}
            result["item"] = DATA[vrf][ip]
        elif "prefix" in args:
            value = args["prefix"][0]
            if not value.endswith("/24") or IPv4Network(value) != NETWORK:
                return 400, {"error": "invalid_query"}
            result.update(prefix=str(NETWORK), items=list(DATA[vrf].values()))
        else:
            result.update(total=len(DATA[vrf]), groups=summary(DATA[vrf].values()))
        return 200, result
    except ValueError:
        return 400, {"error": "invalid_query"}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            url = urlsplit(self.path)
        except ValueError:
            self.send_error(400)
            return
        if url.path in STATIC:
            name, mime = STATIC[url.path]
            body, status = (ROOT / name).read_bytes(), 200
        else:
            status, data = query(url.path, url.query)
            body = json.dumps(data, ensure_ascii=False).encode()
            mime = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--sample-db", action="store_true", help="read the fixed PostgreSQL sample at startup")
    args = parser.parse_args()
    if args.sample_db:
        from .pg_sample import read_sample
        DATA.update(read_sample())
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"IPAtlas sample · http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
