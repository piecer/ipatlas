"""Bounded inventory snapshots shared by preview, submission and approval."""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network


class ChangeError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(code)


def stamp(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None


def require(condition, status=422, code="INVALID_INPUT"):
    if not condition:
        raise ChangeError(status, code)


def validate(payload):
    require(isinstance(payload, dict))
    op = payload.get("action")
    require(op in ("ASSIGN", "RELEASE", "RESERVE", "DELEGATE"))
    fields = {"action", "vrf", "policy_version", "reason", "ticket"}
    if op == "DELEGATE":
        fields.update(("cidr", "department_code"))
    else:
        fields.update(("ip", "address_version"))
        if op in ("ASSIGN", "RESERVE"):
            fields.update(("department_code", "purpose"))
            if op == "RESERVE" or "valid_to" in payload:
                fields.add("valid_to")
    require(payload.keys() == fields)
    for field, value in payload.items():
        if field.endswith("_version"):
            require(type(value) is int and 0 <= value < 2**63)
        else:
            require(isinstance(value, str) and len(value) <= 4096 and value.strip()
                    and "\x00" not in value and not any(0xd800 <= ord(c) <= 0xdfff for c in value))
    try:
        if "valid_to" in payload:
            require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z",
                                 payload["valid_to"]))
            datetime.fromisoformat(payload["valid_to"])
        if op != "DELEGATE":
            return IPv4Network(IPv4Address(payload["ip"]))
        block = IPv4Network(payload["cidr"])
    except ValueError:
        raise ChangeError(422, "INVALID_INPUT") from None
    require(str(block) == payload["cidr"] and block.prefixlen >= 24)
    return block


def authorize(actor, action, payload, block, original=()):
    require(action in actor.actions, 403, "FORBIDDEN")
    vrf = payload["vrf"]
    networks = tuple(actor.networks(vrf, action))
    require(all(any(ip in network for network in networks) for ip in block), 404, "NOT_FOUND")
    codes = set(original)
    if "department_code" in payload:
        codes.add(payload["department_code"])
    for code in codes:
        require(all(actor.allows(action, vrf, ip, code) for ip in block), 404, "NOT_FOUND")


@dataclass
class Snapshot:
    at: datetime
    block: IPv4Network
    rows: list[dict]
    departments: set[str | None]
    prefix: tuple | None


def snapshot(db, actor, action, payload, original=()):
    block = validate(payload)
    authorize(actor, action, payload, block, original)
    at, = db.execute("SELECT clock_timestamp()").fetchone()
    cursor = db.execute("""
        WITH inventory AS MATERIALIZED (SELECT * FROM ipam.inventory_at(%s, %s, %s))
        SELECT a.id, host(a.ip) AS ip, i.address_version, i.policy_version,
               i.department_code, i.managing_department_code, i.origin, i.matched_prefix::text,
               i.allocation, i.purpose, i.valid_from, i.valid_to, i.history_complete,
               i.covered, i.activity, i.future_reserved
        FROM ipam.address a LEFT JOIN inventory i ON i.id = a.id
        WHERE a.vrf = %s AND a.ip BETWEEN %s AND %s ORDER BY a.ip
    """, (payload["vrf"], block, at, payload["vrf"], block.network_address, block.broadcast_address))
    names = [col.name for col in cursor.description]
    rows = [dict(zip(names, row)) for row in cursor]
    require(rows, 404, "NOT_FOUND")
    departments = set()
    for row in rows:
        for code in (row["department_code"], row["managing_department_code"]):
            require(actor.allows(action, payload["vrf"], IPv4Address(row["ip"]), code),
                    404, "NOT_FOUND")
            departments.add(code)
        row["valid_from"] = stamp(row["valid_from"])
        row["valid_to"] = stamp(row["valid_to"])
    require(all(r["history_complete"] for r in rows), 409, "HISTORY_INCOMPLETE")
    # LPM may hide the exact delegation behind more-specific children.
    prefix = None
    if payload["action"] == "DELEGATE":
        prefix = db.execute("""
            SELECT department_code, valid_from, valid_to FROM ipam.prefix
            WHERE vrf = %s AND network = %s AND (valid_to IS NULL OR valid_to > %s)
            ORDER BY valid_from LIMIT 1
        """, (payload["vrf"], block, at)).fetchone()
        if prefix and prefix[1] <= at:
            departments.add(prefix[0])
        # The receipt records all original departments, not a per-IP mapping.
        # Require the same full-block coverage on preview as on review and replay.
        authorize(actor, action, payload, block, departments)
    return Snapshot(at, block, rows, departments, prefix)


def _check_address(db, body, row, at):
    require(row["address_version"] == body["address_version"], 409, "VERSION_CONFLICT")
    if "valid_to" in body:
        require(datetime.fromisoformat(body["valid_to"]) > at)
    if body["action"] == "RELEASE":
        require(row["allocation"] in ("ASSIGNED", "RESERVED"), 409, "NOT_RELEASABLE")
    else:
        require(row["allocation"] == "FREE" and row["future_reserved"] is False, 409, "NOT_FREE")
        require(db.execute("""
            SELECT FROM ipam.allocation WHERE address_id = %s AND valid_from > %s LIMIT 1
        """, (row["id"], at)).fetchone() is None, 409, "NOT_FREE")
    require(row["activity"] != "SEEN", 409, "RECENT_EVIDENCE")
    require(row["covered"] is True and row["activity"] == "QUIET", 409, "COVERAGE_GAP")


def plan(db, requester, payload, current):
    at, block, rows = current.at, current.block, current.rows
    require(payload.get("address_version", payload["policy_version"]) < 2**63 - 1,
            409, "VERSION_CONFLICT")
    require(all(r["policy_version"] == payload["policy_version"] for r in rows),
            409, "VERSION_CONFLICT")
    if "department_code" in payload:
        require(db.execute("""
            SELECT FROM ipam.department_history
            WHERE code = %s AND tstzrange(valid_from, valid_to, '[)') @> %s
        """, (payload["department_code"], at)).fetchone() is not None, 404, "NOT_FOUND")
    exact = None
    if payload["action"] == "DELEGATE":
        # Replacing scheduled intervals would alter an unreviewed future plan.
        if current.prefix:
            code, start, end = current.prefix
            require(start < at and end is None, 409, "VERSION_CONFLICT")
            exact = [code, stamp(start)]
        require(db.execute("""
            SELECT FROM ipam.policy_history WHERE vrf = %s AND version = %s
              AND valid_from < %s AND valid_to IS NULL
        """, (payload["vrf"], payload["policy_version"], at)).fetchone() is not None,
                409, "VERSION_CONFLICT")
        affected = sum(
            row["origin"] != "override" and row["department_code"] != payload["department_code"]
            and (not row["matched_prefix"]
                 or IPv4Network(row["matched_prefix"]).prefixlen <= block.prefixlen)
            for row in rows
        )
    else:
        _check_address(db, payload, rows[0], at)
        affected = 1
    canonical = json.dumps([requester, payload, rows, exact, affected], sort_keys=True, separators=(",", ":"))
    return {
        "as_of": stamp(at),
        "status": "PREVIEW",
        "change_id": None,
        "expires_at": None,
        "audit_id": None,
        "payload": payload,
        "requester": requester,
        "diff_hash": sha256(canonical.encode()).hexdigest(),
        "affected_count": affected,
    }
