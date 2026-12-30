"""Compare a small initial inventory snapshot with the PostgreSQL ledger."""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import BinaryIO


HEADER = ["vrf", "ip", "allocation", "department_code"]
MAX_ROWS = 10_000
MAX_LINE_BYTES = 512
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


def _invalid(row, counts):
    if not row["vrf"]:
        return "MISSING_VRF"
    if not IDENTIFIER.fullmatch(row["vrf"]):
        return "INVALID_VRF"
    try:
        IPv4Address(row["ip"])
    except ValueError:
        return "INVALID_IP"
    # Check all occurrences, even when one copy has an invalid allocation.
    if counts[row["vrf"], row["ip"]] > 1:
        return "DUPLICATE_KEY"
    state, code = row["allocation"], row["department_code"]
    if state not in ("ASSIGNED", "RESERVED", "BLOCKED", "FREE"):
        return "INVALID_ALLOCATION"
    if state in ("ASSIGNED", "RESERVED"):
        if not code:
            return "MISSING_DEPARTMENT"
        if not IDENTIFIER.fullmatch(code):
            return "INVALID_DEPARTMENT"
    elif code:
        return "UNEXPECTED_DEPARTMENT"
    return None


def _read_rows(source: BinaryIO, limit=MAX_ROWS):
    """Frame one file before applying duplicate rules to the whole batch."""
    digest = hashlib.sha256()
    rows = []
    line_no = 0
    while raw := source.readline(MAX_LINE_BYTES + 1):
        line_no += 1
        if len(raw) > MAX_LINE_BYTES:
            raise ValueError("LINE_LIMIT")
        if line_no > limit + 1:
            raise ValueError("ROW_LIMIT")
        digest.update(raw)
        try:
            fields = next(csv.reader([raw.decode("utf-8")], strict=True))
        except UnicodeDecodeError:
            raise ValueError("INVALID_ENCODING") from None
        except csv.Error:
            raise ValueError("INVALID_CSV") from None
        if line_no == 1:
            if fields != HEADER:
                raise ValueError("INVALID_HEADER")
            continue
        if len(fields) != len(HEADER):
            raise ValueError("INVALID_CSV")
        row: dict = dict(zip(HEADER, fields, strict=True))
        row["line_no"] = line_no
        row["department_code"] = row["department_code"] or None
        rows.append(row)
    if not rows:
        raise ValueError("EMPTY_INPUT" if line_no else "INVALID_HEADER")
    return digest.hexdigest(), rows


def _read(source: BinaryIO):
    digest, rows = _read_rows(source)
    counts = Counter((row["vrf"], row["ip"]) for row in rows)
    candidates = {}
    quarantine = []
    for row in rows:
        reason = _invalid(row, counts)
        if reason:
            quarantine.append({"line": row["line_no"], "reason": reason})
        else:
            candidates[row["line_no"]] = row
    return digest, len(rows), candidates, quarantine


_INPUT = """
WITH input AS (
    SELECT * FROM jsonb_to_recordset(%s::jsonb) AS i(
        line_no integer, vrf text, ip inet, allocation text, department_code text, policy_version bigint
    )
), t AS (SELECT %s::timestamptz AS ts)
"""

_PLAN = _INPUT + """
SELECT i.line_no, h.version,
       CASE WHEN v.vrf IS NULL THEN 'UNKNOWN_VRF'
            WHEN h.version IS NULL THEN 'MISSING_POLICY'
            WHEN i.department_code IS NOT NULL AND d.code IS NULL THEN 'UNKNOWN_DEPARTMENT'
            WHEN p.department_code IS NOT NULL AND p.name IS NULL THEN 'UNKNOWN_DEPARTMENT'
            -- Only new overrides create an open-ended reference. The standalone
            -- 003 ledger predates the deleted_at column introduced in 029.
            WHEN a.id IS NULL AND i.department_code IS NOT NULL AND NOT EXISTS (
                SELECT FROM ipam.department live WHERE live.code = i.department_code
                  AND to_jsonb(live)->>'deleted_at' IS NULL
            ) THEN 'UNKNOWN_DEPARTMENT'
            WHEN a.id IS NULL THEN 'NEW'
            WHEN c.address_id IS NOT NULL AND coalesce(l.state, 'FREE') = i.allocation
             AND l.department_code IS NOT DISTINCT FROM i.department_code
             AND (l.address_id IS NULL OR (l.valid_from = t.ts AND l.valid_to IS NULL))
             AND NOT EXISTS (SELECT FROM ipam.allocation f WHERE f.address_id = a.id AND f.valid_from > t.ts)
            THEN 'UNCHANGED'
            ELSE 'CONFLICT' END
FROM input i CROSS JOIN t
LEFT JOIN ipam.vrf v ON v.vrf = i.vrf AND to_jsonb(v)->>'deleted_at' IS NULL
LEFT JOIN ipam.policy_history h ON h.vrf = i.vrf
    AND tstzrange(h.valid_from, h.valid_to, '[)') @> t.ts
LEFT JOIN ipam.department_history d ON d.code = i.department_code
    AND tstzrange(d.valid_from, d.valid_to, '[)') @> t.ts
LEFT JOIN LATERAL ipam.ledger_prefix_at(i.vrf, i.ip, t.ts) p ON true
LEFT JOIN ipam.address a ON (a.vrf, a.ip) = (i.vrf, i.ip)
LEFT JOIN ipam.address_lifecycle c ON c.address_id = a.id AND c.valid_from = t.ts AND c.valid_to IS NULL
LEFT JOIN ipam.allocation l ON l.address_id = a.id AND tstzrange(l.valid_from, l.valid_to, '[)') @> t.ts
ORDER BY i.line_no
"""


_INSERT = _INPUT + """
, created AS (
    INSERT INTO ipam.address(vrf, ip, version)
    SELECT vrf, ip, 1 FROM input RETURNING id, vrf, ip, version
), enrolled AS (
    INSERT INTO ipam.address_lifecycle(address_id, valid_from)
    SELECT id, t.ts FROM created CROSS JOIN t
), allocated AS (
    INSERT INTO ipam.allocation(address_id, state, department_code, valid_from)
    SELECT a.id, i.allocation, i.department_code, t.ts
    FROM created a JOIN input i USING (vrf, ip) CROSS JOIN t
    WHERE i.allocation <> 'FREE'
), audited AS (
    INSERT INTO ipam.audit(address_id, version, actor, reason, before_data, after_data)
    SELECT a.id, a.version, current_user, 'CSV initial inventory', '{}'::jsonb,
           to_jsonb(i) || jsonb_build_object('source_sha256', %s::text,
                                           'valid_from', t.ts, 'version', a.version)
    FROM created a JOIN input i USING (vrf, ip) CROSS JOIN t
    RETURNING id
)
INSERT INTO ipam.outbox(audit_id) SELECT id FROM audited
"""

# Re-read the actual projection, not just INSERT counts. The CSV department is
# an explicit allocation override; inherited departments are not in the file.
# Keep the /32 lookup correlated to each input rather than joining all VRF pairs.
_MISMATCH = _INPUT + """
SELECT i.line_no
FROM input i CROSS JOIN t
LEFT JOIN LATERAL (SELECT * FROM ipam.ledger_at(i.vrf, i.ip::cidr, t.ts) OFFSET 0) l ON true
LEFT JOIN ipam.address_lifecycle c ON c.address_id = l.id AND c.valid_from = t.ts AND c.valid_to IS NULL
WHERE c.address_id IS NULL OR l.history_complete IS NOT TRUE
   OR l.allocation IS DISTINCT FROM i.allocation OR l.valid_to IS NOT NULL
   OR l.valid_from IS DISTINCT FROM (CASE WHEN i.allocation <> 'FREE' THEN t.ts END)
   OR l.policy_version IS DISTINCT FROM i.policy_version
   OR (CASE WHEN l.origin = 'override' THEN l.department_code END) IS DISTINCT FROM i.department_code
"""


def _reconciliation(rows, missing):
    groups = {}
    for row in rows:
        key = row["vrf"], row["allocation"], row["department_code"]
        group = groups.setdefault(key, {"vrf": key[0], "allocation": key[1], "department_code": key[2],
                                        "source": 0, "ledger": 0})
        group["source"] += 1
        if row["line_no"] not in missing:
            group["ledger"] += 1
    return list(groups.values())


def import_csv(db, source: BinaryIO, *, as_of: datetime, apply: bool = False) -> dict:
    if not isinstance(apply, bool):
        raise ValueError("INVALID_MODE")
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        raise ValueError("INVALID_AS_OF")
    return _load(db, _read(source), as_of.astimezone(UTC), apply)


def _load(db, batch, as_of, apply):
    digest, total, rows, quarantine = batch
    new = []
    accepted = []
    with db.transaction():
        if apply:
            # Planning must see a retirement committed while waiting for locks.
            if db.execute("SHOW transaction_isolation").fetchone() != ("read committed",):
                raise RuntimeError("READ_COMMITTED_REQUIRED")
            # Follow the resource writer's lock order through readback.
            db.execute("LOCK TABLE ipam.address, ipam.allocation, ipam.prefix, ipam.policy_history, "
                       "ipam.address_lifecycle, ipam.department, ipam.department_history, ipam.vrf "
                       "IN SHARE ROW EXCLUSIVE MODE")
        for line, version, status in db.execute(_PLAN, (json.dumps(list(rows.values())), as_of)):
            if status in ("NEW", "UNCHANGED"):
                row = dict(rows[line], policy_version=version)
                accepted.append(row)
                if status == "NEW":
                    new.append(row)
            else:
                quarantine.append({"line": line, "reason": status})
        if len(accepted) + len(quarantine) != total:
            raise RuntimeError("SOURCE_MISMATCH")
        quarantine.sort(key=lambda issue: issue["line"])
        missing = {row["line_no"] for row in new}
        if apply:
            if quarantine:
                db.execute("""
                    INSERT INTO ipam.import_quarantine(source_sha256, as_of, line_no, reason)
                    SELECT %s, %s, line, reason
                    FROM jsonb_to_recordset(%s::jsonb) AS q(line integer, reason text)
                    ON CONFLICT DO NOTHING
                """, (digest, as_of, json.dumps(quarantine)))
            if new:
                count = db.execute(_INSERT, (json.dumps(new), as_of, digest)).rowcount
                if count != len(new):
                    raise RuntimeError("AUDIT_MISMATCH")
            if db.execute(_MISMATCH, (json.dumps(accepted), as_of)).fetchone():
                raise RuntimeError("LEDGER_MISMATCH")
            missing.clear()
    return {
        "mode": "apply" if apply else "dry-run", "source_sha256": digest,
        "as_of": as_of.isoformat().replace("+00:00", "Z"), "rows": total,
        "accepted": len(accepted), "quarantined": len(quarantine),
        "would_insert": 0 if apply else len(new), "inserted": len(new) if apply else 0,
        "unchanged": len(accepted) - len(new), "quarantine": quarantine,
        "differences": len(missing), "reconciliation": _reconciliation(accepted, missing),
    }


def _timestamp(value):
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError("INVALID_AS_OF")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--as-of", type=_timestamp, required=True, help="UTC snapshot time ending in Z")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", dest="apply", action="store_false", help="preview stdin (default)")
    mode.add_argument("--apply", action="store_true", help="insert verified new rows and record quarantine")
    parser.set_defaults(apply=False)
    args = parser.parse_args()
    if args.apply and os.getenv("IPAM_DISPOSABLE") != "yes":
        parser.error("--apply requires IPAM_DISPOSABLE=yes")
    try:
        batch = _read(sys.stdin.buffer)
    except ValueError as exc:
        parser.error(str(exc))

    import psycopg

    try:
        with psycopg.connect("", connect_timeout=5, options="-c lock_timeout=5s -c statement_timeout=30s") as db:
            db.read_only = not args.apply
            report = _load(db, batch, args.as_of, args.apply)
    except (psycopg.Error, RuntimeError):
        print("IMPORT_FAILED", file=sys.stderr)
        return 3
    print(json.dumps(report, sort_keys=True))
    return 1 if report["quarantined"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
