"""Deterministic observation state for one VRF and IPv4 address."""

import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from typing import Literal, TypedDict

__all__ = ["evaluate"]


class Observation(TypedDict):
    activity: Literal["SEEN", "QUIET", "UNKNOWN"]
    last_seen: str | None
    source: str | None


_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"expected a nonblank, trimmed string for {name}")
    return value


def _time(value: object) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ValueError("expected ISO timestamp with timezone and seconds")
    try:
        return datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise ValueError("invalid timestamp") from exc


def evaluate(
    events: Iterable[Mapping[str, str]], *, vrf: str, ip: str, as_of: str,
    covered: bool, window_days: int = 30,
) -> Observation:
    """Fold positive observations using an inclusive UTC window.

    Malformed data that could belong to the target invalidates negative
    evidence. A valid recent observation still proves activity.
    """
    _text(vrf, "vrf")
    target = IPv4Address(_text(ip, "ip"))
    end = _time(as_of)
    if not isinstance(covered, bool):
        raise ValueError("covered must be a bool")
    if type(window_days) is not int or not 1 <= window_days <= timedelta.max.days:
        raise ValueError("window_days must be a positive whole number of days")
    window = timedelta(days=window_days)
    latest: tuple[datetime, str, str] | None = None
    reliable = covered
    for event in events:
        if not isinstance(event, Mapping):
            reliable = False
            continue
        try:
            if _text(event.get("vrf"), "vrf") != vrf:
                continue
            if IPv4Address(_text(event.get("ip"), "ip")) != target:
                continue
            observed_at = _time(event.get("observed_at"))
            if observed_at > end:
                continue
            candidate = (
                observed_at,
                _text(event.get("source"), "source"),
                _text(event.get("event_id"), "event_id"),
            )
        except ValueError:
            reliable = False
            continue
        # max is order independent and idempotent for exact event replays.
        if latest is None or candidate > latest:
            latest = candidate

    activity: Literal["SEEN", "QUIET", "UNKNOWN"] = "QUIET" if reliable else "UNKNOWN"
    if latest is None:
        return {"activity": activity, "last_seen": None, "source": None}
    seen, source, _ = latest
    if end - seen <= window:
        activity = "SEEN"
    return {
        "activity": activity,
        "last_seen": seen.isoformat().replace("+00:00", "Z"),
        "source": source,
    }
