"""Pure, non-mutating filtering logic for normalized LogEvents."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from logtriage.models import LogEvent


def _normalize_terms(values: Iterable[str]) -> tuple[str, ...]:
    """Normalize filter terms into a deduplicated tuple of stripped lowercase strings."""
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        cleaned = value.strip().lower()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return tuple(result)


def _ensure_utc(dt: datetime | None, field_name: str) -> datetime | None:
    """Validate that a bound datetime is timezone-aware and convert it to UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"FilterSpec.{field_name} must be timezone-aware, got {dt!r}")
    return dt.astimezone(UTC)


@dataclass(frozen=True)
class FilterSpec:
    """Immutable criteria for filtering LogEvent sequences.

    Multiple values for a single field are combined with OR.
    Different active fields and failed_logins_only are combined with AND.
    """

    users: tuple[str, ...] = ()
    ips: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    since: datetime | None = None
    until: datetime | None = None
    failed_logins_only: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "users", _normalize_terms(self.users))
        object.__setattr__(self, "ips", _normalize_terms(self.ips))
        object.__setattr__(self, "actions", _normalize_terms(self.actions))
        object.__setattr__(self, "statuses", _normalize_terms(self.statuses))

        since_utc = _ensure_utc(self.since, "since")
        until_utc = _ensure_utc(self.until, "until")
        if since_utc is not None and until_utc is not None and since_utc > until_utc:
            raise ValueError(f"FilterSpec.since ({since_utc}) cannot be after until ({until_utc})")

        object.__setattr__(self, "since", since_utc)
        object.__setattr__(self, "until", until_utc)


def matches(event: LogEvent, spec: FilterSpec) -> bool:
    """Return True if event satisfies all active conditions in spec."""
    if spec.users and event.user.lower() not in spec.users:
        return False
    if spec.ips and event.ip.lower() not in spec.ips:
        return False
    if spec.actions and event.action.lower() not in spec.actions:
        return False
    if spec.statuses and event.status.lower() not in spec.statuses:
        return False
    if spec.since is not None and event.timestamp < spec.since:
        return False
    if spec.until is not None and event.timestamp > spec.until:
        return False
    if spec.failed_logins_only and (
        event.action.lower() != "login" or event.status.lower() != "failure"
    ):
        return False
    return True


def apply(events: Iterable[LogEvent], spec: FilterSpec) -> list[LogEvent]:
    """Return a new list of events matching spec without mutating the input."""
    return [event for event in events if matches(event, spec)]
