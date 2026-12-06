"""Full normalization rules for converting RawRecords into UTC LogEvents."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from logtriage.config import Settings, default_settings
from logtriage.models import LogEvent, ParseError, RawRecord


def resolve_field(
    fields: Mapping[str, str],
    canonical: str,
    settings: Settings | None = None,
) -> str:
    """Resolve a canonical field name using configured aliases (case-insensitive keys)."""
    active_settings = default_settings() if settings is None else settings
    lowered = {key.strip().lower(): value for key, value in fields.items()}
    candidates = active_settings.field_aliases.get(canonical, (canonical,))

    for alias in candidates:
        if alias in lowered:
            value = lowered[alias].strip()
            if value:
                return value
    if canonical in lowered:
        value = lowered[canonical].strip()
        if value:
            return value
    return ""


def parse_timestamp_utc(
    raw_timestamp: str,
    settings: Settings | None = None,
    *,
    default_year: int | None = None,
) -> datetime:
    """Parse a timestamp using configured formats and convert it to UTC."""
    active_settings = default_settings() if settings is None else settings
    cleaned = raw_timestamp.strip()
    if not cleaned:
        raise ValueError("Missing timestamp")

    for fmt in active_settings.timestamp_formats:
        has_year = "%Y" in fmt or "%y" in fmt
        candidate_str = cleaned
        candidate_fmt = fmt
        if not has_year:
            year = datetime.now(UTC).year if default_year is None else default_year
            candidate_str = f"{year} {cleaned}"
            candidate_fmt = f"%Y {fmt}"

        try:
            dt = datetime.strptime(candidate_str, candidate_fmt)
        except ValueError:
            continue

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=ZoneInfo(active_settings.default_timezone))
        return dt.astimezone(UTC)

    raise ValueError(f"Invalid timestamp {cleaned!r}: no configured format matched")


def normalize_ip(raw_ip: str) -> str:
    """Validate and canonicalize an IPv4/IPv6 address using ipaddress."""
    cleaned = raw_ip.strip()
    if not cleaned or cleaned == "-":
        return ""
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address {cleaned!r}") from exc


def normalize_user(raw_user: str) -> str:
    """Trim and lowercase usernames; treat '-' as empty."""
    cleaned = raw_user.strip().lower()
    if not cleaned or cleaned == "-":
        return ""
    return cleaned


def normalize_action(raw_action: str, settings: Settings | None = None) -> str:
    """Normalize and map action names via configured action_map."""
    active_settings = default_settings() if settings is None else settings
    stripped = raw_action.strip()
    if not stripped or stripped == "-":
        return ""

    normalized = stripped.lower().replace("-", "_").replace(" ", "_")
    while "__" in normalized:
        normalized = normalized.replace("__", "_")
    normalized = normalized.strip("_")
    if not normalized:
        return ""

    return active_settings.action_map.get(normalized, normalized)


def normalize_status(raw_status: str, settings: Settings | None = None) -> str:
    """Normalize and map status codes/outcomes via configured status_map."""
    active_settings = default_settings() if settings is None else settings
    cleaned = raw_status.strip().lower()
    if not cleaned or cleaned == "-":
        return ""
    return active_settings.status_map.get(cleaned, cleaned)


def normalize_record(record: RawRecord, settings: Settings | None = None) -> LogEvent:
    """Convert a RawRecord into an immutable UTC LogEvent using configured rules."""
    active_settings = default_settings() if settings is None else settings

    raw_ts = resolve_field(record.fields, "timestamp", active_settings)
    timestamp = parse_timestamp_utc(raw_ts, active_settings)

    raw_user = resolve_field(record.fields, "user", active_settings)
    raw_ip = resolve_field(record.fields, "ip", active_settings)
    raw_action = resolve_field(record.fields, "action", active_settings)
    raw_status = resolve_field(record.fields, "status", active_settings)
    raw_message = resolve_field(record.fields, "message", active_settings)

    return LogEvent(
        timestamp=timestamp,
        source=record.source,
        line_no=record.line_no,
        user=normalize_user(raw_user),
        ip=normalize_ip(raw_ip),
        action=normalize_action(raw_action, active_settings),
        status=normalize_status(raw_status, active_settings),
        message=raw_message.strip(),
    )


def normalize_records(
    records: Iterable[RawRecord],
    settings: Settings | None = None,
) -> tuple[list[LogEvent], list[ParseError]]:
    """Normalize raw records into events, turning per-record failures into ParseErrors."""
    active_settings = default_settings() if settings is None else settings
    events: list[LogEvent] = []
    errors: list[ParseError] = []

    for record in records:
        try:
            events.append(normalize_record(record, active_settings))
        except ValueError as exc:
            errors.append(
                ParseError(
                    source=record.source,
                    line_no=record.line_no,
                    reason=str(exc),
                    raw_line=record.raw_line,
                )
            )

    return events, errors
