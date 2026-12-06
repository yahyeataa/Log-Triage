"""Pure, non-mutating SOC analysis helpers for normalized LogEvents."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from logtriage.config import Settings, default_settings
from logtriage.models import LogEvent


@dataclass(frozen=True)
class IpSummary:
    """Aggregated activity summary for a single source IP."""

    ip: str
    is_internal: bool
    total_events: int
    failed_events: int
    failed_logins: int
    unique_users: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime


@dataclass(frozen=True)
class UserSummary:
    """Aggregated activity summary for a single user account."""

    user: str
    total_events: int
    failed_events: int
    failed_logins: int
    unique_ips: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime


@dataclass(frozen=True)
class OffHoursEvent:
    """Event flagged as occurring outside configured business hours."""

    event: LogEvent
    reason: str


def is_internal(ip: str, settings: Settings | None = None) -> bool:
    """Return True if ip belongs to any configured internal CIDR range."""
    cleaned = ip.strip()
    if not cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    active_settings = default_settings() if settings is None else settings
    return any(addr in network for network in active_settings.internal_ranges)


def group_by_ip(
    events: Iterable[LogEvent],
    settings: Settings | None = None,
) -> list[IpSummary]:
    """Group events by IP and return summaries sorted by failures then total count."""
    active_settings = default_settings() if settings is None else settings
    buckets: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        buckets[event.ip].append(event)

    summaries: list[IpSummary] = []
    for ip, group in buckets.items():
        failed_events = sum(1 for e in group if e.status == "failure")
        failed_logins = sum(1 for e in group if e.action == "login" and e.status == "failure")
        users = tuple(sorted({e.user for e in group if e.user}))
        timestamps = [e.timestamp for e in group]
        summaries.append(
            IpSummary(
                ip=ip,
                is_internal=is_internal(ip, active_settings),
                total_events=len(group),
                failed_events=failed_events,
                failed_logins=failed_logins,
                unique_users=users,
                first_seen=min(timestamps),
                last_seen=max(timestamps),
            )
        )

    summaries.sort(key=lambda s: (-s.failed_events, -s.total_events, s.ip))
    return summaries


def group_by_user(events: Iterable[LogEvent]) -> list[UserSummary]:
    """Group events by user and return summaries sorted by failures then total count."""
    buckets: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        buckets[event.user].append(event)

    summaries: list[UserSummary] = []
    for user, group in buckets.items():
        failed_events = sum(1 for e in group if e.status == "failure")
        failed_logins = sum(1 for e in group if e.action == "login" and e.status == "failure")
        ips = tuple(sorted({e.ip for e in group if e.ip}))
        timestamps = [e.timestamp for e in group]
        summaries.append(
            UserSummary(
                user=user,
                total_events=len(group),
                failed_events=failed_events,
                failed_logins=failed_logins,
                unique_ips=ips,
                first_seen=min(timestamps),
                last_seen=max(timestamps),
            )
        )

    summaries.sort(key=lambda s: (-s.failed_events, -s.total_events, s.user))
    return summaries


def off_hours_reason(event: LogEvent, settings: Settings | None = None) -> str | None:
    """Return the off-hours reason for an event, or None if within business hours."""
    active_settings = default_settings() if settings is None else settings
    bh = active_settings.business_hours
    local_dt = event.timestamp.astimezone(ZoneInfo(bh.timezone))

    if local_dt.weekday() in bh.weekend_days:
        return "weekend"
    if local_dt.hour < bh.start_hour:
        return f"before {bh.start_hour:02d}:00"
    if local_dt.hour >= bh.end_hour:
        return f"after {bh.end_hour:02d}:00"
    return None


def off_hours(
    events: Iterable[LogEvent],
    settings: Settings | None = None,
) -> list[OffHoursEvent]:
    """Return a new list of OffHoursEvent entries for events outside business hours."""
    active_settings = default_settings() if settings is None else settings
    flagged: list[OffHoursEvent] = []
    for event in events:
        reason = off_hours_reason(event, active_settings)
        if reason is not None:
            flagged.append(OffHoursEvent(event=event, reason=reason))
    return flagged
