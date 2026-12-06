"""Tests for Phase 5 analysis functions on constructed LogEvents."""

from __future__ import annotations

import ipaddress
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest

from logtriage.analysis import (
    IpSummary,
    OffHoursEvent,
    UserSummary,
    group_by_ip,
    group_by_user,
    is_internal,
    off_hours,
)
from logtriage.config import BusinessHours, Settings, load_settings
from logtriage.models import LogEvent


def _event(
    ts: str,
    *,
    user: str = "alice",
    ip: str = "10.0.1.15",
    action: str = "login",
    status: str = "success",
    line_no: int = 2,
) -> LogEvent:
    dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    return LogEvent(
        timestamp=dt,
        source="constructed.csv",
        line_no=line_no,
        user=user,
        ip=ip,
        action=action,
        status=status,
    )


def test_is_internal_uses_configured_cidr_ranges() -> None:
    settings = load_settings()

    assert is_internal("10.0.1.15", settings) is True
    assert is_internal("172.16.5.10", settings) is True
    assert is_internal("192.168.1.50", settings) is True
    assert is_internal("127.0.0.1", settings) is True
    assert is_internal("::1", settings) is True
    assert is_internal("198.51.100.42", settings) is False
    assert is_internal("203.0.113.77", settings) is False
    assert is_internal("", settings) is False
    assert is_internal("not-an-ip", settings) is False

    custom = Settings(internal_ranges=(ipaddress.ip_network("203.0.113.0/24"),))
    assert is_internal("203.0.113.77", custom) is True
    assert is_internal("10.0.1.15", custom) is False


def test_group_by_ip_returns_frozen_summaries_and_does_not_mutate() -> None:
    settings = load_settings()
    events = [
        _event("2026-01-12 09:00:00", user="alice", ip="10.0.1.15", status="success", line_no=2),
        _event(
            "2026-01-12 09:05:00",
            user="bob",
            ip="198.51.100.42",
            action="login",
            status="failure",
            line_no=3,
        ),
        _event(
            "2026-01-12 09:06:00",
            user="admin",
            ip="198.51.100.42",
            action="sudo",
            status="failure",
            line_no=4,
        ),
        _event(
            "2026-01-12 09:10:00",
            user="bob",
            ip="198.51.100.42",
            action="login",
            status="success",
            line_no=5,
        ),
    ]
    snapshot = list(events)

    summaries = group_by_ip(events, settings)

    assert events == snapshot
    assert len(summaries) == 2
    assert isinstance(summaries[0], IpSummary)

    external, internal = summaries
    assert external.ip == "198.51.100.42"
    assert external.is_internal is False
    assert external.total_events == 3
    assert external.failed_events == 2
    assert external.failed_logins == 1
    assert external.unique_users == ("admin", "bob")
    assert external.first_seen == datetime(2026, 1, 12, 9, 5, 0, tzinfo=UTC)
    assert external.last_seen == datetime(2026, 1, 12, 9, 10, 0, tzinfo=UTC)

    assert internal.ip == "10.0.1.15"
    assert internal.is_internal is True
    assert internal.total_events == 1
    assert internal.failed_events == 0

    with pytest.raises(FrozenInstanceError):
        external.total_events = 99  # type: ignore[misc]


def test_group_by_user_aggregates_counts_and_unique_ips() -> None:
    events = [
        _event("2026-01-12 09:00:00", user="alice", ip="10.0.1.15", status="success", line_no=2),
        _event("2026-01-12 09:05:00", user="bob", ip="198.51.100.42", status="failure", line_no=3),
        _event("2026-01-12 09:06:00", user="bob", ip="203.0.113.77", status="failure", line_no=4),
        _event("2026-01-12 09:10:00", user="alice", ip="10.0.1.15", status="success", line_no=5),
    ]

    summaries = group_by_user(events)

    assert len(summaries) == 2
    assert isinstance(summaries[0], UserSummary)

    bob, alice = summaries
    assert bob.user == "bob"
    assert bob.total_events == 2
    assert bob.failed_events == 2
    assert bob.failed_logins == 2
    assert bob.unique_ips == ("198.51.100.42", "203.0.113.77")

    assert alice.user == "alice"
    assert alice.total_events == 2
    assert alice.failed_events == 0
    assert alice.unique_ips == ("10.0.1.15",)


def test_off_hours_reasons_and_business_hours_boundaries() -> None:
    settings = load_settings()
    # 2026-01-12 is Monday; 2026-01-17 is Saturday; 2026-01-18 is Sunday.
    events = [
        _event("2026-01-12 07:59:59", user="early", line_no=2),
        _event("2026-01-12 08:00:00", user="start_ok", line_no=3),
        _event("2026-01-12 17:59:59", user="end_ok", line_no=4),
        _event("2026-01-12 18:00:00", user="evening", line_no=5),
        _event("2026-01-17 12:00:00", user="sat", line_no=6),
        _event("2026-01-18 22:00:00", user="sun_late", line_no=7),
    ]

    flagged = off_hours(events, settings)

    assert all(isinstance(item, OffHoursEvent) for item in flagged)
    assert [(item.event.user, item.reason) for item in flagged] == [
        ("early", "before 08:00"),
        ("evening", "after 18:00"),
        ("sat", "weekend"),
        ("sun_late", "weekend"),
    ]


def test_off_hours_respects_configured_business_timezone() -> None:
    # 07:00 UTC is 09:00 in Europe/Athens (UTC+2 in Jan) -> inside 08:00..18:00 local time.
    # 16:30 UTC is 18:30 in Europe/Athens -> after 18:00 local time.
    athens_settings = Settings(
        business_hours=BusinessHours(start_hour=8, end_hour=18, timezone="Europe/Athens"),
    )
    events = [
        _event("2026-01-12 07:00:00", user="in_hours_local", line_no=2),
        _event("2026-01-12 16:30:00", user="after_hours_local", line_no=3),
    ]

    flagged = off_hours(events, athens_settings)
    assert [(item.event.user, item.reason) for item in flagged] == [
        ("after_hours_local", "after 18:00"),
    ]
