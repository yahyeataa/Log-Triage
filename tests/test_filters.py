"""Tests for Phase 3 event filtering in logtriage.filters."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from logtriage.filters import FilterSpec, apply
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
        source="auth.csv",
        line_no=line_no,
        user=user,
        ip=ip,
        action=action,
        status=status,
        message=f"{action} {status}",
    )


def _sample_events() -> list[LogEvent]:
    return [
        _event(
            "2026-01-12 08:00:00",
            user="alice",
            ip="10.0.1.15",
            action="login",
            status="success",
            line_no=2,
        ),
        _event(
            "2026-01-12 09:00:00",
            user="bob",
            ip="198.51.100.42",
            action="login",
            status="failure",
            line_no=3,
        ),
        _event(
            "2026-01-12 10:00:00",
            user="bob",
            ip="198.51.100.42",
            action="sudo",
            status="failure",
            line_no=4,
        ),
        _event(
            "2026-01-12 11:00:00",
            user="carol",
            ip="203.0.113.77",
            action="login",
            status="failure",
            line_no=5,
        ),
        _event(
            "2026-01-12 12:00:00",
            user="dave",
            ip="172.16.5.10",
            action="logout",
            status="success",
            line_no=6,
        ),
    ]


def test_empty_filter_spec_returns_new_list_without_mutation() -> None:
    events = _sample_events()
    snapshot = list(events)

    filtered = apply(events, FilterSpec())

    assert filtered == events
    assert filtered is not events
    assert events == snapshot


def test_filter_single_and_multiple_users_or_semantics() -> None:
    events = _sample_events()

    single = apply(events, FilterSpec(users=("ALICE",)))
    assert [e.user for e in single] == ["alice"]

    multi = apply(events, FilterSpec(users=("alice", "carol")))
    assert [e.user for e in multi] == ["alice", "carol"]


def test_filter_multiple_ips_actions_statuses_or_semantics() -> None:
    events = _sample_events()

    by_ip = apply(events, FilterSpec(ips=("10.0.1.15", "172.16.5.10")))
    assert [e.line_no for e in by_ip] == [2, 6]

    by_action = apply(events, FilterSpec(actions=("sudo", "logout")))
    assert [e.line_no for e in by_action] == [4, 6]

    by_status = apply(events, FilterSpec(statuses=("success",)))
    assert [e.line_no for e in by_status] == [2, 6]


def test_filter_time_window_since_and_until_inclusive_and_tz_aware() -> None:
    events = _sample_events()
    since = datetime(2026, 1, 12, 9, 0, 0, tzinfo=UTC)
    # 13:00+02:00 equals 11:00 UTC.
    until = datetime(2026, 1, 12, 13, 0, 0, tzinfo=timezone(timedelta(hours=2)))

    filtered = apply(events, FilterSpec(since=since, until=until))
    assert [e.line_no for e in filtered] == [3, 4, 5]


def test_filter_failed_logins_only() -> None:
    events = _sample_events()

    filtered = apply(events, FilterSpec(failed_logins_only=True))
    # Line 4 is sudo+failure (must be excluded); lines 3 and 5 are login+failure.
    assert [e.line_no for e in filtered] == [3, 5]


def test_filter_combinations_and_across_different_fields() -> None:
    events = _sample_events()
    since = datetime(2026, 1, 12, 9, 30, 0, tzinfo=UTC)

    # (user in {bob, carol}) AND failed_logins_only AND (since >= 09:30 UTC)
    spec = FilterSpec(
        users=("bob", "carol"),
        failed_logins_only=True,
        since=since,
    )
    filtered = apply(events, spec)
    assert [e.line_no for e in filtered] == [5]

    # (user == bob) AND (ip == 10.0.1.15) -> empty
    assert apply(events, FilterSpec(users=("bob",), ips=("10.0.1.15",))) == []


def test_filter_spec_validation_rejects_naive_or_inverted_bounds() -> None:
    naive = datetime(2026, 1, 12, 9, 0, 0)
    with pytest.raises(ValueError, match="timezone-aware"):
        FilterSpec(since=naive)
    with pytest.raises(ValueError, match="timezone-aware"):
        FilterSpec(until=naive)

    t1 = datetime(2026, 1, 12, 12, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 1, 12, 10, 0, 0, tzinfo=UTC)
    with pytest.raises(ValueError, match="after until"):
        FilterSpec(since=t1, until=t2)
