"""Tests for Phase 4 config loading and isolated normalization rules."""

from __future__ import annotations

import ipaddress
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from logtriage.config import BusinessHours, ConfigError, Settings, load_settings
from logtriage.models import LogEvent, RawRecord
from logtriage.normalize import (
    normalize_action,
    normalize_ip,
    normalize_record,
    normalize_records,
    normalize_status,
    normalize_user,
    parse_timestamp_utc,
    resolve_field,
)


def test_load_default_settings_returns_frozen_settings() -> None:
    settings = load_settings()

    assert isinstance(settings, Settings)
    assert settings.business_hours.start_hour == 8
    assert settings.business_hours.end_hour == 18
    assert ipaddress.ip_network("10.0.0.0/8") in settings.internal_ranges
    assert "source_ip" in settings.field_aliases["ip"]
    assert settings.status_map["401"] == "failure"

    with pytest.raises(FrozenInstanceError):
        settings.default_timezone = "America/New_York"  # type: ignore[misc]
    with pytest.raises(TypeError):
        settings.status_map["new"] = "ok"  # type: ignore[index]


def test_load_settings_rejects_invalid_config(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with pytest.raises(ConfigError):
        load_settings(missing)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("business_hours: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_settings(bad_yaml)

    bad_cidr = tmp_path / "bad_cidr.yaml"
    bad_cidr.write_text("internal_ranges:\n  - not-a-cidr\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid CIDR"):
        load_settings(bad_cidr)

    with pytest.raises(ConfigError, match="business hours"):
        BusinessHours(start_hour=18, end_hour=8)


def test_resolve_field_aliases_case_insensitive() -> None:
    settings = load_settings()
    fields = {
        "@timestamp": "2026-01-12 09:05:12",
        "Acct": "Alice",
        "Remote_Addr": "10.0.1.15",
        "Event_Type": "Logon",
        "Outcome": "Denied",
        "Details": "VPN login failed",
    }

    assert resolve_field(fields, "timestamp", settings) == "2026-01-12 09:05:12"
    assert resolve_field(fields, "user", settings) == "Alice"
    assert resolve_field(fields, "ip", settings) == "10.0.1.15"
    assert resolve_field(fields, "action", settings) == "Logon"
    assert resolve_field(fields, "status", settings) == "Denied"
    assert resolve_field(fields, "message", settings) == "VPN login failed"


def test_parse_timestamp_utc_sets_utc_timezone() -> None:
    dt = parse_timestamp_utc("2026-01-12 09:05:12")
    assert dt == datetime(2026, 1, 12, 9, 5, 12, tzinfo=UTC)
    assert dt.tzinfo is UTC


def test_parse_timestamp_multiple_formats_and_tz_conversion() -> None:
    settings = load_settings()

    iso_z = parse_timestamp_utc("2026-01-12T09:05:12Z", settings)
    assert iso_z == datetime(2026, 1, 12, 9, 5, 12, tzinfo=UTC)

    iso_offset = parse_timestamp_utc("2026-01-12T11:05:12+02:00", settings)
    assert iso_offset == datetime(2026, 1, 12, 9, 5, 12, tzinfo=UTC)
    assert iso_offset.tzinfo is UTC

    apache_fmt = parse_timestamp_utc("12/Jan/2026:04:05:12 -0500", settings)
    assert apache_fmt == datetime(2026, 1, 12, 9, 5, 12, tzinfo=UTC)

    syslog_fmt = parse_timestamp_utc("Jan 12 09:05:12", settings, default_year=2026)
    assert syslog_fmt == datetime(2026, 1, 12, 9, 5, 12, tzinfo=UTC)

    # Naive timestamp converted from configured default_timezone (UTC+2) to UTC.
    eastern_settings = Settings(
        default_timezone="Europe/Athens",
        timestamp_formats=("%Y-%m-%d %H:%M:%S",),
    )
    converted = parse_timestamp_utc("2026-01-12 11:05:12", eastern_settings)
    assert converted == datetime(2026, 1, 12, 9, 5, 12, tzinfo=UTC)


def test_parse_timestamp_utc_rejects_invalid_format() -> None:
    with pytest.raises(ValueError):
        parse_timestamp_utc("2026/01/12 09:05:12")
    with pytest.raises(ValueError):
        parse_timestamp_utc("")


def test_normalize_ip_validates_and_canonicalizes() -> None:
    assert normalize_ip(" 192.168.1.10 ") == "192.168.1.10"
    assert normalize_ip("2001:0DB8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
    assert normalize_ip("") == ""
    assert normalize_ip("-") == ""

    with pytest.raises(ValueError, match="Invalid IP"):
        normalize_ip("999.999.999.999")
    with pytest.raises(ValueError, match="Invalid IP"):
        normalize_ip("not-an-ip")


def test_normalize_user_lowercases_and_strips() -> None:
    assert normalize_user("  Alice.Smith  ") == "alice.smith"
    assert normalize_user("CORP\\Admin") == "corp\\admin"
    assert normalize_user("-") == ""
    assert normalize_user("   ") == ""


def test_normalize_action_maps_and_cleans() -> None:
    settings = load_settings()
    assert normalize_action("Logon", settings) == "login"
    assert normalize_action("Sign-In", settings) == "login"
    assert normalize_action("Password Change", settings) == "password_change"
    assert normalize_action("Custom-Event", settings) == "custom_event"
    assert normalize_action("-", settings) == ""


def test_normalize_status_maps_known_and_preserves_unknown() -> None:
    settings = load_settings()
    assert normalize_status("Denied", settings) == "failure"
    assert normalize_status("401", settings) == "failure"
    assert normalize_status("OK", settings) == "success"
    assert normalize_status("200", settings) == "success"
    assert normalize_status("Pending", settings) == "pending"
    assert normalize_status("-", settings) == ""


def test_log_event_requires_utc_and_is_frozen() -> None:
    naive = datetime(2026, 1, 12, 9, 0, 0)
    with pytest.raises(ValueError):
        LogEvent(timestamp=naive, source="a.csv", line_no=2)

    non_utc = datetime(2026, 1, 12, 9, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    with pytest.raises(ValueError):
        LogEvent(timestamp=non_utc, source="a.csv", line_no=2)

    event = LogEvent(
        timestamp=datetime(2026, 1, 12, 9, 0, 0, tzinfo=UTC),
        source="a.csv",
        line_no=2,
        user="alice",
    )
    with pytest.raises(FrozenInstanceError):
        event.user = "bob"  # type: ignore[misc]


def test_normalize_record_applies_all_rules() -> None:
    raw = RawRecord(
        source="auth.csv",
        line_no=2,
        fields={
            "@timestamp": "2026-01-12T12:15:30+02:00",
            "acct": " ALICE ",
            "client_ip": "2001:0DB8::1",
            "event": "Sign-In",
            "outcome": "Denied",
            "details": "  Invalid token  ",
        },
    )
    event = normalize_record(raw)
    assert event.timestamp == datetime(2026, 1, 12, 10, 15, 30, tzinfo=UTC)
    assert event.user == "alice"
    assert event.ip == "2001:db8::1"
    assert event.action == "login"
    assert event.status == "failure"
    assert event.message == "Invalid token"


def test_normalize_records_counts_errors_without_stopping() -> None:
    raws = [
        RawRecord(source="a.csv", line_no=2, fields={"timestamp": "2026-01-12 10:00:00"}),
        RawRecord(source="a.csv", line_no=3, fields={"timestamp": "invalid"}),
        RawRecord(
            source="a.csv",
            line_no=4,
            fields={"timestamp": "2026-01-12 10:00:30", "ip": "bad_ip"},
        ),
        RawRecord(source="a.csv", line_no=5, fields={"timestamp": "2026-01-12 10:01:00"}),
    ]
    events, errors = normalize_records(raws)
    assert len(events) == 2
    assert len(errors) == 2
    assert [err.line_no for err in errors] == [3, 4]
    assert len(events) + len(errors) == len(raws)
