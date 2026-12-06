"""Chronological timeline construction for normalized log events."""

from __future__ import annotations

from collections.abc import Iterable

from logtriage.models import LogEvent


def build_timeline(events: Iterable[LogEvent]) -> list[LogEvent]:
    """Return a new list of events sorted by (timestamp, source, line_no)."""
    return sorted(events, key=lambda event: (event.timestamp, event.source, event.line_no))
