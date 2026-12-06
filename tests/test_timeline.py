"""Tests for Phase 1 timeline sorting and TableRenderer."""

from __future__ import annotations

from datetime import UTC, datetime

from logtriage.models import LogEvent
from logtriage.reporting import TableRenderer
from logtriage.timeline import build_timeline


def _make_event(
    ts: str,
    source: str,
    line_no: int,
    user: str = "alice",
    message: str = "msg",
) -> LogEvent:
    dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    return LogEvent(
        timestamp=dt,
        source=source,
        line_no=line_no,
        user=user,
        ip="10.0.0.1",
        action="login",
        status="success",
        message=message,
    )


def test_build_timeline_sorts_by_timestamp_source_line_no_and_does_not_mutate() -> None:
    e1 = _make_event("2026-01-12 09:05:00", "b.csv", 10, message="b-10")
    e2 = _make_event("2026-01-12 09:04:50", "b.csv", 4, message="b-4")
    e3 = _make_event("2026-01-12 09:04:50", "a.csv", 8, message="a-8")
    e4 = _make_event("2026-01-12 09:04:50", "b.csv", 2, message="b-2")

    original = [e1, e2, e3, e4]
    snapshot = list(original)
    timeline = build_timeline(original)

    assert original == snapshot
    assert timeline is not original
    assert [e.message for e in timeline] == ["a-8", "b-2", "b-4", "b-10"]


def test_table_renderer_computes_widths_from_content() -> None:
    renderer = TableRenderer()
    e_short = _make_event("2026-01-12 09:00:00", "a.csv", 2, user="al", message="ok")
    e_long = _make_event(
        "2026-01-12 09:01:00",
        "longer_source_name.csv",
        12,
        user="svc_automation",
        message="authentication succeeded",
    )

    output = renderer.render_events([e_short, e_long])
    lines = output.splitlines()

    assert len(lines) == 4  # header + separator + 2 rows
    # Every line in the rendered table should have the exact same width.
    assert len({len(line) for line in lines}) == 1
    assert "svc_automation" in lines[3]
    assert "authentication succeeded" in lines[3]
