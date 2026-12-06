"""Output rendering and file/stream writing for logtriage."""

from __future__ import annotations

import csv
import io
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from logtriage.analysis import IpSummary, OffHoursEvent, UserSummary
from logtriage.models import LogEvent, ParseError

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")


class OutputPathError(ValueError):
    """Raised when an export path violates output directory restrictions."""


def sanitize_csv_cell(value: str) -> str:
    """Prefix cells starting with =, +, -, or @ with an apostrophe to prevent CSV injection."""
    if value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _event_to_dict(event: LogEvent) -> dict[str, object]:
    return {
        "timestamp": event.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": event.user,
        "ip": event.ip,
        "action": event.action,
        "status": event.status,
        "source": event.source,
        "line_no": event.line_no,
        "message": event.message,
    }


def _ip_summary_to_dict(summary: IpSummary) -> dict[str, object]:
    return {
        "ip": summary.ip,
        "is_internal": summary.is_internal,
        "total_events": summary.total_events,
        "failed_events": summary.failed_events,
        "failed_logins": summary.failed_logins,
        "unique_users": list(summary.unique_users),
        "first_seen": summary.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_seen": summary.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _user_summary_to_dict(summary: UserSummary) -> dict[str, object]:
    return {
        "user": summary.user,
        "total_events": summary.total_events,
        "failed_events": summary.failed_events,
        "failed_logins": summary.failed_logins,
        "unique_ips": list(summary.unique_ips),
        "first_seen": summary.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_seen": summary.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


class TableRenderer:
    """Renders tabular output with column widths computed from content."""

    EVENT_HEADERS: tuple[str, ...] = (
        "TIMESTAMP",
        "USER",
        "IP",
        "ACTION",
        "STATUS",
        "SOURCE",
        "LINE",
        "MESSAGE",
    )
    IP_SUMMARY_HEADERS: tuple[str, ...] = (
        "IP",
        "INTERNAL",
        "TOTAL",
        "FAILED",
        "FAILED_LOGINS",
        "USERS",
        "FIRST_SEEN",
        "LAST_SEEN",
    )
    USER_SUMMARY_HEADERS: tuple[str, ...] = (
        "USER",
        "TOTAL",
        "FAILED",
        "FAILED_LOGINS",
        "IPS",
        "FIRST_SEEN",
        "LAST_SEEN",
    )
    OFF_HOURS_HEADERS: tuple[str, ...] = (
        "TIMESTAMP",
        "REASON",
        "USER",
        "IP",
        "ACTION",
        "STATUS",
        "SOURCE",
        "MESSAGE",
    )

    def render_table(
        self,
        headers: Sequence[str],
        rows: Sequence[Sequence[str]],
    ) -> str:
        """Format headers and string rows into an aligned ASCII table."""
        if not headers:
            return ""

        widths = [len(header) for header in headers]
        for row in rows:
            for idx, cell in enumerate(row):
                if idx < len(widths):
                    widths[idx] = max(widths[idx], len(cell))

        def format_row(values: Sequence[str]) -> str:
            padded = [
                (values[idx] if idx < len(values) else "").ljust(widths[idx])
                for idx in range(len(headers))
            ]
            return " | ".join(padded)

        lines = [
            format_row(headers),
            "-+-".join("-" * width for width in widths),
        ]
        for row in rows:
            lines.append(format_row(row))
        return "\n".join(lines)

    def render_events(self, events: Sequence[LogEvent]) -> str:
        """Render LogEvent records as an aligned text table."""
        rows: list[tuple[str, ...]] = [
            (
                event.timestamp.strftime("%Y-%m-%d %H:%M:%SZ"),
                event.user or "-",
                event.ip or "-",
                event.action or "-",
                event.status or "-",
                event.source,
                str(event.line_no),
                event.message or "-",
            )
            for event in events
        ]
        return self.render_table(self.EVENT_HEADERS, rows)

    def render_ip_summaries(self, summaries: Sequence[IpSummary]) -> str:
        """Render IP aggregation summaries as an aligned text table."""
        rows: list[tuple[str, ...]] = [
            (
                summary.ip or "-",
                "yes" if summary.is_internal else "no",
                str(summary.total_events),
                str(summary.failed_events),
                str(summary.failed_logins),
                ", ".join(summary.unique_users) if summary.unique_users else "-",
                summary.first_seen.strftime("%Y-%m-%d %H:%M:%SZ"),
                summary.last_seen.strftime("%Y-%m-%d %H:%M:%SZ"),
            )
            for summary in summaries
        ]
        return self.render_table(self.IP_SUMMARY_HEADERS, rows)

    def render_user_summaries(self, summaries: Sequence[UserSummary]) -> str:
        """Render user aggregation summaries as an aligned text table."""
        rows: list[tuple[str, ...]] = [
            (
                summary.user or "-",
                str(summary.total_events),
                str(summary.failed_events),
                str(summary.failed_logins),
                ", ".join(summary.unique_ips) if summary.unique_ips else "-",
                summary.first_seen.strftime("%Y-%m-%d %H:%M:%SZ"),
                summary.last_seen.strftime("%Y-%m-%d %H:%M:%SZ"),
            )
            for summary in summaries
        ]
        return self.render_table(self.USER_SUMMARY_HEADERS, rows)

    def render_off_hours(self, items: Sequence[OffHoursEvent]) -> str:
        """Render off-hours flagged events as an aligned text table."""
        rows: list[tuple[str, ...]] = [
            (
                item.event.timestamp.strftime("%Y-%m-%d %H:%M:%SZ"),
                item.reason,
                item.event.user or "-",
                item.event.ip or "-",
                item.event.action or "-",
                item.event.status or "-",
                item.event.source,
                item.event.message or "-",
            )
            for item in items
        ]
        return self.render_table(self.OFF_HOURS_HEADERS, rows)

    def render_errors(self, errors: Sequence[ParseError]) -> str:
        """Format parse errors as readable lines."""
        return "\n".join(
            f"{err.source}:{err.line_no}: {err.reason}" for err in errors
        )


class CsvRenderer:
    """Renders events or summaries as CSV with formula-injection protection."""

    def render_table(
        self,
        headers: Sequence[str],
        rows: Sequence[Sequence[str]],
    ) -> str:
        """Render headers and string rows as CSV with sanitized cells."""
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow([sanitize_csv_cell(h) for h in headers])
        for row in rows:
            writer.writerow([sanitize_csv_cell(str(cell)) for cell in row])
        return buffer.getvalue().rstrip("\n")

    def render_events(self, events: Sequence[LogEvent]) -> str:
        """Render LogEvent records as CSV."""
        headers = ("timestamp", "user", "ip", "action", "status", "source", "line_no", "message")
        rows = [
            (
                event.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                event.user,
                event.ip,
                event.action,
                event.status,
                event.source,
                str(event.line_no),
                event.message,
            )
            for event in events
        ]
        return self.render_table(headers, rows)

    def render_ip_summaries(self, summaries: Sequence[IpSummary]) -> str:
        """Render IP summaries as CSV."""
        headers = (
            "ip",
            "is_internal",
            "total_events",
            "failed_events",
            "failed_logins",
            "unique_users",
            "first_seen",
            "last_seen",
        )
        rows = [
            (
                s.ip,
                "true" if s.is_internal else "false",
                str(s.total_events),
                str(s.failed_events),
                str(s.failed_logins),
                ";".join(s.unique_users),
                s.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
                s.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            for s in summaries
        ]
        return self.render_table(headers, rows)

    def render_user_summaries(self, summaries: Sequence[UserSummary]) -> str:
        """Render user summaries as CSV."""
        headers = (
            "user",
            "total_events",
            "failed_events",
            "failed_logins",
            "unique_ips",
            "first_seen",
            "last_seen",
        )
        rows = [
            (
                s.user,
                str(s.total_events),
                str(s.failed_events),
                str(s.failed_logins),
                ";".join(s.unique_ips),
                s.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
                s.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            for s in summaries
        ]
        return self.render_table(headers, rows)

    def render_off_hours(self, items: Sequence[OffHoursEvent]) -> str:
        """Render off-hours flagged events as CSV."""
        headers = (
            "timestamp",
            "reason",
            "user",
            "ip",
            "action",
            "status",
            "source",
            "line_no",
            "message",
        )
        rows = [
            (
                item.event.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                item.reason,
                item.event.user,
                item.event.ip,
                item.event.action,
                item.event.status,
                item.event.source,
                str(item.event.line_no),
                item.event.message,
            )
            for item in items
        ]
        return self.render_table(headers, rows)


class JsonRenderer:
    """Renders events or summaries as formatted JSON."""

    def render_events(self, events: Sequence[LogEvent]) -> str:
        """Render LogEvent records as a JSON array."""
        return json.dumps([_event_to_dict(e) for e in events], indent=2, ensure_ascii=False)

    def render_ip_summaries(self, summaries: Sequence[IpSummary]) -> str:
        """Render IP summaries as a JSON array."""
        return json.dumps(
            [_ip_summary_to_dict(s) for s in summaries],
            indent=2,
            ensure_ascii=False,
        )

    def render_user_summaries(self, summaries: Sequence[UserSummary]) -> str:
        """Render user summaries as a JSON array."""
        return json.dumps(
            [_user_summary_to_dict(s) for s in summaries],
            indent=2,
            ensure_ascii=False,
        )

    def render_off_hours(self, items: Sequence[OffHoursEvent]) -> str:
        """Render off-hours flagged events as a JSON array."""
        payload = [
            {"reason": item.reason, **_event_to_dict(item.event)}
            for item in items
        ]
        return json.dumps(payload, indent=2, ensure_ascii=False)


def validate_export_path(
    export_path: Path,
    *,
    allow_any_path: bool = False,
    output_root: Path | None = None,
) -> Path:
    """Validate that export_path is a safe file path under data/output/ unless allowed."""
    resolved_target = export_path.resolve()
    if resolved_target.exists() and resolved_target.is_dir():
        raise OutputPathError(f"Export path is a directory: {export_path}")

    if not allow_any_path:
        default_root = (Path.cwd() / "data" / "output").resolve()
        root = default_root if output_root is None else output_root.resolve()
        if resolved_target == root or not resolved_target.is_relative_to(root):
            raise OutputPathError(
                f"Export path {export_path} must be inside {root} "
                "(pass --allow-any-path to override)"
            )

    return resolved_target


def write_export(
    content: str,
    export_path: Path,
    *,
    allow_any_path: bool = False,
    output_root: Path | None = None,
) -> Path:
    """Write rendered content to a validated export file path."""
    target = validate_export_path(
        export_path,
        allow_any_path=allow_any_path,
        output_root=output_root,
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    text = content if (not content or content.endswith("\n")) else f"{content}\n"
    target.write_text(text, encoding="utf-8")
    return target


def write_output(content: str, stream: TextIO | None = None) -> None:
    """Write rendered output to stdout or a provided text stream."""
    target = sys.stdout if stream is None else stream
    target.write(content)
    if content and not content.endswith("\n"):
        target.write("\n")


def write_stderr(content: str, stream: TextIO | None = None) -> None:
    """Write diagnostic or error output to stderr or a provided text stream."""
    target = sys.stderr if stream is None else stream
    target.write(content)
    if content and not content.endswith("\n"):
        target.write("\n")
