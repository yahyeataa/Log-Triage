"""Command-line argument parsing and entry point for logtriage."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

from logtriage.analysis import group_by_ip, group_by_user, off_hours
from logtriage.config import ConfigError, Settings, default_settings, load_settings
from logtriage.filters import FilterSpec
from logtriage.normalize import normalize_action, normalize_status, parse_timestamp_utc
from logtriage.parsers import UnknownFormatError
from logtriage.pipeline import DiscoveryError, run_pipeline
from logtriage.reporting import (
    CsvRenderer,
    JsonRenderer,
    OutputPathError,
    TableRenderer,
    validate_export_path,
    write_export,
    write_output,
    write_stderr,
)
from logtriage.timeline import build_timeline

EXIT_SUCCESS = 0
EXIT_USAGE_OR_DISCOVERY = 1
EXIT_STRICT_PARSE_ERROR = 2
EXIT_INTERNAL_ERROR = 3


class CliUsageError(Exception):
    """Raised when CLI arguments or options are invalid."""


class _TriageArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises CliUsageError instead of exiting with status 2."""

    def error(self, message: str) -> NoReturn:
        raise CliUsageError(message)


def build_parser() -> argparse.ArgumentParser:
    """Construct and return the CLI ArgumentParser."""
    parser = _TriageArgumentParser(
        prog="logtriage",
        description="SOC-style log triage tool for lab and training log exports.",
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="PATH",
        help="Input log file paths or glob patterns.",
    )
    parser.add_argument(
        "--failed-logins",
        action="store_true",
        help="Include only failed login events (action=login, status=failure).",
    )
    parser.add_argument(
        "--sort",
        choices=["timestamp"],
        default="timestamp",
        help="Sort order for timeline output (default: timestamp).",
    )
    parser.add_argument(
        "--group-by",
        choices=["ip", "user"],
        default=None,
        help="Aggregate events by ip or user.",
    )
    parser.add_argument(
        "--off-hours",
        action="store_true",
        help="Filter to events outside configured business hours.",
    )
    parser.add_argument(
        "--user",
        action="append",
        default=[],
        help="Filter by username (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--ip",
        action="append",
        default=[],
        help="Filter by IP address (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--action",
        action="append",
        default=[],
        help="Filter by action (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--status",
        action="append",
        default=[],
        help="Filter by status (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="Inclusive lower timestamp bound (UTC or timezone-aware).",
    )
    parser.add_argument(
        "--until",
        default=None,
        help="Inclusive upper timestamp bound (UTC or timezone-aware).",
    )
    parser.add_argument(
        "--format",
        choices=["auto", "csv", "json", "text"],
        default="auto",
        help="Override input format detection (default: auto).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any parse or normalization error occurs.",
    )
    parser.add_argument(
        "--export",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write rendered output to PATH (.csv, .json, or table text).",
    )
    parser.add_argument(
        "--allow-any-path",
        action="store_true",
        help="Allow --export outside data/output/.",
    )
    parser.add_argument(
        "--show-errors",
        action="store_true",
        help="Print parse and normalization error details to stderr.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="PATH",
        help="Optional path to settings.yaml.",
    )
    return parser


def _split_multi_values(raw_values: Sequence[str]) -> tuple[str, ...]:
    items: list[str] = []
    for entry in raw_values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return tuple(items)


def _parse_bound(raw_value: str | None, settings: Settings, *, end_of_day: bool) -> datetime | None:
    if raw_value is None:
        return None
    cleaned = raw_value.strip()
    if not cleaned:
        raise CliUsageError("Timestamp bound cannot be empty")
    try:
        return parse_timestamp_utc(cleaned, settings)
    except ValueError:
        try:
            date_only = datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=UTC)
        except ValueError as exc:
            raise CliUsageError(f"Invalid timestamp bound {raw_value!r}") from exc
        if end_of_day:
            return date_only.replace(hour=23, minute=59, second=59, microsecond=999999)
        return date_only


def _select_renderer(export_path: Path | None) -> TableRenderer | CsvRenderer | JsonRenderer:
    if export_path is None:
        return TableRenderer()
    suffix = export_path.suffix.lower()
    if suffix == ".csv":
        return CsvRenderer()
    if suffix == ".json":
        return JsonRenderer()
    return TableRenderer()


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the logtriage CLI and return a standard exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        # argparse --help triggers SystemExit(0).
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE_OR_DISCOVERY
    except CliUsageError as exc:
        write_stderr(f"Usage error: {exc}")
        return EXIT_USAGE_OR_DISCOVERY

    try:
        settings = default_settings() if args.config is None else load_settings(args.config)

        if args.export is not None:
            validate_export_path(args.export, allow_any_path=args.allow_any_path)

        since = _parse_bound(args.since, settings, end_of_day=False)
        until = _parse_bound(args.until, settings, end_of_day=True)

        actions = tuple(
            normalize_action(val, settings) for val in _split_multi_values(args.action)
        )
        statuses = tuple(
            normalize_status(val, settings) for val in _split_multi_values(args.status)
        )

        filter_spec = FilterSpec(
            users=_split_multi_values(args.user),
            ips=_split_multi_values(args.ip),
            actions=actions,
            statuses=statuses,
            since=since,
            until=until,
            failed_logins_only=args.failed_logins,
        )

        report = run_pipeline(
            args.inputs,
            fmt=args.format,
            settings=settings,
            filter_spec=filter_spec,
        )

        if args.show_errors and report.errors:
            write_stderr(TableRenderer().render_errors(report.errors))

        if args.strict and report.error_count > 0:
            if not args.show_errors:
                write_stderr(
                    f"Strict mode failed: {report.error_count} parse error(s) encountered"
                )
            return EXIT_STRICT_PARSE_ERROR

        events = list(report.events)
        if args.sort == "timestamp":
            events = build_timeline(events)

        renderer = _select_renderer(args.export)

        if args.off_hours and args.group_by is None:
            rendered = renderer.render_off_hours(off_hours(events, settings))
        elif args.group_by is not None:
            target_events = (
                [o.event for o in off_hours(events, settings)] if args.off_hours else events
            )
            if args.group_by == "ip":
                rendered = renderer.render_ip_summaries(group_by_ip(target_events, settings))
            else:
                rendered = renderer.render_user_summaries(group_by_user(target_events))
        else:
            rendered = renderer.render_events(events)

        if args.export is not None:
            write_export(rendered, args.export, allow_any_path=args.allow_any_path)
        else:
            write_output(rendered)

        return EXIT_SUCCESS
    except (
        CliUsageError,
        ConfigError,
        DiscoveryError,
        OutputPathError,
        UnknownFormatError,
        ValueError,
    ) as exc:
        write_stderr(f"Error: {exc}")
        return EXIT_USAGE_OR_DISCOVERY
    except Exception as exc:
        write_stderr(f"Internal error: {exc}")
        return EXIT_INTERNAL_ERROR
