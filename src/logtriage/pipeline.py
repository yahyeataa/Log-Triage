"""Pipeline orchestration for discovery, parsing, normalization, filtering, and timeline."""

from __future__ import annotations

import glob
from collections.abc import Sequence
from pathlib import Path

from logtriage.config import Settings, default_settings
from logtriage.filters import FilterSpec, apply
from logtriage.models import LogEvent, ParseError, ParseReport
from logtriage.normalize import normalize_records
from logtriage.parsers import parser_for_file
from logtriage.timeline import build_timeline


class DiscoveryError(Exception):
    """Raised when an input path or glob pattern cannot be resolved to readable files."""


def _validate_readable_file(candidate: Path) -> None:
    """Ensure candidate exists, is a regular file, and can be opened for reading."""
    if not candidate.exists():
        raise DiscoveryError(f"Input file not found: {candidate}")
    if candidate.is_dir():
        raise DiscoveryError(f"Input path is a directory: {candidate}")
    if not candidate.is_file():
        raise DiscoveryError(f"Input path is not a regular file: {candidate}")
    try:
        with candidate.open("rb"):
            pass
    except OSError as exc:
        raise DiscoveryError(f"Unreadable input file {candidate}: {exc}") from exc


def discover(inputs: Sequence[str | Path]) -> list[Path]:
    """Resolve literal paths and glob patterns into deduplicated, readable file paths.

    Glob matches are sorted lexicographically. Results are deduplicated by
    resolved path while preserving first-seen order.
    """
    if not inputs:
        raise DiscoveryError("No input paths provided")

    discovered: list[Path] = []
    seen_resolved: set[Path] = set()

    for raw_input in inputs:
        pattern = str(raw_input)
        if not pattern.strip():
            raise DiscoveryError("Empty input path provided")

        if glob.has_magic(pattern):
            raw_matches = sorted(glob.glob(pattern, recursive=True))
            if not raw_matches:
                raise DiscoveryError(f"Pattern matched no files: {pattern}")

            file_matches = [Path(match) for match in raw_matches if not Path(match).is_dir()]
            if not file_matches:
                raise DiscoveryError(f"Pattern matched no files: {pattern}")

            candidates = file_matches
        else:
            candidates = [Path(pattern)]

        for candidate in candidates:
            _validate_readable_file(candidate)
            resolved = candidate.resolve()
            if resolved not in seen_resolved:
                seen_resolved.add(resolved)
                discovered.append(candidate)

    return discovered


def run_pipeline(
    inputs: Sequence[str | Path],
    *,
    fmt: str = "auto",
    settings: Settings | None = None,
    filter_spec: FilterSpec | None = None,
) -> ParseReport:
    """Discover inputs, parse, normalize, filter, and sort events into a ParseReport."""
    active_settings = default_settings() if settings is None else settings
    paths = discover(inputs)

    all_events: list[LogEvent] = []
    all_errors: list[ParseError] = []
    total_lines = 0

    for path in paths:
        try:
            parser = parser_for_file(path, fmt_override=fmt, settings=active_settings)
            records, parse_errors = parser.parse(path)
        except OSError as exc:
            raise DiscoveryError(f"Unable to read input file {path}: {exc}") from exc

        norm_events, norm_errors = normalize_records(records, active_settings)
        all_events.extend(norm_events)
        all_errors.extend(parse_errors)
        all_errors.extend(norm_errors)
        total_lines += len(records) + len(parse_errors)

    filtered = apply(all_events, filter_spec) if filter_spec is not None else list(all_events)
    timeline = build_timeline(filtered)

    return ParseReport(
        events=tuple(timeline),
        errors=tuple(all_errors),
        total_lines=total_lines,
    )
