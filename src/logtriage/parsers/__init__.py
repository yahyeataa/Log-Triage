"""Log format parser registry and format detection."""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Callable
from pathlib import Path

from logtriage.config import Settings, default_settings
from logtriage.parsers.base import LogParser
from logtriage.parsers.csv_parser import CsvLogParser
from logtriage.parsers.json_parser import JsonLogParser
from logtriage.parsers.text_parser import TextLogParser
from logtriage.utils import iter_lines_capped

_CSV_HEADER_TOKEN_RE = re.compile(r"^[A-Za-z_@][A-Za-z0-9_ .-]{0,63}$")

EXTENSION_FORMAT_MAP: dict[str, str] = {
    ".csv": "csv",
    ".json": "json",
    ".jsonl": "json",
    ".ndjson": "json",
    ".log": "text",
    ".txt": "text",
}

ParserFactory = Callable[[Settings], LogParser]

PARSER_REGISTRY: dict[str, ParserFactory] = {
    "csv": lambda _settings: CsvLogParser(),
    "json": lambda _settings: JsonLogParser(),
    "text": lambda settings: TextLogParser(settings=settings),
}


class UnknownFormatError(ValueError):
    """Raised when an unsupported log format is requested."""


def get_parser(fmt: str, settings: Settings | None = None) -> LogParser:
    """Return an instantiated parser for the given format name."""
    key = fmt.strip().lower()
    factory = PARSER_REGISTRY.get(key)
    if factory is None:
        supported = ", ".join(sorted(PARSER_REGISTRY))
        raise UnknownFormatError(f"Unknown log format {fmt!r} (expected one of: {supported})")
    active_settings = default_settings() if settings is None else settings
    return factory(active_settings)


def _looks_like_csv_header(line: str) -> bool:
    """Return True if line looks like a multi-column CSV header row."""
    if "," not in line:
        return False
    try:
        cols = next(csv.reader(io.StringIO(line), strict=True), [])
    except csv.Error:
        return False
    if len(cols) < 2:
        return False
    return all(bool(_CSV_HEADER_TOKEN_RE.match(col.strip())) for col in cols)


def sniff(path: Path) -> str:
    """Inspect file contents to infer format ('json', 'csv', or 'text').

    Raises OSError if the file cannot be opened or read.
    """
    for _, text, err in iter_lines_capped(path):
        if err is not None:
            continue
        assert text is not None
        stripped = text.strip()
        if not stripped:
            continue
        if stripped[0] in ("{", "["):
            return "json"
        if _looks_like_csv_header(stripped):
            return "csv"
        return "text"
    return "text"


def detect_format(path: Path, fmt_override: str | None = None) -> str:
    """Resolve format using --format override, then file extension, then sniff()."""
    if fmt_override is not None:
        normalized = fmt_override.strip().lower()
        if normalized and normalized != "auto":
            if normalized not in PARSER_REGISTRY:
                supported = ", ".join(sorted(PARSER_REGISTRY))
                raise UnknownFormatError(
                    f"Unknown log format {fmt_override!r} (expected one of: {supported})"
                )
            return normalized

    ext_fmt = EXTENSION_FORMAT_MAP.get(path.suffix.lower())
    if ext_fmt is not None:
        return ext_fmt

    return sniff(path)


def parser_for_file(
    path: Path,
    fmt_override: str | None = None,
    settings: Settings | None = None,
) -> LogParser:
    """Detect format and return the corresponding LogParser instance."""
    fmt = detect_format(path, fmt_override=fmt_override)
    return get_parser(fmt, settings=settings)


__all__ = [
    "EXTENSION_FORMAT_MAP",
    "PARSER_REGISTRY",
    "CsvLogParser",
    "JsonLogParser",
    "LogParser",
    "TextLogParser",
    "UnknownFormatError",
    "detect_format",
    "get_parser",
    "parser_for_file",
    "sniff",
]
