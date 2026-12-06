"""Regex-based raw text log parser driven by configured named-group patterns."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from logtriage.config import ConfigError, Settings, TextPattern, default_settings
from logtriage.models import ParseError, RawRecord
from logtriage.parsers.base import LogParser
from logtriage.utils import MAX_LINE_BYTES, iter_lines_capped


class TextLogParser(LogParser):
    """Parser for raw text logs using named regex groups configured in settings."""

    format_name = "text"

    def __init__(
        self,
        patterns: Sequence[TextPattern] | None = None,
        settings: Settings | None = None,
        max_line_bytes: int = MAX_LINE_BYTES,
    ) -> None:
        self.max_line_bytes = max_line_bytes
        if patterns is not None:
            raw_patterns = tuple(patterns)
        else:
            active_settings = default_settings() if settings is None else settings
            raw_patterns = active_settings.text_patterns

        compiled: list[tuple[str, re.Pattern[str]]] = []
        for entry in raw_patterns:
            try:
                regex = re.compile(entry.pattern)
            except re.error as exc:
                raise ConfigError(f"Invalid regex in text_patterns.{entry.name}: {exc}") from exc
            if not regex.groupindex:
                raise ConfigError(
                    f"Pattern text_patterns.{entry.name} must define named capture groups"
                )
            compiled.append((entry.name, regex))

        self._patterns = tuple(compiled)

    def parse(self, path: Path) -> tuple[list[RawRecord], list[ParseError]]:
        """Parse a raw text log file line by line using configured patterns."""
        source = str(path)
        records: list[RawRecord] = []
        errors: list[ParseError] = []

        for line_no, text, line_error in iter_lines_capped(path, max_bytes=self.max_line_bytes):
            if line_error is not None:
                errors.append(ParseError(source=source, line_no=line_no, reason=line_error))
                continue

            assert text is not None
            if not text.strip():
                continue

            matched_fields: dict[str, str] | None = None
            for _, pattern in self._patterns:
                match = pattern.match(text)
                if match is not None:
                    matched_fields = {
                        key: "" if val is None else str(val)
                        for key, val in match.groupdict().items()
                    }
                    break

            if matched_fields is None:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=line_no,
                        reason="Line did not match any configured text pattern",
                        raw_line=text,
                    )
                )
                continue

            records.append(
                RawRecord(
                    source=source,
                    line_no=line_no,
                    fields=matched_fields,
                    raw_line=text,
                )
            )

        return records, errors
