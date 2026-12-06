"""Core immutable data models for logtriage."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import MappingProxyType


@dataclass(frozen=True)
class RawRecord:
    """Unnormalized string fields extracted by a parser from one source line."""

    source: str
    line_no: int
    fields: Mapping[str, str]
    raw_line: str = ""

    def __post_init__(self) -> None:
        if self.line_no < 1:
            raise ValueError(f"line_no must be >= 1, got {self.line_no}")
        # Freeze fields mapping so RawRecord cannot be mutated through its dict.
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))


@dataclass(frozen=True)
class LogEvent:
    """Normalized, immutable SOC log event with a timezone-aware UTC timestamp."""

    timestamp: datetime
    source: str
    line_no: int
    user: str = ""
    ip: str = ""
    action: str = ""
    status: str = ""
    message: str = ""

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() != timedelta(0):
            raise ValueError(
                f"LogEvent.timestamp must be timezone-aware UTC, got {self.timestamp!r}"
            )
        if self.line_no < 1:
            raise ValueError(f"line_no must be >= 1, got {self.line_no}")


@dataclass(frozen=True)
class ParseError:
    """Represents a malformed line or unparseable record that did not halt parsing."""

    source: str
    line_no: int
    reason: str
    raw_line: str = ""


@dataclass(frozen=True)
class ParseReport:
    """Immutable summary of normalized events and parse errors."""

    events: tuple[LogEvent, ...] = field(default_factory=tuple)
    errors: tuple[ParseError, ...] = field(default_factory=tuple)
    total_lines: int = 0

    @property
    def event_count(self) -> int:
        """Number of successfully parsed and normalized events."""
        return len(self.events)

    @property
    def error_count(self) -> int:
        """Number of parse or normalization errors."""
        return len(self.errors)
