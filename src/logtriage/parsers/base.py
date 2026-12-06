"""Abstract base class for log format parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from logtriage.models import ParseError, RawRecord


class LogParser(ABC):
    """Abstract interface for parsing log files into raw string records."""

    format_name: str = "base"

    @abstractmethod
    def parse(self, path: Path) -> tuple[list[RawRecord], list[ParseError]]:
        """Parse the given file into (records, errors).

        Missing or unreadable inputs must raise OSError. Per-line format
        failures must be returned in errors rather than stopping the file.
        """
