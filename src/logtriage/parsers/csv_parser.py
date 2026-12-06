"""Headered CSV log parser."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from logtriage.models import ParseError, RawRecord
from logtriage.parsers.base import LogParser
from logtriage.utils import MAX_LINE_BYTES, iter_lines_capped


class CsvLogParser(LogParser):
    """Parser for headered CSV log exports using csv.DictReader."""

    format_name = "csv"

    def __init__(self, max_line_bytes: int = MAX_LINE_BYTES) -> None:
        self.max_line_bytes = max_line_bytes

    def parse(self, path: Path) -> tuple[list[RawRecord], list[ParseError]]:
        """Parse a headered CSV file into RawRecords and per-line ParseErrors."""
        source = str(path)
        records: list[RawRecord] = []
        errors: list[ParseError] = []
        fieldnames: list[str] | None = None

        for line_no, text, line_error in iter_lines_capped(path, max_bytes=self.max_line_bytes):
            if line_error is not None:
                errors.append(ParseError(source=source, line_no=line_no, reason=line_error))
                if fieldnames is None:
                    return records, errors
                continue

            assert text is not None
            if text == "":
                continue

            if fieldnames is None:
                try:
                    header_reader = csv.DictReader(io.StringIO(text), strict=True)
                    parsed_fields = header_reader.fieldnames
                except csv.Error as exc:
                    errors.append(
                        ParseError(
                            source=source,
                            line_no=line_no,
                            reason=f"Malformed CSV header: {exc}",
                            raw_line=text,
                        )
                    )
                    return records, errors

                if not parsed_fields or any(
                    name is None or not name.strip() for name in parsed_fields
                ):
                    errors.append(
                        ParseError(
                            source=source,
                            line_no=line_no,
                            reason="Malformed CSV header: empty column name",
                            raw_line=text,
                        )
                    )
                    return records, errors

                fieldnames = [name.strip() for name in parsed_fields]
                continue

            try:
                row_reader = csv.DictReader(
                    io.StringIO(text),
                    fieldnames=fieldnames,
                    strict=True,
                )
                row = next(row_reader, None)
            except csv.Error as exc:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=line_no,
                        reason=f"Malformed CSV row: {exc}",
                        raw_line=text,
                    )
                )
                continue

            if row is None:
                continue

            if None in row:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=line_no,
                        reason="Malformed CSV row: too many columns",
                        raw_line=text,
                    )
                )
                continue

            if any(value is None for value in row.values()):
                errors.append(
                    ParseError(
                        source=source,
                        line_no=line_no,
                        reason="Malformed CSV row: too few columns",
                        raw_line=text,
                    )
                )
                continue

            string_fields = {key: str(value) for key, value in row.items() if key is not None}
            records.append(
                RawRecord(
                    source=source,
                    line_no=line_no,
                    fields=string_fields,
                    raw_line=text,
                )
            )

        return records, errors
