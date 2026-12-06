"""JSON array and JSON Lines log parser."""

from __future__ import annotations

import json
from pathlib import Path

from logtriage.models import ParseError, RawRecord
from logtriage.parsers.base import LogParser
from logtriage.utils import MAX_LINE_BYTES, iter_lines_capped


def _stringify_value(value: object) -> str:
    """Convert any JSON value into a string without interpreting semantics."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return json.dumps(value, ensure_ascii=False)


def _dict_to_strings(mapping: dict[object, object]) -> dict[str, str]:
    """Convert a JSON object dictionary into str->str pairs."""
    return {str(key): _stringify_value(val) for key, val in mapping.items()}


class JsonLogParser(LogParser):
    """Parser supporting JSON arrays and JSON Lines, auto-detected by first non-whitespace char."""

    format_name = "json"

    def __init__(self, max_line_bytes: int = MAX_LINE_BYTES) -> None:
        self.max_line_bytes = max_line_bytes

    def parse(self, path: Path) -> tuple[list[RawRecord], list[ParseError]]:
        """Parse a JSON array or JSON Lines file into RawRecords and ParseErrors."""
        source = str(path)
        lines: list[tuple[int, str | None, str | None]] = list(
            iter_lines_capped(path, max_bytes=self.max_line_bytes)
        )

        first_char = self._first_non_whitespace_char(lines)
        if first_char is None:
            # Either empty file or only line-level read errors.
            errors = [
                ParseError(source=source, line_no=line_no, reason=err)
                for line_no, _, err in lines
                if err is not None
            ]
            return [], errors

        if first_char == "[" and not self._starts_with_single_line_json_plus_more(lines):
            return self._parse_json_array(source, lines)
        return self._parse_json_lines(source, lines)

    def _starts_with_single_line_json_plus_more(
        self,
        lines: list[tuple[int, str | None, str | None]],
    ) -> bool:
        """Return True if the first non-empty line is standalone JSON followed by more lines."""
        non_empty = [
            (text, err)
            for _, text, err in lines
            if err is not None or (text is not None and text.strip())
        ]
        if len(non_empty) < 2:
            return False
        first_text, first_err = non_empty[0]
        if first_err is not None or first_text is None:
            return False
        try:
            json.loads(first_text)
        except json.JSONDecodeError:
            return False
        return True

    def _first_non_whitespace_char(
        self,
        lines: list[tuple[int, str | None, str | None]],
    ) -> str | None:
        for _, text, err in lines:
            if err is not None or text is None:
                continue
            stripped = text.lstrip()
            if stripped:
                return stripped[0]
        return None

    def _parse_json_lines(
        self,
        source: str,
        lines: list[tuple[int, str | None, str | None]],
    ) -> tuple[list[RawRecord], list[ParseError]]:
        records: list[RawRecord] = []
        errors: list[ParseError] = []

        for line_no, text, line_error in lines:
            if line_error is not None:
                errors.append(ParseError(source=source, line_no=line_no, reason=line_error))
                continue
            assert text is not None
            if not text.strip():
                continue

            try:
                decoded = json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=line_no,
                        reason=f"Malformed JSON line: {exc.msg}",
                        raw_line=text,
                    )
                )
                continue

            if not isinstance(decoded, dict):
                errors.append(
                    ParseError(
                        source=source,
                        line_no=line_no,
                        reason="Malformed JSON line: expected JSON object",
                        raw_line=text,
                    )
                )
                continue

            records.append(
                RawRecord(
                    source=source,
                    line_no=line_no,
                    fields=_dict_to_strings(decoded),
                    raw_line=text,
                )
            )

        return records, errors

    def _parse_json_array(
        self,
        source: str,
        lines: list[tuple[int, str | None, str | None]],
    ) -> tuple[list[RawRecord], list[ParseError]]:
        records: list[RawRecord] = []
        errors: list[ParseError] = []

        raw_lines: list[str] = []
        for line_no, text, line_error in lines:
            if line_error is not None:
                errors.append(ParseError(source=source, line_no=line_no, reason=line_error))
                return records, errors
            assert text is not None
            raw_lines.append(text)

        content = "\n".join(raw_lines)
        decoder = json.JSONDecoder()
        length = len(content)
        pos = 0

        while pos < length and content[pos].isspace():
            pos += 1
        if pos >= length or content[pos] != "[":
            errors.append(ParseError(source=source, line_no=1, reason="Expected JSON array"))
            return records, errors
        pos += 1

        while True:
            while pos < length and content[pos].isspace():
                pos += 1
            if pos >= length:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=1 + content[:pos].count("\n"),
                        reason="Unterminated JSON array",
                    )
                )
                break

            if content[pos] == "]":
                pos += 1
                while pos < length and content[pos].isspace():
                    pos += 1
                if pos < length:
                    errors.append(
                        ParseError(
                            source=source,
                            line_no=1 + content[:pos].count("\n"),
                            reason="Unexpected trailing content after JSON array",
                        )
                    )
                break

            elem_line = 1 + content[:pos].count("\n")
            try:
                obj, next_pos = decoder.raw_decode(content, pos)
            except json.JSONDecodeError as exc:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=1 + content[: exc.pos].count("\n"),
                        reason=f"Malformed JSON array: {exc.msg}",
                    )
                )
                break

            snippet = content[pos:next_pos]
            if isinstance(obj, dict):
                records.append(
                    RawRecord(
                        source=source,
                        line_no=elem_line,
                        fields=_dict_to_strings(obj),
                        raw_line=snippet,
                    )
                )
            else:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=elem_line,
                        reason="Malformed JSON array element: expected JSON object",
                        raw_line=snippet,
                    )
                )

            pos = next_pos
            while pos < length and content[pos].isspace():
                pos += 1
            if pos < length and content[pos] == ",":
                pos += 1
                while pos < length and content[pos].isspace():
                    pos += 1
                if pos < length and content[pos] == "]":
                    errors.append(
                        ParseError(
                            source=source,
                            line_no=1 + content[:pos].count("\n"),
                            reason="Malformed JSON array: trailing comma",
                        )
                    )
                    break
            elif pos < length and content[pos] == "]":
                continue
            else:
                errors.append(
                    ParseError(
                        source=source,
                        line_no=1 + content[:pos].count("\n"),
                        reason="Malformed JSON array: expected ',' or ']'",
                    )
                )
                break

        return records, errors
