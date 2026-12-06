"""Tests for CSV, JSON, and Text parsers plus format registry/detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from logtriage.config import TextPattern, load_settings
from logtriage.models import ParseReport
from logtriage.normalize import normalize_records
from logtriage.parsers import (
    CsvLogParser,
    JsonLogParser,
    TextLogParser,
    UnknownFormatError,
    detect_format,
    get_parser,
    parser_for_file,
    sniff,
)

RAW_DIR = Path(__file__).resolve().parents[1] / "data" / "raw"
SAMPLE_CSV = RAW_DIR / "auth_sample.csv"
SAMPLE_JSON = RAW_DIR / "web_access.json"
SAMPLE_LOG = RAW_DIR / "syslog_sample.log"


def test_parse_sample_csv_produces_16_events() -> None:
    parser = CsvLogParser()
    records, parse_errors = parser.parse(SAMPLE_CSV)
    events, norm_errors = normalize_records(records)
    report = ParseReport(
        events=tuple(events),
        errors=tuple(parse_errors + norm_errors),
        total_lines=len(records) + len(parse_errors),
    )

    assert parse_errors == []
    assert norm_errors == []
    assert report.event_count == 16
    assert report.error_count == 0
    assert report.event_count + report.error_count == 16
    assert all(isinstance(v, str) for r in records for v in r.fields.values())


def test_csv_parser_handles_utf8_bom(tmp_path: Path) -> None:
    csv_file = tmp_path / "bom.csv"
    content = (
        "timestamp,user,source_ip,action,status,message\n"
        "2026-01-12 08:00:00,alice,10.0.0.1,login,success,ok\n"
    )
    csv_file.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))

    records, errors = CsvLogParser().parse(csv_file)

    assert errors == []
    assert len(records) == 1
    assert "timestamp" in records[0].fields
    assert records[0].fields["user"] == "alice"
    assert records[0].line_no == 2


def test_malformed_rows_become_parse_errors_without_stopping_file(tmp_path: Path) -> None:
    csv_file = tmp_path / "mixed.csv"
    lines = [
        "timestamp,user,source_ip,action,status,message",
        "2026-01-12 08:00:00,alice,10.0.0.1,login,success,valid row 1",
        "2026-01-12 08:01:00,bob,too_few",
        "2026-01-12 08:02:00,carol,10.0.0.3,login,failure,extra,col",
        '2026-01-12 08:03:00,dave,"unclosed quote,login,success,bad',
        "not-a-timestamp,eve,10.0.0.5,login,success,bad timestamp in normalize",
        "2026-01-12 08:04:00,frank,10.0.0.6,login,success,valid row 2",
    ]
    data_line_count = len(lines) - 1
    csv_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    records, parse_errors = CsvLogParser().parse(csv_file)
    events, norm_errors = normalize_records(records)
    total_errors = parse_errors + norm_errors

    assert len(parse_errors) == 3
    assert [err.line_no for err in parse_errors] == [3, 4, 5]
    assert len(norm_errors) == 1
    assert norm_errors[0].line_no == 6
    assert len(events) == 2
    assert [e.user for e in events] == ["alice", "frank"]
    assert len(events) + len(total_errors) == data_line_count


def test_oversized_line_produces_parse_error_and_continues(tmp_path: Path) -> None:
    csv_file = tmp_path / "oversized.csv"
    huge_msg = "A" * (64 * 1024 + 50)
    lines = [
        "timestamp,user,source_ip,action,status,message",
        f"2026-01-12 08:00:00,alice,10.0.0.1,login,success,{huge_msg}",
        "2026-01-12 08:05:00,bob,10.0.0.2,login,success,after oversized",
    ]
    csv_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    records, errors = CsvLogParser().parse(csv_file)

    assert len(errors) == 1
    assert errors[0].line_no == 2
    assert "65536" in errors[0].reason
    assert len(records) == 1
    assert records[0].line_no == 3
    assert records[0].fields["user"] == "bob"
    assert len(records) + len(errors) == 2


def test_missing_file_raises_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.csv"
    with pytest.raises(FileNotFoundError):
        CsvLogParser().parse(missing)
    with pytest.raises(FileNotFoundError):
        JsonLogParser().parse(missing)
    with pytest.raises(FileNotFoundError):
        TextLogParser().parse(missing)


def test_json_parser_parses_sample_array_and_normalizes() -> None:
    records, parse_errors = JsonLogParser().parse(SAMPLE_JSON)
    events, norm_errors = normalize_records(records, load_settings())

    assert parse_errors == []
    assert norm_errors == []
    assert len(records) == 8
    assert len(events) == 8
    assert all(isinstance(v, str) for r in records for v in r.fields.values())
    assert records[1].fields["status"] == "401"
    assert events[1].status == "failure"
    assert events[3].user == ""


def test_json_parser_handles_json_lines_and_malformed_lines(tmp_path: Path) -> None:
    jsonl_file = tmp_path / "events.jsonl"
    lines = [
        '{"timestamp": "2026-01-12T09:00:00Z", "user": "alice", "status": 200}',
        "{not valid json",
        "[1, 2, 3]",
        '{"timestamp": "2026-01-12T09:05:00Z", "user": "bob", "status": 401}',
    ]
    jsonl_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    records, errors = JsonLogParser().parse(jsonl_file)

    assert len(records) == 2
    assert len(errors) == 2
    assert [err.line_no for err in errors] == [2, 3]
    assert records[0].fields["status"] == "200"
    assert records[1].fields["user"] == "bob"
    assert len(records) + len(errors) == len(lines)


def test_json_parser_array_handles_non_object_elements(tmp_path: Path) -> None:
    json_file = tmp_path / "arr.json"
    json_file.write_text(
        '[\n  {"timestamp": "2026-01-12T09:00:00Z"},\n'
        '  42,\n  {"timestamp": "2026-01-12T09:01:00Z"}\n]\n',
        encoding="utf-8",
    )

    records, errors = JsonLogParser().parse(json_file)

    assert len(records) == 2
    assert len(errors) == 1
    assert errors[0].line_no == 3


def test_text_parser_parses_syslog_sample_and_keeps_raw_strings() -> None:
    settings = load_settings()
    records, parse_errors = TextLogParser(settings=settings).parse(SAMPLE_LOG)
    events, norm_errors = normalize_records(records, settings)

    assert parse_errors == []
    assert norm_errors == []
    assert len(records) == 8
    assert len(events) == 8
    # Parser extracts raw strings without deciding failure/login semantics.
    assert records[0].fields["status"] == "Failed"
    assert records[0].fields["action"] == "sshd"
    assert events[0].status == "failure"
    assert events[0].action == "login"


def test_text_parser_malformed_lines_and_custom_patterns(tmp_path: Path) -> None:
    log_file = tmp_path / "custom.log"
    lines = [
        "2026-01-12 09:00:00 | alice | 10.0.0.1 | login | ok",
        "unmatched garbage line",
        "2026-01-12 09:01:00 | bob | 198.51.100.5 | login | denied",
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    pattern = TextPattern(
        name="pipe_delimited",
        pattern=(
            r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| "
            r"(?P<user>\S+) \| (?P<ip>\S+) \| (?P<action>\S+) \| (?P<status>\S+)$"
        ),
    )
    records, errors = TextLogParser(patterns=[pattern]).parse(log_file)

    assert len(records) == 2
    assert len(errors) == 1
    assert errors[0].line_no == 2
    assert len(records) + len(errors) == len(lines)


def test_detection_extension_first_then_sniff_and_format_override(tmp_path: Path) -> None:
    # Extension takes precedence without inspecting file content.
    ext_csv = tmp_path / "weird.csv"
    ext_csv.write_text('{"not": "csv"}\n', encoding="utf-8")
    assert detect_format(ext_csv) == "csv"

    assert detect_format(SAMPLE_JSON) == "json"
    assert detect_format(SAMPLE_LOG) == "text"

    # Unknown extension falls back to sniff().
    unknown_json_arr = tmp_path / "data.dat"
    unknown_json_arr.write_text('  \n  [{"a": 1}]\n', encoding="utf-8")
    assert sniff(unknown_json_arr) == "json"
    assert isinstance(parser_for_file(unknown_json_arr), JsonLogParser)

    unknown_jsonl = tmp_path / "stream.out"
    unknown_jsonl.write_text('{"timestamp": "2026-01-12T09:00:00Z"}\n', encoding="utf-8")
    assert sniff(unknown_jsonl) == "json"

    unknown_csv = tmp_path / "export.unknown"
    unknown_csv.write_text("timestamp,user,ip,action,status\n", encoding="utf-8")
    assert sniff(unknown_csv) == "csv"
    assert isinstance(parser_for_file(unknown_csv), CsvLogParser)

    unknown_text = tmp_path / "syslog.unknown"
    unknown_text.write_text(
        "2026-01-12 09:05:15 bastion01 sshd[10]: Failed, retrying\n",
        encoding="utf-8",
    )
    assert sniff(unknown_text) == "text"
    assert isinstance(parser_for_file(unknown_text), TextLogParser)

    # --format override wins over both extension and sniff().
    assert detect_format(ext_csv, fmt_override="json") == "json"
    assert isinstance(parser_for_file(ext_csv, fmt_override="json"), JsonLogParser)
    assert isinstance(get_parser("text"), TextLogParser)

    with pytest.raises(UnknownFormatError):
        detect_format(ext_csv, fmt_override="xml")
