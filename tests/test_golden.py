"""Phase 8 golden output tests and property-style line-accounting tests."""

from __future__ import annotations

import json
import random
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from logtriage import cli
from logtriage.config import load_settings
from logtriage.normalize import normalize_records
from logtriage.parsers import CsvLogParser, JsonLogParser, TextLogParser

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DOC = PROJECT_ROOT / "docs" / "EXAMPLES.md"
EXPECTED_DIR = PROJECT_ROOT / "tests" / "fixtures" / "expected"

GOLDEN_CASES: list[tuple[str, str]] = [
    (
        "timeline_failed_logins",
        "python -m logtriage data/raw/auth_sample.csv data/raw/syslog_sample.log "
        "--failed-logins --sort timestamp",
    ),
    (
        "group_by_ip",
        "python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json "
        "data/raw/syslog_sample.log --group-by ip",
    ),
    (
        "group_by_user",
        "python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json "
        "data/raw/syslog_sample.log --group-by user",
    ),
    (
        "off_hours",
        "python -m logtriage data/raw/auth_sample.csv --off-hours",
    ),
    (
        "user_time_window",
        'python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json '
        '--user bob --since "2026-01-12 09:00:00" --until "2026-01-12 09:15:00"',
    ),
]


@pytest.mark.parametrize(("fixture_name", "command"), GOLDEN_CASES)
def test_golden_example_command_matches_expected_output(
    fixture_name: str,
    command: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(PROJECT_ROOT)
    expected_file = EXPECTED_DIR / f"{fixture_name}.txt"
    expected_text = expected_file.read_text(encoding="utf-8")

    # Verify the command and expected output both match docs/EXAMPLES.md.
    examples_text = EXAMPLES_DOC.read_text(encoding="utf-8")
    assert command in examples_text
    assert expected_text in examples_text

    tokens = shlex.split(command)
    assert tokens[:3] == ["python", "-m", "logtriage"]
    proc = subprocess.run(
        [sys.executable, "-m", "logtriage", *tokens[3:]],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    assert proc.stdout == expected_text


def _random_csv_line(rng: random.Random, idx: int) -> str:
    kind = rng.choice(
        [
            "valid",
            "too_few",
            "too_many",
            "unclosed_quote",
            "bad_timestamp",
            "bad_ip",
            "oversized",
        ]
    )
    if kind == "valid":
        return (
            f"2026-01-12 09:{idx % 60:02d}:00,user{idx},"
            f"10.0.0.{(idx % 250) + 1},login,success,ok"
        )
    if kind == "too_few":
        return f"2026-01-12 09:{idx % 60:02d}:00,user{idx}"
    if kind == "too_many":
        return f"2026-01-12 09:{idx % 60:02d}:00,user{idx},10.0.0.1,login,success,ok,extra"
    if kind == "unclosed_quote":
        return f'2026-01-12 09:00:00,"user{idx},10.0.0.1,login,failure,bad'
    if kind == "bad_timestamp":
        return f"not-a-date-{idx},user{idx},10.0.0.1,login,success,bad ts"
    if kind == "bad_ip":
        return f"2026-01-12 09:00:00,user{idx},999.999.999.999,login,success,bad ip"
    return f"2026-01-12 09:00:00,user{idx},10.0.0.1,login,success,{'X' * (64 * 1024 + 16)}"


def _random_jsonl_line(rng: random.Random, idx: int) -> str:
    kind = rng.choice(
        [
            "valid",
            "bad_json",
            "non_object",
            "bad_timestamp",
            "bad_ip",
            "oversized",
        ]
    )
    if kind == "valid":
        return json.dumps(
            {
                "timestamp": f"2026-01-12T10:{idx % 60:02d}:00Z",
                "user": f"user{idx}",
                "ip": f"198.51.100.{(idx % 250) + 1}",
                "action": "login",
                "status": "failure",
                "message": "ok",
            }
        )
    if kind == "bad_json":
        return '{"timestamp": "2026-01-12T10:00:00Z", broken'
    if kind == "non_object":
        return rng.choice(["[1, 2, 3]", '"just a string"', "42", "null"])
    if kind == "bad_timestamp":
        return json.dumps({"timestamp": "invalid-ts", "user": f"user{idx}"})
    if kind == "bad_ip":
        return json.dumps(
            {
                "timestamp": "2026-01-12T10:00:00Z",
                "user": f"user{idx}",
                "ip": "invalid-ip",
            }
        )
    return json.dumps({"timestamp": "2026-01-12T10:00:00Z", "message": "Y" * (64 * 1024 + 16)})


def _random_text_line(rng: random.Random, idx: int) -> str:
    kind = rng.choice(["valid_sshd", "valid_kv", "garbage", "bad_ip", "oversized"])
    if kind == "valid_sshd":
        return (
            f"2026-01-12 11:{idx % 60:02d}:00 bastion01 sshd[{1000 + idx}]: "
            f"Failed password for user{idx} from 203.0.113.{(idx % 250) + 1} port 51234 ssh2"
        )
    if kind == "valid_kv":
        return (
            f"2026-01-12T11:{idx % 60:02d}:00Z auth01 auth: user=user{idx} "
            f"ip=10.0.1.{(idx % 250) + 1} action=login status=success msg=ok"
        )
    if kind == "garbage":
        chars = [rng.choice("abcdefghijklmnopqrstuvwxyz0123456789 :;=-_") for _ in range(30)]
        return "".join(chars) or "garbage"
    if kind == "bad_ip":
        return (
            f"2026-01-12 11:00:00 auth01 auth: user=user{idx} "
            "ip=999.999.999.999 action=login status=failure msg=bad"
        )
    return (
        "2026-01-12 11:00:00 auth01 auth: user=u ip=10.0.0.1 "
        f"action=login status=ok msg={'Z' * (64 * 1024 + 16)}"
    )


@pytest.mark.parametrize("seed", range(30))
def test_property_random_malformed_csv_satisfies_events_plus_errors_equals_lines(
    seed: int,
    tmp_path: Path,
) -> None:
    rng = random.Random(seed)
    settings = load_settings()
    data_line_count = rng.randint(5, 35)
    rows = [_random_csv_line(rng, idx) for idx in range(data_line_count)]

    csv_path = tmp_path / f"fuzz_{seed}.csv"
    csv_path.write_text(
        "timestamp,user,ip,action,status,message\n" + "\n".join(rows) + "\n",
        encoding="utf-8",
    )

    records, parse_errors = CsvLogParser().parse(csv_path)
    events, norm_errors = normalize_records(records, settings)
    total_errors = len(parse_errors) + len(norm_errors)

    assert len(records) + len(parse_errors) == data_line_count
    assert len(events) + total_errors == data_line_count

    expected_strict_exit = 2 if total_errors > 0 else 0
    assert cli.main([str(csv_path), "--strict"]) == expected_strict_exit
    assert cli.main([str(csv_path)]) == 0


@pytest.mark.parametrize("seed", range(30))
def test_property_random_malformed_jsonl_satisfies_events_plus_errors_equals_lines(
    seed: int,
    tmp_path: Path,
) -> None:
    rng = random.Random(1000 + seed)
    settings = load_settings()
    line_count = rng.randint(5, 35)
    lines = [_random_jsonl_line(rng, idx) for idx in range(line_count)]

    jsonl_path = tmp_path / f"fuzz_{seed}.jsonl"
    jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    records, parse_errors = JsonLogParser().parse(jsonl_path)
    events, norm_errors = normalize_records(records, settings)

    assert len(records) + len(parse_errors) == line_count
    assert len(events) + len(parse_errors) + len(norm_errors) == line_count


@pytest.mark.parametrize("seed", range(30))
def test_property_random_malformed_text_satisfies_events_plus_errors_equals_lines(
    seed: int,
    tmp_path: Path,
) -> None:
    rng = random.Random(2000 + seed)
    settings = load_settings()
    line_count = rng.randint(5, 35)
    lines = [_random_text_line(rng, idx) for idx in range(line_count)]

    log_path = tmp_path / f"fuzz_{seed}.log"
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    records, parse_errors = TextLogParser(settings=settings).parse(log_path)
    events, norm_errors = normalize_records(records, settings)

    assert len(records) + len(parse_errors) == line_count
    assert len(events) + len(parse_errors) + len(norm_errors) == line_count
