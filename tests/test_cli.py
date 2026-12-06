"""Tests for Phase 7 CLI flags, CSV/JSON renderers, export safety, and exit codes."""

from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from logtriage import cli
from logtriage.models import LogEvent
from logtriage.reporting import CsvRenderer, JsonRenderer, sanitize_csv_cell

SAMPLE_CSV = Path(__file__).resolve().parents[1] / "data" / "raw" / "auth_sample.csv"


def test_sanitize_csv_cell_prefixes_formula_chars() -> None:
    assert sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert sanitize_csv_cell("+cmd") == "'+cmd"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@admin") == "'@admin"
    assert sanitize_csv_cell("alice") == "alice"
    assert sanitize_csv_cell("") == ""


def test_csv_and_json_renderers_handle_events_and_injection() -> None:
    events = [
        LogEvent(
            timestamp=datetime(2026, 1, 12, 9, 0, 0, tzinfo=UTC),
            source="test.csv",
            line_no=2,
            user="=alice",
            ip="10.0.0.1",
            action="login",
            status="failure",
            message="@cmd +payload -flag",
        )
    ]

    csv_text = CsvRenderer().render_events(events)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert rows[0] == [
        "timestamp",
        "user",
        "ip",
        "action",
        "status",
        "source",
        "line_no",
        "message",
    ]
    assert rows[1][1] == "'=alice"
    assert rows[1][7] == "'@cmd +payload -flag"

    json_text = JsonRenderer().render_events(events)
    payload = json.loads(json_text)
    assert len(payload) == 1
    assert payload[0]["user"] == "=alice"
    assert payload[0]["timestamp"] == "2026-01-12T09:00:00Z"


def test_cli_export_enforces_data_output_restriction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "sample.csv"
    src.write_text(SAMPLE_CSV.read_text(encoding="utf-8"), encoding="utf-8")

    # Outside data/output/ is rejected without --allow-any-path.
    outside = tmp_path / "outside.csv"
    code = cli.main([str(src), "--export", str(outside)])
    assert code == 1
    assert not outside.exists()
    assert "data/output" in capsys.readouterr().err

    # Path traversal out of data/output/ is also rejected.
    traversal = tmp_path / "data" / "output" / ".." / ".." / "escape.csv"
    assert cli.main([str(src), "--export", str(traversal)]) == 1
    assert not (tmp_path / "escape.csv").exists()

    # Inside data/output/ succeeds without --allow-any-path.
    inside = tmp_path / "data" / "output" / "report.csv"
    assert cli.main([str(src), "--failed-logins", "--export", str(inside)]) == 0
    assert inside.exists()
    exported_rows = list(csv.reader(inside.open(encoding="utf-8")))
    assert len(exported_rows) == 8  # header + 7 failed logins

    # Outside data/output/ succeeds with --allow-any-path.
    outside_json = tmp_path / "outside.json"
    assert (
        cli.main(
            [str(src), "--group-by", "ip", "--export", str(outside_json), "--allow-any-path"]
        )
        == 0
    )
    ip_data = json.loads(outside_json.read_text(encoding="utf-8"))
    assert len(ip_data) == 11


def test_cli_filters_group_by_and_off_hours(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # --failed-logins + --user bob
    code = cli.main([str(SAMPLE_CSV), "--failed-logins", "--user", "bob", "--sort", "timestamp"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Invalid password attempt 1" in out
    assert "VPN login succeeded" not in out

    # --group-by user
    assert cli.main([str(SAMPLE_CSV), "--group-by", "user"]) == 0
    user_out = capsys.readouterr().out
    assert "USER" in user_out
    assert "FAILED_LOGINS" in user_out

    # --off-hours
    assert cli.main([str(SAMPLE_CSV), "--off-hours"]) == 0
    oh_out = capsys.readouterr().out
    assert "after 18:00" in oh_out
    assert "before 08:00" in oh_out
    assert "weekend" in oh_out

    # --since / --until / --ip / --action / --status
    assert (
        cli.main(
            [
                str(SAMPLE_CSV),
                "--ip",
                "10.0.1.15",
                "--action",
                "password_change",
                "--status",
                "success",
                "--since",
                "2026-01-12 00:00:00",
                "--until",
                "2026-01-12 23:59:59",
            ]
        )
        == 0
    )
    filtered_out = capsys.readouterr().out
    assert "Self-service password updated" in filtered_out


def test_cli_exit_codes_usage_discovery_strict_and_internal(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Usage error -> exit code 1 (not argparse default 2)
    assert cli.main(["--unknown-flag"]) == 1
    assert cli.main([str(SAMPLE_CSV), "--since", "not-a-date"]) == 1

    # Discovery error -> exit code 1
    assert cli.main([str(tmp_path / "missing.csv")]) == 1

    # Malformed line: non-strict exits 0, --strict exits 2, --show-errors prints details
    bad_csv = tmp_path / "bad.log"
    bad_csv.write_text(
        "timestamp,user,source_ip,action,status,message\n"
        "2026-01-12 09:00:00,alice,10.0.0.1,login,success,ok\n"
        "bad,line\n",
        encoding="utf-8",
    )
    assert cli.main([str(bad_csv), "--format", "csv", "--show-errors"]) == 0
    captured = capsys.readouterr()
    assert "alice" in captured.out
    assert "too few columns" in captured.err

    assert cli.main([str(bad_csv), "--format", "csv", "--strict"]) == 2
    assert "Strict mode failed" in capsys.readouterr().err

    # Unexpected internal error -> exit code 3
    with patch("logtriage.cli.run_pipeline", side_effect=RuntimeError("boom")):
        assert cli.main([str(SAMPLE_CSV)]) == 3
        assert "Internal error: boom" in capsys.readouterr().err


def test_python_dash_m_logtriage_runs_end_to_end() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "logtriage", str(SAMPLE_CSV), "--failed-logins"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "2026-01-12 09:04:50Z" in proc.stdout
    assert "Weekend VPN login denied" in proc.stdout
