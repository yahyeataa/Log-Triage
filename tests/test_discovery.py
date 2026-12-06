"""Tests for Phase 2 file discovery in logtriage.pipeline."""

from __future__ import annotations

from pathlib import Path

import pytest

from logtriage.pipeline import DiscoveryError, discover


def test_discover_literal_paths_and_deduplication(tmp_path: Path) -> None:
    file_a = tmp_path / "a.csv"
    file_b = tmp_path / "b.csv"
    file_a.write_text("h\n1\n", encoding="utf-8")
    file_b.write_text("h\n2\n", encoding="utf-8")

    # Include a redundant relative path pointing to file_a and a symlink to file_b.
    alt_a = tmp_path / "." / "a.csv"
    link_b = tmp_path / "link_b.csv"
    link_b.symlink_to(file_b)

    result = discover([str(file_a), str(alt_a), str(file_b), str(link_b)])

    assert len(result) == 2
    assert [p.resolve() for p in result] == [file_a.resolve(), file_b.resolve()]


def test_discover_glob_returns_sorted_matches_and_deduplicates(tmp_path: Path) -> None:
    names = ["c_log.csv", "a_log.csv", "b_log.csv"]
    for name in names:
        (tmp_path / name).write_text("h\n1\n", encoding="utf-8")

    # Subdirectory matching '*' should be skipped when files are also present.
    (tmp_path / "subdir").mkdir()

    pattern = str(tmp_path / "*_log.csv")
    explicit_b = str(tmp_path / "b_log.csv")

    result = discover([pattern, explicit_b])

    assert [p.name for p in result] == ["a_log.csv", "b_log.csv", "c_log.csv"]


def test_discover_recursive_glob_sorted(tmp_path: Path) -> None:
    nested = tmp_path / "sub"
    nested.mkdir()
    f2 = nested / "02.log"
    f1 = tmp_path / "01.log"
    f2.write_text("line\n", encoding="utf-8")
    f1.write_text("line\n", encoding="utf-8")

    result = discover([str(tmp_path / "**" / "*.log")])

    assert [p.resolve() for p in result] == [f1.resolve(), f2.resolve()]


def test_discover_missing_file_raises_discovery_error(tmp_path: Path) -> None:
    missing = tmp_path / "missing.csv"
    with pytest.raises(DiscoveryError, match="not found"):
        discover([str(missing)])


def test_discover_directory_raises_discovery_error(tmp_path: Path) -> None:
    subdir = tmp_path / "logs"
    subdir.mkdir()
    with pytest.raises(DiscoveryError, match="directory"):
        discover([str(subdir)])


def test_discover_unmatched_glob_raises_discovery_error(tmp_path: Path) -> None:
    with pytest.raises(DiscoveryError, match="matched no files"):
        discover([str(tmp_path / "*.doesnotexist")])


def test_discover_glob_matching_only_directories_raises_error(tmp_path: Path) -> None:
    (tmp_path / "only_dir").mkdir()
    with pytest.raises(DiscoveryError, match="matched no files"):
        discover([str(tmp_path / "only_*")])


def test_discover_unreadable_file_raises_discovery_error(tmp_path: Path) -> None:
    secret = tmp_path / "secret.csv"
    secret.write_text("h\n1\n", encoding="utf-8")
    secret.chmod(0o000)
    try:
        with pytest.raises(DiscoveryError, match="Unreadable"):
            discover([str(secret)])
    finally:
        secret.chmod(0o644)


def test_discover_empty_inputs_raises_discovery_error() -> None:
    with pytest.raises(DiscoveryError):
        discover([])
