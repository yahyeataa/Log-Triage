"""Shared low-level helpers for logtriage."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

MAX_LINE_BYTES = 64 * 1024  # 65,536 bytes


def iter_lines_capped(
    path: Path,
    max_bytes: int = MAX_LINE_BYTES,
) -> Iterator[tuple[int, str | None, str | None]]:
    """Yield (line_no, decoded_line, error_reason) with a per-line byte cap.

    Missing or unreadable files raise OSError directly. Individual oversized or
    non-UTF-8 lines yield an error reason instead of halting the file.
    """
    with path.open("rb") as handle:
        line_no = 0
        while True:
            chunk = handle.readline(max_bytes + 2)
            if not chunk:
                break
            line_no += 1

            if line_no == 1 and chunk.startswith(b"\xef\xbb\xbf"):
                chunk = chunk[3:]

            # If we hit the read cap without seeing a newline, drain the rest of the line.
            if len(chunk) > max_bytes and not chunk.endswith(b"\n"):
                while True:
                    remainder = handle.readline(max_bytes)
                    if not remainder or remainder.endswith(b"\n"):
                        break
                yield line_no, None, f"Line exceeds {max_bytes} byte limit"
                continue

            stripped = chunk.rstrip(b"\r\n")
            if len(stripped) > max_bytes:
                yield line_no, None, f"Line exceeds {max_bytes} byte limit"
                continue

            try:
                text = stripped.decode("utf-8")
            except UnicodeDecodeError as exc:
                yield line_no, None, f"Invalid UTF-8 encoding: {exc}"
                continue

            yield line_no, text, None
