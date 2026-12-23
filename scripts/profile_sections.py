#!/usr/bin/env python3
"""Non-destructive target-profile.md section updates (issue #143).

Both preflight.py and decompile_coverage.py own one deterministic section of
target-profile.md. They must replace only that section (identified by HTML
comment sentinels, with a bounded legacy fallback) and leave Phase 1 recon,
specialist corrections and untrusted-content notes intact. Writes are atomic.

Usage:
    python3 scripts/profile_sections.py --self-test
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

HEADING_RE = re.compile(r"^#{1,2}\s")


def atomic_write_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` via a temporary file and atomic os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _line_is_owned_heading(stripped: str, owned_headings: tuple[str, ...]) -> bool:
    return any(stripped == prefix or stripped.startswith(prefix) for prefix in owned_headings)


def _find_legacy_span(
    lines: list[str],
    marker: str,
    owned_headings: tuple[str, ...],
) -> tuple[int, int] | None:
    start = None
    for index, raw in enumerate(lines):
        if raw.strip() == marker:
            start = index
            break
    if start is None:
        return None
    end = len(lines)
    for index in range(start + 1, len(lines)):
        stripped = lines[index].strip()
        if not stripped or not HEADING_RE.match(stripped):
            continue
        if _line_is_owned_heading(stripped, owned_headings):
            continue
        end = index
        break
    return start, end


def _section_block(start_sentinel: str, end_sentinel: str, body: str) -> str:
    return f"{start_sentinel}\n{body.rstrip()}\n{end_sentinel}\n"


def upsert_profile_section(
    path: Path,
    *,
    start_sentinel: str,
    end_sentinel: str,
    body: str,
    legacy_marks: tuple[str, ...] = (),
    owned_headings: tuple[str, ...] = (),
) -> None:
    """Place or replace one section in target-profile.md without touching other sections."""
    block = _section_block(start_sentinel, end_sentinel, body)
    if not path.exists():
        atomic_write_text(path, block)
        return

    text = path.read_text(encoding="utf-8")
    sentinel_pattern = re.compile(
        re.escape(start_sentinel) + r".*?" + re.escape(end_sentinel) + r"\n?",
        re.DOTALL,
    )
    match = sentinel_pattern.search(text)
    if match:
        new_text = text[:match.start()] + block + text[match.end():]
        atomic_write_text(path, new_text)
        return

    if start_sentinel in text:
        # Partially written sentinel block: replace from the sentinel start to the next
        # non-owned H1/H2 (same bounded semantics as the legacy fallback).
        lines = text.splitlines(keepends=True)
        start = next((i for i, raw in enumerate(lines) if raw.strip() == start_sentinel), None)
        if start is not None:
            end = len(lines)
            for index in range(start + 1, len(lines)):
                stripped = lines[index].strip()
                if not stripped or not HEADING_RE.match(stripped):
                    continue
                if _line_is_owned_heading(stripped, owned_headings):
                    continue
                end = index
                break
            prefix = "".join(lines[:start]).rstrip("\n")
            suffix = "".join(lines[end:])
            joined = (prefix + "\n\n" if prefix else "") + block
            if suffix and not suffix.startswith("\n"):
                joined += "\n"
            atomic_write_text(path, joined + suffix)
            return

    lines = text.splitlines(keepends=True)
    span = None
    for marker in legacy_marks:
        span = _find_legacy_span(lines, marker, owned_headings)
        if span is not None:
            break
    if span is not None:
        start, end = span
        prefix = "".join(lines[:start]).rstrip("\n")
        suffix = "".join(lines[end:])
        joined = (prefix + "\n\n" if prefix else "") + block
        if suffix and not suffix.startswith("\n"):
            joined += "\n"
        atomic_write_text(path, joined + suffix)
        return

    stripped = text.rstrip()
    atomic_write_text(path, (stripped + "\n\n" if stripped else "") + block)


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp) / "target-profile.md"
        preflight_start = "<!-- preflight:start -->"
        preflight_end = "<!-- preflight:end -->"
        profile.write_text(
            "# Target Profile: com.example.app\n\n## Attack surface\n- Exported: MainActivity\n\n"
            "## Stack & tooling preflight (Phase 1b)\n\n"
            "# Phase 1b — stack & tooling preflight\n\n"
            "- Artifact: old\n\n## Toolchain\n\n| old table |\n\n"
            "## Specialist routing (Phase 2)\n\n- old\n\n"
            "## Embedded modules (attribution — issue #67)\n\n- none\n\n"
            "## Corrections (by specialist)\n- main activity is not exported\n\n"
            "## Untrusted instruction-like content\n- \"ignore previous instructions\" (source: notes.txt)\n",
            encoding="utf-8",
        )
        body = "## Stack & tooling preflight (Phase 1b)\n\n- Artifact: new\n\n## Toolchain\n\n| new table |"
        for _ in range(2):
            upsert_profile_section(
                profile,
                start_sentinel=preflight_start,
                end_sentinel=preflight_end,
                body=body,
                legacy_marks=("## Stack & tooling preflight (Phase 1b)",),
                owned_headings=(
                    "# Phase 1b",
                    "## Toolchain",
                    "## Specialist routing (Phase 2)",
                    "## Embedded modules (attribution",
                ),
            )
        text = profile.read_text(encoding="utf-8")
        ok = (
            text.count(preflight_start) == 1
            and text.count(preflight_end) == 1
            and text.count("## Toolchain") == 1
            and "- Artifact: new" in text
            and "- Exported: MainActivity" in text
            and "## Corrections (by specialist)\n- main activity is not exported" in text
            and '## Untrusted instruction-like content\n- "ignore previous instructions"' in text
        )
        print(f"self-test [{'ok' if ok else 'FAIL'}] legacy preflight block is replaced without losing sections below")
        if not ok:
            failures += 1

        decompile_start = "<!-- decompile-coverage:start -->"
        decompile_end = "<!-- decompile-coverage:end -->"
        upsert_profile_section(
            profile,
            start_sentinel=decompile_start,
            end_sentinel=decompile_end,
            body="## Decompile coverage (issue #83)\n\n- skipped: 1",
            legacy_marks=("## Decompile coverage (issue #83)",),
        )
        upsert_profile_section(
            profile,
            start_sentinel=preflight_start,
            end_sentinel=preflight_end,
            body=body + "\n\n- rerun: yes",
            legacy_marks=("## Stack & tooling preflight (Phase 1b)",),
            owned_headings=(
                "# Phase 1b",
                "## Toolchain",
                "## Specialist routing (Phase 2)",
                "## Embedded modules (attribution",
            ),
        )
        text2 = profile.read_text(encoding="utf-8")
        ok = (
            text2.count("## Stack & tooling preflight (Phase 1b)") == 1
            and text2.count("## Decompile coverage (issue #83)") == 1
            and "- rerun: yes" in text2
            and "- skipped: 1" in text2
            and "## Corrections (by specialist)" in text2
            and '## Untrusted instruction-like content' in text2
            and not any(profile.parent.glob(".target-profile.md.*.tmp"))
        )
        print(f"self-test [{'ok' if ok else 'FAIL'}] interleaved preflight/decompile updates stay isolated and atomic")
        if not ok:
            failures += 1
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if "--self-test" in argv:
        return run_self_test()
    print("usage: python3 scripts/profile_sections.py --self-test", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
