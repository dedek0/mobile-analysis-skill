#!/usr/bin/env python3
"""Copy a deterministic source excerpt into findings/evidence/<finding_id>/ (issue #65).

Given an engagement, finding id and an engagement-relative source reference
(``decompiled/Foo.java:42``, ``extracted/AndroidManifest.xml:12``), this script
extracts a deterministic line window, writes it under the canonical evidence
directory, updates findings/evidence/<finding_id>/manifest.json with SHA-256
metadata, and rewrites the matching evidence entry in findings.jsonl.

Usage:
    python3 scripts/make_evidence.py engagement-<slug>/ AND-WEB-002 decompiled/Foo.java:42
    python3 scripts/make_evidence.py engagement-<slug>/ AND-WEB-002 --file decompiled/Foo.java --line 42
    python3 scripts/make_evidence.py engagement-<slug>/ AND-WEB-002 decompiled/Foo.java:42 --no-rewrite
    python3 scripts/make_evidence.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

LINE_SUFFIX = re.compile(r"^(.*?)(?::L?(\d+))?$")


def split_source_ref(source_ref: str) -> tuple[str, int]:
    """Split ``path:line`` / ``path:Lline`` into (path, line), default line 1."""
    match = LINE_SUFFIX.match(source_ref.strip())
    if not match:
        return source_ref.strip(), 1
    return match.group(1), int(match.group(2)) if match.group(2) else 1


def resolve_source_path(engagement: Path, rel_path: str) -> Path:
    for base in (engagement, engagement.parent):
        candidate = base / rel_path
        if candidate.exists():
            return candidate
    return engagement / rel_path


def excerpt_filename(rel_path: str, line: int) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(rel_path).stem)[:48] or "source"
    digest = hashlib.sha256(rel_path.replace("\\", "/").encode("utf-8")).hexdigest()[:8]
    return f"source-{stem}-{digest}-L{line}.txt"


def make_evidence(engagement: Path, finding_id: str, source_ref: str,
                  context: int = 2) -> dict:
    """Create the deterministic excerpt + manifest entry; return metadata."""
    rel_path, line = split_source_ref(source_ref)
    source_path = resolve_source_path(engagement, rel_path)
    if not source_path.is_file():
        raise FileNotFoundError(f"source file not found for source_ref {source_ref!r}: {source_path}")
    text = source_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    line = max(1, line)
    start = max(1, line - max(0, context))
    end = min(len(lines), line + max(0, context)) if lines else 0
    excerpt_lines = [f"# source: {rel_path}:{line}"]
    for number in range(start, end + 1):
        excerpt_lines.append(f"{number}: {lines[number - 1]}")
    excerpt = "\n".join(excerpt_lines) + "\n"
    data = excerpt.encode("utf-8")

    evidence_dir = engagement / "findings" / "evidence" / finding_id
    evidence_dir.mkdir(parents=True, exist_ok=True)
    filename = excerpt_filename(rel_path, line)
    artifact_path = evidence_dir / filename
    artifact_path.write_bytes(data)
    artifact_rel = artifact_path.relative_to(engagement).as_posix()

    manifest_path = evidence_dir / "manifest.json"
    manifest = {"finding_id": finding_id, "artifacts": {}}
    if manifest_path.exists():
        try:
            existing = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(existing, dict) and isinstance(existing.get("artifacts"), dict):
                manifest = existing
                manifest["finding_id"] = finding_id
        except json.JSONDecodeError:
            pass
    manifest["artifacts"][filename] = {
        "source_ref": f"{rel_path}:{line}",
        "line": line,
        "line_start": start,
        "line_end": end,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }
    manifest["artifacts"] = dict(sorted(manifest["artifacts"].items()))
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return {
        "finding_id": finding_id,
        "artifact": artifact_rel,
        "artifact_name": filename,
        "manifest": manifest_path.relative_to(engagement).as_posix(),
        "source_ref": f"{rel_path}:{line}",
        "entry": manifest["artifacts"][filename],
    }


def _normalize_ref(value: str) -> tuple[str, int]:
    return split_source_ref(value)


def rewrite_reference(engagement: Path, finding_id: str, source_ref: str,
                      artifact_rel: str) -> int:
    """Rewrite matching evidence entries in findings.jsonl; returns changed count."""
    findings_path = engagement / "findings" / "findings.jsonl"
    if not findings_path.exists():
        return 0
    ref_path, ref_line = _normalize_ref(source_ref)
    ref_basename = Path(ref_path).name
    lines = findings_path.read_text(encoding="utf-8").splitlines()
    changed = 0
    out: list[str] = []
    for raw in lines:
        if not raw.strip():
            out.append(raw)
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            out.append(raw)
            continue
        if not isinstance(record, dict) or str(record.get("finding_id")) != finding_id:
            out.append(raw)
            continue
        record_changed = False
        for entry in record.get("evidence") or []:
            if not isinstance(entry, dict):
                continue
            entry_ref = entry.get("source_ref")
            matches = False
            if isinstance(entry_ref, str) and entry_ref.strip():
                er_path, er_line = _normalize_ref(entry_ref)
                matches = er_path == ref_path and er_line == ref_line
            else:
                detail = str(entry.get("detail") or "")
                if f"{ref_basename}:{ref_line}" in detail and not entry.get("artifact"):
                    matches = True
            if not matches:
                continue
            if entry.get("artifact") != artifact_rel or entry.get("source_ref") != f"{ref_path}:{ref_line}":
                entry["source_ref"] = f"{ref_path}:{ref_line}"
                entry["artifact"] = artifact_rel
                changed += 1
                record_changed = True
        out.append(json.dumps(record, ensure_ascii=False) if record_changed else raw)
    if changed:
        fd, tmp = tempfile.mkstemp(dir=str(findings_path.parent), prefix=".findings.", suffix=".tmp")
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out) + "\n")
        Path(tmp).replace(findings_path)
    return changed


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-evidence"
        (engagement / "decompiled").mkdir(parents=True)
        (engagement / "findings").mkdir(parents=True)
        (engagement / "decompiled" / "Foo.java").write_text(
            "class Foo {\n  void bar() {\n    sink(\"x\");\n  }\n}\n", encoding="utf-8")
        record = {
            "finding_id": "AND-EVD-001",
            "evidence": [{
                "type": "static",
                "detail": "Foo.java:3 calls sink",
                "source_ref": "decompiled/Foo.java:3",
            }],
        }
        (engagement / "findings" / "findings.jsonl").write_text(
            json.dumps(record) + "\n", encoding="utf-8")

        result1 = make_evidence(engagement, "AND-EVD-001", "decompiled/Foo.java:3", context=1)
        artifact = engagement / result1["artifact"]
        text1 = artifact.read_text(encoding="utf-8")
        manifest1 = (engagement / result1["manifest"]).read_text(encoding="utf-8")
        result2 = make_evidence(engagement, "AND-EVD-001", "decompiled/Foo.java:3", context=1)
        manifest2 = (engagement / result2["manifest"]).read_text(encoding="utf-8")
        ok = (result1["artifact"] == result2["artifact"]
              and manifest1 == manifest2
              and "2:   void bar() {" in text1 and "3:     sink" in text1
              and "4:   }" in text1 and result1["entry"]["line_start"] == 2
              and result1["entry"]["line_end"] == 4
              and len(result1["entry"]["sha256"]) == 64)
        print(f"self-test [{'ok' if ok else 'FAIL'}] make_evidence produces deterministic excerpt + manifest")
        if not ok:
            failures += 1

        changed = rewrite_reference(engagement, "AND-EVD-001", "decompiled/Foo.java:3",
                                    result1["artifact"])
        rewritten = json.loads(
            (engagement / "findings" / "findings.jsonl").read_text(encoding="utf-8").splitlines()[0])
        entry = rewritten["evidence"][0]
        ok = (changed == 1 and entry["artifact"] == result1["artifact"]
              and entry["source_ref"] == "decompiled/Foo.java:3")
        print(f"self-test [{'ok' if ok else 'FAIL'}] make_evidence rewrites the finding's evidence reference")
        if not ok:
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("engagement", nargs="?", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("finding_id", nargs="?")
    parser.add_argument("source_ref", nargs="?", help="engagement-relative path[:line]")
    parser.add_argument("--file", dest="source_file", help="source file (with --line)")
    parser.add_argument("--line", type=int, default=1, help="1-based line (with --file)")
    parser.add_argument("--context", type=int, default=2, help="lines of context before/after")
    parser.add_argument("--no-rewrite", action="store_true",
                        help="only create the artifact/manifest; do not update findings.jsonl")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.engagement is None or not args.finding_id:
        parser.error("pass <engagement> <finding_id> <source_ref> or --self-test")
    source_ref = args.source_ref
    if args.source_file:
        source_ref = f"{args.source_file}:{args.line}"
    if not source_ref:
        parser.error("pass a source_ref path[:line] or --file with --line")
    engagement = args.engagement.resolve()
    try:
        result = make_evidence(engagement, args.finding_id, source_ref, context=args.context)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {result['artifact']} (sha256 {result['entry']['sha256']})")
    print(f"wrote {result['manifest']}")
    if not args.no_rewrite:
        changed = rewrite_reference(engagement, args.finding_id, source_ref, result["artifact"])
        print(f"rewrote {changed} evidence reference(s) in findings.jsonl")
    return 0


if __name__ == "__main__":
    sys.exit(main())
