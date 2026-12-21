#!/usr/bin/env python3
"""Render a specialist spawn prompt with resolved absolute paths and ID range (issue #71).

Usage:
    python3 scripts/prompt_builder.py android-manifest-auditor \
        --artifact target/app.apk --engagement engagement-acme \
        --ids AND-MAN-001,AND-MAN-002 \
        --reference manifest-plist.md --title-language pt-BR
    python3 scripts/prompt_builder.py webview-security-auditor \
        --artifact target/app.apk --engagement engagement-acme \
        --prefix AND-WEB --count 5
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_TOOLKIT = SCRIPT_DIR.parent
ID_PATTERN = re.compile(r"^(AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3}$")


def reference_dir(toolkit: Path) -> Path:
    if (toolkit / "references").is_dir():
        return toolkit / "references"
    repo_refs = toolkit / "skills" / "mobile-analysis-skill" / "references"
    if repo_refs.is_dir():
        return repo_refs
    return toolkit / "references"


def resolve_reference(toolkit: Path, value: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate.resolve()
    direct = (Path.cwd() / candidate)
    if direct.exists():
        return direct.resolve()
    ref = reference_dir(toolkit) / candidate
    return ref.resolve()


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def next_ids(engagement: Path, prefix: str, count: int) -> list[str]:
    used: set[int] = set()
    # Claim next free against findings.jsonl and reservations.jsonl (read-only preview;
    # the orchestrator still runs `orchestrate.py claim` to reserve the range atomically).
    candidates = [engagement / "findings" / "findings.jsonl"]
    by_agent = engagement / "findings" / "by-agent"
    if by_agent.is_dir():
        candidates.extend(sorted(by_agent.glob("*.jsonl")))
    for path in candidates:
        for record in read_jsonl(path):
            fid = str(record.get("finding_id", ""))
            if fid.startswith(prefix + "-"):
                tail = fid.rsplit("-", 1)[-1]
                if tail.isdigit():
                    used.add(int(tail))
    for res in read_jsonl(engagement / "findings" / "reservations.jsonl"):
        for fid in res.get("ids", []) or []:
            s = str(fid)
            if s.startswith(prefix + "-"):
                tail = s.rsplit("-", 1)[-1]
                if tail.isdigit():
                    used.add(int(tail))
    start = (max(used) + 1) if used else 1
    return [f"{prefix}-{start + i:03d}" for i in range(count)]


def build_prompt(args) -> str:
    artifact = Path(args.artifact).expanduser().resolve()
    engagement = Path(args.engagement).expanduser().resolve()
    toolkit = Path(args.toolkit_dir).expanduser().resolve() if args.toolkit_dir else DEFAULT_TOOLKIT.resolve()
    refs_dir = reference_dir(toolkit)
    findings_schema = (refs_dir / "finding-schema.md").resolve()

    ids: list[str] = []
    if args.ids:
        ids = [item.strip() for item in args.ids.split(",") if item.strip()]
    elif args.prefix and args.count:
        ids = next_ids(engagement, args.prefix.upper(), args.count)
    for fid in ids:
        if not ID_PATTERN.match(fid):
            raise ValueError(f"invalid finding id {fid!r}; expected <PLATFORM>-<DOMAIN>-<NNN>")
    if not ids:
        raise ValueError("pass --ids A,B or --prefix AND-DOM --count N")

    references = [resolve_reference(toolkit, r) for r in (args.reference or [])]
    if not references:
        references = sorted(refs_dir.glob("*.md"))
    references = [findings_schema] + [r for r in references if r != findings_schema]

    decompiled = engagement / "decompiled"
    extracted = engagement / "extracted"
    evidence = engagement / "findings" / "evidence"
    write_path = engagement / "findings" / "by-agent" / f"{args.agent}.jsonl"
    target_profile = engagement / "target-profile.md"
    scope_file = engagement / "scope.md"
    id_range = f"{ids[0]}..{ids[-1]}" if len(ids) > 1 else ids[0]

    lines = [
        f"You are `{args.agent}` in the mobile-analysis-skill pipeline.",
        "",
        "## Resolved paths (all absolute)",
        f"- Target artifact: {artifact}",
        f"- Engagement directory: {engagement}",
        f"- TOOLKIT_DIR: {toolkit}",
        f"- Decompiled tree: {decompiled}",
        f"- Extracted tree: {extracted}",
        f"- Evidence directory: {evidence}",
        f"- Target profile: {target_profile}",
        f"- Scope/authorization record: {scope_file}",
        f"- Findings schema: {findings_schema}",
        f"- Per-agent output file (write ONLY here): {write_path}",
        "- Reference documents:",
        *[f"  - {ref}" for ref in references],
        "",
        "## Assigned finding IDs",
        f"- Range: {id_range}",
        f"- IDs: {', '.join(ids)}",
        f"- Reserve/confirm with: python3 {toolkit / 'scripts' / 'orchestrate.py'} claim {engagement} "
        f"{ids[0].rsplit('-', 1)[0]} --count {len(ids)} --for {args.agent}",
        f"- Finding title language: {args.title_language}",
        "",
        "## Output contract",
        f"- Write one JSON object per line to {write_path}. Never write or append to "
        f"{engagement / 'findings' / 'findings.jsonl'} directly; the orchestrator merges your file "
        "with `orchestrate.py collect`.",
        f"- Follow the schema at {findings_schema}. Use only your assigned finding IDs and cite valid "
        "ref_ids from the reference documents (or CUSTOM with justification in notes).",
        "- Evidence must be reproducible: cite engagement-relative files via `source_ref` "
        f"(e.g. {decompiled}/Foo.java:42 or {extracted}/AndroidManifest.xml:12) and/or copied artifacts "
        f"under {evidence}/<finding_id>/.",
        "- Put `status: \"candidate\"` and `final_severity: null`; the exploitation panel decides status.",
        "- If you need a tool or path that is missing, report the exact gap instead of guessing.",
        "",
        "## Per-finding panel runbook (for the orchestrating session)",
        "1. `orchestrate.py under-review <engagement> <id>` before spawning the prosecutor.",
        "2. Run prosecutor + skeptics in bounded batches (2-4 findings concurrently; 2 skeptics per "
        "candidate, 3 for critical/high), always spawning each finding's skeptics in parallel with "
        "unique labels.",
        "3. Write each skeptic verdict with `orchestrate.py skeptic-write` under its unique label; "
        "retries use fresh labels (a2, b2, ...).",
        "4. Never run `decide` without `check-panel` exiting 0; then `decide` and `consolidate`.",
        "5. Check progress with `orchestrate.py panel-status <engagement> [--json]`; Phase 4 is only "
        "done when every finding is terminal with a valid panel (or recorded low/info shortcut).",
        "",
    ]
    return "\n".join(lines)


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        artifact = root / "target" / "app.apk"
        artifact.parent.mkdir(parents=True)
        artifact.write_bytes(b"PK\x03\x04")
        engagement = root / "engagement-demo"
        (engagement / "findings").mkdir(parents=True)
        (engagement / "decompiled").mkdir()
        (engagement / "extracted").mkdir()
        args = argparse.Namespace(
            agent="webview-security-auditor", artifact=str(artifact),
            engagement=str(engagement), toolkit_dir=str(root / "toolkit"),
            ids="AND-WEB-001,AND-WEB-002", prefix=None, count=0,
            reference=None, title_language="pt-BR",
        )
        (root / "toolkit" / "references").mkdir(parents=True)
        (root / "toolkit" / "references" / "finding-schema.md").write_text("# schema\n", encoding="utf-8")
        (root / "toolkit" / "references" / "clipboard-webview-oauth.md").write_text("# web\n", encoding="utf-8")
        prompt = build_prompt(args)
        expected_paths = [
            str(artifact.resolve()), str(engagement.resolve()),
            str((engagement / "decompiled").resolve()),
            str((engagement / "extracted").resolve()),
            str((engagement / "findings" / "evidence").resolve()),
            str((engagement / "findings" / "by-agent" / "webview-security-auditor.jsonl").resolve()),
            str((engagement / "findings" / "findings.jsonl").resolve()),
            str((root / "toolkit").resolve()),
        ]
        ok = (all(path in prompt for path in expected_paths)
              and "AND-WEB-001..AND-WEB-002" in prompt
              and "AND-WEB-001, AND-WEB-002" in prompt
              and "Finding title language: pt-BR" in prompt
              and "Never run `decide` without `check-panel` exiting 0" in prompt)
        print(f"self-test [{'ok' if ok else 'FAIL'}] prompt builder emits absolute paths, ID range and runbook")
        if not ok:
            failures += 1

        args.ids = None
        args.prefix = "AND-WEB"
        args.count = 2
        (engagement / "findings" / "reservations.jsonl").write_text(json.dumps({
            "prefix": "AND-WEB", "agent": "webview-security-auditor",
            "ids": ["AND-WEB-001"], "count": 1}) + "\n", encoding="utf-8")
        prompt2 = build_prompt(args)
        ok = "AND-WEB-002..AND-WEB-003" in prompt2 and "AND-WEB-002, AND-WEB-003" in prompt2
        print(f"self-test [{'ok' if ok else 'FAIL'}] prompt builder computes next free IDs from reservations")
        if not ok:
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("agent", nargs="?", help="specialist agent id")
    parser.add_argument("--artifact", help="target artifact path")
    parser.add_argument("--engagement", help="engagement-<slug>/ directory")
    parser.add_argument("--ids", help="comma-separated assigned finding IDs")
    parser.add_argument("--prefix", help="ID prefix when computing next free IDs (with --count)")
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--reference", action="append", help="reference doc path/name (repeatable)")
    parser.add_argument("--title-language", default="en", choices=["en", "pt-BR"],
                        help="language for finding titles")
    parser.add_argument("--toolkit-dir", help="TOOLKIT_DIR (default: this checkout/bundle root)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.agent or not args.artifact or not args.engagement:
        parser.error("pass <agent> --artifact <path> --engagement <dir> and --ids or --prefix/--count")
    try:
        print(build_prompt(args))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
