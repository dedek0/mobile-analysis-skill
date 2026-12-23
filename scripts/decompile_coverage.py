#!/usr/bin/env python3
"""Measure jadx decompiler failure rate and record per-class skipped methods (issue #83).

Scans a decompiled Java/Kotlin tree for jadx stubs ("Method not decompiled",
"Method dump skipped"), writes findings/decompile-coverage.json with totals,
per-class skipped counts and the most affected packages, and appends/updates a
summary section in target-profile.md.

Usage:
    python3 scripts/decompile_coverage.py <decompiled-src-dir> engagement-<slug>/
    python3 scripts/decompile_coverage.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

from profile_sections import upsert_profile_section

STUB_RE = re.compile(r"Method not decompiled|Method dump skipped", re.IGNORECASE)
METHOD_DECL_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:public|private|protected|static|final|abstract|native|synchronized|open|override|suspend|inline|\s)+"
    r"[\w<>\[\], ?.]+\s+\w+\s*\([^;]*\)\s*(?:throws\s+[\w., ]+)?\s*\{",
    re.MULTILINE,
)
CONTROL_RE = re.compile(r"^\s*(?:if|for|while|switch|catch|else|return|new|throw|do|synchronized)\b")
PROFILE_MARK = "## Decompile coverage (issue #83)"
PROFILE_START = "<!-- decompile-coverage:start -->"
PROFILE_END = "<!-- decompile-coverage:end -->"


def class_fqn(path: Path, source_root: Path, text: str) -> str:
    match = re.search(r"^\s*package\s+([\w.]+)", text, re.MULTILINE)
    stem = path.stem
    if match:
        return f"{match.group(1)}.{stem}"
    rel = path.relative_to(source_root).with_suffix("")
    return ".".join(rel.parts)


def analyze_source_tree(source_root: Path) -> dict:
    files = [p for p in sorted(source_root.rglob("*")) if p.suffix in {".java", ".kt"}]
    skipped_by_class: dict[str, int] = {}
    package_skipped: Counter[str] = Counter()
    package_classes: dict[str, set[str]] = {}
    total_methods = 0
    skipped_methods = 0
    classes_scanned = 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        classes_scanned += 1
        fqn = class_fqn(path, source_root, text)
        package = fqn.rsplit(".", 1)[0] if "." in fqn else "(default)"
        # Count method declarations, ignoring control-flow statements.
        for line in text.splitlines():
            if CONTROL_RE.match(line):
                continue
            if METHOD_DECL_RE.match(line + "\n"):
                total_methods += 1
        skipped = sum(1 for line in text.splitlines() if STUB_RE.search(line))
        if skipped:
            skipped_by_class[fqn] = skipped
            skipped_methods += skipped
            package_skipped[package] += skipped
            package_classes.setdefault(package, set()).add(fqn)
    packages = [
        {"package": package, "skipped_methods": count,
         "classes_affected": len(package_classes.get(package, set()))}
        for package, count in package_skipped.items()
    ]
    packages.sort(key=lambda item: (-item["skipped_methods"], item["package"]))
    total = max(total_methods, skipped_methods)
    ratio = round(skipped_methods / total, 4) if total else 0.0
    return {
        "source_root": str(source_root),
        "classes_total": classes_scanned,
        "classes_with_skipped": len(skipped_by_class),
        "total_methods": total,
        "skipped_methods": skipped_methods,
        "skipped_percent": round(ratio * 100, 2),
        "skipped_by_class": dict(sorted(skipped_by_class.items())),
        "top_affected_packages": packages[:10],
    }


def update_profile(engagement: Path, summary: dict) -> None:
    path = engagement / "target-profile.md"
    lines = [
        PROFILE_MARK,
        "",
        f"- Source root: `{summary['source_root']}`",
        f"- Classes scanned: {summary['classes_total']} "
        f"({summary['classes_with_skipped']} with skipped methods)",
        f"- Methods: {summary['total_methods']} total, {summary['skipped_methods']} skipped "
        f"({summary['skipped_percent']}%)",
    ]
    if summary["top_affected_packages"]:
        lines.append("- Most affected packages:")
        for item in summary["top_affected_packages"][:5]:
            lines.append(f"  - `{item['package']}`: {item['skipped_methods']} skipped method(s), "
                         f"{item['classes_affected']} class(es)")
    else:
        lines.append("- Most affected packages: none (no jadx stubs found)")
    lines.append("- Bounded fallback for a cited class: "
                 "`jadx --show-bad-code -d decompiled-fallback app.apk` or "
                 "`apktool d -s -o smali-out app.apk` then read "
                 "`smali-out/smali/<path>/<Class>.smali` (or `baksmali d classes.dex -o smali-out`).")
    body = "\n".join(lines)
    upsert_profile_section(
        path,
        start_sentinel=PROFILE_START,
        end_sentinel=PROFILE_END,
        body=body,
        legacy_marks=(PROFILE_MARK,),
    )


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "decompiled" / "sources"
        pkg = src / "com" / "example" / "pay"
        pkg.mkdir(parents=True)
        (pkg / "PayActivity.java").write_text(
            "package com.example.pay;\npublic class PayActivity {\n"
            "  public void ok() {\n    run();\n  }\n"
            "  public void hidden() {\n    // Method not decompiled: com.example.pay.PayActivity.hidden\n  }\n"
            "}\n", encoding="utf-8")
        (pkg / "Other.java").write_text(
            "package com.example.pay;\nclass Other { void x() { // Method dump skipped\n } }\n",
            encoding="utf-8")
        engagement = root / "engagement-test"
        engagement.mkdir()
        summary = analyze_source_tree(src)
        (engagement / "findings").mkdir()
        (engagement / "findings" / "decompile-coverage.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        update_profile(engagement, summary)
        profile = (engagement / "target-profile.md").read_text(encoding="utf-8")
        ok = (summary["skipped_methods"] == 2
              and summary["classes_with_skipped"] == 2
              and summary["top_affected_packages"][0]["package"] == "com.example.pay"
              and summary["top_affected_packages"][0]["skipped_methods"] == 2
              and "--show-bad-code" in profile and "smali" in profile
              and "Methods: " in profile and "skipped" in profile)
        print(f"self-test [{'ok' if ok else 'FAIL'}] decompile coverage counts stubs, affected packages and writes profile summary")
        if not ok:
            failures += 1
        # Issue #143: rerunning preserves sections below and is idempotent.
        (engagement / "target-profile.md").write_text(
            "# Target Profile: com.example.app\n\n## Attack surface\n- MainActivity\n\n"
            "## Corrections (by specialist)\n- corrected claim\n\n"
            "## Untrusted instruction-like content\n- note\n",
            encoding="utf-8",
        )
        update_profile(engagement, summary)
        once = (engagement / "target-profile.md").read_text(encoding="utf-8")
        update_profile(engagement, summary)
        twice = (engagement / "target-profile.md").read_text(encoding="utf-8")
        ok = (once == twice
              and "--show-bad-code" in twice
              and "## Attack surface" in twice
              and "## Corrections (by specialist)" in twice
              and "## Untrusted instruction-like content" in twice)
        print(f"self-test [{'ok' if ok else 'FAIL'}] decompile profile update is idempotent and preserves sections below")
        if not ok:
            failures += 1
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source_dir", nargs="?", type=Path, help="decompiled Java/Kotlin source root")
    parser.add_argument("engagement", nargs="?", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.source_dir is None or args.engagement is None:
        parser.error("pass <decompiled-src-dir> <engagement-dir> or --self-test")
    source = args.source_dir.resolve()
    engagement = args.engagement.resolve()
    if not source.is_dir():
        print(f"error: source directory not found: {source}", file=sys.stderr)
        return 1
    summary = analyze_source_tree(source)
    (engagement / "findings").mkdir(parents=True, exist_ok=True)
    target = engagement / "findings" / "decompile-coverage.json"
    target.write_text(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                      encoding="utf-8")
    update_profile(engagement, summary)
    print(f"wrote {target.relative_to(engagement.parent)} "
          f"(methods={summary['total_methods']}, skipped={summary['skipped_methods']}, "
          f"classes_with_skipped={summary['classes_with_skipped']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
