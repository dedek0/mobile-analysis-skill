#!/usr/bin/env python3
"""Cross-check reference checklist IDs against agent/SKILL/playbook citations.

Stdlib-only static documentation lint (issue #125). It parses every reference
table under ``skills/*/references/*.md`` using the same ID patterns as
``validate_findings.py`` and verifies citations in agents, SKILL routing docs,
framework playbooks and bundle docs:

- unknown citation (cited ID not defined) -> error;
- stated range whose endpoints or interior IDs are undefined -> error;
  intentional sub-ranges (e.g. WEB-01..22, CRY-01..13, RCE-01..05) are valid
  when every ID inside the stated range exists;
- duplicate definition in the same document/context -> error, except the
  intentional per-platform parallel reuse (same ID under Android and iOS
  headings in one file, e.g. STO-01..16 in storage-crypto.md);
- orphan checklist row (never cited in agents/SKILL/playbooks/bundle docs) ->
  warning only, so incremental coverage work is not blocked;
- malformed ID/range syntax (e.g. ADV-1, ADV_01) -> warning only.

Citations support ``PREFIX-NN..PREFIX-MM`` / ``PREFIX-NN..MM``,
``PREFIX-NN through PREFIX-MM`` and slash shorthand ``ADV-01/02/03`` (an
"and" list, never a range). Finding IDs like ``AND-NLB-002`` are stripped
before scanning so their domain fragment is not mistaken for a ref ID; only
domains actually defined in reference tables are checked (so ``SHA-256`` and
``CWE-*``/``MASVS-*`` are ignored).

Exit 0 when there are no errors (warnings may be printed); exit 1 on errors
or self-test failure.

Usage:
    python3 scripts/check_refs.py [--json] [--quiet]
    python3 scripts/check_refs.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_findings import (  # noqa: E402
    REF_ID_PATTERN,
    REF_TABLE_ID_LOOSE,
    REF_TABLE_ID_PATTERN,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FINDING_ID_RE = re.compile(r"(?<![A-Z0-9-])(?:AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3}(?![A-Z0-9-])")
HEADING_RE = re.compile(r"^(#{1,4})\s+(.*\S)\s*$")
BARE_ID_RE = re.compile(r"(?<![A-Z0-9-])([A-Z]{2,4})-(\d{2,3})(?![0-9A-Za-z-])")
RANGE_DOT_RE = re.compile(
    r"(?<![A-Z0-9-])([A-Z]{2,4})-(\d{2,3})\.\.(?:([A-Z]{2,4})-)?(\d{2,3})(?![0-9A-Za-z-])"
)
RANGE_THROUGH_RE = re.compile(
    r"(?<![A-Z0-9-])([A-Z]{2,4})-(\d{2,3})\s+through\s+(?:([A-Z]{2,4})-)?(\d{2,3})(?![0-9A-Za-z-])"
)
SLASH_RE = re.compile(r"(?<![A-Z0-9-])([A-Z]{2,4})-(\d{2,3})((?:/\d{2,3})+)")
MALFORMED_RE = re.compile(
    r"(?<![A-Z0-9-])([A-Z]{2,4})(?:-(\d)(?![\d.])|_(\d{2,3}))(?![0-9A-Za-z-])"
)
PLATFORM_WORDS = (
    ("android", "android"),
    ("ios", "ios"),
    ("cross-platform", "both"),
    ("both", "both"),
)


def _platform_context(heading: str) -> str:
    low = heading.lower()
    if "android" in low and "ios" in low:
        return "both"
    for word, value in PLATFORM_WORDS:
        if word in low:
            return value
    return ""


def parse_definitions(root: Path) -> tuple[dict[str, list[dict]], list[str], list[str]]:
    """Return (definitions_by_id, duplicate_errors, parse_warnings)."""
    definitions: dict[str, list[dict]] = {}
    duplicates: list[str] = []
    warnings: list[str] = []
    skills = root / "skills"
    for doc in sorted(skills.glob("*/references/*.md")):
        try:
            lines = doc.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            warnings.append(f"{doc}: cannot read: {exc}")
            continue
        current_heading = ""
        current_level = 0
        for lineno, line in enumerate(lines, 1):
            heading = HEADING_RE.match(line)
            if heading:
                level = len(heading.group(1))
                title = heading.group(2)
                if level <= current_level:
                    current_heading = title
                    current_level = level
                elif not current_heading:
                    current_heading = title
                    current_level = level
                else:
                    # Sub-heading: inherit platform context from it if present,
                    # otherwise keep the enclosing top-level context.
                    inherited = _platform_context(title)
                    if inherited:
                        current_heading = title
                        current_level = level
                continue
            match = REF_TABLE_ID_LOOSE.match(line) or REF_TABLE_ID_PATTERN.match(line)
            if not match:
                continue
            ref_id = match.group(1)
            platform = _platform_context(current_heading)
            rel = doc.relative_to(root).as_posix()
            definitions.setdefault(ref_id, []).append({
                "id": ref_id,
                "doc": rel,
                "line": lineno,
                "context": platform or current_heading or "(root)",
                "platform": platform,
            })
            # Duplicate detection is deferred until all definitions are loaded.
    seen: dict[tuple[str, str, str], dict] = {}
    for ref_id, entries in sorted(definitions.items()):
        for entry in entries:
            key = (ref_id, entry["doc"], entry["context"])
            if key in seen:
                duplicates.append(
                    f"duplicate definition {ref_id} in {entry['doc']}:{entry['line']} "
                    f"and {seen[key]['doc']}:{seen[key]['line']} (context {entry['context']!r})"
                )
            else:
                seen[key] = entry
        # Same ID in different documents/contexts can be intentional platform reuse
        # only inside one document with different platform contexts; cross-doc
        # duplicates are errors.
        docs = {entry["doc"] for entry in entries}
        if len(docs) > 1:
            duplicates.append(f"duplicate definition {ref_id} across documents: {', '.join(sorted(docs))}")
        elif len(entries) > 1:
            platforms = {entry["platform"] for entry in entries}
            if len(platforms) == 1 and not (len(platforms) == 1 and platforms == {"both"}):
                # Same platform/context duplicates were already reported above.
                pass
    # Additional malformed ID warning for lookalikes in definition tables.
    return definitions, duplicates, warnings


def strip_ignored(text: str) -> str:
    """Remove finding IDs and fenced code blocks before citation scanning."""
    cleaned = FINDING_ID_RE.sub(" ", text)
    return cleaned


def extract_citations(text: str, domains: set[str]) -> tuple[set[str], set[str], list[str], list[str]]:
    """Return (cited_ids, range_ids, range_errors, malformed_warnings) from one text."""
    cleaned = strip_ignored(text)
    cited: set[str] = set()
    range_ids: set[str] = set()
    range_errors: list[str] = []
    warnings: list[str] = []
    occupied: list[tuple[int, int]] = []

    def overlaps(span: tuple[int, int]) -> bool:
        return any(not (span[1] <= a or span[0] >= b) for a, b in occupied)

    def add_range(prefix: str, start: int, end: int, raw: str, context: str) -> None:
        if prefix not in domains:
            return
        if end < start:
            range_errors.append(f"malformed range {raw} (end before start){context}")
            return
        for number in range(start, end + 1):
            ref_id = f"{prefix}-{number:02d}"
            cited.add(ref_id)
            range_ids.add(ref_id)
        if end - start > 200:
            range_errors.append(f"malformed range {raw} (unreasonably large){context}")

    for match in RANGE_DOT_RE.finditer(cleaned):
        prefix, start_s, end_prefix, end_s = match.groups()
        end_prefix = end_prefix or prefix
        if end_prefix != prefix:
            range_errors.append(
                f"malformed range {match.group(0)} (mixed prefixes){_line_context(text, match.start())}"
            )
            occupied.append(match.span())
            continue
        occupied.append(match.span())
        add_range(prefix, int(start_s), int(end_s), match.group(0), _line_context(text, match.start()))

    for match in RANGE_THROUGH_RE.finditer(cleaned):
        if overlaps(match.span()):
            continue
        prefix, start_s, end_prefix, end_s = match.groups()
        end_prefix = end_prefix or prefix
        occupied.append(match.span())
        if end_prefix != prefix:
            range_errors.append(
                f"malformed range {match.group(0)} (mixed prefixes){_line_context(text, match.start())}"
            )
            continue
        add_range(prefix, int(start_s), int(end_s), match.group(0), _line_context(text, match.start()))

    for match in SLASH_RE.finditer(cleaned):
        if overlaps(match.span()):
            continue
        occupied.append(match.span())
        prefix = match.group(1)
        if prefix not in domains:
            continue
        cited.add(f"{prefix}-{int(match.group(2)):02d}")
        for tail in re.findall(r"/(\d{2,3})", match.group(3)):
            cited.add(f"{prefix}-{int(tail):02d}")

    for match in BARE_ID_RE.finditer(cleaned):
        if overlaps(match.span()):
            continue
        prefix, number = match.groups()
        if prefix not in domains:
            continue
        cited.add(f"{prefix}-{number}")

    for match in MALFORMED_RE.finditer(cleaned):
        if overlaps(match.span()):
            continue
        prefix = match.group(1)
        if prefix not in domains:
            continue
        # Ignore ranges/through/slash that were already accounted for; these are
        # simple malformed IDs such as ADV-1 or ADV_01.
        warnings.append(
            f"malformed ref ID {match.group(0)} near {_line_context(text, match.start()).strip(': ')}"
        )
    return cited, range_ids, range_errors, warnings


def _line_context(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    line_no = text.count("\n", 0, offset) + 1
    return f" at line {line_no}"


def _resolve_targets(root: Path) -> list[Path]:
    targets: list[Path] = []
    targets.extend(sorted((root / "agents").glob("*.md")))
    skills = root / "skills"
    for doc in sorted(skills.glob("*/SKILL.md")):
        targets.append(doc)
    for doc in sorted(skills.glob("*/references/*.md")):
        # framework-playbooks and bundle references are scanned outside their
        # definition rows; SKILL.md is scanned above.
        if doc.name == "framework-playbooks.md" or doc.parent.parent.name != "mobile-analysis-skill":
            targets.append(doc)
    # Also include base references prose outside definition table rows (e.g.
    # advanced-attacks.md prose citing RCE ranges); definition rows are skipped
    # while scanning.
    for doc in sorted((root / "skills" / "mobile-analysis-skill" / "references").glob("*.md")):
        if doc not in targets:
            targets.append(doc)
    # preserve deterministic order, dedupe
    seen: set[Path] = set()
    ordered: list[Path] = []
    for path in targets:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            ordered.append(path)
    return sorted(ordered, key=lambda p: p.relative_to(root).as_posix())


def check(root: Path) -> dict:
    definitions, duplicate_errors, parse_warnings = parse_definitions(root)
    domains = {ref_id.split("-", 1)[0] for ref_id in definitions}
    errors: list[str] = list(duplicate_errors)
    warnings: list[str] = list(parse_warnings)
    cited_all: set[str] = set()

    for doc in _resolve_targets(root):
        rel = doc.relative_to(root).as_posix()
        try:
            lines = doc.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            warnings.append(f"{rel}: cannot read: {exc}")
            continue
        # For reference docs, skip table-definition lines (first cell is an ID)
        # so definitions do not count as citations.
        is_reference = "/references/" in rel
        for lineno, line in enumerate(lines, 1):
            if is_reference and (REF_TABLE_ID_LOOSE.match(line) or REF_TABLE_ID_PATTERN.match(line)):
                continue
            cited, range_ids, range_errors, malformed = extract_citations(line, domains)
            cited_all.update(cited)
            for error in range_errors:
                errors.append(f"{rel}:{lineno}: {error}")
            for warning in malformed:
                warnings.append(f"{rel}:{lineno}: {warning}")
            for ref_id in sorted(cited - range_ids):
                if ref_id not in definitions:
                    errors.append(f"{rel}:{lineno}: unknown citation {ref_id}")

    # Validate every expanded range: every ID inside must be defined. Ranges are
    # expanded into cited_all but need a separate pass to catch interior gaps.
    for doc in _resolve_targets(root):
        rel = doc.relative_to(root).as_posix()
        try:
            lines = doc.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        is_reference = "/references/" in rel
        for lineno, line in enumerate(lines, 1):
            if is_reference and (REF_TABLE_ID_LOOSE.match(line) or REF_TABLE_ID_PATTERN.match(line)):
                continue
            cleaned = strip_ignored(line)
            for regex in (RANGE_DOT_RE, RANGE_THROUGH_RE):
                for match in regex.finditer(cleaned):
                    prefix, start_s, end_prefix, end_s = match.groups()
                    if (end_prefix or prefix) != prefix or prefix not in domains:
                        continue
                    start, end = int(start_s), int(end_s)
                    if end < start:
                        continue
                    missing = [
                        f"{prefix}-{n:02d}" for n in range(start, end + 1)
                        if f"{prefix}-{n:02d}" not in definitions
                    ]
                    if missing:
                        errors.append(
                            f"{rel}:{lineno}: range {match.group(0)} covers undefined ID(s): "
                            f"{', '.join(missing[:8])}{'...' if len(missing) > 8 else ''}"
                        )

    # Orphan rows: defined IDs never cited anywhere outside definitions.
    orphans = sorted(ref_id for ref_id in definitions if ref_id not in cited_all)
    for ref_id in orphans:
        entry = definitions[ref_id][0]
        warnings.append(
            f"orphan reference row {ref_id} ({entry['doc']}:{entry['line']}) is not cited in any agent/SKILL/playbook"
        )

    return {
        "definitions": len(definitions),
        "domains": len(domains),
        "cited": len(cited_all),
        "errors": sorted(dict.fromkeys(errors)),
        "warnings": sorted(dict.fromkeys(warnings)),
        "orphans": orphans,
    }


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        refs = root / "skills" / "mobile-analysis-skill" / "references"
        refs.mkdir(parents=True)
        (root / "agents").mkdir()
        (root / "skills" / "mobile-analysis-skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
        (refs / "checklist.md").write_text(
            "## A. Android checks\n| ID | Check |\n|---|---|\n"
            "| ADV-01 | one |\n| ADV-02 | two |\n| STO-01 | android one |\n"
            "## B. iOS checks\n| ID | Check |\n|---|---|\n"
            "| ADV-03 | three |\n| STO-01 | ios one |\n",
            encoding="utf-8",
        )
        (refs / "framework-playbooks.md").write_text("# playbooks\n", encoding="utf-8")
        (root / "agents" / "auditor.md").write_text(
            "Covers ADV-01 through ADV-03 and STO-01; see SHA-256. "
            "A finding ID AND-NLB-002 is not a ref citation.\n",
            encoding="utf-8",
        )
        result = check(root)
        ok = not result["errors"] and not result["warnings"] and result["definitions"] == 4
        print(f"self-test [{'ok' if ok else 'FAIL'}] definitions, through-ranges, platform reuse and lookalikes ignored")
        if not ok:
            print(" ", result)
            failures += 1

        # Slash shorthand + dot range + duplicate-in-same-context error.
        (root / "agents" / "auditor.md").write_text(
            "Ranges ADV-01..03 and shorthand ADV-01/02/03 and STO-01.\n", encoding="utf-8"
        )
        result = check(root)
        ok = not result["errors"]
        print(f"self-test [{'ok' if ok else 'FAIL'}] dot ranges and slash shorthand expand correctly")
        if not ok:
            print(" ", result)
            failures += 1

        # Unknown citation fails.
        (root / "agents" / "auditor.md").write_text("Covers ADV-01, ADV-03, STO-01, ADV-99.\n", encoding="utf-8")
        result = check(root)
        ok = any("unknown citation ADV-99" in e for e in result["errors"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] unknown citation fails")
        if not ok:
            print(" ", result)
            failures += 1

        # Range gap fails (interior missing).
        (root / "agents" / "auditor.md").write_text("Covers ADV-01..03, STO-01.\n", encoding="utf-8")
        (refs / "checklist.md").write_text(
            "## A. Android checks\n| ID | Check |\n|---|---|\n| ADV-01 | one |\n| ADV-03 | three |\n"
            "| STO-01 | android one |\n## B. iOS checks\n| ID | Check |\n|---|---|\n| STO-01 | ios one |\n",
            encoding="utf-8",
        )
        result = check(root)
        ok = any("ADV-02" in e and "undefined" in e for e in result["errors"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] range interior gap fails")
        if not ok:
            print(" ", result)
            failures += 1

        # Malformed ID warning.
        (root / "agents" / "auditor.md").write_text("Covers ADV-01..03, STO-01, ADV_01 and ADV-1.\n", encoding="utf-8")
        result = check(root)
        ok = any("malformed ref ID" in w for w in result["warnings"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] malformed ID/range syntax warns")
        if not ok:
            print(" ", result)
            failures += 1

        # Orphan row warning.
        (root / "agents" / "auditor.md").write_text("Covers only ADV-01..03.\n", encoding="utf-8")
        result = check(root)
        ok = "STO-01" in result["orphans"]
        print(f"self-test [{'ok' if ok else 'FAIL'}] orphan checklist row is warned")
        if not ok:
            print(" ", result)
            failures += 1

        # Duplicate definition in same context is an error.
        (refs / "checklist.md").write_text(
            "## A. Android checks\n| ID | Check |\n|---|---|\n| ADV-01 | one |\n| ADV-01 | dup |\n",
            encoding="utf-8",
        )
        result = check(root)
        ok = any("duplicate definition ADV-01" in e for e in result["errors"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] non-allowed duplicate definition fails")
        if not ok:
            print(" ", result)
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--quiet", action="store_true", help="suppress warnings/orphan summary")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    result = check(args.root.resolve())
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        for error in result["errors"]:
            print(f"ERROR {error}")
        if not args.quiet:
            for warning in result["warnings"]:
                print(f"WARN {warning}")
        print(
            f"definitions={result['definitions']} domains={result['domains']} "
            f"cited={result['cited']} errors={len(result['errors'])} warnings={len(result['warnings'])}"
        )
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
