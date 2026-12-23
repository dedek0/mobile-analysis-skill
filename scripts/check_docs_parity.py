#!/usr/bin/env python3
"""Check structural EN/PT-BR documentation parity (issue #123).

By default compares ``README.md`` and ``README.pt-BR.md``; extra pairs can be
added with ``--pairs a.md:b.md`` (repeatable). It is a structural/identity
check, never a prose-translation judge.

Checks (failures):
- code fences: count, language tags and order; bash/tree fence bodies compare
  after ignoring translated ``#`` comments (commands/flags must match);
- identity-bearing inline-code tokens (paths, commands/flags, script/file
  names, hyphen/underscore identifiers) multiset;
- links/URLs: non-local targets must match, local anchors are normalized to
  their heading ordinal (so translated anchors may differ), and the mutual
  README cross-link is allowed to point at the other language file;
- issue/PR references (``#NNN``) set;
- heading level sequence/count (heading text may be translated);
- markdown table row/column shape per table, in order.

Warnings only (do not fail):
- top-level list-item count differences (legitimate translation formatting);
- missing named entities (bundle names under ``skills/*/SKILL.md`` and agent
  ids under ``agents/*.md``) if any are absent from either document.

Allowed differences are deliberately small and documented here: localized
anchor slugs in links, the EN↔PT-BR README cross-link, and translated comments
inside bash/tree fences. Add new doc pairs with ``--pairs`` rather than
relaxing these checks; add an explicit allow-list entry only for a measured
identity-bearing difference that is intentional.

Usage:
    python3 scripts/check_docs_parity.py
    python3 scripts/check_docs_parity.py --pairs README.md:README.pt-BR.md
    python3 scripts/check_docs_parity.py --self-test
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PAIRS = [("README.md", "README.pt-BR.md")]
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
FENCE_RE = re.compile(r"^```(.*)$")
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
URL_RE = re.compile(r"https?://[^\s)>\]`]+")
ISSUE_REF_RE = re.compile(r"(?<![\w/])#(\d{3,4})\b")
INLINE_RE = re.compile(r"`([^`\n]+)`")
IDENTITY_FILE_RE = re.compile(
    r"\.(?:py|md|json|jsonl|ya?ml|html|txt|sh|xml|plist|cfg|js|ts|kt|swift|so|apk|ipa|svg|toml)$",
    re.IGNORECASE,
)
IDENTITY_HYPHEN_RE = re.compile(r"^(?:[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+|[a-z][a-z0-9]*(?:-[a-z0-9]+)+)$")
IDENTITY_UNDERSCORE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+$")


def slugify(text: str) -> str:
    text = re.sub(r"`([^`]*)`", r"\1", text).strip().lower()
    kept = "".join(ch for ch in text if ch.isalnum() or ch in " -_")
    return kept.replace(" ", "-")


def parse_headings(text: str) -> list[tuple[int, str]]:
    headings: list[tuple[int, str]] = []
    for line in text.splitlines():
        match = HEADING_RE.match(line)
        if match:
            headings.append((len(match.group(1)), slugify(match.group(2))))
    return headings


def parse_fences(text: str) -> list[dict]:
    fences: list[dict] = []
    current: dict | None = None
    for lineno, line in enumerate(text.splitlines(), 1):
        match = FENCE_RE.match(line)
        if match:
            if current is None:
                current = {"lang": match.group(1).strip(), "lines": [], "line": lineno}
            else:
                fences.append(current)
                current = None
        elif current is not None:
            current["lines"].append(line)
    if current is not None:
        fences.append(current)
    return fences


def normalize_fence(fence: dict) -> tuple[str, str]:
    lang = fence["lang"].lower()
    lines = fence["lines"]
    if lang in {"bash", "sh", "shell", "console"} or (not lang and any("├──" in l or "└──" in l for l in lines)):
        normalized = []
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            stripped = re.sub(r"\s+#.*$", "", line).rstrip()
            normalized.append(stripped)
        return lang, "\n".join(normalized)
    return lang, "\n".join(lines)


def identity_tokens(text: str) -> Counter:
    counts: Counter = Counter()
    for token in INLINE_RE.findall(text):
        token = token.strip()
        if is_identity_token(token):
            counts[token] += 1
    return counts


def is_identity_token(token: str) -> bool:
    if not token or " " in token:
        return False
    if token.startswith("--") or "/" in token or "\\" in token:
        return True
    if IDENTITY_FILE_RE.search(token):
        return True
    if IDENTITY_HYPHEN_RE.match(token):
        return True
    if IDENTITY_UNDERSCORE_RE.match(token):
        return True
    if re.match(r"^[A-Z][A-Z0-9]*-[A-Z0-9-]+$", token):
        return True
    return False


def parse_links(text: str, headings: list[tuple[int, str]]) -> tuple[list[str], list[str]]:
    slug_to_ordinal = {slug: idx for idx, (_, slug) in enumerate(headings)}
    normalized: list[str] = []
    problems: list[str] = []
    for target in LINK_RE.findall(text):
        if target.startswith("#"):
            anchor = target[1:]
            if anchor in slug_to_ordinal:
                normalized.append(f"#heading:{slug_to_ordinal[anchor]}")
            else:
                problems.append(f"local anchor {target} does not match any heading")
                normalized.append(target)
        elif target in {"README.md", "README.pt-BR.md"}:
            normalized.append("#README-cross-link")
        elif target.startswith("http://") or target.startswith("https://"):
            normalized.append(target.rstrip(".,;"))
        elif target.startswith("mailto:"):
            normalized.append(target)
        else:
            normalized.append(target)
    # Bare URLs not already inside a markdown link target.
    linked = set(LINK_RE.findall(text))
    for url in URL_RE.findall(text):
        clean = url.rstrip(".,;")
        if clean not in linked:
            normalized.append(clean)
    return normalized, problems


def parse_tables(text: str) -> list[tuple[int, int]]:
    tables: list[list[str]] = []
    current: list[str] = []
    for line in text.splitlines():
        if line.strip().startswith("|"):
            current.append(line)
        elif current:
            tables.append(current)
            current = []
    if current:
        tables.append(current)
    shapes: list[tuple[int, int]] = []
    for table in tables:
        widths = {len(re.split(r"(?<!\\)\|", row.strip().strip("|"))) for row in table}
        shapes.append((len(table), max(widths) if widths else 0))
    return shapes


def top_level_list_count(text: str) -> int:
    return sum(1 for line in text.splitlines() if re.match(r"^(?:[-*+]|\d+\.)\s+", line))


def issue_refs(text: str) -> set[str]:
    return set(ISSUE_REF_RE.findall(text))


def named_entities(root: Path) -> list[str]:
    entities: list[str] = []
    for skill in sorted((root / "skills").glob("*/SKILL.md")):
        entities.append(skill.parent.name)
    for agent in sorted((root / "agents").glob("*.md")):
        entities.append(agent.stem)
    return sorted(set(entities))


def compare_pair(left_path: Path, right_path: Path, entities: list[str] | None = None) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    left = left_path.read_text(encoding="utf-8")
    right = right_path.read_text(encoding="utf-8")

    lh = parse_headings(left)
    rh = parse_headings(right)
    if [level for level, _ in lh] != [level for level, _ in rh]:
        errors.append(
            f"heading level sequence differs: {len(lh)} vs {len(rh)} headings"
        )

    lf = parse_fences(left)
    rf = parse_fences(right)
    if len(lf) != len(rf):
        errors.append(f"code fence count differs: {len(lf)} vs {len(rf)}")
    else:
        for index, (a, b) in enumerate(zip(lf, rf), 1):
            if a["lang"].lower() != b["lang"].lower():
                errors.append(f"fence #{index} language differs: {a['lang']!r} vs {b['lang']!r}")
                continue
            la, ba = normalize_fence(a)
            lb, bb = normalize_fence(b)
            if ba != bb:
                errors.append(f"fence #{index} ({a['lang'] or 'plain'}) body differs after comment normalization")

    lt = identity_tokens(left)
    rt = identity_tokens(right)
    for token, count in sorted((lt - rt).items()):
        errors.append(f"inline-code token only/more in {left_path.name}: {token!r} (+{count})")
    for token, count in sorted((rt - lt).items()):
        errors.append(f"inline-code token only/more in {right_path.name}: {token!r} (+{count})")

    llinks, lproblems = parse_links(left, lh)
    rlinks, rproblems = parse_links(right, rh)
    for problem in lproblems:
        errors.append(f"{left_path.name}: {problem}")
    for problem in rproblems:
        errors.append(f"{right_path.name}: {problem}")
    if Counter(llinks) != Counter(rlinks):
        for target, count in sorted((Counter(llinks) - Counter(rlinks)).items()):
            errors.append(f"link only/more in {left_path.name}: {target} (+{count})")
        for target, count in sorted((Counter(rlinks) - Counter(llinks)).items()):
            errors.append(f"link only/more in {right_path.name}: {target} (+{count})")

    lrefs = issue_refs(left)
    rrefs = issue_refs(right)
    if lrefs != rrefs:
        errors.append(f"issue/PR references differ: only-left={sorted(lrefs - rrefs)} only-right={sorted(rrefs - lrefs)}")

    lshape = parse_tables(left)
    rshape = parse_tables(right)
    if lshape != rshape:
        errors.append(f"table shapes differ: {lshape} vs {rshape}")

    llist = top_level_list_count(left)
    rlist = top_level_list_count(right)
    if llist != rlist:
        warnings.append(f"top-level list item count differs (formatting): {llist} vs {rlist}")

    if entities:
        for entity in entities:
            if entity not in left:
                warnings.append(f"named entity missing from {left_path.name}: {entity}")
            if entity not in right:
                warnings.append(f"named entity missing from {right_path.name}: {entity}")

    return errors, warnings


def check_pairs(pairs: list[tuple[Path, Path]], entities: list[str] | None = None) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    for left, right in pairs:
        if not left.is_file():
            errors.append(f"missing file: {left}")
            continue
        if not right.is_file():
            errors.append(f"missing file: {right}")
            continue
        pair_errors, pair_warnings = compare_pair(left, right, entities)
        errors.extend(f"{left.name} <-> {right.name}: {error}" if not error.startswith(
            (left.name, right.name)) else error for error in pair_errors)
        warnings.extend(f"{left.name} <-> {right.name}: {warning}" for warning in pair_warnings)
    return errors, warnings


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        base = "# Title\n\n## Section\n\n- item\n\n```bash\npython3 script.py run --flag\n# translated comment\n```\n"
        good = "# Título\n\n## Seção\n\n- item traduzido\n\n```bash\npython3 script.py run --flag\n# comentário traduzido\n```\n"
        a = root / "a.md"
        b = root / "b.md"
        a.write_text(base, encoding="utf-8")
        b.write_text(good, encoding="utf-8")
        errors, warnings = compare_pair(a, b)
        ok = not errors
        print(f"self-test [{'ok' if ok else 'FAIL'}] equivalent docs with translated prose/comments pass")
        if not ok:
            print(" ", errors)
            failures += 1

        # Missing command fails.
        b.write_text(good.replace("--flag", "--other"), encoding="utf-8")
        errors, _ = compare_pair(a, b)
        ok = any("fence" in e for e in errors)
        print(f"self-test [{'ok' if ok else 'FAIL'}] altered code fence fails")
        if not ok:
            print(" ", errors)
            failures += 1

        # Missing issue reference fails.
        a.write_text(base + "\nSee issue #123.\n", encoding="utf-8")
        b.write_text(good, encoding="utf-8")
        errors, _ = compare_pair(a, b)
        ok = any("issue/PR references" in e for e in errors)
        print(f"self-test [{'ok' if ok else 'FAIL'}] changed issue number fails")
        if not ok:
            print(" ", errors)
            failures += 1

        # Structure difference fails (missing table row).
        a.write_text(base + "\n| A | B |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n", encoding="utf-8")
        b.write_text(good + "\n| A | B |\n|---|---|\n| 1 | 2 |\n", encoding="utf-8")
        errors, _ = compare_pair(a, b)
        ok = any("table shapes" in e for e in errors)
        print(f"self-test [{'ok' if ok else 'FAIL'}] missing table row fails")
        if not ok:
            print(" ", errors)
            failures += 1

        # Translated heading text passes, localized anchor normalizes by heading ordinal.
        a.write_text("# Title\n## Installation\n[go](#installation)\n", encoding="utf-8")
        b.write_text("# Título\n## Instalação\n[ir](#instalação)\n", encoding="utf-8")
        errors, _ = compare_pair(a, b)
        ok = not errors
        print(f"self-test [{'ok' if ok else 'FAIL'}] translated headings and localized anchors pass")
        if not ok:
            print(" ", errors)
            failures += 1

        # Missing file has clear error.
        errors, _ = check_pairs([(a, root / "missing.md")])
        ok = any("missing file" in e for e in errors)
        print(f"self-test [{'ok' if ok else 'FAIL'}] missing file is reported clearly")
        if not ok:
            print(" ", errors)
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--pairs", action="append", help="extra pair as left.md:right.md (repeatable)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--quiet", action="store_true", help="suppress warnings")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    root = args.root.resolve()
    pair_specs: list[tuple[str, str]] = []
    if args.pairs:
        for spec in args.pairs:
            if ":" not in spec:
                parser.error(f"--pairs expects left:right, got {spec!r}")
            pair_specs.append(tuple(spec.split(":", 1)))
    else:
        pair_specs = DEFAULT_PAIRS
    pairs = [
        (root / left, root / right) if not Path(left).is_absolute() else (Path(left), Path(right))
        for left, right in pair_specs
    ]
    entities = named_entities(root) if root.is_dir() else None
    errors, warnings = check_pairs(pairs, entities)
    if args.json:
        import json
        print(json.dumps({"errors": errors, "warnings": warnings}, indent=2, ensure_ascii=False))
    else:
        for error in errors:
            print(f"MISMATCH {error}")
        if not args.quiet:
            for warning in warnings:
                print(f"WARN {warning}")
        print(f"{'OK' if not errors else 'FAIL'} ({len(errors)} error(s), {len(warnings)} warning(s))")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
