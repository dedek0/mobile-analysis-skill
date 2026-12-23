#!/usr/bin/env python3
"""Single source of truth for complementary skill bundles (issue #121).

``BUNDLES`` is an explicit allow-list keyed by bundle directory name under
``skills/``. Each entry records the default pre-pass meta filename and script;
``orchestrate.py`` uses it for ``prepass:<bundle>`` ledger validation and
``build_report_model.py`` uses :func:`declared_bundles` for the report scope.
``install.py`` copies this runtime module into every installed bundle, so the
installed copies resolve their sibling bundle metadata from their own scripts
directory with no repository checkout required.

Adding a bundle means: create ``skills/<id>/SKILL.md`` (and optional
``scripts/*.py`` pre-pass), register it here, run ``bundles.py --self-test``
and the CI install loop will pick it up automatically.

Usage:
    python3 scripts/bundles.py --self-test
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Explicit registry of complementary bundles (base skill is implicit).
BUNDLES: dict[str, dict[str, str]] = {
    "race-condition-scan": {
        "meta": "race-candidates.meta.json",
        "prepass": "race_scan.py",
    },
    "rasp-bypass-scan": {
        "meta": "rasp-candidates.meta.json",
        "prepass": "rasp_scan.py",
    },
    "native-lib-recon": {
        "meta": "native-libs.meta.json",
        "prepass": "elf_fingerprint.py",
    },
    "sdk-audit": {
        "meta": "sdk-inventory.meta.json",
        "prepass": "sdk_inventory.py",
    },
    "api-surface-scan": {
        "meta": "api-surface.meta.json",
        "prepass": "surface_scan.py",
    },
}
BASE_BUNDLE = "mobile-analysis-skill"
SCOPE_KEYS = {"bundle", "bundles", "declared bundles", "targeted concern", "in scope"}
SCOPE_LINE = re.compile(r"^-\s*([^:]+?)\s*:\s*(.*)$")


def bundle_meta_path(engagement: Path, bundle: str) -> Path | None:
    """Return the default findings/<meta> path for a registered bundle."""
    entry = BUNDLES.get(bundle)
    if not entry or not entry.get("meta"):
        return None
    return Path(engagement) / "findings" / entry["meta"]


def declared_bundles(scope: str | Path) -> list[str]:
    """Return registered bundles declared in scope.md (or scope text).

    Keys: bundle, bundles, declared bundles, targeted concern, in scope.
    The bundle id is matched case-insensitively as a substring of the value;
    whitespace before the colon is accepted (``- Bundle : sdk-audit``).
    """
    if isinstance(scope, Path):
        if not scope.exists():
            return []
        try:
            text = scope.read_text(encoding="utf-8")
        except OSError:
            return []
    else:
        text = str(scope)
    declared: set[str] = set()
    for line in text.splitlines():
        match = SCOPE_LINE.match(line)
        if not match:
            continue
        key = match.group(1).strip().lower()
        if key not in SCOPE_KEYS:
            continue
        value = match.group(2).strip().lower()
        for bundle in BUNDLES:
            if bundle.lower() in value:
                declared.add(bundle)
    return sorted(declared)


def registry_problems(root: Path = REPO_ROOT) -> list[str]:
    """Drift guard: disk bundles vs registry, and meta filenames vs scripts."""
    problems: list[str] = []
    skills_dir = root / "skills"
    if skills_dir.is_dir():
        disk_bundles = {
            path.parent.name
            for path in sorted(skills_dir.glob("*/SKILL.md"))
            if path.parent.name != BASE_BUNDLE
        }
        missing_from_registry = sorted(disk_bundles - set(BUNDLES))
        if missing_from_registry:
            problems.append(
                "bundle(s) on disk missing from scripts/bundles.py BUNDLES: "
                + ", ".join(missing_from_registry)
            )
        for bundle in sorted(BUNDLES):
            bundle_dir = skills_dir / bundle
            if not (bundle_dir / "SKILL.md").is_file():
                problems.append(f"registered bundle '{bundle}' has no skills/{bundle}/SKILL.md")
                continue
            entry = BUNDLES[bundle]
            meta = entry.get("meta")
            prepass = entry.get("prepass")
            script_dir = bundle_dir / "scripts"
            if prepass and not (script_dir / prepass).is_file():
                problems.append(
                    f"registered bundle '{bundle}' declares pre-pass script '{prepass}' "
                    f"but skills/{bundle}/scripts/{prepass} is missing"
                )
            if meta:
                candidates = list(script_dir.glob("*.py")) if script_dir.is_dir() else []
                if not any(meta in script.read_text(encoding="utf-8", errors="ignore") for script in candidates):
                    problems.append(
                        f"registered bundle '{bundle}' declares meta '{meta}' but no script under "
                        f"skills/{bundle}/scripts/ mentions it"
                    )
    return problems


def run_self_test() -> int:
    failures = 0
    sample = (
        "# Scope\n"
        "- Bundle: race-condition-scan\n"
        "- Bundles: sdk-audit, native-lib-recon, api-surface-scan\n"
        "- Targeted concern: RASP bypass (rasp-bypass-scan)\n"
        "- In scope: sdk-audit\n"
        "- Out of scope: none\n"
        "- Bundle : race-condition-scan\n"
    )
    expected = sorted(BUNDLES)
    got = declared_bundles(sample)
    ok = got == expected
    print(f"self-test [{'ok' if ok else 'FAIL'}] declared_bundles parses all scope keys and whitespace")
    if not ok:
        print(" ", got, "!=", expected)
        failures += 1

    ok = declared_bundles("# Scope\n- Target: app\n") == []
    print(f"self-test [{'ok' if ok else 'FAIL'}] declared_bundles ignores unrelated fields")
    if not ok:
        failures += 1

    ok = declared_bundles(REPO_ROOT / "scope-does-not-exist.md") == []
    print(f"self-test [{'ok' if ok else 'FAIL'}] declared_bundles tolerates a missing scope path")
    if not ok:
        failures += 1

    problems = registry_problems(REPO_ROOT)
    ok = not problems
    print(f"self-test [{'ok' if ok else 'FAIL'}] registry matches bundle directories and meta filenames")
    if not ok:
        for problem in problems:
            print(" ", problem)
        failures += 1

    # The installed layout still resolves sibling bundle metadata via this module.
    if (REPO_ROOT / "skills").is_dir():
        ok = all(bundle_meta_path(Path("/tmp/eng"), bundle) is not None for bundle in BUNDLES)
    else:
        ok = True
    print(f"self-test [{'ok' if ok else 'FAIL'}] bundle_meta_path resolves defaults for every registered bundle")
    if not ok:
        failures += 1
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
