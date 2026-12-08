#!/usr/bin/env python3
"""Write findings/decision-summary.json: the decision fields of every finding, one object each.

The report-synthesizer has no Bash and reads files with a line-length cap, so a long
`findings.jsonl` record can hide the fields it needs for the report (status, final
severity, CVSS vector). This script reads the full JSONL with Python, keeps only the
fields the report needs, and writes them to a small JSON file the synthesizer can read
in one piece. It never changes a verdict: it copies the values exactly as recorded.

Usage:
    python3 scripts/decision_summary.py engagement-<slug>/
    python3 scripts/decision_summary.py engagement-<slug>/findings/
    python3 scripts/decision_summary.py engagement-<slug>/findings/findings.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss31  # noqa: E402
from orchestrate import parse_scope, read_phases  # noqa: E402  (single source of truth)

FIELDS = [
    "finding_id",
    "title",
    "platform",
    "status",
    "severity_initial",
    "final_severity",
    "attacker_model",
    "cwe",
    "cvss_vector",
    "masvs",
    "ref_ids",
    "confidence_initial",
    "agent",
    "component",
]


def resolve_engagement(arg: Path) -> Path:
    """Resolve an engagement dir, also accepting ``findings/`` or ``findings.jsonl``."""
    resolved = arg.resolve()
    if resolved.is_file() and resolved.name == "findings.jsonl" and resolved.parent.name == "findings":
        return resolved.parent.parent
    if resolved.is_dir() and resolved.name == "findings" and (resolved / "findings.jsonl").exists():
        return resolved.parent
    return resolved


def build(engagement: Path) -> list[dict]:
    source = engagement / "findings" / "findings.jsonl"
    rows: list[dict] = []
    for line_no, raw in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        record = json.loads(raw)
        row = {field: record.get(field) for field in FIELDS}
        vector = row.get("cvss_vector")
        try:
            row["cvss_score"] = cvss31.base_score(vector) if vector else None
        except ValueError:
            row["cvss_score"] = None
        row["transcript"] = (
            f"exploitation/{row['finding_id']}.md"
            if (engagement / "exploitation" / f"{row['finding_id']}.md").exists()
            else None
        )
        rows.append(row)
    return rows


def phase_ledger(engagement: Path) -> dict[str, dict]:
    """Last recorded state per phase (issue #13 coverage ledger)."""
    states: dict[str, dict] = {}
    for rec in read_phases(engagement):
        states[rec.get("phase", "?")] = {"state": rec.get("state"), "by": rec.get("by", "")}
    return states


def build_coverage_summary(engagement: Path, rows: list[dict]) -> dict:
    """One small file the report synthesizer renders as the coverage attestation.

    Everything here is copied from the recorded state (scope.md, preflight.json,
    findings/phases.jsonl, findings.jsonl `agent` fields) — never from prose.
    """
    fields = parse_scope(engagement) or {}
    preflight_path = engagement / "preflight.json"
    preflight = None
    if preflight_path.exists():
        try:
            preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            preflight = None

    ledger = phase_ledger(engagement)
    routing = (preflight or {}).get("routing", {})
    specialists_ran = {str(rec.get("by", "")) for rec in read_phases(engagement)
                       if rec.get("phase") == "specialists" and rec.get("state") == "done"}

    required = [
        {
            "agent": agent,
            "state": "done" if agent in specialists_ran else "missing",
            "by": agent if agent in specialists_ran else None,
        }
        for agent in routing.get("required", [])
    ]

    return {
        "scope": {
            "coverage": fields.get("coverage") or "full-audit",
            "dynamic_testing": fields.get("dynamic testing") or "none",
            "targeted_concern": fields.get("targeted concern"),
        },
        "preflight": None if preflight is None else {
            "primary_stack": preflight.get("primary_stack"),
            "platform": preflight.get("platform"),
            "missing_required_tools": preflight.get("missing_required", []),
            "allow_missing": bool(preflight.get("allow_missing")),
        },
        "phases": ledger,
        "required_specialists": required,
        "recommended_specialists": routing.get("recommended", []),
        "not_applicable": routing.get("not_applicable", []),
        "orchestrator_authored_findings": [
            row["finding_id"] for row in rows
            if str(row.get("agent", "")).lower().startswith("orchestrator")
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("engagement", type=Path, help="engagement-<slug>/ directory")
    args = parser.parse_args()

    engagement = resolve_engagement(args.engagement)
    source = engagement / "findings" / "findings.jsonl"
    if not source.exists():
        print("error: findings/findings.jsonl not found", file=sys.stderr)
        print(f"  tried: {source}", file=sys.stderr)
        print(f"  engagement: {engagement} (from argument {str(args.engagement)!r})", file=sys.stderr)
        print("  pass the engagement directory (or its findings/ dir / findings.jsonl) so the path resolves.",
              file=sys.stderr)
        return 1

    rows = build(engagement)
    target = engagement / "findings" / "decision-summary.json"
    target.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {target.relative_to(engagement.parent)} ({len(rows)} finding(s))")

    coverage = build_coverage_summary(engagement, rows)
    coverage_target = engagement / "findings" / "coverage-summary.json"
    coverage_target.write_text(json.dumps(coverage, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {coverage_target.relative_to(engagement.parent)} "
          f"(coverage={coverage['scope']['coverage']}, "
          f"required={len(coverage['required_specialists'])})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
