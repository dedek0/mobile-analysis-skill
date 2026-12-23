#!/usr/bin/env python3
"""Write findings/decision-summary.json: decision fields plus distinct/merged counts.

The report-synthesizer has no Bash and reads files with a line-length cap, so a long
`findings.jsonl` record can hide the fields it needs for the report (status, final
severity, CVSS vector). This script reads the full JSONL with Python, keeps only the
fields the report needs, and writes them to a small JSON file the synthesizer can read
in one piece. It never changes a verdict: it copies the values exactly as recorded.

Issue #60: merged records carry a structural `merged_into` pointer (with a prose
fallback for engagements created before the field existed), and the summary computes
`records_total`, `merged_count`, `distinct_count`, `distinct_counts` (excluding
merged records) and `canonicals` so report consumers never parse `final_rating_reason`.

Issue #84 (option B): a `false-positive` record keeps `final_severity` as the
hypothetical severity it would have had if real (exposed as `severity_if_real` on
the row). False positives are excluded from `distinct_counts.final_severity` and
every severity count / distribution / top-risk ranking; they appear only in the
report's Appendix A with their defeating fact.

Usage:
    python3 scripts/decision_summary.py engagement-<slug>/
    python3 scripts/decision_summary.py engagement-<slug>/findings/
    python3 scripts/decision_summary.py engagement-<slug>/findings/findings.jsonl
    python3 scripts/decision_summary.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss31  # noqa: E402
from orchestrate import parse_scope, read_phases  # noqa: E402  (single source of truth)
from validate_findings import cvss_consistency_issues  # noqa: E402  (issue #81 flags)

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
    "merged_into",
    "final_rating_reason",
    "notes",
    "attribution",
    "control_family",
]

# Defensive: findings.jsonl should already carry merged_into after the issue #60
# change, but old engagements only have the prose reason. Derive the pointer.
PROSE_FALLBACK_RE = re.compile(r"^merged into\s+((?:AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3})(?:\b|$)")


def derived_merged_into(record: dict) -> str | None:
    """Return the canonical id from merged_into, or from the legacy prose reason."""
    value = record.get("merged_into")
    if isinstance(value, str) and value.strip():
        return value.strip()
    reason = str(record.get("final_rating_reason") or "").strip()
    match = PROSE_FALLBACK_RE.match(reason)
    return match.group(1) if match else None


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
        row["merged_into"] = derived_merged_into(record)
        row["evidence_count"] = len(record.get("evidence") or [])
        row["counted"] = row["merged_into"] is None
        row["severity_if_real"] = (
            row.get("final_severity") if row.get("status") == "false-positive" else None
        )
        row["counted_in_severity_counts"] = (
            row["merged_into"] is None and row.get("status") != "false-positive"
        )
        vector = row.get("cvss_vector")
        try:
            row["cvss_score"] = cvss31.base_score(vector) if vector else None
        except ValueError:
            row["cvss_score"] = None
        row["cvss_band"] = (
            cvss31.severity_band(row["cvss_score"]) if row["cvss_score"] is not None else None
        )
        row["cvss_flags"] = [
            {"code": code, "message": message}
            for code, message in cvss_consistency_issues(record)
        ]
        row["transcript"] = (
            f"exploitation/{row['finding_id']}.md"
            if (engagement / "exploitation" / f"{row['finding_id']}.md").exists()
            else None
        )
        rows.append(row)
    return rows


def summarize(rows: list[dict]) -> dict:
    """Compute the issue #60 structural merge/distinct summary over decision rows."""
    distinct = [row for row in rows if not row.get("merged_into")]
    canonicals: dict[str, list[str]] = {}
    for row in rows:
        canonical = row.get("merged_into")
        if canonical:
            canonicals.setdefault(canonical, []).append(str(row.get("finding_id")))
    for canonical in canonicals:
        canonicals[canonical].sort()
    status_counts = Counter(row.get("status") for row in distinct)
    # Issue #84: false positives have no finding severity; their final_severity is
    # only the hypothetical severity_if_real shown in Appendix A.
    severity_counts = Counter(
        row.get("final_severity") or "unset"
        for row in distinct
        if row.get("status") != "false-positive"
    )
    return {
        "records_total": len(rows),
        "merged_count": len(rows) - len(distinct),
        "distinct_count": len(distinct),
        "distinct_counts": {
            "status": dict(sorted(status_counts.items())),
            "final_severity": dict(sorted(severity_counts.items())),
        },
        "canonicals": dict(sorted(canonicals.items())),
        "findings": rows,
    }


def phase_ledger(engagement: Path) -> dict[str, dict]:
    """Last recorded state per phase (issue #13 coverage ledger)."""
    states: dict[str, dict] = {}
    for rec in read_phases(engagement):
        entry = {"state": rec.get("state"), "by": rec.get("by", "")}
        meta = rec.get("meta")
        if isinstance(meta, dict):
            entry["input_mode"] = meta.get("input_mode", meta.get("manifest_mode"))
            entry["warnings"] = meta.get("warnings", [])
            entry["degraded"] = bool(entry["warnings"]) or "degraded" in str(entry["input_mode"] or "")
        states[rec.get("phase", "?")] = entry
    return states


def bundle_prepasses(engagement: Path) -> list[dict]:
    """Structured bundle pre-pass records from the phase ledger (issue #68)."""
    latest: dict[str, dict] = {}
    for rec in read_phases(engagement):
        phase = str(rec.get("phase", ""))
        if not phase.startswith("prepass:"):
            continue
        meta = rec.get("meta") if isinstance(rec.get("meta"), dict) else {}
        latest[phase] = {
            "bundle": phase.split(":", 1)[1],
            "phase": phase,
            "state": rec.get("state", ""),
            "by": rec.get("by", ""),
            "input_mode": meta.get("input_mode", meta.get("manifest_mode")),
            "counts": {k: v for k, v in meta.items()
                       if isinstance(v, (int, float)) or k in {"counts", "candidates", "libraries_found",
                                                                 "libraries_unique", "files_scanned"}},
            "warnings": meta.get("warnings", []) or [],
            "meta_path": rec.get("meta_path"),
            "degraded": bool(meta.get("warnings")) or "degraded" in str(
                meta.get("input_mode", meta.get("manifest_mode", ""))),
        }
    return [latest[k] for k in sorted(latest)]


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
    decompile_path = engagement / "findings" / "decompile-coverage.json"
    decompile = None
    if decompile_path.exists():
        try:
            decompile = json.loads(decompile_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            decompile = None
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
            "embedded_modules": preflight.get("embedded_modules", []),
        },
        "phases": ledger,
        "bundle_prepasses": bundle_prepasses(engagement),
        "decompile_coverage": None if not isinstance(decompile, dict) else {
            "classes_total": decompile.get("classes_total"),
            "total_methods": decompile.get("total_methods"),
            "skipped_methods": decompile.get("skipped_methods"),
            "skipped_percent": decompile.get("skipped_percent"),
            "top_affected_packages": decompile.get("top_affected_packages", []),
        },
        "required_specialists": required,
        "recommended_specialists": routing.get("recommended", []),
        "not_applicable": routing.get("not_applicable", []),
        "orchestrator_authored_findings": [
            row["finding_id"] for row in rows
            if str(row.get("agent", "")).lower().startswith("orchestrator")
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("engagement", nargs="?", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--self-test", action="store_true", help="run the summary self-tests")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.engagement is None:
        parser.error("pass an engagement directory or --self-test")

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
    summary = summarize(rows)
    target = engagement / "findings" / "decision-summary.json"
    target.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {target.relative_to(engagement.parent)} "
          f"({summary['records_total']} record(s), {summary['distinct_count']} distinct, "
          f"{summary['merged_count']} merged)")

    coverage = build_coverage_summary(engagement, rows)
    coverage_target = engagement / "findings" / "coverage-summary.json"
    coverage_target.write_text(json.dumps(coverage, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {coverage_target.relative_to(engagement.parent)} "
          f"(coverage={coverage['scope']['coverage']}, "
          f"required={len(coverage['required_specialists'])})")
    return 0


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-summary"
        (eng / "findings").mkdir(parents=True)
        records = [
            {"finding_id": "AND-AA-001", "status": "confirmed", "severity_initial": "high",
             "final_severity": "high", "merged_into": None, "evidence": [{"type": "static"}],
             "notes": "n1", "attribution": {"owner": "first-party"},
             "control_family": "request_signing"},
            {"finding_id": "AND-AA-002", "status": "informational", "severity_initial": "medium",
             "final_severity": "medium", "merged_into": "AND-AA-001",
             "final_rating_reason": "merged into AND-AA-001 (same root cause)",
             "evidence": [], "notes": "merged"},
            {"finding_id": "AND-AA-003", "status": "potential", "severity_initial": "medium",
             "final_severity": "low",
             "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
             "attacker_model": "remote",
             "evidence": [{"type": "dynamic"}, {"type": "poc"}],
             "notes": "", "attribution": None},
            # Legacy record: no merged_into field, only the prose reason.
            {"finding_id": "AND-AA-004", "status": "informational", "severity_initial": "low",
             "final_severity": "low", "final_rating_reason": "merged into AND-AA-003 (old format)",
             "evidence": [], "notes": ""},
            {"finding_id": "AND-AA-005", "status": "false-positive", "severity_initial": "medium",
             "final_severity": "medium", "final_rating_reason": "well-evidenced refutation closed the path",
             "evidence": [], "notes": ""},
        ]
        source = eng / "findings" / "findings.jsonl"
        source.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        rows = build(eng)
        by_id = {r["finding_id"]: r for r in rows}
        summary = summarize(rows)
        ok = (
            by_id["AND-AA-002"]["merged_into"] == "AND-AA-001"
            and by_id["AND-AA-004"]["merged_into"] == "AND-AA-003"
            and by_id["AND-AA-002"]["evidence_count"] == 0
            and by_id["AND-AA-003"]["evidence_count"] == 2
            and summary["records_total"] == 5
            and summary["merged_count"] == 2
            and summary["distinct_count"] == 3
            and summary["distinct_counts"]["status"] == {
                "confirmed": 1, "false-positive": 1, "potential": 1}
            and summary["distinct_counts"]["final_severity"] == {"high": 1, "low": 1}
            and summary["canonicals"] == {
                "AND-AA-001": ["AND-AA-002"], "AND-AA-003": ["AND-AA-004"]}
            and by_id["AND-AA-001"]["attribution"] == {"owner": "first-party"}
            and by_id["AND-AA-001"]["control_family"] == "request_signing"
            and by_id["AND-AA-005"]["severity_if_real"] == "medium"
            and by_id["AND-AA-005"]["counted_in_severity_counts"] is False
            and by_id["AND-AA-003"]["cvss_band"] == "high"
            and any(flag["code"] == "E-CVSS-BAND"
                    for flag in by_id["AND-AA-003"]["cvss_flags"])
        )
        print(f"self-test [{'ok' if ok else 'FAIL'}] summary counts distinct, merged, legacy prose fallback and excludes false positives from severity counts")
        if not ok:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
