#!/usr/bin/env python3
"""Verify a rendered report against findings/report-model.json (issue #66).

Unlike check_report_parity.py (which compares EN vs PT-BR against each other),
this checks the facts in both languages against the deterministic model:

- declared severity/status counts equal the model counts (separately);
- summary table IDs equal the model's distinct active IDs (false positives are
  only in Appendix A, never summary rows);
- every potential/confirmed finding has exactly one card/anchor in HTML and one
  heading in Markdown; every informational/candidate item has an appendix item;
  false positives have no card/anchor;
- zero leftover {{TOKEN}} placeholders;
- CVSS scores equal the recomputed value for their vectors;
- no finding is reported with a status (e.g. confirmed) the model does not say.

Output mirrors check_report_parity.py: MISMATCH lines, then OK, with non-zero
exit on any mismatch.

Usage:
    python3 scripts/verify_report.py engagement-<slug>/report/ --against-model engagement-<slug>/findings/report-model.json
    python3 scripts/verify_report.py engagement-<slug>/
    python3 scripts/verify_report.py --self-test
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss31  # noqa: E402
from check_report_parity import LEFTOVER_TOKEN, load_html, load_md, normalize_status  # noqa: E402
from render_report import LANGS, load_i18n  # noqa: E402

STATUS_SERIES = ["confirmed", "potential", "informational", "false-positive",
                 "candidate", "under-review"]
SEVERITY_SERIES = ["critical", "high", "medium", "low", "info"]
ID_RE = re.compile(r"\b((?:AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3})\b")
MD_HEADING = re.compile(r"^### ((?:AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3}):", re.MULTILINE)


def strip_tags(text: str) -> str:
    return html_lib.unescape(re.sub(r"<[^>]+>", " ", text))


def _parse_counts_line(line: str, kind: str, enums: dict, lang: str) -> dict[str, int]:
    out: dict[str, int] = {}
    series = SEVERITY_SERIES if kind == "severity" else STATUS_SERIES
    for value in series:
        label = enums.get(kind, {}).get(value, {}).get(lang, value)
        patterns = [
            rf"{re.escape(label)}\s*[:=]?\s*(\d+)",
            rf"(\d+)\s*{re.escape(label)}\b",
        ]
        found: int | None = None
        for pattern in patterns:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                found = int(match.group(1))
                break
        out[value] = found if found is not None else 0
    return out


def parse_series_counts(text: str, labels: dict, enums: dict, lang: str) -> dict:
    clean = strip_tags(text)
    lines = clean.splitlines()
    status_labels = [enums.get("status", {}).get(v, {}).get(lang, v) for v in STATUS_SERIES]
    status_line = next(
        (line for line in lines
         if sum(1 for label in status_labels if label.lower() in line.lower()) >= 3),
        "",
    )
    dist_label = labels.get("L_SEVERITY_DISTRIBUTION", {}).get(lang, "Severity distribution")
    severity_line = next(
        (line for line in lines if dist_label.lower() in line.lower()),
        "",
    )
    return {
        "severity": _parse_counts_line(severity_line, "severity", enums, lang),
        "status": _parse_counts_line(status_line, "status", enums, lang),
    }


def parse_html_badge_counts(text: str) -> dict[str, dict[str, int]]:
    """Read machine-readable status/severity badges emitted by render_report."""
    out = {"status": {}, "severity": {}}
    status_re = re.compile(
        r'data-fact="status-count"[^>]*data-status="([^"]+)"[^>]*data-count="(\d+)"'
    )
    severity_re = re.compile(
        r'data-fact="severity-count"[^>]*data-severity="([^"]+)"[^>]*data-count="(\d+)"'
    )
    for value, count in status_re.findall(text):
        out["status"][value] = int(count)
    for value, count in severity_re.findall(text):
        out["severity"][value] = int(count)
    return out


def html_structure_problems(text: str, lang: str) -> list[str]:
    """Check offline/no-JS invariants and full fragment-link resolution."""
    problems: list[str] = []
    ids = set(re.findall(r'\bid="([^"]+)"', text))
    for fragment in re.findall(r'href="#([^"]*)"', text):
        if fragment and fragment not in ids:
            problems.append(f"MISMATCH html ({lang}): link href=\"#{fragment}\" resolves to no id")
    if re.search(r"<script\b[^>]*\bsrc\s*=", text, re.IGNORECASE):
        problems.append(f"MISMATCH html ({lang}): external script element is not allowed")
    if re.search(r"<link\b[^>]*\bhref\s*=", text, re.IGNORECASE):
        problems.append(f"MISMATCH html ({lang}): external link element is not allowed")
    if re.search(r"@import\b", text, re.IGNORECASE):
        problems.append(f"MISMATCH html ({lang}): CSS @import is not allowed")
    for tag in re.findall(r'<div\b[^>]*class="[^"]*\btab-panel\b[^"]*"[^>]*>', text):
        if re.search(r"\bhidden\b", tag) or re.search(r"display\s*:\s*none", tag):
            problems.append(
                f"MISMATCH html ({lang}): tab panel must be visible in the base no-JS markup"
            )
    return problems


def parse_md_summary_ids(text: str) -> list[str]:
    ids: list[str] = []
    for line in text.splitlines():
        if not re.match(r"^\|\s*\d+\s*\|", line):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        match = ID_RE.search(cells[1])
        if match:
            ids.append(match.group(1))
    return ids


def verify(report_dir: Path, model_path: Path) -> list[str]:
    problems: list[str] = []
    try:
        model = json.loads(model_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"MISMATCH model: cannot read {model_path}: {exc}"]
    labels, enums = load_i18n()
    findings = model.get("findings", []) or []
    by_id = {f["finding_id"]: f for f in findings if f.get("finding_id")}
    active_ids = sorted(
        fid for fid, entry in by_id.items() if entry.get("status") != "false-positive"
    )
    canonicals = model.get("canonicals", {}) or {}
    merged_ids = {dup for absorbed in canonicals.values() for dup in absorbed}
    counts = model.get("counts", {}) or {}
    model_sev = {s: int((counts.get("severity_counts") or {}).get(s, 0)) for s in SEVERITY_SERIES}
    model_status = {s: int((counts.get("status_counts") or {}).get(s, 0)) for s in STATUS_SERIES}
    if len(findings) != int(counts.get("distinct_count", len(findings))):
        problems.append(
            f"MISMATCH model: findings length {len(findings)} != distinct_count "
            f"{counts.get('distinct_count')}")

    for lang in LANGS:
        for ext in ("md", "html"):
            path = report_dir / f"final-report.{lang}.{ext}"
            if not path.exists():
                problems.append(f"MISMATCH missing file: {path.name}")
                continue
            text = path.read_text(encoding="utf-8")
            leftover = sorted(set(LEFTOVER_TOKEN.findall(text)))
            if leftover:
                problems.append(f"MISMATCH {ext} ({lang}): leftover template token(s): {leftover}")
            if "to be filled" in text.lower():
                problems.append(f"MISMATCH {ext} ({lang}): contains 'to be filled' placeholder")

            parsed_counts = parse_series_counts(text, labels, enums, lang)
            for series, expected in (("severity", model_sev), ("status", model_status)):
                for value, expected_count in expected.items():
                    got = parsed_counts[series].get(value, 0)
                    if got != expected_count:
                        problems.append(
                            f"MISMATCH {ext} ({lang}): declared {series} count for {value!r} "
                            f"is {got}, model says {expected_count}")

            if ext == "html":
                raw = load_html(text)
                problems.extend(html_structure_problems(text, lang))
                badge_counts = parse_html_badge_counts(text)
                for series, expected in (("severity", model_sev), ("status", model_status)):
                    for value, expected_count in expected.items():
                        got = badge_counts[series].get(value)
                        if got is None:
                            problems.append(
                                f"MISMATCH html ({lang}): missing declared {series} count badge "
                                f"for {value!r}")
                        elif got != expected_count:
                            problems.append(
                                f"MISMATCH html ({lang}): declared {series} count badge for {value!r} "
                                f"is {got}, model says {expected_count}")
                row_ids = [row["id"] for row in raw["findings"]]
                if len(row_ids) != len(set(row_ids)):
                    problems.append(f"MISMATCH html ({lang}): duplicate summary row ID(s)")
                if sorted(row_ids) != active_ids:
                    problems.append(
                        f"MISMATCH html ({lang}): summary IDs {sorted(row_ids)} != model active IDs "
                        f"{active_ids}")
                for merged in sorted(merged_ids):
                    if merged in row_ids:
                        problems.append(
                            f"MISMATCH html ({lang}): merged ID {merged} appears as a standalone summary row")
                anchors = re.findall(r'id="f-([^"]+)"', text)
                anchor_counts: dict[str, int] = {}
                for anchor in anchors:
                    anchor_counts[anchor] = anchor_counts.get(anchor, 0) + 1
                for fid, entry in sorted(by_id.items()):
                    status = entry.get("status")
                    count = anchor_counts.get(fid, 0)
                    if status in {"confirmed", "potential"}:
                        if count != 1:
                            problems.append(
                                f"MISMATCH html ({lang}): {fid} ({status}) has {count} card anchor(s), expected 1")
                        elif not re.search(rf'<details[^>]*\bid="f-{re.escape(fid)}"[^>]*>', text):
                            problems.append(
                                f"MISMATCH html ({lang}): {fid} anchor is not a finding card")
                        elif not re.search(rf'<details[^>]*\bid="f-{re.escape(fid)}"[^>]*\bopen\b', text):
                            problems.append(
                                f"MISMATCH html ({lang}): {fid} finding card is not open in the base markup")
                    elif status == "false-positive":
                        if count != 0:
                            problems.append(
                                f"MISMATCH html ({lang}): false-positive {fid} must not have a card anchor")
                    else:
                        if count != 1:
                            problems.append(
                                f"MISMATCH html ({lang}): {fid} ({status}) has {count} appendix anchor(s), expected 1")
                        elif not re.search(rf'<div[^>]*class="appendix-item"[^>]*id="f-{re.escape(fid)}"', text):
                            problems.append(
                                f"MISMATCH html ({lang}): {fid} anchor is not an appendix item")
                for row in raw["findings"]:
                    fid = row["id"]
                    entry = by_id.get(fid)
                    if entry is None:
                        problems.append(f"MISMATCH html ({lang}): row {fid} not in model")
                        continue
                    if row["status"] != entry.get("status"):
                        problems.append(
                            f"MISMATCH html ({lang}) {fid}: status `{row['status']}` != model "
                            f"`{entry.get('status')}`")
                    if row["status"] == "confirmed" and entry.get("status") != "confirmed":
                        problems.append(
                            f"MISMATCH html ({lang}) {fid}: reported confirmed but model says "
                            f"{entry.get('status')}")
                    expected_sev = entry.get("final_severity") or entry.get("severity_initial") or ""
                    if row["severity"] != expected_sev:
                        problems.append(
                            f"MISMATCH html ({lang}) {fid}: severity `{row['severity']}` != model `{expected_sev}`")
                    if row["cvss"]:
                        try:
                            computed = cvss31.base_score(row["cvss"])
                        except ValueError as exc:
                            problems.append(
                                f"MISMATCH html ({lang}) {fid}: invalid CVSS `{row['cvss']}`: {exc}")
                        else:
                            if not row["score"] or float(row["score"]) != computed:
                                problems.append(
                                    f"MISMATCH html ({lang}) {fid}: score {row['score']} but vector "
                                    f"computes {computed}")
            else:
                summary_ids = parse_md_summary_ids(text)
                if sorted(summary_ids) != active_ids:
                    problems.append(
                        f"MISMATCH md ({lang}): summary IDs {sorted(summary_ids)} != model active IDs "
                        f"{active_ids}")
                for merged in sorted(merged_ids):
                    if merged in summary_ids:
                        problems.append(
                            f"MISMATCH md ({lang}): merged ID {merged} appears as a standalone summary row")
                headings = MD_HEADING.findall(text)
                for fid, entry in sorted(by_id.items()):
                    status = entry.get("status")
                    count = headings.count(fid)
                    if status in {"confirmed", "potential"}:
                        if count != 1:
                            problems.append(
                                f"MISMATCH md ({lang}): {fid} ({status}) has {count} heading(s), expected 1")
                    elif status == "false-positive":
                        if count != 0:
                            problems.append(
                                f"MISMATCH md ({lang}): false-positive {fid} must not have a heading")
                    else:
                        if count > 1:
                            problems.append(
                                f"MISMATCH md ({lang}): {fid} has {count} headings, expected at most 1")
                        if fid not in text:
                            problems.append(f"MISMATCH md ({lang}): informational {fid} missing from report")
                parsed_md = load_md(text)
                for block in parsed_md["findings"]:
                    fid = block["id"]
                    entry = by_id.get(fid)
                    if entry is None:
                        problems.append(f"MISMATCH md ({lang}): block {fid} not in model")
                        continue
                    status = normalize_status(block["status"])
                    if status != entry.get("status"):
                        problems.append(
                            f"MISMATCH md ({lang}) {fid}: status `{status}` != model `{entry.get('status')}`")
                    if status == "confirmed" and entry.get("status") != "confirmed":
                        problems.append(
                            f"MISMATCH md ({lang}) {fid}: reported confirmed but model says "
                            f"{entry.get('status')}")
                    if block["cvss"]:
                        try:
                            computed = cvss31.base_score(block["cvss"])
                        except ValueError as exc:
                            problems.append(
                                f"MISMATCH md ({lang}) {fid}: invalid CVSS `{block['cvss']}`: {exc}")
                        else:
                            if not block["score"] or float(block["score"]) != computed:
                                problems.append(
                                    f"MISMATCH md ({lang}) {fid}: score {block['score']} but vector "
                                    f"computes {computed}")

    for fid, entry in sorted(by_id.items()):
        if entry.get("cvss_vector") and entry.get("cvss_score") is not None:
            try:
                computed = cvss31.base_score(entry["cvss_vector"])
            except ValueError:
                continue
            if float(entry["cvss_score"]) != computed:
                problems.append(
                    f"MISMATCH model {fid}: cvss_score {entry['cvss_score']} but vector computes {computed}")
    return problems


def run_self_test() -> int:
    failures = 0
    from render_report import render

    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-verify"
        (eng / "findings").mkdir(parents=True)
        (eng / "scope.md").write_text(
            "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
            "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
        model = {
            "model_version": 1, "engagement": eng.name,
            "freshness": {"input_sha256": {}, "latest_history_timestamp": None,
                          "latest_decision_timestamp": None},
            "scope": {"coverage": "full-audit", "dynamic_testing": "none",
                      "targeted_concern": None, "embedded_module_scope": []},
            "counts": {
                "records_total": 3, "merged_count": 0, "distinct_count": 3,
                "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                "status_counts": {"confirmed": 1, "potential": 0, "informational": 1,
                                  "false-positive": 1, "candidate": 0, "under-review": 0},
            },
            "canonicals": {},
            "findings": [
                {"finding_id": "AND-VRF-001", "title": "Confirmed bug", "platform": "android",
                 "status": "confirmed", "severity_initial": "high", "final_severity": "high",
                 "severity_if_real": None, "attacker_model": "remote", "cwe": "CWE-749",
                 "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                 "cvss_score": 8.8, "cvss_band": "high", "cvss_flags": [],
                 "masvs": ["MASVS-PLATFORM"], "ref_ids": ["WEB-02"],
                 "agent": "webview-security-auditor", "notes": "", "attribution": None,
                 "evidence_count": 1,
                 "transcript": {"attacker_model_statement": "remote", "attack_path_steps": ["1. step"],
                                "gaps_in_current_evidence": None, "proposed_severity_statement": None},
                 "panel": {"prosecutor": None, "skeptic_verdicts": [], "fingerprint_changed": []}},
                {"finding_id": "AND-VRF-002", "title": "Info note", "platform": "android",
                 "status": "informational", "severity_initial": "low", "final_severity": "low",
                 "severity_if_real": None, "attacker_model": "physical", "cwe": "CWE-200",
                 "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                 "cvss_score": 4.6, "cvss_band": "medium", "cvss_flags": [],
                 "masvs": [], "ref_ids": ["MAN-01"], "agent": "a", "notes": "",
                 "attribution": None, "evidence_count": 0,
                 "transcript": None,
                 "panel": {"prosecutor": None, "skeptic_verdicts": [], "fingerprint_changed": []}},
                {"finding_id": "AND-VRF-003", "title": "Refuted issue", "platform": "android",
                 "status": "false-positive", "severity_initial": "medium", "final_severity": "medium",
                 "severity_if_real": None, "attacker_model": "remote", "cwe": "CWE-200",
                 "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                 "cvss_score": 5.3, "cvss_band": "medium", "cvss_flags": [],
                 "masvs": ["MASVS-CRYPTO"], "ref_ids": ["MAN-01"], "agent": "a",
                 "notes": "skeptic refuted the path", "attribution": None, "evidence_count": 1,
                 "transcript": {"attacker_model_statement": "remote",
                                "attack_path_steps": [],
                                "gaps_in_current_evidence": "path closed",
                                "proposed_severity_statement": None},
                 "panel": {"prosecutor": None, "skeptic_verdicts": [{
                     "label": "skeptic-1", "verdict": "refuted", "reason": "path closed",
                     "well_evidenced": True, "closes_path": True, "checked": True}],
                     "fingerprint_changed": []}},
            ],
            "top_risks": [{"finding_id": "AND-VRF-001", "status": "confirmed",
                           "final_severity": "high", "cvss_score": 8.8}],
            "divergences": [],
            "attribution": {"first_party": ["AND-VRF-001", "AND-VRF-002", "AND-VRF-003"],
                            "embedded": [], "modules": [], "scope_decision": []},
            "attack_surface": {},
            "masvs_rows": [{"control": "MASVS-CRYPTO", "finding_ids": ["AND-VRF-003"]}],
            "coverage_gaps": [], "phases": [],
            "self_check": {"ok": True, "problems": []},
        }
        model_path = eng / "findings" / "report-model.json"
        model_path.write_text(json.dumps(model), encoding="utf-8")
        render(eng)
        problems = verify(eng / "report", model_path)
        ok = not problems
        html_en = (eng / "report" / "final-report.en.html").read_text(encoding="utf-8")
        ok = (ok and 'href="#f-AND-VRF-003"' not in html_en
              and '<code>AND-VRF-003</code>' in html_en
              and 'id="f-AND-VRF-003"' not in html_en)
        print(f"self-test [{'ok' if ok else 'FAIL'}] correct report passes verify_report against the model (FP excluded from summary/anchors)")
        if not ok:
            failures += 1
            for problem in problems:
                print(f"  {problem}")

        # Both languages identically wrong: parity would pass, verify must fail.
        for lang in LANGS:
            path = eng / "report" / f"final-report.{lang}.html"
            path.write_text(path.read_text(encoding="utf-8").replace(
                "1 Confirmed", "2 Confirmed", 1), encoding="utf-8")
            path = eng / "report" / f"final-report.{lang}.md"
            text = path.read_text(encoding="utf-8")
            # Replace the declared status count, not a finding card line.
            text = re.sub(r"^1 Confirmed", "2 Confirmed", text, count=1, flags=re.MULTILINE)
            path.write_text(text, encoding="utf-8")
        problems = verify(eng / "report", model_path)
        ok = any("declared status count for 'confirmed'" in p for p in problems)
        print(f"self-test [{'ok' if ok else 'FAIL'}] identically wrong counts in both languages fail verification")
        if not ok:
            failures += 1
            for problem in problems:
                print(f"  {problem}")

        # Restore and corrupt a CVSS score and a finding status.
        render(eng)
        for lang in LANGS:
            path = eng / "report" / f"final-report.{lang}.html"
            path.write_text(path.read_text(encoding="utf-8").replace(
                'data-id="AND-VRF-001" data-status="confirmed"',
                'data-id="AND-VRF-001" data-status="potential"', 1), encoding="utf-8")
        problems = verify(eng / "report", model_path)
        ok = any("AND-VRF-001" in p and "status" in p for p in problems)
        print(f"self-test [{'ok' if ok else 'FAIL'}] status mismatch against model fails verification")
        if not ok:
            failures += 1

        render(eng)
        for lang in LANGS:
            path = eng / "report" / f"final-report.{lang}.html"
            path.write_text(path.read_text(encoding="utf-8").replace(
                'data-score="8.8"', 'data-score="9.9"', 1), encoding="utf-8")
        problems = verify(eng / "report", model_path)
        ok = any("score 9.9" in p for p in problems)
        print(f"self-test [{'ok' if ok else 'FAIL'}] CVSS score not matching recomputed vector fails verification")
        if not ok:
            failures += 1

    return 1 if failures else 0


def resolve_paths(args) -> tuple[Path, Path]:
    if args.against_model:
        model = args.report.resolve()
        report = args.report.resolve()
        if report.name != "report" and (report / "report").is_dir():
            report = report / "report"
        if (report / "final-report.en.html").exists() is False and (args.report / "report").is_dir():
            report = args.report / "report"
        return report, model
    base = args.report.resolve()
    if (base / "findings" / "report-model.json").exists():
        return base / "report", base / "findings" / "report-model.json"
    if base.name == "report":
        return base, base.parent / "findings" / "report-model.json"
    return base, base / "report-model.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report", nargs="?", type=Path,
                        help="engagement-<slug>/report/ or engagement-<slug>/")
    parser.add_argument("--against-model", type=Path, help="path to findings/report-model.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.report is None:
        parser.error("pass a report directory or engagement directory (or --self-test)")
    report_dir = args.report.resolve()
    model_path = args.against_model.resolve() if args.against_model else None
    if model_path is None:
        report_dir, model_path = resolve_paths(args)
    elif report_dir.name != "report" and (report_dir / "report").is_dir():
        report_dir = report_dir / "report"
    problems = verify(report_dir, model_path)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} mismatch(es) between the report and {model_path.name}")
        return 1
    print("OK: report matches report-model.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
