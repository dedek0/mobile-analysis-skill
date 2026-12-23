#!/usr/bin/env python3
"""Check that the English and Portuguese renderings of a report state the same facts.

It reads the four rendered files in an engagement's ``report/`` directory
(written by ``render_report.py``) and compares, per format (markdown and HTML):

- the finding IDs and their order,
- each finding's status, CWE, CVSS vector and CVSS score,
- the severity of each finding and the counts by severity and by status,
- the coverage status of every MASVS control.

For the HTML rendering it also checks navigation integrity (issue #18): every finding row
has exactly one ``id="f-<id>"`` card, every ``href="#f-..."`` resolves inside the same file,
no anchor is duplicated, and the anchor set is identical across languages. All four files
are also scanned for leftover ``{{TOKEN}}`` placeholders.

It never judges the facts and never edits a file. Problems are printed as lines
starting with ``MISMATCH``; the exit code is 0 when the renderings agree and 1
otherwise, so it can gate a release if a caller wants it to.

Usage:
    python3 scripts/check_report_parity.py engagement-<slug>/report/
    python3 scripts/check_report_parity.py --self-test
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss31  # noqa: E402

LANGS = ("en", "pt-BR")
FORMATS = {"md": "md", "html": "html"}

HTML_FINDING_ROW = re.compile(
    r'<tr data-fact="finding" data-id="([^"]+)" data-status="([^"]*)" data-severity="([^"]*)"'
    r' data-cwe="([^"]*)" data-cvss="([^"]*)" data-score="([^"]*)"'
)
HTML_COVERAGE_ROW = re.compile(r'<tr data-fact="coverage" data-control="([^"]+)" data-coverage="([^"]*)"')
HTML_PHASE_ROW = re.compile(
    r'<tr data-fact="phase" data-phase="([^"]+)" data-state="([^"]*)" data-by="([^"]*)"'
)
# Navigation hooks (issue #18): the slug is the finding ID, never translated, so EN and
# PT-BR must produce the same anchor set.
HTML_ANCHOR_ID = re.compile(r'id="f-([^"]+)"')
HTML_FINDING_HREF = re.compile(r'href="#f-([^"]+)"')
LEFTOVER_TOKEN = re.compile(r"\{\{[^}\n]+\}\}")
# Markdown attestation rows have a fixed shape so both languages compare equal:
# | `recon-triage` | done | `mobile-recon-triage` |
MD_PHASE_ROW = re.compile(r"^\| `([a-zA-Z0-9._-]+)` \| ([a-z-]+) \| `([^`]+)` \|", re.MULTILINE)

MD_FINDING_HEADING = re.compile(r"^### (AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3}: ", re.MULTILINE)
MD_FINDING_ID = re.compile(r"^### ((?:AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3}):", re.MULTILINE)
MD_CWE = re.compile(r"\*\*[^*]*CWE[^*]*:\*\*\s*(CWE-\d+)")
MD_CVSS = re.compile(r"\*\*[^*]*CVSS[^*]*:\*\*\s*`(CVSS:3\.1/[^`]+)`\s*=\s*([0-9.]+)")
MD_STATUS = re.compile(r"\*\*[^*]*(?:Status|Estado)[^*]*:\*\*\s*([^\n·]+?)\s*(?:·|$)", re.MULTILINE)
MD_SEVERITY = re.compile(r"\*\*[^*]*(?:Severity|Severidade)[^*]*:\*\*\s*([^\n·]+?)\s*(?:·|$)", re.MULTILINE)
MD_COVERAGE_ROW = re.compile(r"^\| (?:[^|\n]*?) \|", re.MULTILINE)


def load_html(text: str) -> dict:
    findings = [
        {"id": m[0], "status": m[1], "severity": m[2], "cwe": m[3], "cvss": m[4], "score": m[5]}
        for m in HTML_FINDING_ROW.findall(text)
    ]
    coverage = {m[0]: m[1] for m in HTML_COVERAGE_ROW.findall(text)}
    phases = [(m[0], m[1], m[2]) for m in HTML_PHASE_ROW.findall(text)]
    return {"findings": findings, "coverage": coverage, "phases": phases}


def load_md(text: str) -> dict:
    blocks = re.split(r"(?m)^(?=### (?:AND|IOS|BOTH)-)", text)
    findings = []
    for block in blocks:
        head = MD_FINDING_ID.match(block)
        if not head:
            continue
        cwe = MD_CWE.search(block)
        cvss = MD_CVSS.search(block)
        status = MD_STATUS.search(block)
        severity = MD_SEVERITY.search(block)
        findings.append(
            {
                "id": head.group(1),
                "status": status.group(1).strip() if status else "",
                "severity": severity.group(1).strip() if severity else "",
                "cwe": cwe.group(1) if cwe else "",
                "cvss": cvss.group(1) if cvss else "",
                "score": cvss.group(2) if cvss else "",
            }
        )
    phases = MD_PHASE_ROW.findall(text)
    return {"findings": findings, "coverage": {}, "phases": phases}


def normalize_status(value: str) -> str:
    """Map a localized label back to the schema enum so EN and PT-BR compare equal."""
    table = {
        "confirmed": "confirmed",
        "confirmado": "confirmed",
        "potential": "potential",
        "potencial": "potential",
        "informational": "informational",
        "informativo": "informational",
        "false positive": "false-positive",
        "falso positivo": "false-positive",
        "candidate": "candidate",
        "candidato": "candidate",
        "under review": "under-review",
        "em análise": "under-review",
    }
    key = re.sub(r"[`*]", "", value).strip().lower()
    return table.get(key, key)


def normalize_severity(value: str) -> str:
    table = {
        "critical": "critical", "crítica": "critical",
        "high": "high", "alta": "high",
        "medium": "medium", "média": "medium",
        "low": "low", "baixa": "low",
        "info": "info", "informativa": "info",
    }
    key = re.sub(r"[`*]", "", value).strip().lower()
    return table.get(key, key)


def normalize(data: dict, fmt: str) -> dict:
    findings = []
    for item in data["findings"]:
        item = dict(item)
        if fmt == "md":
            item["status"] = normalize_status(item["status"])
            item["severity"] = normalize_severity(item["severity"])
        findings.append(item)
    return {"findings": findings, "coverage": data["coverage"], "phases": data["phases"]}


def counts(findings: list[dict], key: str) -> Counter:
    return Counter(f[key] for f in findings)


def compare(name: str, left: dict, right: dict, problems: list[str]) -> None:
    left_ids = [f["id"] for f in left["findings"]]
    right_ids = [f["id"] for f in right["findings"]]
    if left_ids != right_ids:
        problems.append(f"MISMATCH {name}: finding IDs or order differ: {left_ids} vs {right_ids}")
        return

    for lf, rf in zip(left["findings"], right["findings"]):
        for field in ("status", "severity", "cwe", "cvss", "score"):
            if lf[field] != rf[field]:
                problems.append(f"MISMATCH {name} {lf['id']}: {field} `{lf[field]}` vs `{rf[field]}`")

        for label, row in (("en", lf), ("pt-BR", rf)):
            if row["cvss"]:
                try:
                    computed = cvss31.base_score(row["cvss"])
                except ValueError as exc:
                    problems.append(f"MISMATCH {name} {row['id']} ({label}): invalid CVSS `{row['cvss']}`: {exc}")
                    continue
                if not row["score"]:
                    problems.append(
                        f"MISMATCH {name} {row['id']} ({label}): score is empty but vector computes {computed}"
                    )
                elif float(row["score"]) != computed:
                    problems.append(
                        f"MISMATCH {name} {row['id']} ({label}): score {row['score']} but vector computes {computed}"
                    )

    for key in ("severity", "status"):
        if counts(left["findings"], key) != counts(right["findings"], key):
            problems.append(f"MISMATCH {name}: counts by {key} differ")

    if left["coverage"] != right["coverage"]:
        diff = sorted(set(left["coverage"].items()) ^ set(right["coverage"].items()))
        problems.append(f"MISMATCH {name}: MASVS coverage differs: {diff}")

    if left["phases"] != right["phases"]:
        diff = sorted(set(left["phases"]) ^ set(right["phases"]))
        problems.append(f"MISMATCH {name}: coverage attestation differs: {diff}")


class _TagBalance(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID:
            return
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        else:
            self.errors.append(f"unexpected </{tag}> (open: {self.stack[-3:]})")


def html_balance_problems(text: str) -> list[str]:
    parser = _TagBalance()
    parser.feed(text)
    parser.close()
    errors = list(parser.errors)
    if parser.stack:
        errors.append(f"unclosed tag(s): {parser.stack}")
    return errors


def navigation_problems(text: str, label: str) -> list[str]:
    """Per-file anchor/link integrity for the HTML rendering (issue #18).

    Every finding row needs exactly one ``id="f-<id>"`` card, every finding link must
    resolve inside the same file, and no anchor may be duplicated.
    """
    problems: list[str] = []
    anchors = HTML_ANCHOR_ID.findall(text)
    anchor_set = set(anchors)
    duplicates = sorted(a for a in anchor_set if anchors.count(a) > 1)
    if duplicates:
        problems.append(f"MISMATCH {label}: duplicate finding anchor(s): {duplicates}")
    for row_id in (m[0] for m in HTML_FINDING_ROW.findall(text)):
        if row_id not in anchor_set:
            problems.append(f"MISMATCH {label}: summary row {row_id} has no id=\"f-{row_id}\" card")
    for href in HTML_FINDING_HREF.findall(text):
        if href not in anchor_set:
            problems.append(f"MISMATCH {label}: href=\"#f-{href}\" resolves to no anchor")
    return problems


def check(report_dir: Path) -> list[str]:
    problems: list[str] = []
    for fmt, ext in FORMATS.items():
        loaded = {}
        texts: dict[str, str] = {}
        for lang in LANGS:
            path = report_dir / f"final-report.{lang}.{ext}"
            if not path.exists():
                problems.append(f"MISMATCH missing file: {path.name}")
                break
            text = path.read_text(encoding="utf-8")
            texts[lang] = text
            leftover = sorted(set(LEFTOVER_TOKEN.findall(text)))
            if leftover:
                problems.append(f"MISMATCH {fmt} ({lang}): leftover template token(s): {leftover}")
            raw = load_html(text) if fmt == "html" else load_md(text)
            loaded[lang] = normalize(raw, fmt)
        if len(loaded) == len(LANGS):
            compare(fmt, loaded["en"], loaded["pt-BR"], problems)
            if fmt == "html":
                for lang in LANGS:
                    problems.extend(navigation_problems(texts[lang], f"html ({lang})"))
                en_anchors = set(HTML_ANCHOR_ID.findall(texts["en"]))
                pt_anchors = set(HTML_ANCHOR_ID.findall(texts["pt-BR"]))
                if en_anchors != pt_anchors:
                    problems.append(
                        f"MISMATCH html: anchor sets differ across languages: "
                        f"only-en={sorted(en_anchors - pt_anchors)} only-pt={sorted(pt_anchors - en_anchors)}"
                    )
    return problems


def run_self_test() -> int:
    phase_rows = (
        '<tr data-fact="phase" data-phase="recon-triage" data-state="done" data-by="mobile-recon-triage">'
        '<tr data-fact="phase" data-phase="preflight" data-state="done" data-by="scripts/preflight.py">'
    )
    card = (
        '<details class="finding sev-high status-confirmed" id="f-AND-MAN-001">'
        '<a class="back" href="#findings-summary">back</a></details>'
    )
    finding_link = '<a href="#f-AND-MAN-001">AND-MAN-001</a>'
    en_html = (
        '<tr data-fact="finding" data-id="AND-MAN-001" data-status="confirmed" data-severity="high"'
        ' data-cwe="CWE-489" data-cvss="CVSS:3.1/AV:P/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" data-score="5.9">'
        + card + finding_link
        + '<tr data-fact="coverage" data-control="MASVS-STORAGE" data-coverage="tested">'
        + phase_rows
    )
    pt_html_ok = en_html.replace('data-status="confirmed"', 'data-status="confirmed"')
    pt_html_bad = en_html.replace('data-severity="high"', 'data-severity="medium"')
    pt_html_phase_bad = en_html.replace(
        'data-phase="preflight" data-state="done"', 'data-phase="preflight" data-state="missing"')
    failures = 0
    for name, pt_html, expect_ok in (
        ("agree", pt_html_ok, True),
        ("disagree on severity", pt_html_bad, False),
        ("disagree on attestation", pt_html_phase_bad, False),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp)
            (report_dir / "final-report.en.html").write_text(en_html, encoding="utf-8")
            (report_dir / "final-report.pt-BR.html").write_text(pt_html, encoding="utf-8")
            for ext in ("md",):
                (report_dir / f"final-report.en.{ext}").write_text("", encoding="utf-8")
                (report_dir / f"final-report.pt-BR.{ext}").write_text("", encoding="utf-8")
            problems = check(report_dir)
            html_problems = [p for p in problems if " html" in p or p.startswith("MISMATCH html")]
            ok = (not html_problems) == expect_ok
            print(f"self-test [{'ok' if ok else 'FAIL'}] html {name}: {len(html_problems)} mismatch(es)")
            if not ok:
                failures += 1

    # issue #18: anchor/link integrity and cross-language anchor parity
    for name, pt_html, expect_ok in (
        ("matching anchors", en_html, True),
        ("summary row without a card", en_html.replace(card, ""), False),
        ("href to a missing anchor", en_html.replace('href="#f-AND-MAN-001"', 'href="#f-AND-MAN-999"'), False),
        ("duplicate finding anchor", en_html.replace(card, card + card), False),
        ("anchor set drift across languages", en_html + '<details id="f-AND-MAN-999"></details>', False),
        ("leftover template token", en_html + "{{FINDING_TITLE}}", False),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp)
            (report_dir / "final-report.en.html").write_text(en_html, encoding="utf-8")
            (report_dir / "final-report.pt-BR.html").write_text(pt_html, encoding="utf-8")
            for ext in ("md",):
                (report_dir / f"final-report.en.{ext}").write_text("", encoding="utf-8")
                (report_dir / f"final-report.pt-BR.{ext}").write_text("", encoding="utf-8")
            problems = [p for p in check(report_dir) if " html" in p or p.startswith("MISMATCH html")]
            ok = (not problems) == expect_ok
            print(f"self-test [{'ok' if ok else 'FAIL'}] html navigation {name}: {len(problems)} problem(s)")
            if not ok:
                failures += 1

    # markdown attestation rows must carry the same facts as the html ones
    md_row = "| `recon-triage` | done | `mobile-recon-triage` |\n"
    with tempfile.TemporaryDirectory() as tmp:
        report_dir = Path(tmp)
        (report_dir / "final-report.en.md").write_text(md_row, encoding="utf-8")
        (report_dir / "final-report.pt-BR.md").write_text(md_row, encoding="utf-8")
        (report_dir / "final-report.en.html").write_text("", encoding="utf-8")
        (report_dir / "final-report.pt-BR.html").write_text("", encoding="utf-8")
        problems = [p for p in check(report_dir) if "md" in p]
        ok = not problems
        print(f"self-test [{'ok' if ok else 'FAIL'}] md attestation rows compare equal across languages")
        if not ok:
            failures += 1

        (report_dir / "final-report.pt-BR.md").write_text(
            "| `recon-triage` | missing | `mobile-recon-triage` |\n", encoding="utf-8")
        problems = [p for p in check(report_dir) if "md" in p]
        ok = bool(problems)
        print(f"self-test [{'ok' if ok else 'FAIL'}] md attestation state mismatch is caught")
        if not ok:
            failures += 1

    # issue #18 Phase 3: the checked-in golden fixture must keep the full new markup valid,
    # and stay executable documentation of the card shape. It is a repo test asset, not a
    # runtime asset, so an installed bundle (no tests/ directory) skips it honestly.
    repo_root = Path(__file__).resolve().parent.parent
    if (repo_root / ".github").is_dir():
        fixture = repo_root / "tests" / "fixtures" / "golden-report"
        golden_problems = check(fixture)
        print(f"self-test [{'ok' if not golden_problems else 'FAIL'}] golden report fixture passes parity "
              f"({len(golden_problems)} problem(s))")
        if golden_problems:
            for problem in golden_problems:
                print(f"  {problem}")
            failures += 1

        feature_expectations = {
            "finding rows": ('data-fact="finding"', 3),
            "finding anchors": ('id="f-', 3),
            "open cards": (" open>", 2),
            "chip row": ('class="chip-row"', 2),
            "exploit steps": ('class="steps"', 2),
            "command blocks": ('<pre class="cmd">', 2),
            "panel blockquotes": ("<blockquote>", 2),
            "fix blocks": ('class="fix-block"', 2),
            "transcript links": ('href="../exploitation/', 2),
            "false positive has no anchor": ('id="f-AND-CRY-001"', 0),
        }
        for lang in LANGS:
            html = (fixture / f"final-report.{lang}.html").read_text(encoding="utf-8")
            md = (fixture / f"final-report.{lang}.md").read_text(encoding="utf-8")
            for name, (needle, expected) in feature_expectations.items():
                found = html.count(needle)
                ok = found == expected
                print(f"self-test [{'ok' if ok else 'FAIL'}] golden {lang}: {name} ({found}/{expected})")
                if not ok:
                    failures += 1
            balance = html_balance_problems(html)
            ok = not balance
            print(f"self-test [{'ok' if ok else 'FAIL'}] golden {lang}: HTML tags balance ({len(balance)} error(s))")
            if not ok:
                for error in balance:
                    print(f"  {error}")
                failures += 1
            md_checks = (
                ("markdown finding headings", len(MD_FINDING_ID.findall(md)) == 2),
                ("markdown preconditions line", ("Preconditions" if lang == "en" else "Pré-condições") in md),
                ("markdown fenced command", "  adb shell am start" in md),
                ("markdown why-not-confirmed", ("Why it is not Confirmed" if lang == "en" else "Por que não está Confirmado") in md),
            )
            for name, ok in md_checks:
                print(f"self-test [{'ok' if ok else 'FAIL'}] golden {lang}: {name}")
                if not ok:
                    failures += 1
    else:
        print("self-test [ok] golden fixture is a repo asset; installed-bundle self-test skips it")

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report_dir", nargs="?", type=Path, help="engagement-<slug>/report/ directory")
    parser.add_argument("--self-test", action="store_true", help="run the checker against built-in cases")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.report_dir is None:
        parser.error("pass a report directory or --self-test")

    problems = check(args.report_dir.resolve())
    for line in problems:
        print(line)
    if problems:
        print(f"{len(problems)} mismatch(es) between the English and Portuguese reports")
        return 1
    print("OK: English and Portuguese reports state the same facts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
