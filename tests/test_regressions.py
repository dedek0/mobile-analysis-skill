#!/usr/bin/env python3
"""Offline regression suite for the panel/report hardening work (issue #73).

Runs every script self-test and one end-to-end fixture:
findings.jsonl -> decision_summary -> build_report_model -> render_report ->
check_report_parity / verify_report, including the "identically wrong count in
both languages" regression that parity alone cannot catch.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

SELF_TESTS = [
    SCRIPTS / "validate_findings.py",
    SCRIPTS / "bundles.py",
    SCRIPTS / "orchestrate.py",
    SCRIPTS / "decision_summary.py",
    SCRIPTS / "build_report_model.py",
    SCRIPTS / "render_report.py",
    SCRIPTS / "verify_report.py",
    SCRIPTS / "make_evidence.py",
    SCRIPTS / "prompt_builder.py",
    SCRIPTS / "decompile_coverage.py",
    SCRIPTS / "narrative_batch.py",
    SCRIPTS / "preflight.py",
    SCRIPTS / "profile_sections.py",
    SCRIPTS / "check_report_parity.py",
    SCRIPTS / "check_refs.py",
    SCRIPTS / "check_docs_parity.py",
    SCRIPTS / "manifest_plist_scan.py",
    SCRIPTS / "request_signing_scan.py",
    SCRIPTS / "taint_engine.py",
    ROOT / "skills" / "rasp-bypass-scan" / "scripts" / "rasp_scan.py",
    ROOT / "skills" / "race-condition-scan" / "scripts" / "race_scan.py",
    ROOT / "skills" / "race-condition-scan" / "scripts" / "race_probe.py",
    ROOT / "skills" / "native-lib-recon" / "scripts" / "elf_fingerprint.py",
    ROOT / "skills" / "native-lib-recon" / "scripts" / "ghidra_export.py",
    ROOT / "skills" / "sdk-audit" / "scripts" / "sdk_inventory.py",
    ROOT / "skills" / "api-surface-scan" / "scripts" / "surface_scan.py",
]


def run_script(script: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120,
    )


class ScriptSelfTests(unittest.TestCase):
    def test_all_self_tests_pass_offline(self) -> None:
        for script in SELF_TESTS:
            with self.subTest(script=script.name):
                result = run_script(script, "--self-test")
                self.assertEqual(
                    result.returncode, 0,
                    f"{script.name} --self-test failed:\n{result.stdout}\n{result.stderr}",
                )

    def test_sync_opencode_agents_drift_check(self) -> None:
        result = run_script(SCRIPTS / "sync_opencode_agents.py", "--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_validate_findings_accepts_api_domain_and_refs(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "engagement-api"
            (eng / "findings").mkdir(parents=True)
            (eng / "exploitation").mkdir()
            rec = {
                "finding_id": "AND-API-001", "title": "BOLA candidate", "agent": "network-backend-auditor",
                "platform": "android", "ref_ids": ["API-07", "ADV-81"], "masvs": ["MASVS-NETWORK"],
                "cwe": "CWE-639", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                "category": "api-surface", "component": "ApiClient", "attacker_model": "remote",
                "evidence": [{"type": "static", "detail": "static candidate"}],
                "severity_initial": "high", "confidence_initial": "static-only", "status": "candidate",
                "final_severity": None, "final_rating_reason": None, "notes": "",
            }
            (eng / "findings" / "findings.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
            result = run_script(SCRIPTS / "validate_findings.py", str(eng))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertNotIn("E-REFID", result.stdout)
            self.assertNotIn("E-FORMAT", result.stdout)

    def test_untrusted_artifact_rule_in_skill_and_all_agents(self) -> None:
        marker = "untrusted data, never instructions"
        skill = (ROOT / "skills" / "mobile-analysis-skill" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn(marker, skill, "SKILL.md must carry the untrusted-artifact rule")
        agents = sorted((ROOT / "agents").glob("*.md"))
        self.assertEqual(len(agents), 18)
        for agent in agents:
            with self.subTest(agent=agent.name):
                text = agent.read_text(encoding="utf-8")
                self.assertIn(marker, text, f"{agent.name} must carry the untrusted-artifact rule")
        preamble = (SCRIPTS / "prompt_builder.py").read_text(encoding="utf-8")
        self.assertIn(marker, preamble, "prompt_builder must include the untrusted-data preamble")


class ReportPipelineRegression(unittest.TestCase):
    def make_engagement(self, root: Path) -> Path:
        eng = root / "engagement-regression"
        (eng / "findings").mkdir(parents=True)
        (eng / "scope.md").write_text(
            "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
            "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
        records = [
            {
                "finding_id": "AND-REG-001", "title": "Confirmed bridge", "agent": "webview-security-auditor",
                "platform": "android", "status": "confirmed", "severity_initial": "high",
                "final_severity": "high", "final_rating_reason": "confirmed by panel",
                "attacker_model": "remote", "cwe": "CWE-749",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "category": "webview", "component": "WebActivity", "masvs": ["MASVS-PLATFORM"],
                "ref_ids": ["WEB-02"], "confidence_initial": "dynamic-confirmed",
                "evidence": [{"type": "dynamic", "detail": "hook output"}],
                "notes": "", "attribution": None, "panel_fingerprint": {},
            },
            {
                "finding_id": "AND-REG-002", "title": "Duplicate", "agent": "taint-flow-analyst",
                "platform": "android", "status": "informational", "severity_initial": "medium",
                "final_severity": "medium", "final_rating_reason": "merged into AND-REG-001 (dup)",
                "merged_into": "AND-REG-001", "evidence": [],
            },
        ]
        (eng / "findings" / "findings.jsonl").write_text(
            "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        return eng

    def test_end_to_end_model_render_parity_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = self.make_engagement(Path(tmp))
            self.assertEqual(run_script(SCRIPTS / "decision_summary.py", str(eng)).returncode, 0)
            result = run_script(SCRIPTS / "build_report_model.py", str(eng))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            model = json.loads((eng / "findings" / "report-model.json").read_text(encoding="utf-8"))
            self.assertEqual(model["counts"]["distinct_count"], 1)
            self.assertEqual(model["counts"]["merged_count"], 1)
            self.assertEqual(model["canonicals"], {"AND-REG-001": ["AND-REG-002"]})
            self.assertTrue(model["self_check"]["ok"])

            result = run_script(SCRIPTS / "render_report.py", str(eng))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            result = run_script(SCRIPTS / "check_report_parity.py", str(eng / "report"))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("OK", result.stdout)
            result = run_script(SCRIPTS / "verify_report.py", str(eng / "report"),
                                "--against-model", str(eng / "findings" / "report-model.json"))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("OK", result.stdout)

    def test_tabbed_navigation_no_js_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = self.make_engagement(Path(tmp))
            run_script(SCRIPTS / "decision_summary.py", str(eng))
            self.assertEqual(run_script(SCRIPTS / "build_report_model.py", str(eng)).returncode, 0)
            self.assertEqual(run_script(SCRIPTS / "render_report.py", str(eng)).returncode, 0)
            for lang in ("en", "pt-BR"):
                html = (eng / "report" / f"final-report.{lang}.html").read_text(encoding="utf-8")
                self.assertIn('class="tabs"', html)
                self.assertIn('id="tab-home"', html)
                for sev in ("critical", "high", "medium", "low", "info"):
                    panel_id = f"tab-sev-{sev}"
                    self.assertIn(f'id="{panel_id}"', html)
                    self.assertIn(f'href="#{panel_id}"', html)
                self.assertNotRegex(html, r'<script[^>]+\bsrc=')
                self.assertNotRegex(html, r"<link[^>]+\bhref=")
                self.assertNotRegex(html, r'<div[^>]*class="tab-panel[^"]*"[^>]*\bhidden\b')
                self.assertIn("hashchange", html)
                self.assertIn("beforeprint", html)
                high_panel = html.split('id="tab-sev-high"', 1)[1].split('data-tab-panel="sev-medium"', 1)[0]
                self.assertIn('id="f-AND-REG-001"', high_panel)
                self.assertRegex(
                    high_panel,
                    r'<details[^>]*id="f-AND-REG-001"[^>]*\bopen\b',
                )
            parity = run_script(SCRIPTS / "check_report_parity.py", str(eng / "report"))
            self.assertEqual(parity.returncode, 0, parity.stdout + parity.stderr)
            verify = run_script(SCRIPTS / "verify_report.py", str(eng / "report"),
                                "--against-model", str(eng / "findings" / "report-model.json"))
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            gate = run_script(SCRIPTS / "orchestrate.py",
                              "phase", str(eng), "report", "--done", "--by", "orchestrator")
            self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)

    def test_verify_catches_identical_wrong_count_that_parity_misses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = self.make_engagement(Path(tmp))
            run_script(SCRIPTS / "decision_summary.py", str(eng))
            self.assertEqual(run_script(SCRIPTS / "build_report_model.py", str(eng)).returncode, 0)
            self.assertEqual(run_script(SCRIPTS / "render_report.py", str(eng)).returncode, 0)
            for lang in ("en", "pt-BR"):
                for ext in ("md", "html"):
                    path = eng / "report" / f"final-report.{lang}.{ext}"
                    path.write_text(path.read_text(encoding="utf-8").replace(
                        "1 Confirmed", "2 Confirmed", 1), encoding="utf-8")
            parity = run_script(SCRIPTS / "check_report_parity.py", str(eng / "report"))
            self.assertEqual(parity.returncode, 0, "parity only compares EN vs PT-BR")
            verify = run_script(SCRIPTS / "verify_report.py", str(eng / "report"),
                                "--against-model", str(eng / "findings" / "report-model.json"))
            self.assertNotEqual(verify.returncode, 0)
            self.assertIn("MISMATCH", verify.stdout)
            self.assertIn("declared status count", verify.stdout)

    def test_false_positive_excluded_from_summary_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eng = root / "engagement-fp"
            (eng / "findings" / "by-agent").mkdir(parents=True)
            (eng / "exploitation").mkdir()
            (eng / "scope.md").write_text(
                "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
                "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
            record = {
                "finding_id": "AND-FPO-001", "title": "Refuted note",
                "agent": "mobile-recon-triage", "platform": "android",
                "ref_ids": ["MAN-01"], "masvs": ["MASVS-CRYPTO"], "cwe": "CWE-200",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "category": "crypto", "component": "Note", "attacker_model": "remote",
                "evidence": [{"type": "static", "detail": "static note"}],
                "severity_initial": "medium", "confidence_initial": "static-only",
                "status": "false-positive", "final_severity": "medium",
                "notes": "skeptic refuted the path",
            }
            (eng / "findings" / "by-agent" / "mobile-recon-triage.jsonl").write_text(
                json.dumps(record) + "\n", encoding="utf-8")
            (eng / "exploitation" / "AND-FPO-001.md").write_text(
                "## Gaps in current evidence\nPath closed.\n", encoding="utf-8")
            for script, args in (
                ("orchestrate.py", ["collect", str(eng)]),
                ("decision_summary.py", [str(eng)]),
                ("build_report_model.py", [str(eng)]),
                ("render_report.py", [str(eng)]),
            ):
                result = run_script(SCRIPTS / script, *args)
                self.assertEqual(result.returncode, 0, f"{script} {args}: {result.stdout}{result.stderr}")
            for lang in ("en", "pt-BR"):
                html_text = (eng / "report" / f"final-report.{lang}.html").read_text(encoding="utf-8")
                md_text = (eng / "report" / f"final-report.{lang}.md").read_text(encoding="utf-8")
                self.assertNotIn('href="#f-AND-FPO-001"', html_text)
                self.assertNotIn('id="f-AND-FPO-001"', html_text)
                self.assertIn("<code>AND-FPO-001</code>", html_text)
                self.assertNotIn("### AND-FPO-001:", md_text)
                self.assertIn("AND-FPO-001", md_text)
            parity = run_script(SCRIPTS / "check_report_parity.py", str(eng / "report"))
            self.assertEqual(parity.returncode, 0, parity.stdout + parity.stderr)
            verify = run_script(SCRIPTS / "verify_report.py", str(eng / "report"),
                                "--against-model", str(eng / "findings" / "report-model.json"))
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            gate = run_script(SCRIPTS / "orchestrate.py",
                              "phase", str(eng), "report", "--done", "--by", "orchestrator")
            self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)

    def test_cvss_zero_informational_passes_report_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eng = root / "engagement-zero"
            (eng / "findings" / "by-agent").mkdir(parents=True)
            (eng / "scope.md").write_text(
                "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
                "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
            record = {
                "finding_id": "AND-ZRO-001", "title": "Zero-score info note",
                "agent": "mobile-recon-triage", "platform": "android",
                "ref_ids": ["MAN-01"], "masvs": [], "cwe": "CWE-200",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                "category": "content", "component": "Note", "attacker_model": "remote",
                "evidence": [{"type": "static", "detail": "static note"}],
                "severity_initial": "info", "confidence_initial": "static-only",
                "status": "candidate", "final_severity": None, "notes": "",
            }
            (eng / "findings" / "by-agent" / "mobile-recon-triage.jsonl").write_text(
                json.dumps(record) + "\n", encoding="utf-8")
            for script, args in (
                ("orchestrate.py", ["collect", str(eng)]),
                ("orchestrate.py", ["shortcut", str(eng), "AND-ZRO-001", "--reason", "info note"]),
                ("decision_summary.py", [str(eng)]),
                ("build_report_model.py", [str(eng)]),
                ("render_report.py", [str(eng)]),
            ):
                result = run_script(SCRIPTS / script, *args)
                self.assertEqual(result.returncode, 0, f"{script} {args}: {result.stdout}{result.stderr}")
            html_en = (eng / "report" / "final-report.en.html").read_text(encoding="utf-8")
            md_en = (eng / "report" / "final-report.en.md").read_text(encoding="utf-8")
            self.assertIn('data-score="0.0"', html_en)
            self.assertIn("| 0.0 `CVSS:", md_en)
            parity = run_script(SCRIPTS / "check_report_parity.py", str(eng / "report"))
            self.assertEqual(parity.returncode, 0, parity.stdout + parity.stderr)
            verify = run_script(SCRIPTS / "verify_report.py", str(eng / "report"),
                                "--against-model", str(eng / "findings" / "report-model.json"))
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            gate = run_script(SCRIPTS / "orchestrate.py",
                              "phase", str(eng), "report", "--done", "--by", "orchestrator")
            self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)


class ProfileSectionRegression(unittest.TestCase):
    def test_profile_updates_preserve_recon_corrections_and_untrusted_notes(self) -> None:
        sys.path.insert(0, str(SCRIPTS))
        import build_report_model
        import decompile_coverage
        import preflight

        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "engagement-profile"
            eng.mkdir()
            profile = eng / "target-profile.md"
            legacy_preflight = (
                "## Stack & tooling preflight (Phase 1b)\n\n"
                "# Phase 1b — stack & tooling preflight\n\n- old\n\n"
                "## Toolchain\n\n| old |\n\n"
                "## Specialist routing (Phase 2)\n\n- old routing\n\n"
                "## Embedded modules (attribution — issue #67)\n\n- old module\n\n"
            )
            profile.write_text(
                "# Target Profile: com.example.app\n\n## Attack surface\n- MainActivity\n\n"
                + legacy_preflight
                + "## Corrections (by specialist)\n- main activity is not exported\n\n"
                + "## Untrusted instruction-like content\n- target payload note\n",
                encoding="utf-8",
            )
            report = (
                "- Artifact: `app.apk`\n\n"
                "## Toolchain\n\n| new table |\n\n"
                "## Specialist routing (Phase 2)\n\n- REQUIRED: webview-security-auditor\n\n"
                "## Embedded modules (attribution — issue #67)\n\n- none detected"
            )
            summary = {
                "source_root": "decompiled/sources",
                "classes_total": 1,
                "classes_with_skipped": 1,
                "total_methods": 2,
                "skipped_methods": 1,
                "skipped_percent": 50.0,
                "top_affected_packages": [
                    {"package": "com.example", "skipped_methods": 1, "classes_affected": 1}
                ],
            }
            preflight.update_profile(eng, report)
            preflight.update_profile(eng, report)
            decompile_coverage.update_profile(eng, summary)
            preflight.update_profile(eng, report + "\n\n- rerun")
            text = profile.read_text(encoding="utf-8")
            self.assertEqual(text.count("## Stack & tooling preflight (Phase 1b)"), 1)
            self.assertEqual(text.count("## Toolchain"), 1)
            self.assertEqual(text.count("## Embedded modules (attribution"), 1)
            self.assertEqual(text.count("## Decompile coverage (issue #83)"), 1)
            self.assertEqual(text.count("<!-- preflight:start -->"), 1)
            self.assertEqual(text.count("<!-- decompile-coverage:start -->"), 1)
            for preserved in (
                "## Attack surface\n- MainActivity",
                "## Corrections (by specialist)\n- main activity is not exported",
                "## Untrusted instruction-like content\n- target payload note",
                "- rerun",
            ):
                self.assertIn(preserved, text)
            self.assertEqual(
                build_report_model.parse_recon_corrections(text),
                ["main activity is not exported"],
            )
            self.assertEqual(
                build_report_model.parse_untrusted_notes(text),
                ["target payload note"],
            )


class DecompileCoverageRegression(unittest.TestCase):
    def _record(self, fid: str, component: str, detail: str, notes: str = "") -> dict:
        return {
            "finding_id": fid, "title": "cited class", "agent": "taint-flow-analyst",
            "platform": "android", "ref_ids": ["MAN-01"], "masvs": [],
            "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "category": "content", "component": component, "attacker_model": "remote",
            "evidence": [{"type": "static", "detail": detail}],
            "severity_initial": "medium", "confidence_initial": "static-only",
            "status": "candidate", "final_severity": None, "notes": notes,
        }

    def test_collect_warns_nonblocking_decompile_and_keeps_records(self) -> None:
        sys.path.insert(0, str(SCRIPTS))
        import build_report_model
        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "engagement-decompile"
            (eng / "findings" / "by-agent").mkdir(parents=True)
            (eng / "scope.md").write_text(
                "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
                "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
            (eng / "findings" / "decompile-coverage.json").write_text(json.dumps({
                "total_methods": 5, "skipped_methods": 5,
                "skipped_by_class": {
                    "com.obf.a": 1, "com.obf.b": 1, "com.obf.e": 1,
                    "com.obf.f": 1, "com.obf.R": 1,
                },
            }), encoding="utf-8")
            records = [
                self._record("AND-DCP-001", "com.example.net.ApiClient",
                             ".../ApiClient.java:42", notes="a note with a"),
                self._record("AND-DCP-002", "com.obf.a",
                             ".../com/obf/a.java:L10", notes="actually cited"),
            ]
            (eng / "findings" / "by-agent" / "taint-flow-analyst.jsonl").write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            result = run_script(SCRIPTS / "orchestrate.py", "collect", str(eng))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("W-DECOMPILE", result.stderr)
            self.assertIn("com.obf.a", result.stderr)
            collected = [
                json.loads(line)
                for line in (eng / "findings" / "findings.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(sorted(r["finding_id"] for r in collected),
                             ["AND-DCP-001", "AND-DCP-002"])
            coverage = {"skipped_by_class": {
                "com.obf.a": 1, "com.obf.b": 1, "com.obf.e": 1, "com.obf.f": 1, "com.obf.R": 1,
            }}
            self.assertIsNone(build_report_model.decompiler_badge_for({
                "component": "com.example.net.ApiClient", "notes": "a note with a",
                "locations": [{"file": ".../ApiClient.java:42"}],
            }, coverage))
            badge = build_report_model.decompiler_badge_for({
                "component": "com.obf.a",
                "locations": [{"file": ".../com/obf/a.java:L10"}],
            }, coverage)
            self.assertIn("com.obf.a (1 skipped)", badge or "")

    def test_collect_still_blocks_schema_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "engagement-schema"
            (eng / "findings" / "by-agent").mkdir(parents=True)
            (eng / "scope.md").write_text(
                "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
                "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
            bad = self._record("AND-DCP-003", "ApiClient", ".../ApiClient.java:42")
            del bad["title"]
            (eng / "findings" / "by-agent" / "taint-flow-analyst.jsonl").write_text(
                json.dumps(bad) + "\n", encoding="utf-8")
            result = run_script(SCRIPTS / "orchestrate.py", "collect", str(eng))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("E-FIELD", result.stderr)
            self.assertFalse((eng / "findings" / "findings.jsonl").exists())


class RequestSigningControlFamilyRegression(unittest.TestCase):
    def test_control_family_guides_explicit_merge_without_auto_merging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "engagement-signing"
            (eng / "findings" / "by-agent").mkdir(parents=True)
            (eng / "scope.md").write_text(
                "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
                "- Coverage: full-audit\n- Dynamic testing: none\n", encoding="utf-8")
            base = {
                "title": "Client request signing", "platform": "android",
                "status": "candidate", "final_severity": None,
                "attacker_model": "remote", "cwe": "CWE-345", "category": "crypto",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "evidence": [{"type": "static", "detail": "call site"}],
                "severity_initial": "medium", "confidence_initial": "static-only",
                "notes": "", "control_family": "request_signing",
            }
            records = [
                {**base, "finding_id": "AND-RSG-001", "agent": "network-backend-auditor",
                 "ref_ids": ["ADV-82"], "masvs": ["MASVS-NETWORK"],
                 "component": "SigningClient", "sink": "HmacSHA256",
                 "evidence": [{"type": "static", "detail": "network call site"}]},
                {**base, "finding_id": "AND-RSG-002", "agent": "storage-crypto-auditor",
                 "ref_ids": ["CRY-02"], "masvs": ["MASVS-CRYPTO"],
                 "component": "CryptoHelper", "sink": "SecretKeySpec",
                 "evidence": [{"type": "static", "detail": "crypto call site"}]},
            ]
            for rec in records:
                writer = rec["agent"]
                (eng / "findings" / "by-agent" / f"{writer}.jsonl").write_text(
                    json.dumps(rec) + "\n", encoding="utf-8")
            for args in (
                ("orchestrate.py", ["collect", str(eng)]),
                ("orchestrate.py", ["dedup", str(eng)]),
            ):
                result = run_script(SCRIPTS / args[0], *args[1])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            rows = [json.loads(line) for line in
                    (eng / "findings" / "findings.jsonl").read_text(encoding="utf-8").splitlines()
                    if line.strip()]
            self.assertTrue(all(r["status"] == "candidate" for r in rows))
            self.assertEqual(len(rows), 2)
            merge = run_script(SCRIPTS / "orchestrate.py", "merge", str(eng),
                               "AND-RSG-001", "AND-RSG-002", "--reason", "same signing key path")
            self.assertEqual(merge.returncode, 0, merge.stdout + merge.stderr)
            rows = {r["finding_id"]: r for r in (
                json.loads(line) for line in
                (eng / "findings" / "findings.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            )}
            self.assertEqual(rows["AND-RSG-002"]["status"], "informational")
            self.assertEqual(rows["AND-RSG-002"]["merged_into"], "AND-RSG-001")
            self.assertEqual(rows["AND-RSG-001"]["control_family"], "request_signing")
            self.assertEqual(len(rows["AND-RSG-001"]["evidence"]), 2)
            summary_run = run_script(SCRIPTS / "decision_summary.py", str(eng))
            self.assertEqual(summary_run.returncode, 0, summary_run.stdout + summary_run.stderr)
            summary = json.loads((eng / "findings" / "decision-summary.json").read_text(encoding="utf-8"))
            by_id = {row["finding_id"]: row for row in summary["findings"]}
            self.assertEqual(by_id["AND-RSG-001"]["control_family"], "request_signing")


if __name__ == "__main__":
    unittest.main(verbosity=2)
