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
    SCRIPTS / "check_report_parity.py",
    SCRIPTS / "check_refs.py",
    SCRIPTS / "check_docs_parity.py",
    SCRIPTS / "manifest_plist_scan.py",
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
