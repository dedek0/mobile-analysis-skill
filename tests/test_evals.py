#!/usr/bin/env python3
"""Deterministic detection-eval harness with synthetic ground-truth fixtures (issue #120).

Runs the offline deterministic stages over ``tests/fixtures/apps/<fixture>/``:
preflight fingerprint/routing (pure functions, no external tool needed), the
manifest/plist base pre-pass, the taint pre-pass when Semgrep is on PATH
(otherwise an explicit ``skipped-tool``), and bundle pre-passes when their
bundle script exists. Expectations are tagged ``deterministic`` vs
``llm_pipeline``; LLM-only families are reported as ``skipped-llm`` (never a
silent pass or a failure). ``must_not_find`` expectations are precision guards
reported as ``unexpected`` warnings by default.

Missing expected required hits or wrong routing fail the run. Optional tools
and absent bundle scripts are explicitly skipped, never silently passed.

Usage:
    python3 tests/test_evals.py [--write evals-report.json]
    python3 tests/test_evals.py --self-test
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
FIXTURES = ROOT / "tests" / "fixtures" / "apps"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(ROOT / "skills" / "api-surface-scan" / "scripts"))
import manifest_plist_scan as manifest_scan  # noqa: E402
import preflight  # noqa: E402
import request_signing_scan as request_signing_scan  # noqa: E402
import surface_scan  # noqa: E402


def fixture_entries(fixture: Path) -> list[str]:
    return [
        path.relative_to(fixture).as_posix()
        for path in sorted(fixture.rglob("*"))
        if path.is_file() and path.name != "expected.json"
    ]


def shown_kinds_ok(got_kinds: dict, want_kinds: dict) -> bool:
    return not want_kinds or got_kinds == dict(sorted(want_kinds.items()))


def evaluate_fixture(fixture: Path, expected: dict, *, quiet: bool = False) -> dict:
    lines: list[str] = []
    failures: list[str] = []
    skipped: list[str] = []
    unexpected: list[str] = []
    counts: Counter = Counter()

    # ---- preflight (pure functions, offline) -----------------------------
    entries = fixture_entries(fixture)

    def read_bytes(name: str, n: int = 64) -> bytes | None:
        path = fixture / name
        return path.read_bytes()[:n] if path.is_file() else None

    fp = preflight.detect(entries, read_bytes)
    stack = fp["stacks"][0]["name"] if fp.get("stacks") else "unknown"
    want_platform = expected.get("platform")
    want_stack = expected.get("stack")
    if want_platform and fp.get("platform") != want_platform:
        failures.append(f"preflight platform {fp.get('platform')!r} != expected {want_platform!r}")
    if want_stack and stack != want_stack:
        failures.append(f"preflight stack {stack!r} != expected {want_stack!r}")
    routing = preflight.routing_for(fp.get("platform", "android"), fp.get("stacks", []), fp.get("overlays", []))
    for agent in expected.get("routing_required_contains", []):
        if agent not in routing.get("required", []):
            failures.append(f"routing required missing {agent}")
    counts["routing_ok"] += 1
    lines.append(f"preflight={fp.get('platform')}/{stack} routing_required={len(routing.get('required', []))}")

    det = expected.get("deterministic", {}) or {}
    surface_records: list[dict] = []
    request_signing_records: list[dict] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        # ---- manifest/plist base pre-pass ---------------------------------
        mp_expect = det.get("manifest_plist")
        if mp_expect:
            producer = ROOT / mp_expect.get("producer", "scripts/manifest_plist_scan.py")
            if not producer.is_file():
                skipped.append("manifest-plist:missing-producer")
                counts["skipped"] += 1
                lines.append("manifest-plist=skipped-missing-producer")
            else:
                eng = tmp_path / "eng-manifest-plist"
                result, _ = manifest_scan.scan_target(fixture, eng)
                got_rules = {c["rule_id"] for c in result["candidates"]}
                want_rules = set(mp_expect.get("rules", []))
                missing = sorted(want_rules - got_rules)
                extra = sorted(got_rules - want_rules)
                for rule in missing:
                    failures.append(f"manifest-plist miss {rule}")
                    counts["miss"] += 1
                for rule in extra:
                    unexpected.append(f"manifest-plist extra {rule}")
                    counts["unexpected"] += 1
                counts["ok"] += len(want_rules - set(missing))
                lines.append(
                    f"manifest-plist={'ok' if not missing else 'miss'}"
                    f"({len(want_rules & got_rules)}/{len(want_rules)}"
                    f"{'; unexpected=' + str(len(extra)) if extra else ''})")
        # ---- taint pre-pass (optional external tool) ----------------------
        taint_expect = det.get("taint")
        if taint_expect:
            want_refs = set(taint_expect.get("refs", []))
            tool = taint_expect.get("tool", "semgrep")
            if not shutil.which(tool):
                skipped.append(f"taint:{tool}-missing")
                counts["skipped"] += 1
                lines.append(f"taint=skipped-tool({tool} not on PATH)")
            else:
                eng = tmp_path / "eng-taint"
                eng.mkdir(parents=True)
                # Semgrep's default .semgrepignore excludes tests/fixtures paths;
                # copy the synthetic fixture outside the repo for the external tool.
                taint_target = tmp_path / "taint-fixture"
                shutil.copytree(fixture, taint_target)
                cmd = [sys.executable, str(SCRIPTS / "taint_engine.py"), "scan",
                       str(taint_target), str(eng), "--engines", "semgrep"]
                if taint_expect.get("js_target"):
                    cmd += ["--js-target", str(taint_target / taint_expect["js_target"])]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if proc.returncode != 0:
                    failures.append(f"taint engine failed: {proc.stderr[:200]}")
                taint_file = eng / "findings" / "taint.jsonl"
                refs = set()
                if taint_file.is_file():
                    for line in taint_file.read_text(encoding="utf-8").splitlines():
                        if line.strip():
                            item = json.loads(line)
                            if item.get("ref_id"):
                                refs.add(item["ref_id"])
                missing = sorted(want_refs - refs)
                for ref in missing:
                    failures.append(f"taint miss {ref}")
                    counts["miss"] += 1
                counts["ok"] += len(want_refs - set(missing))
                lines.append(f"taint={'ok' if not missing else 'miss'}({len(want_refs & refs)}/{len(want_refs)})")
        # ---- request-signing / anti-tamper crypto core pre-pass ----------
        rs_expect = det.get("request_signing")
        if rs_expect:
            producer = ROOT / rs_expect.get("producer", "scripts/request_signing_scan.py")
            if not producer.is_file():
                failures.append("request-signing missing-producer")
                counts["miss"] += 1
                lines.append("request-signing=missing-producer")
            else:
                eng = tmp_path / "eng-request-signing"
                result, written = request_signing_scan.scan_target(fixture, eng)
                request_signing_records = result["candidates"]
                want_rules = set(rs_expect.get("rules", []))
                got_rules = {c["rule_id"] for c in request_signing_records}
                missing_rules = sorted(want_rules - got_rules)
                extra_rules = sorted(got_rules - want_rules)
                for rule in missing_rules:
                    failures.append(f"request-signing miss {rule}")
                    counts["miss"] += 1
                for rule in extra_rules:
                    unexpected.append(f"request-signing extra {rule}")
                    counts["unexpected"] += 1
                want_kinds = dict(rs_expect.get("kinds", {}) or {})
                got_kinds = dict(sorted(Counter(c["kind"] for c in request_signing_records).items()))
                if want_kinds and got_kinds != dict(sorted(want_kinds.items())):
                    failures.append(
                        f"request-signing kind counts {got_kinds} != {dict(sorted(want_kinds.items()))}"
                    )
                    counts["miss"] += 1
                want_refs = set(rs_expect.get("source_refs", []) or [])
                got_refs = {
                    ref
                    for c in request_signing_records
                    for ref in (c.get("source_refs") or ([c["source_ref"]] if c.get("source_ref") else []))
                }
                if want_refs:
                    for ref in sorted(want_refs - got_refs):
                        failures.append(f"request-signing miss source_ref {ref}")
                        counts["miss"] += 1
                    for ref in sorted(got_refs - want_refs):
                        unexpected.append(f"request-signing extra source_ref {ref}")
                        counts["unexpected"] += 1
                if not written["jsonl"].is_file():
                    failures.append("request-signing did not write findings/request-signing.jsonl")
                    counts["miss"] += 1
                meta = json.loads(written["meta"].read_text(encoding="utf-8")) if written["meta"].is_file() else {}
                if meta.get("counts") != got_kinds:
                    failures.append(f"request-signing meta kind counts {meta.get('counts')} != {got_kinds}")
                    counts["miss"] += 1
                counts["ok"] += len(want_rules & got_rules) + len(want_refs & got_refs)
                lines.append(
                    f"request-signing={'ok' if not missing_rules and shown_kinds_ok(got_kinds, want_kinds) else 'miss'}"
                    f"({len(want_rules & got_rules)}/{len(want_rules)} rules, "
                    f"{len(want_refs & got_refs)}/{len(want_refs)} refs, kinds={got_kinds})"
                )

        # ---- bundle pre-passes when present -------------------------------
        for bp in det.get("bundle_prepasses", []) or []:
            bundle = bp.get("bundle", "?")
            producer = ROOT / bp.get("producer", "")
            if not bp.get("producer") or not producer.is_file():
                skipped.append(f"{bundle}:missing-bundle")
                counts["skipped"] += 1
                lines.append(f"{bundle}=skipped-missing-bundle")
                continue
            want_rules = set(bp.get("rules", []))
            if producer.name == "surface_scan.py":
                eng = tmp_path / f"eng-{bundle}"
                js_targets = [fixture / bp["js_target"]] if bp.get("js_target") else None
                result, _ = surface_scan.scan_target(fixture, eng, js_targets=js_targets)
                got_rules = {c["rule_id"] for c in result["candidates"]}
                if bundle == "api-surface-scan":
                    surface_records = result["candidates"]
                missing = sorted(want_rules - got_rules)
                extra = sorted(got_rules - want_rules)
                for rule in missing:
                    failures.append(f"{bundle} miss {rule}")
                    counts["miss"] += 1
                for rule in extra:
                    unexpected.append(f"{bundle} extra {rule}")
                    counts["unexpected"] += 1
                counts["ok"] += len(want_rules - set(missing))
                lines.append(
                    f"{bundle}={'ok' if not missing else 'miss'}"
                    f"({len(want_rules & got_rules)}/{len(want_rules)}"
                    f"{'; unexpected=' + str(len(extra)) if extra else ''})")
            else:
                skipped.append(f"{bundle}:unsupported-producer")
                counts["skipped"] += 1
                lines.append(f"{bundle}=skipped-unsupported-producer")

    # ---- LLM pipeline expectations stay manual/optional ------------------
    llm = expected.get("llm_pipeline")
    if llm:
        counts["skipped_llm"] += 1
        lines.append(f"llm_pipeline=skipped-llm({len(llm.get('ref_ids', []))} expected ids)")

    # ---- precision guards (must_not_find) --------------------------------
    for guard in expected.get("must_not_find", []) or []:
        producer_name = Path(guard.get("producer", "")).name
        where = guard.get("where", {}) or {}
        records: list[dict] = []
        if producer_name in {"surface_scan.py", "api-surface-scan"}:
            records = surface_records
        elif producer_name in {
            "request_signing_scan.py", "request-signing", "request-signing-scan",
        }:
            records = request_signing_records
        else:
            continue
        for record in records:
            if not all(record.get(k) == v for k, v in where.items()):
                continue
            field = guard.get("field")
            if field is None or record.get(field) == guard.get("equals"):
                unexpected.append(
                    f"must_not_find violated: {guard.get('producer')} {where} "
                    f"{field or 'record'}={record.get(field, guard.get('equals'))!r}")
                counts["unexpected"] += 1

    ok = not failures
    if not quiet:
        print(f"{fixture.name}: {'OK' if ok else 'FAIL'} | " + " | ".join(lines))
        for failure in failures:
            print(f"  MISS {failure}")
        for item in unexpected:
            print(f"  UNEXPECTED {item}")
        for item in skipped:
            print(f"  SKIPPED {item}")
    return {
        "fixture": fixture.name,
        "ok": ok,
        "failures": failures,
        "unexpected": unexpected,
        "skipped": skipped,
        "counts": dict(counts),
        "lines": lines,
    }


def evaluate_all(fixtures_root: Path = FIXTURES, *, quiet: bool = False) -> dict:
    results: list[dict] = []
    summary: Counter = Counter()
    for fixture in sorted(p for p in fixtures_root.iterdir() if p.is_dir() and (p / "expected.json").is_file()):
        expected = json.loads((fixture / "expected.json").read_text(encoding="utf-8"))
        result = evaluate_fixture(fixture, expected, quiet=quiet)
        results.append(result)
        summary.update(result["counts"])
    failures = [f"{r['fixture']}: {f}" for r in results for f in r["failures"]]
    unexpected = [f"{r['fixture']}: {u}" for r in results for u in r["unexpected"]]
    skipped = [f"{r['fixture']}: {s}" for r in results for s in r["skipped"]]
    if not quiet:
        print(
            f"evals summary: fixtures={len(results)} ok_hits={summary.get('ok', 0)} "
            f"misses={summary.get('miss', 0)} unexpected={len(unexpected)} "
            f"skipped={len(skipped)} skipped_llm={summary.get('skipped_llm', 0)} "
            f"failures={len(failures)}")
    return {
        "fixtures": results,
        "summary": dict(summary),
        "failures": failures,
        "unexpected": unexpected,
        "skipped": skipped,
        "ok": not failures,
    }


def run_self_test() -> int:
    report = evaluate_all(FIXTURES, quiet=True)
    failures = 0
    ok = report["ok"] and len(report["fixtures"]) >= 2
    print(f"self-test [{'ok' if ok else 'FAIL'}] committed app fixtures pass deterministic eval expectations")
    if not ok:
        print("  failures:", report["failures"])
        failures += 1
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "android-mini"
        shutil.copytree(FIXTURES / "android-mini", target)
        expected = json.loads((target / "expected.json").read_text(encoding="utf-8"))
        expected["deterministic"]["manifest_plist"]["rules"].append("MAN-99")
        result = evaluate_fixture(target, expected, quiet=True)
        ok = not result["ok"] and any("MAN-99" in f for f in result["failures"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] a removed rule/expectation fails the harness")
        if not ok:
            failures += 1
    return 1 if failures else 0


class DetectionEvalTests(unittest.TestCase):
    def test_deterministic_fixture_expectations(self) -> None:
        report = evaluate_all(FIXTURES, quiet=True)
        self.assertTrue(report["ok"], "\n".join(report["failures"]))

    def test_missing_expected_rule_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "android-mini"
            shutil.copytree(FIXTURES / "android-mini", target)
            expected = json.loads((target / "expected.json").read_text(encoding="utf-8"))
            expected["deterministic"]["manifest_plist"]["rules"].append("MAN-99")
            result = evaluate_fixture(target, expected, quiet=True)
            self.assertFalse(result["ok"])
            self.assertTrue(any("MAN-99" in f for f in result["failures"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fixtures", type=Path, default=FIXTURES)
    parser.add_argument("--write", type=Path, help="write the eval report JSON to this path")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--unittest", action="store_true", help="run the unittest-style checks instead")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.unittest:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DetectionEvalTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    report = evaluate_all(args.fixtures)
    if args.write:
        args.write.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {args.write}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
