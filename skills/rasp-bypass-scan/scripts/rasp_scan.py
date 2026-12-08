#!/usr/bin/env python3
"""Deterministic RASP-bypass candidate pre-pass (issue #19).

This is a *candidate generator*, not a verdict. It walks a decompiled Android/iOS
tree (or a raw APK/IPA, in degraded mode) and reports the places where a RASP
control is implemented, so that the ``rasp-bypass-scan`` skill can hand a
reproducible list to ``resilience-anti-tamper-auditor``. Every candidate still
has to be verified against the live code path before it becomes a finding, and
no static candidate can ever be called a working bypass.

Usage:
    python3 rasp_scan.py <decompiled-dir|apk|ipa> --engagement engagement-<slug>/ \
        [--platform auto|android|ios|both] [--min-confidence low|medium|high]
    python3 rasp_scan.py --self-test

Outputs into ``<engagement>/findings/``:
    rasp-candidates.jsonl   one candidate object per line
    rasp-candidates.md      readable table, grouped by control family
    rasp-candidates.meta.json  input mode, platform, counts and degraded-input warnings

Raw archives are degraded input: a binary AndroidManifest.xml, classes.dex and
compiled Info.plist are invisible without apktool/jadx. The scanner reads only
text entries (assets/, res/xml, source when present) plus printable strings from
``lib/**`` and Mach-O/Framework binaries, and records that limitation in the
metadata and markdown output. Full coverage uses the decompiled tree that Phase
1b already verifies.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

RULES_PATH = Path(__file__).resolve().parent / "rasp_scan_rules.json"

# Safety limits: a decompiled tree can contain multi-hundred-MB libraries, and a
# regex scan of those is neither useful nor fast. Candidates are capped per rule
# so one noisy pattern cannot bury the rest of the report.
MAX_TEXT_BYTES = 8 * 1024 * 1024
MAX_BINARY_BYTES = 64 * 1024 * 1024
MAX_STRING_SCAN_BYTES = 16 * 1024 * 1024
MAX_CANDIDATES_PER_RULE = 40
MAX_LIBRARY_CANDIDATES_PER_RULE = 5
SCAN_CAP_PER_RULE = 500
MAX_CANDIDATES_TOTAL = 20000
SNIPPET_MAX = 220

CONF_ORDER = {"low": 0, "medium": 1, "high": 2}

# Known third-party namespaces. Hits inside them are still reported (an SDK can be
# the only place a control lives), but they rank after app-owned code and are
# capped harder so library internals cannot bury the app's own signal sites.
VENDOR_PREFIXES = (
    "android/", "androidx/", "okhttp3/", "okio/", "kotlin/", "kotlinx/",
    "org/", "javax/", "io/", "retrofit2/", "dagger/", "butterknife/",
    "com/google/", "com/facebook/", "com/squareup/", "com/scottyab/",
    "com/bumptech/", "com/airbnb/", "com/crashlytics/", "com/microsoft/",
    "com/onesignal/", "com/adjust/", "com/appsflyer/", "com/braze/",
    "com/segment/", "com/newrelic/", "com/datadog/", "com/samsung/",
    "com/huawei/", "com/android/", "com/eightbitlab/", "com/mapbox/",
    "com/amplitude/", "com/mixpanel/", "com/intercom/", "com/zendesk/",
)

TEXT_EXTS = {
    ".smali", ".java", ".kt", ".kts", ".xml", ".json", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp",
    ".plist", ".gradle", ".properties", ".txt", ".html", ".htm", ".css",
    ".md", ".yml", ".yaml", ".dart", ".cs", ".sh", ".pbxproj", ".xcconfig",
    ".strings", ".storyboard", ".xib",
}
BINARY_EXTS = {".so", ".dylib", ".a", ".o", ".dex", ".odex", ".vdex", ".art"}

PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")


# --------------------------------------------------------------------------- #
# rules and matching
# --------------------------------------------------------------------------- #

def load_rules(path: Path = RULES_PATH) -> list[dict]:
    """Load and compile the rule set."""
    data = json.loads(path.read_text(encoding="utf-8"))
    rules: list[dict] = []
    for raw in data.get("rules", []):
        rule = dict(raw)
        rule["_patterns"] = [re.compile(p) for p in rule.get("patterns", [])]
        rule.setdefault("globs", [])
        rule.setdefault("path_patterns", [])
        rules.append(rule)
    return rules


def rule_applies(rule: dict, platform: str) -> bool:
    rule_platform = rule.get("platform", "both")
    if rule_platform == "both" or platform == "both":
        return True
    return rule_platform == platform


def glob_match(rel: str, name: str, globs: list[str]) -> bool:
    """Match a POSIX relative path against the rule's globs.

    fnmatch's ``*`` already crosses ``/``, so ``**/*.smali`` matches at every
    depth that has at least one directory, and the basename fallback covers a
    top-level file.
    """
    for glob in globs:
        if fnmatch.fnmatchcase(rel, glob):
            return True
        if fnmatch.fnmatchcase(name, glob):
            return True
        stripped = glob[3:] if glob.startswith("**/") else glob
        if "/" not in stripped and fnmatch.fnmatchcase(name, stripped):
            return True
    return False


def path_matches(rel: str, name: str, patterns: list[str]) -> bool:
    return glob_match(rel, name, patterns)


def origin_of(rel: str) -> str:
    """Classify a hit as app-owned code or a bundled library/SDK/resource."""
    if rel.startswith(("lib/", "META-INF/", "Frameworks/", "Payload/")):
        return "library"
    normalized = re.sub(r"^(?:smali_classes\d+|smali|smali_assets)/", "", rel)
    return "library" if normalized.startswith(VENDOR_PREFIXES) else "app"


# --------------------------------------------------------------------------- #
# candidate collection
# --------------------------------------------------------------------------- #

def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:SNIPPET_MAX]


def _add(
    candidates: list[dict],
    seen: set[tuple[str, str, object]],
    per_rule: Counter,
    rule: dict,
    rel: str,
    line: int,
    snippet: str,
    loc_key: object,
) -> None:
    if len(candidates) >= MAX_CANDIDATES_TOTAL:
        return
    if per_rule[rule["id"]] >= SCAN_CAP_PER_RULE:
        return
    key = (rel, rule["id"], loc_key)
    if key in seen:
        return
    seen.add(key)
    per_rule[rule["id"]] += 1
    candidates.append(
        {
            "control": rule["control"],
            "signal_id": rule["id"],
            "signal": rule.get("signal", rule["id"]),
            "platform": rule.get("platform", "both"),
            "origin": origin_of(rel),
            "ref_id": rule.get("ref_id"),
            "file": rel,
            "line": line,
            "snippet": snippet,
            "weakness_hint": rule.get("weakness_hint", ""),
            "hook_target": rule.get("hook_target", ""),
            "confidence": rule.get("confidence", "low"),
            "rule": rule["id"],
        }
    )


def scan_text(
    rel: str,
    text: str,
    rules: list[dict],
    platform: str,
    candidates: list[dict],
    seen: set[tuple[str, str, object]],
    per_rule: Counter,
) -> None:
    name = rel.rsplit("/", 1)[-1]
    for rule in rules:
        if not rule_applies(rule, platform):
            continue
        if not glob_match(rel, name, rule["globs"]):
            continue
        for regex in rule["_patterns"]:
            for match in regex.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                _add(candidates, seen, per_rule, rule, rel, line, _snippet(text, match.start()), line)


def scan_binary_strings(
    rel: str,
    data: bytes,
    rules: list[dict],
    platform: str,
    candidates: list[dict],
    seen: set[tuple[str, str, object]],
    per_rule: Counter,
) -> None:
    name = rel.rsplit("/", 1)[-1]
    matched: set[str] = set()
    for match in PRINTABLE_RUN.finditer(data[:MAX_STRING_SCAN_BYTES]):
        value = match.group().decode("ascii", "replace")
        for rule in rules:
            if rule["id"] in matched:
                continue
            if not rule_applies(rule, platform):
                continue
            if not glob_match(rel, name, rule["globs"]):
                continue
            if any(regex.search(value) for regex in rule["_patterns"]):
                _add(candidates, seen, per_rule, rule, rel, 0, value[:SNIPPET_MAX], "file")
                matched.add(rule["id"])


def scan_path_rules(
    rel: str,
    rules: list[dict],
    platform: str,
    candidates: list[dict],
    seen: set[tuple[str, str, object]],
    per_rule: Counter,
) -> None:
    name = rel.rsplit("/", 1)[-1]
    for rule in rules:
        if not rule_applies(rule, platform):
            continue
        if rule["path_patterns"] and path_matches(rel, name, rule["path_patterns"]):
            _add(candidates, seen, per_rule, rule, rel, 0, rel[:SNIPPET_MAX], "file")


def scan_payload(
    rel: str,
    data: bytes,
    rules: list[dict],
    platform: str,
    candidates: list[dict],
    seen: set[tuple[str, str, object]],
    per_rule: Counter,
) -> None:
    """Scan one file/entry: text rules first, then binary strings when relevant."""
    scan_path_rules(rel, rules, platform, candidates, seen, per_rule)
    suffix = Path(rel).suffix.lower()
    is_text = suffix in TEXT_EXTS and not data.startswith(b"bplist00") and b"\x00" not in data[:4096]
    if is_text:
        try:
            text = data.decode("utf-8", "replace")
        except Exception:  # pragma: no cover - decode with replace never raises
            return
        scan_text(rel, text, rules, platform, candidates, seen, per_rule)
        return
    binary_like = suffix in BINARY_EXTS or rel.startswith("lib/") or "/lib/" in rel or "Frameworks/" in rel
    if binary_like and len(data) <= MAX_BINARY_BYTES:
        scan_binary_strings(rel, data, rules, platform, candidates, seen, per_rule)


# --------------------------------------------------------------------------- #
# targets: decompiled tree vs raw archive (degraded)
# --------------------------------------------------------------------------- #

def detect_platform(names: list[str]) -> str:
    android = any(
        name.endswith(".smali")
        or name.endswith("AndroidManifest.xml")
        or name.endswith("classes.dex")
        or name.startswith("lib/")
        or "/lib/arm" in name
        for name in names
    )
    ios = any(
        name.endswith("Info.plist")
        or name.endswith(".swift")
        or name.endswith(".m")
        or name.endswith(".mm")
        or name.startswith("Payload/")
        or "Frameworks/" in name
        or name.endswith(".app/Info.plist")
        for name in names
    )
    if android and ios:
        return "both"
    if ios:
        return "ios"
    if android:
        return "android"
    return "both"


def scan_directory(
    root: Path, platform: str, rules: list[dict]
) -> tuple[list[dict], list[str], list[str]]:
    candidates: list[dict] = []
    seen: set[tuple[str, str, object]] = set()
    per_rule: Counter = Counter()
    names: list[str] = []
    warnings: list[str] = []

    for path in sorted(root.rglob("*")):
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        names.append(rel)
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_BINARY_BYTES:
            warnings.append(f"skipped oversized file: {rel} ({size} bytes)")
            continue
        if size > MAX_TEXT_BYTES and path.suffix.lower() in TEXT_EXTS:
            warnings.append(f"skipped oversized text file: {rel} ({size} bytes)")
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        scan_payload(rel, data, rules, platform, candidates, seen, per_rule)

    if root.joinpath("classes.dex").is_file() and not any(n.endswith((".smali", ".java", ".kt")) for n in names):
        warnings.append(
            "classes.dex found but no decompiled source: run apktool/jadx for full signal coverage"
        )
    return candidates, names, warnings


def _zip_text_candidate(name: str) -> bool:
    suffix = Path(name).suffix.lower()
    if suffix == ".xml" and name.endswith("AndroidManifest.xml"):
        return False
    return suffix in TEXT_EXTS


def scan_archive(
    archive: Path, platform: str, rules: list[dict]
) -> tuple[list[dict], list[str], list[str]]:
    candidates: list[dict] = []
    seen: set[tuple[str, str, object]] = set()
    per_rule: Counter = Counter()
    names: list[str] = []
    warnings: list[str] = [
        "degraded input: raw archive scanned without decompilation. A binary "
        "AndroidManifest.xml, DEX bytecode and a compiled Info.plist are not "
        "visible; run apktool/jadx (or a Mach-O source dump) for full coverage."
    ]
    binary_xml: list[str] = []
    binary_plists: list[str] = []
    oversized: list[str] = []
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError) as exc:
        raise SystemExit(f"error: cannot open archive {archive}: {exc}") from exc

    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            names.append(name)
            if info.file_size > MAX_BINARY_BYTES:
                oversized.append(name)
                continue
            try:
                data = zf.read(info)
            except (KeyError, OSError):
                continue
            suffix = Path(name).suffix.lower()
            if data.startswith(b"bplist00") and name.endswith("Info.plist"):
                binary_plists.append(name)
                continue
            if suffix == ".xml" and b"\x00" in data[:64]:
                binary_xml.append(name)
                continue
            if _zip_text_candidate(name) and b"\x00" not in data[:4096]:
                text = data.decode("utf-8", "replace")
                scan_text(name, text, rules, platform, candidates, seen, per_rule)
                scan_path_rules(name, rules, platform, candidates, seen, per_rule)
                continue
            if b"\x00" in data[:4096] and (
                suffix in BINARY_EXTS or name.startswith("lib/") or "/lib/" in name or "Frameworks/" in name
            ):
                scan_binary_strings(name, data, rules, platform, candidates, seen, per_rule)
    if binary_xml:
        examples = ", ".join(binary_xml[:3])
        warnings.append(
            f"{len(binary_xml)} binary XML entry/entries not parsed (e.g. {examples}); "
            "run apktool for the decoded manifest/resources"
        )
    if binary_plists:
        examples = ", ".join(binary_plists[:3])
        warnings.append(
            f"{len(binary_plists)} compiled binary plist(s) not parsed (e.g. {examples}); "
            "run plutil -convert xml1"
        )
    if oversized:
        warnings.append(f"{len(oversized)} oversized archive entry/entries skipped (e.g. {oversized[0]})")
    return candidates, names, warnings


def scan_target(target: Path, platform_choice: str, rules: list[dict]) -> dict:
    target = target.resolve()
    if not target.exists():
        raise SystemExit(f"error: target does not exist: {target}")

    if target.is_dir():
        input_mode = "decompiled-tree"
        candidates, names, warnings = scan_directory(target, "both" if platform_choice == "auto" else platform_choice, rules)
    else:
        input_mode = "degraded-archive"
        candidates, names, warnings = scan_archive(target, "both" if platform_choice == "auto" else platform_choice, rules)
    detected_platform = detect_platform(names)
    platform = detected_platform if platform_choice == "auto" else platform_choice

    # The first pass used `platform_choice` so raw archives could still be
    # filtered; if auto resolved to one platform, drop the other's candidates.
    if platform_choice == "auto" and platform != "both":
        candidates = [
            c for c in candidates if c["platform"] in ("both", platform)
        ]

    return {
        "target": str(target),
        "input_mode": input_mode,
        "platform_requested": platform_choice,
        "platform_detected": detected_platform,
        "platform": platform,
        "warnings": warnings,
        "files_scanned": len(names),
        "candidates": candidates,
    }


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #

def _md_cell(value: object) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def write_outputs(
    engagement: Path, result: dict, min_confidence: str, rules: list[dict]
) -> tuple[list[dict], Path, Path, Path]:
    findings_dir = engagement / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)

    rule_by_id = {rule["id"]: rule for rule in rules}
    pool = [
        c
        for c in result["candidates"]
        if CONF_ORDER.get(c["confidence"], 0) >= CONF_ORDER[min_confidence]
    ]
    # App-owned signal sites first, then framework candidates, then library/SDK
    # internals. Caps are applied after ranking so a bundled OkHttp/AndroidX hit
    # can never push the app's own check out of the report.
    pool.sort(
        key=lambda c: (
            0 if c["origin"] == "app" else 1,
            c["control"],
            c["file"],
            c["line"],
            c["signal_id"],
        )
    )
    counts: Counter = Counter()
    candidates: list[dict] = []
    for candidate in pool:
        rule = rule_by_id.get(candidate["signal_id"], {})
        if candidate["control"] == "framework":
            cap = 1
        elif candidate["origin"] == "app":
            cap = int(rule.get("max_candidates", MAX_CANDIDATES_PER_RULE))
        else:
            cap = int(rule.get("max_library_candidates", MAX_LIBRARY_CANDIDATES_PER_RULE))
        if counts[candidate["signal_id"]] >= cap:
            continue
        counts[candidate["signal_id"]] += 1
        candidates.append(candidate)

    for index, candidate in enumerate(candidates, 1):
        candidate["candidate_id"] = f"RASP-{index:04d}"

    jsonl_path = findings_dir / "rasp-candidates.jsonl"
    with open(jsonl_path, "w", encoding="utf-8") as fh:
        for candidate in candidates:
            fh.write(json.dumps(candidate, ensure_ascii=False) + "\n")

    by_control = Counter(c["control"] for c in candidates)
    md_path = findings_dir / "rasp-candidates.md"
    lines = [
        "# RASP bypass candidates",
        "",
        f"- Input: `{result['target']}`",
        f"- Input mode: **{result['input_mode']}**",
        f"- Platform: {result['platform']} (requested: {result['platform_requested']}, detected: {result['platform_detected']})",
        f"- Files/entries scanned: {result['files_scanned']}",
        f"- Candidates: {len(candidates)} (min confidence: {min_confidence})",
        "",
        "Candidates are **signal sites, not findings**. Verify the live code path, then ",
        "create at most one finding per control family through the standard pipeline.",
        "",
    ]
    if result["warnings"]:
        lines.append("## Coverage warnings")
        lines.append("")
        for warning in result["warnings"]:
            lines.append(f"- {warning}")
        lines.append("")
    if not candidates:
        lines.append("No candidates matched the rule set. This does **not** prove the controls are absent.")
        lines.append("")
    for control in sorted(by_control):
        lines.append(f"## {control} ({by_control[control]})")
        lines.append("")
        lines.append("| id | signal | location | origin | confidence | weakness hint |")
        lines.append("|---|---|---|---|---|---|")
        for c in candidates:
            if c["control"] != control:
                continue
            location = c["file"] if not c["line"] else f"{c['file']}:{c['line']}"
            lines.append(
                f"| {_md_cell(c['candidate_id'])} | {_md_cell(c['signal'])} | "
                f"`{_md_cell(location)}` | {_md_cell(c['origin'])} | {_md_cell(c['confidence'])} | "
                f"{_md_cell(c['weakness_hint'])} |"
            )
        lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")

    metadata = {
        "target": result["target"],
        "input_mode": result["input_mode"],
        "platform_requested": result["platform_requested"],
        "platform_detected": result["platform_detected"],
        "platform": result["platform"],
        "files_scanned": result["files_scanned"],
        "min_confidence": min_confidence,
        "candidate_count": len(candidates),
        "by_control": dict(sorted(by_control.items())),
        "warnings": result["warnings"],
    }
    meta_path = findings_dir / "rasp-candidates.meta.json"
    meta_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return candidates, jsonl_path, md_path, meta_path


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

def run_self_test() -> int:
    failures = 0
    rules = load_rules()

    def check(label: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        print(f"self-test [{'ok' if condition else 'FAIL'}] {label}{(': ' + detail) if detail and not condition else ''}")
        if not condition:
            failures += 1

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "android-ios-tree"
        (root / "smali" / "com" / "example").mkdir(parents=True)
        (root / "smali" / "com" / "example" / "RootCheck.smali").write_text(
            ".method public static isRooted()Z\n"
            "    invoke-static {}, Lcom/scottyab/rootbeer/RootBeer;->isRooted()Z\n"
            "    const-string v0, \"/system/bin/su\"\n"
            "    const-string v1, \"su\"\n"
            "    invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
            ".end method\n",
            encoding="utf-8",
        )
        (root / "java" / "com" / "example").mkdir(parents=True)
        (root / "java" / "com" / "example" / "Pinning.java").write_text(
            "CertificatePinner pinner = new CertificatePinner.Builder().build();\n"
            "X509TrustManager tm = null;\n"
            "hostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier();\n",
            encoding="utf-8",
        )
        (root / "res" / "xml").mkdir(parents=True)
        (root / "res" / "xml" / "network_security_config.xml").write_text(
            "<network-security-config><domain-config><pin-set>"
            "<pin digest=\"SHA-256\">AAAA</pin></pin-set></domain-config></network-security-config>\n",
            encoding="utf-8",
        )
        (root / "iOS").mkdir()
        (root / "iOS" / "Jailbreak.swift").write_text(
            "let cydia = UIApplication.shared.canOpenURL(URL(string: \"cydia://package\")!)\n"
            "ptrace(PT_DENY_ATTACH, 0, nil, 0)\n"
            "let traced = sysctl(&info, 0, nil, &size, nil, 0)\n",
            encoding="utf-8",
        )
        (root / "iOS" / "Info.plist").write_text(
            "<key>NSPinnedDomains</key><dict><key>example.com</key></dict>\n",
            encoding="utf-8",
        )
        result = scan_target(root, "auto", rules)
        signals = {c["signal_id"] for c in result["candidates"]}
        expected = {
            "AND-ROOT-ROOTBEER",
            "AND-ROOT-SU-PATH",
            "AND-ROOT-EXEC-SU",
            "AND-PIN-OKHTTP",
            "AND-PIN-TRUSTMANAGER",
            "AND-PIN-NSC",
            "IOS-JB-CYDIA",
            "BOTH-DBG-PTRACE",
            "IOS-DBG-SYSCTL",
            "IOS-PIN-NSPINNED",
        }
        missing = expected - signals
        check("android + iOS fixtures produce the expected signals", not missing, f"missing {sorted(missing)}")
        check("auto platform resolves to both for a mixed tree", result["platform"] == "both", result["platform"])

        clean = Path(tmp) / "clean"
        clean.mkdir()
        (clean / "notes.txt").write_text("nothing security relevant here\n", encoding="utf-8")
        (clean / "app.json").write_text('{"hello": "world"}\n', encoding="utf-8")
        clean_result = scan_target(clean, "auto", rules)
        check("clean fixture produces zero candidates", clean_result["candidates"] == [], str(clean_result["candidates"]))

        ruleset = {r["id"]: r for r in rules}
        check("every rule has the required candidate fields",
              all(r.get("control") and r.get("confidence") and r.get("weakness_hint") for r in rules))
        check("pinning rules map to ADV-67/68 or ADV-104",
              all(ruleset[r]["ref_id"] in {"ADV-67", "ADV-68", "ADV-104"}
                  for r in ruleset if ruleset[r]["control"] == "pinning"))

        archive = Path(tmp) / "degraded.apk"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("assets/app.js", "var port = 27042; // frida\n")
            zf.writestr("lib/arm64-v8a/libcheck.so", b"\x7fELF\x00\x00frida-agent\x00\x00/lib/system/bin/su\x00")
        archive_result = scan_target(archive, "auto", rules)
        archive_signals = {c["signal_id"] for c in archive_result["candidates"]}
        check("raw archive runs in degraded mode with a warning",
              archive_result["input_mode"] == "degraded-archive" and bool(archive_result["warnings"]))
        check("raw archive still finds strings in assets and lib/**",
              {"AND-FRIDA-PORT", "BOTH-FRIDA-AGENT", "AND-ROOT-SU-PATH"} <= archive_signals,
              str(sorted(archive_signals)))

        out_engagement = Path(tmp) / "engagement-rasp-selftest"
        candidates, jsonl, md, meta = write_outputs(out_engagement, result, "medium", rules)
        check("write_outputs creates the JSONL, markdown and metadata files",
              jsonl.is_file() and md.is_file() and meta.is_file() and candidates)
        check("min-confidence filter drops low-confidence rules",
              all(c["confidence"] in {"medium", "high"} for c in candidates))
        check("candidate ids are stable and unique",
              [c["candidate_id"] for c in candidates] == [f"RASP-{i:04d}" for i in range(1, len(candidates) + 1)])

    print(f"\n{len(rules)} rule(s) loaded; {'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 1 if failures else 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("target", nargs="?", type=Path, help="decompiled directory, APK/AAB or IPA")
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory that receives findings/")
    parser.add_argument(
        "--platform",
        choices=["auto", "android", "ios", "both"],
        default="auto",
        help="target platform (default: auto-detect)",
    )
    parser.add_argument(
        "--min-confidence",
        choices=["low", "medium", "high"],
        default="low",
        help="drop candidates below this confidence (default: low)",
    )
    parser.add_argument("--self-test", action="store_true", help="run the fixture self-tests and exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.target is None or args.engagement is None:
        build_parser().print_help()
        return 2

    engagement = args.engagement.resolve()
    if not (engagement / "scope.md").is_file():
        print(
            "warning: no scope.md in the engagement directory; the skill's Step 0 "
            "authorization gate must run before this scan is used in an audit",
            file=sys.stderr,
        )

    rules = load_rules()
    result = scan_target(args.target, args.platform, rules)
    candidates, jsonl, md, meta = write_outputs(engagement, result, args.min_confidence, rules)

    try:
        shown_jsonl = jsonl.relative_to(engagement.parent)
        shown_md = md.relative_to(engagement.parent)
    except ValueError:  # pragma: no cover - cross-drive/relative edge case
        shown_jsonl, shown_md = jsonl, md
    print(f"wrote {len(candidates)} candidate(s) to {shown_jsonl}")
    print(f"wrote {shown_md}")
    print(f"input mode: {result['input_mode']}  platform: {result['platform']}  files: {result['files_scanned']}")
    for warning in result["warnings"]:
        print(f"  warning: {warning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
