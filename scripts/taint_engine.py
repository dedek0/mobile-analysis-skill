#!/usr/bin/env python3
"""Deterministic taint pre-pass: run Semgrep (and FlowDroid when available) over a
decompiled target, normalize the results into structured taint traces, and write
them where the taint-flow-analyst can consume them.

This does not replace the taint-flow-analyst: the engines prove *mechanical*
dataflow (does this source actually reach this sink?), and the agent adds
*judgment* (sanitizer adequacy, reachability by the stated attacker model, real
finding vs platform behavior). It exists to cut the false negatives an LLM
produces when reading decompiled code by eye, and to make flow-finding
reproducible. Each trace is emitted as a JSON line in findings/taint.jsonl and
can be cited in a finding's ``evidence`` exactly like a static reference.

Commands:
  check        report which engines are available and how they would be invoked
  scan         run the available engines and write findings/taint.jsonl + report
               (--js-target <dir> gives the javascript/typescript rules a target
               when the app logic lives in a JS bundle, not the Java layer)
  --self-test  validate the normalizers against sample engine output

Engines:
  Semgrep   — taint rules in rules/semgrep/mobile-taint.yaml (needs `semgrep` on PATH)
  FlowDroid — needs a FlowDroid CLI: either a `flowdroid` binary, or the
              `FLOWDROID_JAR` env var pointing at soot-infoflow-cmd jar, plus
              `ANDROID_PLATFORMS` pointing at a directory of android.jar files.
              See rules/flowdroid/README.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SEMGREP_RULES = REPO_ROOT / "rules" / "semgrep" / "mobile-taint.yaml"
FLOWDROID_SS = REPO_ROOT / "rules" / "flowdroid" / "SourcesAndSinks.txt"
COVERAGE_MAP = REPO_ROOT / "rules" / "taint-coverage.json"
TAINT_REFERENCE = REPO_ROOT / "skills" / "mobile-analysis-skill" / "references" / "taint-analysis.md"

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

def parse_rule_meta_text(text: str) -> dict[str, dict]:
    """Stdlib regex extractor for rule id -> {ref_id, platform} from the YAML.

    The file's indentation is regular; this fallback keeps CI (which does not
    install PyYAML) able to read rule metadata without an external dependency.
    """
    rules: dict[str, dict] = {}
    current: str | None = None
    in_rules = False
    for line in text.splitlines():
        if line.startswith("rules:"):
            in_rules = True
            continue
        if not in_rules:
            continue
        match = re.match(r"^\s*-\s+id:\s*([A-Za-z0-9_.-]+)\s*$", line)
        if match:
            current = match.group(1)
            rules[current] = {"ref_id": None, "platform": None}
            continue
        if current:
            match = re.match(r"^\s+ref_id:\s*([A-Za-z0-9_-]+)\s*$", line)
            if match:
                rules[current]["ref_id"] = match.group(1)
            match = re.match(r"^\s+platform:\s*([A-Za-z0-9_-]+)\s*$", line)
            if match:
                rules[current]["platform"] = match.group(1)
    return rules


RULE_META_FALLBACK = (
    parse_rule_meta_text(SEMGREP_RULES.read_text(encoding="utf-8"))
    if SEMGREP_RULES.exists() else {}
)

# Sink substrings -> taint-analysis.md ref id, for FlowDroid signature mapping.
FLOWDROID_SINK_REFS = [
    ("loadUrl", "TNT-01"),
    ("loadData", "TNT-01"),
    ("evaluateJavascript", "TNT-01"),
    ("exec(", "TNT-01"),
    ("ProcessBuilder", "TNT-01"),
    ("startActivity", "TNT-02"),
    ("sendBroadcast", "TNT-02"),
    ("PendingIntent", "TNT-15"),
    ("rawQuery", "TNT-03"),
    ("execSQL", "TNT-03"),
    (" forName(", "TNT-04"),
    ("DexClassLoader", "TNT-04"),
    ("ObjectInputStream", "TNT-04"),
    ("readObject", "TNT-04"),
    ("File: void <init>", "TNT-05"),
    ("FileOutputStream", "TNT-05"),
    ("SecretKeySpec", "TNT-11"),
    ("IvParameterSpec", "TNT-11"),
    ("Cipher: void init", "TNT-11"),
    ("Mac: void init", "TNT-11"),
    ("DocumentBuilder", "TNT-12"),
    ("XmlPullParser", "TNT-12"),
    ("XMLReader", "TNT-12"),
    ("ObjectMapper", "TNT-12"),
    ("Yaml", "TNT-12"),
    ("newCall", "TNT-14"),
    ("URL: void <init>", "TNT-14"),
    ("android.util.Log", "TNT-08"),
    ("PrintStream", "TNT-08"),
    ("setPrimaryClip", "TNT-08"),
    ("HttpURLConnection", "TNT-09"),
    ("OutputStream: void write", "TNT-09"),
]

# Hermes bytecode magic (first 4 bytes of a *.hbc / index.android.bundle).
HERMES_MAGIC = b"\xc6\x1f\xbc\x03"

# A zero-trace run over at least this many files is a coverage question, not a
# clean negative: the engine may simply not match the app's logic layer.
LARGE_CORPUS_THRESHOLD = 100

JS_EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}

LANG_EXTENSIONS = {
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

# Deterministic pattern extractor for decompiled Hermes JS. hermes-dec emits
# register-based pseudo-JS (`r0 = fn.bind(...)(args)`) that is parseable but not
# friendly to taint rules, so these patterns pull out the security-relevant
# *sightings* (endpoints, auth, storage keys, SSRF payloads, secrets) that the
# taint-flow-analyst / business-logic-auditor then reason about.
# (category, compiled regex, message, ref_id)
HERMES_PATTERNS = [
    ("ssrf-payload", re.compile(r"""['"](/latest/meta-data[^'"]*|/internal/(?:secret|config[^'"]*))['"]"""),
     "Cloud metadata / internal endpoint payload referenced in JS (SSRF)", None),
    ("endpoint", re.compile(r"""['"](/api/[^'"]+|/admin/[^'"]*|/login|/transfer|/profile[^'"]*|/upload_profile_picture[^'"]*)['"]"""),
     "API endpoint referenced from the JS client", None),
    ("auth", re.compile(r"""['"]?(Authorization|Bearer)['"]?"""),
     "Authorization header / Bearer token usage", None),
    ("sensitive-storage", re.compile(r"""['"](jwt_token|is_admin|account_number|password|api_key|apikey)['"]"""),
     "Sensitive key stored/handled client-side", None),
    ("dynamic-code", re.compile(r"\b(eval|new Function)\s*\("),
     "Dynamic code execution sink", "TNT-01"),
    ("hardcoded-secret", re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|sk_(?:test|live)_[A-Za-z0-9]+)"),
     "Hardcoded secret in JS", "ADV-84"),
]


def which(name: str) -> str | None:
    return shutil.which(name)


def _iter_files(path: Path) -> list[Path]:
    if not path.exists():
        return []
    if path.is_file():
        return [path]
    return [p for p in path.rglob("*") if p.is_file()]


def count_corpus_files(paths: list[Path]) -> int:
    seen: set[Path] = set()
    for path in paths:
        for f in _iter_files(path):
            seen.add(f.resolve())
    return len(seen)


def language_counts(paths: list[Path]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for path in paths:
        for f in _iter_files(path):
            lang = LANG_EXTENSIONS.get(f.suffix.lower())
            if lang:
                counts[lang] = counts.get(lang, 0) + 1
    return counts


def target_coverage_notes(counts: dict[str, int], js_target: bool) -> list[str]:
    """Say which rule languages had no target, instead of reporting a bare zero."""
    has_java = bool(counts.get("java") or counts.get("kotlin"))
    has_js = bool(counts.get("javascript") or counts.get("typescript"))
    has_swift = bool(counts.get("swift"))
    notes: list[str] = []
    if not (has_java or has_js or has_swift):
        notes.append("semgrep: no matching target for engine 'semgrep' "
                     "(no Java/Kotlin/JS/TS/Swift source found)")
        return notes

    present = []
    if has_java:
        present.append("java/kotlin")
    if has_js:
        present.append("javascript/typescript")
    if has_swift:
        present.append("swift")
    notes.append(f"semgrep: target languages present: {', '.join(present)}")

    if not has_js:
        suffix = (" (the supplied --js-target has no .js/.ts files)" if js_target
                  else " — if the app logic lives in a JS bundle, pass --js-target <decompiled JS dir>")
        notes.append("semgrep (javascript/typescript): no matching target for engine language group "
                     f"'javascript/typescript'{suffix}")
    if not has_java:
        notes.append("semgrep (java/kotlin): no matching target for engine language group 'java/kotlin'")
    return notes


def zero_trace_warning(trace_count: int, corpus_files: int) -> str | None:
    if trace_count == 0 and corpus_files >= LARGE_CORPUS_THRESHOLD:
        return (f"0 traces over {corpus_files} files — verify the engine matches the app's "
                "logic layer before treating this as a negative result")
    return None


def load_rule_meta() -> dict[str, dict]:
    if yaml is not None and SEMGREP_RULES.exists():
        try:
            doc = yaml.safe_load(SEMGREP_RULES.read_text(encoding="utf-8"))
            return {
                r["id"]: {
                    "ref_id": (r.get("metadata") or {}).get("ref_id"),
                    "platform": (r.get("metadata") or {}).get("platform"),
                }
                for r in doc.get("rules", [])
            }
        except Exception:
            pass
    return RULE_META_FALLBACK


def known_tnt_ids() -> set[str]:
    if not TAINT_REFERENCE.exists():
        return {f"TNT-{n:02d}" for n in range(1, 21)}
    text = TAINT_REFERENCE.read_text(encoding="utf-8")
    return set(re.findall(r"^\|\s*(TNT-\d{2})\s*\|", text, re.MULTILINE))


def load_coverage_map() -> dict:
    if not COVERAGE_MAP.exists():
        return {}
    try:
        data = json.loads(COVERAGE_MAP.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def validate_coverage_map(map_data: dict, rule_meta: dict[str, dict],
                          tnt_ids: set[str] | None = None) -> list[str]:
    """Return coverage-map consistency errors (issue #119)."""
    errors: list[str] = []
    expected = tnt_ids if tnt_ids is not None else {f"TNT-{n:02d}" for n in range(1, 21)}
    classes = map_data.get("classes")
    if not isinstance(classes, dict):
        return ["coverage map missing 'classes' object"]
    missing = sorted(expected - set(classes))
    extra = sorted(set(classes) - expected)
    if missing:
        errors.append(f"TNT classes missing from coverage map: {', '.join(missing)}")
    if extra:
        errors.append(f"unknown TNT classes in coverage map: {', '.join(extra)}")
    mapped_rules: set[str] = set()
    for class_id, entry in sorted(classes.items()):
        if not isinstance(entry, dict):
            errors.append(f"{class_id}: coverage entry is not an object")
            continue
        rules = entry.get("semgrep") or []
        if not isinstance(rules, list):
            errors.append(f"{class_id}: semgrep must be a list of rule ids")
            rules = []
        manual_only = bool(entry.get("manual_only"))
        if manual_only and rules:
            errors.append(f"{class_id}: manual_only class lists semgrep rules")
        if not manual_only and not rules and entry.get("flowdroid") in (None, "none"):
            errors.append(f"{class_id}: neither Semgrep rules, FlowDroid coverage nor manual_only")
        for rule_id in rules:
            mapped_rules.add(rule_id)
            if rule_id not in rule_meta:
                errors.append(f"{class_id}: rule {rule_id!r} does not exist in mobile-taint.yaml")
                continue
            actual_ref = rule_meta[rule_id].get("ref_id")
            if actual_ref != class_id:
                errors.append(
                    f"{class_id}: rule {rule_id!r} declares ref_id {actual_ref!r} in YAML")
    for rule_id, meta in sorted(rule_meta.items()):
        ref_id = meta.get("ref_id")
        if not ref_id or ref_id not in expected:
            errors.append(f"rule {rule_id!r} ref_id {ref_id!r} is not a known TNT-01..20 class")
        if rule_id not in mapped_rules:
            errors.append(f"rule {rule_id!r} is not listed in rules/taint-coverage.json")
    return errors


def coverage_notes(map_data: dict, trace_counts: dict[str, int] | None = None) -> list[str]:
    classes = map_data.get("classes") if isinstance(map_data.get("classes"), dict) else {}
    automated = sorted(cid for cid, e in classes.items() if isinstance(e, dict) and (e.get("semgrep") or []))
    manual = sorted(cid for cid, e in classes.items() if isinstance(e, dict) and e.get("manual_only"))
    notes = [
        f"taint coverage: {len(automated)}/20 TNT classes have automated Semgrep rules "
        f"({', '.join(automated)})",
        f"taint coverage: manual-only/dynamic classes (no Semgrep rule): {', '.join(manual) or 'none'}",
    ]
    fd_partial = sorted(cid for cid, e in classes.items()
                        if isinstance(e, dict) and e.get("flowdroid") in ("partial", "full"))
    notes.append(f"taint coverage: FlowDroid starter-set mapping covers {len(fd_partial)} class(es): "
                 f"{', '.join(fd_partial)}")
    if trace_counts is not None:
        notes.append("taint coverage: traces by class " + (
            ", ".join(f"{cid}={trace_counts.get(cid, 0)}" for cid in sorted(classes)) or "none"))
    return notes


# --------------------------------------------------------------------------- #
# normalizers (each returns a dict trace, or None)
# --------------------------------------------------------------------------- #

def _loc(loc: dict | None) -> str | None:
    if not loc:
        return None
    path = loc.get("path")
    line = (loc.get("start") or {}).get("line")
    if not path:
        return None
    return f"{path}:{line}" if line else path


def _trace_content(part: dict | None) -> str | None:
    if not part:
        return None
    return part.get("content")


def normalize_semgrep(result: dict, index: int, rule_meta: dict) -> dict | None:
    """Turn one Semgrep --json finding into a taint trace."""
    check_id = result.get("check_id", "")
    extra = result.get("extra") or {}
    meta = extra.get("metadata") or {}

    # Semgrep namespaces the rule id with the config path (e.g. "rules.semgrep.").
    rule_id = check_id
    for prefix in ("rules.semgrep.", "rules.", "semgrep."):
        if rule_id.startswith(prefix):
            rule_id = rule_id[len(prefix):]
            break

    ref_id = meta.get("ref_id") or rule_meta.get(check_id, {}).get("ref_id") or rule_meta.get(rule_id, {}).get("ref_id")
    platform = meta.get("platform") or rule_meta.get(check_id, {}).get("platform") or rule_meta.get(rule_id, {}).get("platform")

    # Source/sink come from the dataflow trace when Semgrep emits one (non-local
    # flows). For local flows the finding's own location *is* the sink.
    dt = extra.get("dataflow_trace") or {}
    source_part = dt.get("source") or {}
    sink_part = dt.get("sink") or {}
    source = _trace_content(source_part)
    sink = _trace_content(sink_part)
    source_location = _loc(source_part.get("location"))
    sink_location = _loc(sink_part.get("location"))

    path = result.get("path")
    start_line = (result.get("start") or {}).get("line")
    if not sink_location and path:
        sink_location = f"{path}:{start_line}" if start_line else path

    return {
        "id": f"TAINT-{index:04d}",
        "engine": "semgrep",
        "rule_id": rule_id,
        "ref_id": ref_id,
        "platform": platform,
        "severity": extra.get("severity") or result.get("severity"),
        "message": (extra.get("message") or "").strip(),
        "source": source,
        "sink": sink,
        "source_location": source_location,
        "sink_location": sink_location,
    }


def map_flowdroid_ref(sink_sig: str) -> str | None:
    for needle, ref in FLOWDROID_SINK_REFS:
        if needle in sink_sig:
            return ref
    return None


def normalize_flowdroid(raw_line: str, index: int) -> dict | None:
    """Turn one FlowDroid 'Found a flow to sink ...' line into a taint trace."""
    if "Found a flow to sink" not in raw_line:
        return None
    sink = None
    m = re.search(r"to sink\s+(.*?)\s+from source\s+(.*)$", raw_line)
    if m:
        sink = m.group(1).strip().rstrip(",")
        source = m.group(2).strip().rstrip(":").strip()
    else:
        sink = raw_line.strip()
        source = None
    return {
        "id": f"TAINT-{index:04d}",
        "engine": "flowdroid",
        "rule_id": None,
        "ref_id": map_flowdroid_ref(sink or ""),
        "platform": "android",
        "severity": None,
        "message": raw_line.strip(),
        "source": source,
        "sink": sink,
        "source_location": None,
        "sink_location": None,
    }


# --------------------------------------------------------------------------- #
# Hermes (React Native) JS
# --------------------------------------------------------------------------- #

def decompile_hermes(bundle: Path, out_path: Path) -> Path | None:
    """Decompile a Hermes bundle with hbc-decompiler (hermes-dec). Returns the JS path or None."""
    binp = which("hbc-decompiler")
    if not binp:
        return None
    out_path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([binp, str(bundle), str(out_path)], capture_output=True, text=True)
    if out_path.exists() and out_path.stat().st_size > 0:
        return out_path
    detail = (proc.stderr or proc.stdout or "").strip()[:200]
    print(f"warning: Hermes decompile failed: {detail}", file=sys.stderr)
    return None


def is_hermes_bundle(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == HERMES_MAGIC
    except OSError:
        return False


def _hermes_js_scan(js_path: Path, base: Path | None = None) -> list[dict]:
    """Deterministic security-relevant pattern scan over decompiled Hermes JS."""
    traces: list[dict] = []
    seen: set[tuple[str, str]] = set()
    try:
        lines = js_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return traces
    rel = js_path.relative_to(base) if base and js_path.is_relative_to(base) else Path(js_path.name)
    for lineno, line in enumerate(lines, 1):
        for category, pattern, msg, ref in HERMES_PATTERNS:
            for m in pattern.finditer(line):
                matched = m.group(0)
                key = (category, matched)
                if key in seen:
                    continue
                seen.add(key)
                traces.append({
                    "id": f"TAINT-H{len(traces) + 1:03d}",
                    "engine": "hermes-js",
                    "rule_id": f"hermes.{category}",
                    "ref_id": ref,
                    "platform": "android",
                    "severity": None,
                    "message": msg,
                    "source": None,
                    "sink": matched[:200],
                    "source_location": None,
                    "sink_location": f"{rel}:{lineno}",
                })
    return traces


# --------------------------------------------------------------------------- #
# engines
# --------------------------------------------------------------------------- #

def run_semgrep(target: Path) -> list[dict]:
    if not which("semgrep"):
        return []
    if not SEMGREP_RULES.exists():
        print(f"warning: semgrep rules not found at {SEMGREP_RULES}", file=sys.stderr)
        return []
    cmd = [
        "semgrep", "scan",
        "--config", str(SEMGREP_RULES),
        "--json",
        "--dataflow-traces",
        "--no-git-ignore",
        "--quiet",
        str(target),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        print(f"warning: could not parse semgrep output: {exc}", file=sys.stderr)
        return []
    return data.get("results", [])


def flowdroid_command() -> list[str] | None:
    """Return the FlowDroid command prefix, or None if it is not set up."""
    jar = os.environ.get("FLOWDROID_JAR")
    if jar and Path(jar).exists():
        return ["java", "-jar", jar]
    binp = which("flowdroid")
    if binp:
        return [binp]
    return None


def run_flowdroid(apk: Path) -> list[str]:
    cmd = flowdroid_command()
    if not cmd:
        return []
    platforms = os.environ.get("ANDROID_PLATFORMS")
    if not platforms:
        print("warning: FLOWDROID_JAR set but ANDROID_PLATFORMS not set; skipping FlowDroid", file=sys.stderr)
        return []
    full = cmd + ["-a", str(apk), "-p", platforms, "-s", str(FLOWDROID_SS)]
    proc = subprocess.run(full, capture_output=True, text=True)
    return (proc.stdout or "").splitlines()


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #

def cmd_check(args: argparse.Namespace) -> int:
    semgrep_ok = bool(which("semgrep"))
    fd_cmd = flowdroid_command()
    print("engine    available  notes")
    print("-------   ---------  -----")
    print(f"semgrep   {'yes' if semgrep_ok else 'no'}        rules: {SEMGREP_RULES}"
          f"{'' if SEMGREP_RULES.exists() else ' (MISSING — re-run the installer)'}")
    if fd_cmd:
        note = f"invoked as: {' '.join(fd_cmd)}"
    else:
        note = "set FLOWDROID_JAR (or a `flowdroid` binary) + ANDROID_PLATFORMS"
    print(f"flowdroid {'yes' if fd_cmd else 'no'}        {note}")
    print(f"hermes    {'yes' if which('hbc-decompiler') else 'no'}        hbc-decompiler (hermes-dec) decompiles React Native bundles")
    print(f"jadx      {'yes' if which('jadx') else 'no'}        used to decompile an APK before scanning")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    target = args.target.resolve()
    engagement = args.engagement.resolve()
    findings_dir = engagement / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)

    if not target.exists():
        raise SystemExit(f"error: target does not exist: {target}")

    engines = args.engines.split(",") if args.engines else ["semgrep", "flowdroid"]
    rule_meta = load_rule_meta()
    traces: list[dict] = []
    notes: list[str] = []

    js_targets: list[Path] = []
    if args.js_target:
        js_path = Path(args.js_target).resolve()
        if not js_path.exists():
            notes.append(f"semgrep: --js-target not found ({args.js_target})")
        else:
            js_targets.append(js_path)

    hermes_js: Path | None = None
    semgrep_ran = False
    if "semgrep" in engines:
        if which("semgrep"):
            semgrep_ran = True
            total_results = 0
            for scan_target in [target] + js_targets:
                results = run_semgrep(scan_target)
                for res in results:
                    t = normalize_semgrep(res, len(traces) + 1, rule_meta)
                    if t:
                        traces.append(t)
                total_results += len(results)
                notes.append(f"semgrep[{scan_target.name}]: {len(results)} result(s)")
            notes.append(f"semgrep: {total_results} result(s) total")
        else:
            notes.append("semgrep: not on PATH (skipped)")

    if "flowdroid" in engines:
        if args.apk and Path(args.apk).exists():
            lines = run_flowdroid(Path(args.apk))
            for raw in lines:
                t = normalize_flowdroid(raw, len(traces) + 1)
                if t:
                    traces.append(t)
            notes.append(f"flowdroid: {len([l for l in lines if 'Found a flow' in l])} flow line(s)")
        elif args.apk:
            notes.append(f"flowdroid: apk not found ({args.apk})")
        else:
            notes.append("flowdroid: no --apk given (skipped)")

    if args.hermes:
        hermes_path = Path(args.hermes)
        if not hermes_path.exists():
            notes.append(f"hermes: path not found ({args.hermes})")
        else:
            if is_hermes_bundle(hermes_path):
                out = engagement / "extracted" / "hermes" / (hermes_path.stem + ".decompiled.js")
                hermes_js = decompile_hermes(hermes_path, out)
                if hermes_js:
                    notes.append(f"hermes: decompiled {hermes_path.name} -> {hermes_js.name}")
                else:
                    notes.append("hermes: hbc-decompiler not available (skipped)")
            else:
                hermes_js = hermes_path
                notes.append(f"hermes: scanning decompiled JS {hermes_js.name}")
            if hermes_js:
                if which("semgrep"):
                    for res in run_semgrep(hermes_js):
                        t = normalize_semgrep(res, len(traces) + 1, rule_meta)
                        if t:
                            traces.append(t)
                ht = _hermes_js_scan(hermes_js)
                traces.extend(ht)
                notes.append(f"hermes: {len(ht)} JS sighting(s)")

    js_sightings = 0
    js_files_scanned = 0
    for jt in js_targets:
        files = [jt] if jt.is_file() else sorted(
            p for p in jt.rglob("*") if p.is_file() and p.suffix.lower() in JS_EXTENSIONS)
        for js in files:
            ht = _hermes_js_scan(js, base=None if jt.is_file() else jt)
            traces.extend(ht)
            js_sightings += len(ht)
            js_files_scanned += 1
    if js_targets:
        notes.append(f"hermes-js (--js-target): {js_sightings} sighting(s) over {js_files_scanned} file(s)")

    scoped_targets = list(dict.fromkeys([target] + js_targets + ([hermes_js] if hermes_js else [])))
    if semgrep_ran:
        notes.extend(target_coverage_notes(language_counts(scoped_targets),
                                           bool(js_targets or hermes_js)))
    corpus_files = count_corpus_files(scoped_targets)
    warning = zero_trace_warning(len(traces), corpus_files)
    if warning:
        print(f"warning: {warning}", file=sys.stderr)
        notes.append(f"warning: {warning}")

    coverage_map = load_coverage_map()
    coverage_errors = validate_coverage_map(coverage_map, rule_meta) if coverage_map else ["coverage map missing or invalid"]
    if coverage_errors:
        for err in coverage_errors:
            print(f"warning: taint coverage map: {err}", file=sys.stderr)
            notes.append(f"taint coverage map warning: {err}")
    trace_counts: dict[str, int] = {}
    for trace in traces:
        if trace.get("ref_id"):
            trace_counts[trace["ref_id"]] = trace_counts.get(trace["ref_id"], 0) + 1
    notes.extend(coverage_notes(coverage_map, trace_counts))

    taint_jsonl = findings_dir / "taint.jsonl"
    with open(taint_jsonl, "w", encoding="utf-8") as fh:
        for t in traces:
            fh.write(json.dumps(t, ensure_ascii=False) + "\n")

    report = findings_dir / "taint-report.md"
    lines = ["# Taint engine report", ""]
    for n in notes:
        lines.append(f"- {n}")
    lines.append(f"\n{len(traces)} trace(s) written to `findings/taint.jsonl`.\n")
    if traces:
        lines.append("| id | engine | rule | ref | source | sink |")
        lines.append("|---|---|---|---|---|---|")
        for t in traces:
            src = (t.get("source") or "?")[:40]
            sink = (t.get("sink") or "?")[:40]
            lines.append(f"| {t['id']} | {t['engine']} | {t.get('rule_id') or '-'} | {t.get('ref_id') or '-'} | {src} | {sink} |")
        lines.append("")
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    classes_meta = {}
    for cid, entry in sorted((coverage_map.get("classes") or {}).items()):
        if not isinstance(entry, dict):
            continue
        classes_meta[cid] = {
            "semgrep_rules": entry.get("semgrep") or [],
            "flowdroid": entry.get("flowdroid"),
            "manual_only": bool(entry.get("manual_only")),
            "traces": trace_counts.get(cid, 0),
            "notes": entry.get("notes", ""),
            "manual_tooling": entry.get("manual_tooling", []),
        }
    meta = {
        "engine": "taint_engine",
        "traces": len(traces),
        "semgrep_available": bool(which("semgrep")),
        "flowdroid_available": bool(flowdroid_command()),
        "coverage_map": "rules/taint-coverage.json",
        "coverage_version": coverage_map.get("version"),
        "coverage": {
            "automated_classes": sorted(cid for cid, e in classes_meta.items() if e["semgrep_rules"]),
            "manual_only_classes": sorted(cid for cid, e in classes_meta.items() if e["manual_only"]),
            "trace_counts": dict(sorted(trace_counts.items())),
            "classes": classes_meta,
        },
        "coverage_errors": coverage_errors,
        "notes": notes,
    }
    meta_path = findings_dir / "taint.meta.json"
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"wrote {len(traces)} trace(s) to {taint_jsonl.relative_to(engagement.parent) if taint_jsonl.is_relative_to(engagement.parent) else taint_jsonl}")
    print(f"wrote {report.relative_to(engagement.parent) if report.is_relative_to(engagement.parent) else report}")
    print(f"wrote {meta_path.relative_to(engagement.parent) if meta_path.is_relative_to(engagement.parent) else meta_path}")
    for n in notes:
        print(f"  {n}")
    return 0


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

def run_self_test() -> int:
    failures = 0

    meta = {"android.taint.intent-to-webview": {"ref_id": "TNT-01", "platform": "android"}}
    finding_with_trace = {
        "check_id": "android.taint.intent-to-webview",
        "path": "com/example/WebActivity.java",
        "start": {"line": 42, "col": 1},
        "end": {"line": 57, "col": 10},
        "extra": {
            "message": "Intent-controlled data flows into WebView.loadUrl",
            "severity": "WARNING",
            "dataflow_trace": {
                "source": {"location": {"path": "com/example/WebActivity.java", "start": {"line": 42}}, "content": "getStringExtra(\"url\")"},
                "sink": {"location": {"path": "com/example/WebActivity.java", "start": {"line": 57}}, "content": "loadUrl(url)"},
            },
        },
    }
    t = normalize_semgrep(finding_with_trace, 1, meta)
    ok = (
        t
        and t["ref_id"] == "TNT-01"
        and t["source_location"] == "com/example/WebActivity.java:42"
        and t["sink_location"] == "com/example/WebActivity.java:57"
        and t["source"] == 'getStringExtra("url")'
        and t["sink"] == "loadUrl(url)"
    )
    print(f"self-test [{'ok' if ok else 'FAIL'}] semgrep normalize (with dataflow_trace): {t and (t['source_location'], t['sink_location'])}")
    if not ok:
        failures += 1

    finding_no_trace = {
        "check_id": "rules.semgrep.android.taint.intent-to-webview",
        "path": "com/example/WebActivity.java",
        "start": {"line": 57, "col": 1},
        "end": {"line": 57, "col": 10},
        "extra": {
            "message": "msg",
            "severity": "WARNING",
            "metadata": {"ref_id": "TNT-01", "platform": "android"},
        },
    }
    t = normalize_semgrep(finding_no_trace, 2, meta)
    ok = (
        t
        and t["rule_id"] == "android.taint.intent-to-webview"
        and t["ref_id"] == "TNT-01"
        and t["sink_location"] == "com/example/WebActivity.java:57"
        and t["source"] is None
    )
    print(f"self-test [{'ok' if ok else 'FAIL'}] semgrep normalize (local flow: metadata + sink location): rule={t and t['rule_id']} sink={t and t['sink_location']}")
    if not ok:
        failures += 1

    flow_line = "Found a flow to sink virtualinvoke $r1.<android.webkit.WebView: void loadUrl(java.lang.String)>($r2), from source $r2 = virtualinvoke $r0.<android.content.Intent: java.lang.String getStringExtra(java.lang.String)>(\"url\"):"
    t = normalize_flowdroid(flow_line, 1)
    ok = t and t["ref_id"] == "TNT-01" and "loadUrl" in (t["sink"] or "") and "getStringExtra" in (t["source"] or "")
    print(f"self-test [{'ok' if ok else 'FAIL'}] flowdroid normalize: ref={t and t['ref_id']} sink={t and t['sink']}")
    if not ok:
        failures += 1

    ok = map_flowdroid_ref("<android.database.sqlite.SQLiteDatabase: void execSQL(java.lang.String)>") == "TNT-03"
    print(f"self-test [{'ok' if ok else 'FAIL'}] flowdroid sink->ref mapping (execSQL -> TNT-03)")
    if not ok:
        failures += 1

    # hermes js pattern-scan self-test
    with tempfile.TemporaryDirectory() as tmp:
        js = Path(tmp) / "index.decompiled.js"
        js.write_text(
            "r4 = {'internalSecret': '/internal/secret', 'metadataRoot': '/latest/meta-data/'};\n"
            "r3 = 'Authorization'; r4 = 'Bearer ';\n"
            "r1 = ['jwt_token', 'is_admin'];\n"
            "r5 = '/admin/create_admin';\n",
            encoding="utf-8",
        )
        ht = _hermes_js_scan(js)
        cats = {t["rule_id"] for t in ht}
        ok = {"hermes.ssrf-payload", "hermes.auth", "hermes.sensitive-storage", "hermes.endpoint"} <= cats
        print(f"self-test [{'ok' if ok else 'FAIL'}] hermes js pattern scan: {sorted(cats)}")
        if not ok:
            failures += 1

    # P1-7 (issue #29): stack mismatch must be visible, not a bare zero.
    with tempfile.TemporaryDirectory() as tmp:
        java_dir = Path(tmp) / "java"
        java_dir.mkdir()
        (java_dir / "A.java").write_text("class A {}\n", encoding="utf-8")
        (java_dir / "B.kt").write_text("class B\n", encoding="utf-8")
        js_dir = Path(tmp) / "js"
        js_dir.mkdir()
        (js_dir / "index.js").write_text("const x = '/api/x';\n", encoding="utf-8")

        java_counts = language_counts([java_dir])
        notes = target_coverage_notes(java_counts, js_target=False)
        ok = (java_counts.get("java") == 1 and java_counts.get("kotlin") == 1
              and any("no matching target" in n and "javascript/typescript" in n for n in notes))
        print(f"self-test [{'ok' if ok else 'FAIL'}] stack mismatch records no matching target for JS rules")
        if not ok:
            failures += 1

        both_counts = language_counts([java_dir, js_dir])
        notes = target_coverage_notes(both_counts, js_target=True)
        ok = (both_counts.get("javascript") == 1
              and any("javascript/typescript" in n and "target languages present" in n for n in notes)
              and not any("no matching target" in n and "javascript/typescript" in n for n in notes))
        print(f"self-test [{'ok' if ok else 'FAIL'}] --js-target gives the JS rules a target")
        if not ok:
            failures += 1

        ok = count_corpus_files([java_dir, js_dir]) == 3
        print(f"self-test [{'ok' if ok else 'FAIL'}] corpus file count")
        if not ok:
            failures += 1

        warning = zero_trace_warning(0, 120)
        ok = (warning is not None and "0 traces over 120 files" in warning
              and "verify the engine matches" in warning)
        print(f"self-test [{'ok' if ok else 'FAIL'}] zero traces over a large corpus warns")
        if not ok:
            failures += 1

        ok = zero_trace_warning(0, 3) is None and zero_trace_warning(1, 120) is None
        print(f"self-test [{'ok' if ok else 'FAIL'}] zero-trace warning only for a large empty result")
        if not ok:
            failures += 1

    # Issue #119: fallback metadata and coverage map validation.
    yaml_rules = (yaml.safe_load(SEMGREP_RULES.read_text(encoding="utf-8")).get("rules", [])
                  if yaml is not None and SEMGREP_RULES.exists() else [])
    if yaml_rules:
        yaml_meta = {r["id"]: {"ref_id": (r.get("metadata") or {}).get("ref_id"),
                               "platform": (r.get("metadata") or {}).get("platform")}
                     for r in yaml_rules}
        ok = RULE_META_FALLBACK == yaml_meta
        print(f"self-test [{'ok' if ok else 'FAIL'}] stdlib rule metadata fallback matches YAML ({len(yaml_meta)} rules)")
        if not ok:
            failures += 1
    else:
        ok = len(RULE_META_FALLBACK) >= 30 and all(v["ref_id"] for v in RULE_META_FALLBACK.values())
        print(f"self-test [{'ok' if ok else 'FAIL'}] stdlib rule metadata fallback extracts all rules")
        if not ok:
            failures += 1

    map_data = load_coverage_map()
    coverage_errors = validate_coverage_map(map_data, RULE_META_FALLBACK, known_tnt_ids())
    ok = not coverage_errors and len(map_data.get("classes", {})) == 20
    print(f"self-test [{'ok' if ok else 'FAIL'}] taint coverage map validates TNT-01..20 against YAML")
    if not ok:
        print(" ", coverage_errors)
        failures += 1

    bad_map = {"version": 1, "classes": {k: dict(v) for k, v in map_data.get("classes", {}).items()}}
    bad_map["classes"].pop("TNT-13", None)
    bad_map["classes"]["TNT-01"]["semgrep"] = ["no.such.rule"]
    bad_errors = validate_coverage_map(bad_map, RULE_META_FALLBACK, known_tnt_ids())
    ok = (any("TNT-13" in e and "missing" in e for e in bad_errors)
          and any("no.such.rule" in e for e in bad_errors))
    print(f"self-test [{'ok' if ok else 'FAIL'}] coverage map validator fails on missing TNT class/unknown rule")
    if not ok:
        print(" ", bad_errors)
        failures += 1

    ok = (map_flowdroid_ref("<java.lang.Class: java.lang.Class forName(java.lang.String)>") == "TNT-04"
          and map_flowdroid_ref("<javax.crypto.spec.SecretKeySpec: void <init>(byte[],java.lang.String)>") == "TNT-11"
          and map_flowdroid_ref("<android.util.Log: int d(java.lang.String,java.lang.String)>") == "TNT-08"
          and map_flowdroid_ref("<android.app.PendingIntent: android.app.PendingIntent getActivity(android.content.Context,int,android.content.Intent,int)>") == "TNT-15")
    print(f"self-test [{'ok' if ok else 'FAIL'}] flowdroid sink->ref map covers new sinks")
    if not ok:
        failures += 1

    notes = coverage_notes(map_data, {"TNT-01": 2})
    ok = (any("manual-only" in n and "TNT-13" in n and "TNT-18" in n and "TNT-19" in n for n in notes)
          and any("16/20" in n or "17/20" in n for n in notes))
    print(f"self-test [{'ok' if ok else 'FAIL'}] coverage notes expose automated vs manual-only TNT classes")
    if not ok:
        print(" ", notes)
        failures += 1

    return 1 if failures else 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    sp = sub.add_parser("check", help="report which engines are available")
    sp.set_defaults(func=cmd_check)

    sp = sub.add_parser("scan", help="run the available engines and write taint.jsonl")
    sp.add_argument("target", type=Path, help="decompiled source directory (for semgrep)")
    sp.add_argument("engagement", type=Path, help="engagement-<slug>/ directory")
    sp.add_argument("--engines", help="comma-separated engines to run (default: semgrep,flowdroid)")
    sp.add_argument("--apk", help="APK/DEX path for FlowDroid")
    sp.add_argument("--hermes", help="Hermes bundle (assets/index.android.bundle) or an already-decompiled .js to scan")
    sp.add_argument("--js-target", metavar="DIR",
                    help="decompiled/disassembled JS/TS source dir (or file) for the javascript/typescript rules")
    sp.set_defaults(func=cmd_scan)

    p.add_argument("--self-test", action="store_true", help="run the normalizer self-tests")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not getattr(args, "func", None):
        build_parser().print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
