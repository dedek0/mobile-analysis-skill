#!/usr/bin/env python3
"""Phase 1b — deterministic stack & tooling preflight (issue #13).

Runs between Step 0 (authorization) and Phase 2 (specialists). It does two
things the orchestrating LLM must not be trusted to do from prose alone:

1. **Stack fingerprint** — identifies platform + framework from the artifact
   itself (zip/directory entries and a few magic bytes; no external tool
   needed for detection). Output is a routing table: which of the 13 static
   specialists are REQUIRED for this stack, which are RECOMMENDED, and which
   are N/A with the reason. The orchestrator's only discretionary surface is
   choosing *within* that table, and any skip must be justified in the
   report's Appendix C.

2. **Tool verification** — checks, per detected stack, that the toolchain the
   routed specialists need is actually installed (``shutil.which``), and fails
   fast with the exact install command when a REQUIRED tool is missing.
   ``--allow-missing`` downgrades the failure to warnings for a degraded run.

Everything is stdlib-only, so the fingerprint step itself never depends on the
tools it recommends.

Usage:
    python3 scripts/preflight.py <artifact> --engagement <engagement-dir>/ [--dynamic none]
    python3 scripts/preflight.py <artifact> --json
    python3 scripts/preflight.py <artifact> --allow-missing   # degraded run, warnings only
    python3 scripts/preflight.py --self-test

Exit codes: 0 ok; 1 required tool missing (or self-test failure); 2 artifact
unreadable / no stack recognized.

Written outputs (when ``--engagement`` is given):
    <engagement>/preflight.json                 machine-readable, feeds Phase 2 + validate + report
    <engagement>/target-profile.md              appended/updated "Phase 1b preflight" section
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from profile_sections import upsert_profile_section

HERMES_MAGIC = b"\xc6\x1f\xbc\x03"

# --------------------------------------------------------------------------- #
# stack fingerprint
# --------------------------------------------------------------------------- #

# (stack name, matcher on entry names, marker label)
# Matchers are matched against normalized entry names (posix, lowercased for
# globbing only where noted). Confidence: high = decisive marker pair,
# medium = single decisive marker, low = fallback.
ANDROID_RULES: list[tuple[str, str, str]] = [
    ("unity", r"^lib/[^/]+/lib(unity|il2cpp)\.so$", "libunity/libil2cpp .so"),
    ("flutter", r"^lib/[^/]+/libflutter\.so$", "libflutter.so"),
    ("cordova-ionic", r"^assets/www/(cordova\.js|index\.html)$", "assets/www web root"),
    ("react-native-hermes", r"^lib/[^/]+/libhermes[a-z]*\.so$", "libhermes*.so"),
    # Issue #80: libreactnative.so is the RN core library and ships in Hermes
    # builds too; JSC needs a real JavaScriptCore engine marker.
    ("react-native-jsc", r"^lib/[^/]+/libjsc[a-z0-9_-]*\.so$", "libjsc*.so"),
]

ANDROID_OVERLAYS: list[tuple[str, str, str]] = [
    ("expo", r"^(lib/[^/]+/libexpo-modules-core\.so|assets/app\.config|assets/expo[-_].*)$", "expo marker"),
]

IOS_RULES: list[tuple[str, str, str]] = [
    ("flutter", r"^Payload/[^/]+/Frameworks/Flutter\.framework/", "Flutter.framework"),
    ("unity", r"^Payload/[^/]+/(Frameworks/UnityFramework\.framework|Data/Managed/)", "Unity framework/data"),
    ("react-native-hermes", r"^Payload/[^/]+/Frameworks/(Hermes|hermes)\.framework/", "Hermes.framework"),
    ("react-native-jsc", r"^Payload/[^/]+/main\.jsbundle$", "main.jsbundle"),
    ("cordova-ionic", r"^Payload/[^/]+/www/cordova\.js$", "www/cordova.js"),
]

FALLBACK_STACKS = {"android": "native-android", "ios": "native-ios"}


def normalize_entry(name: str) -> str:
    """Strip AAB module prefixes so one rule set matches APK and AAB layouts."""
    name = name.replace("\\", "/")
    if name.startswith("base/"):
        name = name[len("base/"):]
    return name


def detect(entries: list[str], read_bytes) -> dict:
    """Return the fingerprint from normalized entry names.

    ``read_bytes(name, n)`` returns the first n bytes of an entry or None.
    Pure function of its inputs: the self-test builds synthetic zips for it.
    """
    names = [normalize_entry(e) for e in entries]
    platform = "ios" if any(n.startswith("Payload/") for n in names) else "android"

    stacks: list[dict] = []
    markers: dict[str, list[str]] = {}

    rules = IOS_RULES if platform == "ios" else ANDROID_RULES
    for stack, pattern, label in rules:
        rx = re.compile(pattern)
        hits = [n for n in names if rx.match(n)]
        if hits:
            stacks.append({"name": stack, "confidence": "high", "markers": [f"{label} ({hits[0]})"]})
            markers.setdefault(stack, []).extend(hits[:3])

    # Hermes bytecode bundle is decisive even without the .so (x86-less builds,
    # apps that ship only the bundle entry).
    if platform == "android":
        for n in names:
            if re.match(r"^assets/[^/]*bundle(\.android)?\.?(js|bundle)?$", n) or n == "assets/index.android.bundle":
                head = read_bytes(n, 8)
                if head and head.startswith(HERMES_MAGIC):
                    if not any(s["name"] == "react-native-hermes" for s in stacks):
                        stacks.append({"name": "react-native-hermes", "confidence": "high",
                                       "markers": [f"Hermes bytecode in {n}"]})

    overlays: list[str] = []
    if platform == "android":
        for overlay, pattern, label in ANDROID_OVERLAYS:
            rx = re.compile(pattern)
            if any(rx.match(n) for n in names):
                overlays.append(overlay)

    # A plain-JS (non-Hermes) RN bundle with no engine .so is still RN. Check
    # before the generic native fallback so classes.dex does not mask it.
    if platform == "android" and not stacks:
        for n in names:
            if n == "assets/index.android.bundle":
                head = read_bytes(n, 8)
                if head and not head.startswith(HERMES_MAGIC):
                    stacks.append({"name": "react-native-jsc", "confidence": "medium",
                                   "markers": ["assets/index.android.bundle without Hermes magic"]})
                    break

    if not stacks:
        if platform == "android" and any(re.match(r"^classes\d*\.dex$", n) for n in names):
            stacks.append({"name": FALLBACK_STACKS["android"], "confidence": "low",
                           "markers": ["classes*.dex present, no framework marker"]})
        elif platform == "ios" and any(n.startswith("Payload/") and n.endswith("Info.plist") for n in names):
            stacks.append({"name": FALLBACK_STACKS["ios"], "confidence": "low",
                           "markers": ["Payload/*.app/Info.plist, no framework marker"]})

    stacks.sort(key=lambda s: ({"high": 0, "medium": 1, "low": 2}[s["confidence"]], s["name"]))
    embedded = detect_embedded_modules(entries, names, platform)
    return {"platform": platform, "stacks": stacks, "overlays": overlays,
            "embedded_modules": embedded}


def detect_embedded_modules(entries: list[str], normalized_names: list[str],
                            platform: str) -> list[dict]:
    """Detect embedded/secondary modules as attribution candidates (issue #67).

    These are deterministic candidates, not findings: owners/packages/versions are
    filled after the user answers the scope question (artifact findings vs separate
    reporting) and from recon/decompile metadata.
    """
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(module: str, source: str, owner: str = "unknown") -> None:
        key = (module, source)
        if key in seen:
            return
        seen.add(key)
        found.append({
            "owner": owner,
            "module": module,
            "package": None,
            "version": None,
            "source": source,
        })

    # Android App Bundle: every non-base module is a separate embedded module.
    for raw in entries:
        norm = raw.replace("\\", "/")
        match = re.match(r"^([^/]+)/manifest/AndroidManifest\.xml$", norm)
        if match and match.group(1) != "base":
            name = match.group(1)
            add(name, f"preflight: non-base AAB module prefix '{name}/'")

    for name in normalized_names:
        if platform == "android":
            if re.match(r"^assets/(?:.+/)?[^/]+\.(?:apk|apks)$", name):
                add(name, f"preflight: APK/APKS packaged in assets ({name})")
            elif re.match(r"^assets/(?:.+/)?(?:index\.android\.bundle|[^/]+\.(?:bundle|hbc))$", name):
                add(name, f"preflight: React Native/Hermes bundle ({name})")
            else:
                web = re.match(r"^assets/([^/]+)/www/(?:index\.html|cordova\.js)$", name)
                if web:
                    add(f"assets/{web.group(1)}/www", f"preflight: embedded web root ({name})")
        else:
            ext = re.match(r"^Payload/[^/]+/PlugIns/([^/]+)\.appex/", name)
            if ext:
                add(ext.group(1), f"preflight: iOS app extension ({ext.group(1)}.appex)")
            rn = re.match(r"^Payload/[^/]+/[^/]+\.bundle/(?:index\.js|main\.jsbundle)$", name)
            if rn:
                add(name, f"preflight: iOS embedded JS bundle ({name})")
    return found


class ZipArtifact:
    """Keeps the ZipFile open so the reader callable stays valid."""

    def __init__(self, path: Path):
        self.zf = zipfile.ZipFile(path)

    def entries(self) -> list[str]:
        return self.zf.namelist()

    def read_bytes(self, name: str, n: int):
        try:
            with self.zf.open(name) as fh:
                return fh.read(n)
        except (KeyError, OSError, ValueError):
            return None

    def close(self) -> None:
        self.zf.close()


class DirArtifact:
    """Same interface for an already-decompiled directory tree."""

    def __init__(self, path: Path):
        self.root = path.resolve()
        self._names: list[str] = []
        for p in sorted(self.root.rglob("*")):
            if p.is_file():
                self._names.append(p.relative_to(self.root).as_posix())
                if len(self._names) > 20000:
                    break

    def entries(self) -> list[str]:
        return list(self._names)

    def read_bytes(self, name: str, n: int):
        try:
            with open(self.root / name, "rb") as fh:
                return fh.read(n)
        except OSError:
            return None

    def close(self) -> None:
        return None


def artifact_sha256(path: Path) -> str | None:
    """Stream the analyzed artifact through SHA-256; None for a directory/unreadable file."""
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def open_artifact(path: Path):
    """Return (entries, reader, handle) for a zip artifact or a directory."""
    art = DirArtifact(path) if path.is_dir() else ZipArtifact(path)
    return art.entries(), art.read_bytes, art


# --------------------------------------------------------------------------- #
# tool verification
# --------------------------------------------------------------------------- #

# name shown to the user, any_of binaries, role, install hint
TOOL_SPECS: list[dict] = [
    {"name": "apktool", "any_of": ["apktool"], "role": "decode APK (manifest/resources/smali)",
     "hint": "https://apktool.org/ — put `apktool` on PATH"},
    {"name": "jadx", "any_of": ["jadx"], "role": "decompile DEX -> Java/Kotlin (taint engine input)",
     "hint": "https://github.com/skylot/jadx/releases — unpack and add bin/ to PATH"},
    {"name": "aapt|aapt2", "any_of": ["aapt", "aapt2"], "role": "binary manifest, badging, package identity",
     "hint": "Android SDK build-tools; add build-tools/<ver>/ to PATH"},
    {"name": "apksigner", "any_of": ["apksigner"], "role": "signing scheme + cert SHA-256 (Step 0b identity)",
     "hint": "Android SDK build-tools; add build-tools/<ver>/ to PATH"},
    {"name": "semgrep", "any_of": ["semgrep"], "role": "mandatory taint pre-pass over decompiled source",
     "hint": "pip install semgrep"},
    {"name": "hbc-decompiler|hbc-disassembler", "any_of": ["hbc-decompiler", "hbc-disassembler"],
     "role": "decompile the Hermes bundle where the business logic lives",
     "hint": "python3 -m venv .venv && .venv/bin/pip install hermes-dec  # CLIs: hbc-decompiler / hbc-disassembler"},
    {"name": "blutter", "any_of": ["blutter"], "role": "recover Dart symbols/snapshot from libapp.so",
     "hint": "https://github.com/worawit/blutter — build per its README (needs Flutter SDK + VS build tools or clang)"},
    {"name": "plutil", "any_of": ["plutil"], "role": "Info.plist/entitlements",
     "hint": "macOS: Xcode command line tools (xcode-select --install); on Linux use pip `pbxproj`-style tools or run Phase 1 on a mac"},
    {"name": "codesign", "any_of": ["codesign"], "role": "IPA signature/entitlements dump",
     "hint": "macOS: Xcode command line tools"},
    {"name": "otool", "any_of": ["otool", "otool64"], "role": "Mach-O inspection",
     "hint": "macOS: Xcode command line tools (or `pip install lief` as a fallback reader)"},
    {"name": "adb", "any_of": ["adb"], "role": "Phase 3 device control",
     "hint": "Android SDK platform-tools; add platform-tools/ to PATH"},
    {"name": "frida", "any_of": ["frida"], "role": "Phase 3 runtime hooks",
     "hint": "pip install frida-tools"},
    {"name": "objection", "any_of": ["objection"], "role": "Phase 3 gadget/runtime exploration",
     "hint": "pip install objection"},
    {"name": "mitmproxy|burp", "any_of": ["mitmproxy"], "role": "Phase 3 TLS interception (optional, Burp also fine)",
     "hint": "pip install mitmproxy"},
    {"name": "trufflehog|gitleaks", "any_of": ["trufflehog", "gitleaks"], "role": "secret scanning over decompiled output",
     "hint": "pip install trufflehog  (or: go install github.com/zricethezav/gitleaks/v8@latest)"},
    {"name": "osv-scanner", "any_of": ["osv-scanner"], "role": "dependency CVEs (supply-chain)",
     "hint": "go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest  (or pip install osv-scanner)"},
    {"name": "flowdroid", "any_of": ["soot-infoflow-cmd"], "role": "optional interprocedural taint",
     "hint": "set FLOWDROID_JAR + ANDROID_PLATFORMS (see rules/flowdroid/README.md)"},
    {"name": "readelf|objdump|llvm-readelf", "any_of": ["readelf", "objdump", "llvm-readelf"],
     "role": "ELF headers/sections/symbols (native-lib-recon, optional)",
     "hint": "binutils or LLVM — optional: elf_fingerprint.py inventories ELF with the stdlib"},
    {"name": "nm|llvm-nm", "any_of": ["nm", "llvm-nm"],
     "role": "ELF symbol listing/demangling (native-lib-recon, optional)",
     "hint": "binutils or LLVM (optional; the stdlib parser already reads .dynsym)"},
    {"name": "rabin2", "any_of": ["rabin2"],
     "role": "binary inspection/strings (native-lib-recon, optional)",
     "hint": "install radare2 or rizin (both ship rabin2)"},
    {"name": "analyzeHeadless", "any_of": ["analyzeHeadless"],
     "role": "headless Ghidra decompilation of selected functions (optional)",
     "hint": "install Ghidra, set GHIDRA_HOME, or add <ghidra>/support to PATH"},
    {"name": "Il2CppDumper", "any_of": ["Il2CppDumper", "il2cppdumper"],
     "role": "Unity IL2CPP metadata -> C# dump (optional, recommended for Unity)",
     "hint": "https://github.com/Perfare/Il2CppDumper — run it on libil2cpp.so + global-metadata.dat"},
]

# which tools are REQUIRED per platform / stack / dynamic choice
PLATFORM_TOOLS = {
    "android": ["apktool", "jadx", "aapt|aapt2", "apksigner", "semgrep"],
    "ios": ["plutil", "codesign", "otool", "semgrep"],
}
STACK_TOOLS = {
    "react-native-hermes": ["hbc-decompiler|hbc-disassembler"],
    "react-native-jsc": [],
    "flutter": ["blutter"],
    "cordova-ionic": [],
    "unity": [],
    "native-android": [],
    "native-ios": [],
}
DYNAMIC_TOOLS = {
    "adb": ["adb", "frida", "objection"],
    "adb+mcp": ["adb", "frida", "objection"],
    "mcp": [],
    "none": [],
}
OPTIONAL_TOOLS = ["trufflehog|gitleaks", "osv-scanner", "flowdroid", "mitmproxy|burp",
                  "readelf|objdump|llvm-readelf", "nm|llvm-nm", "rabin2", "analyzeHeadless", "Il2CppDumper"]


def required_tool_names(platform: str, stacks: list[dict], dynamic: str) -> list[str]:
    names = list(PLATFORM_TOOLS.get(platform, []))
    for s in stacks:
        names.extend(STACK_TOOLS.get(s["name"], []))
    names.extend(DYNAMIC_TOOLS.get(dynamic, []))
    seen: list[str] = []
    for n in names:
        if n not in seen:
            seen.append(n)
    return seen


def check_tools(required: list[str], which) -> list[dict]:
    """Return one status dict per TOOL_SPECS entry, in canonical order."""
    by_name = {t["name"]: t for t in TOOL_SPECS}
    out: list[dict] = []
    for name in required + [n for n in OPTIONAL_TOOLS if n not in required]:
        spec = by_name.get(name)
        if spec is None:
            continue
        binary = next((b for b in spec["any_of"] if which(b)), None)
        available = binary is not None
        out.append({
            "name": name,
            "available": available,
            "binary": binary,
            "version": None,
            "required": name in required,
            "role": spec["role"],
            "hint": spec["hint"] if not available else None,
        })
    return out


def _looks_like_version(line: str) -> bool:
    text = line.strip()
    low = text.lower()
    if not text or not any(ch.isdigit() for ch in text):
        return False
    return not low.startswith(("usage:", "error:", "unknown command", "unknown option",
                               "unrecognized", "the data flow analysis has failed"))


def tool_version(binary: str | None) -> str | None:
    """Best-effort first-line version string; None when the tool does not answer."""
    if not binary:
        return None
    for flag in ("--version", "-version", "version"):
        try:
            proc = subprocess.run([binary, flag], capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            continue
        lines = (proc.stdout or proc.stderr or "").strip().splitlines()
        if lines and _looks_like_version(lines[0]):
            return lines[0][:120]
    return None


def annotate_versions(tools: list[dict]) -> None:
    """Record the version of each available tool alongside its presence."""
    for tool in tools:
        tool["version"] = tool_version(tool.get("binary")) if tool.get("available") else None


def missing_required(tools: list[dict]) -> list[dict]:
    return [t for t in tools if t["required"] and not t["available"]]


# --------------------------------------------------------------------------- #
# specialist routing (the 13 static agents of SKILL.md's Phase 2 table)
# --------------------------------------------------------------------------- #

AGENT_IDS = {
    "manifest": "android-manifest-auditor",
    "plist": "ios-plist-entitlements-auditor",
    "storage": "storage-crypto-auditor",
    "taint": "taint-flow-analyst",
    "webview": "webview-security-auditor",
    "oauth": "oauth-oidc-auditor",
    "deeplink": "deeplink-clipboard-auditor",
    "ipc": "android-ipc-ui-auditor",
    "ios-platform": "ios-platform-attack-auditor",
    "resilience": "resilience-anti-tamper-auditor",
    "network": "network-backend-auditor",
    "supply": "supply-chain-framework-auditor",
    "logic": "business-logic-auditor",
}

ALL_KEYS = list(AGENT_IDS.keys())

# Per-stack: (required, recommended). Everything else in ALL_KEYS is N/A only
# when the platform makes it meaningless; otherwise it defaults to recommended.
ROUTING = {
    "native-android": (["manifest", "storage", "taint", "deeplink", "ipc", "resilience", "network", "supply", "logic"],
                       ["webview", "oauth"]),
    "react-native-hermes": (["manifest", "storage", "taint", "deeplink", "resilience", "network", "supply", "logic"],
                            ["ipc", "webview", "oauth"]),
    "react-native-jsc": (["manifest", "storage", "taint", "deeplink", "resilience", "network", "supply", "logic"],
                         ["ipc", "webview", "oauth"]),
    "cordova-ionic": (["manifest", "storage", "taint", "deeplink", "resilience", "network", "supply", "logic", "webview"],
                      ["ipc", "oauth"]),
    "flutter": (["manifest", "storage", "taint", "deeplink", "resilience", "network", "supply", "logic"],
                ["ipc", "oauth"]),
    "unity": (["manifest", "storage", "taint", "deeplink", "resilience", "network", "supply", "logic"],
              ["ipc", "oauth", "webview"]),
    "native-ios": (["plist", "storage", "taint", "deeplink", "ios-platform", "resilience", "network", "supply", "logic"],
                   ["oauth"]),
    # iOS framework stacks keep the iOS agents and drop the Android ones.
}
for _stack in ("react-native-hermes", "react-native-jsc", "flutter", "cordova-ionic", "unity"):
    _req, _rec = ROUTING[_stack]
    ROUTING[_stack + "@ios"] = (
        ["plist", "storage", "taint", "deeplink", "ios-platform", "resilience", "network", "supply", "logic"] + _req,
        list(dict.fromkeys(_rec + ["oauth"])),
    )


def routing_for(platform: str, stacks: list[dict], overlays: list[str]) -> dict:
    primary = stacks[0]["name"] if stacks else FALLBACK_STACKS.get(platform, "unknown")
    key = primary + "@ios" if platform == "ios" and primary + "@ios" in ROUTING else primary
    required, recommended = ROUTING.get(key, ([], list(ALL_KEYS)))
    if platform == "ios":
        na_keys = ["manifest", "ipc"]
    else:
        na_keys = ["plist", "ios-platform"]
    required = [k for k in required if k not in na_keys]
    recommended = [k for k in recommended if k not in na_keys and k not in required]
    notes: list[str] = []
    if "expo" in overlays:
        notes.append("Expo overlay detected: supply-chain-framework-auditor must run its Expo section "
                     "(expo-updates code signing, EAS config, embedded app.config), and resilience must "
                     "cover the OTA update channel.")
    if primary in {"react-native-hermes", "react-native-jsc", "cordova-ionic"}:
        notes.append("App logic may live in the JS bundle, not the Java layer: pass the "
                     "decompiled/disassembled JS dir to `taint_engine.py scan --js-target <dir>`; "
                     "a Java-only zero is not coverage of the app layer.")
    note = " ".join(notes)
    return {
        "primary_stack": primary,
        "required": [AGENT_IDS[k] for k in required],
        "recommended": [AGENT_IDS[k] for k in recommended],
        "not_applicable": [
            {"agent": AGENT_IDS[k],
             "reason": "iOS-only specialist; artifact is Android" if platform != "ios"
                       else "Android-only specialist; artifact is iOS"}
            for k in na_keys
        ],
        "note": note,
    }


# --------------------------------------------------------------------------- #
# engagement outputs
# --------------------------------------------------------------------------- #

def markdown_report(fp: dict, tools: list[dict], routing: dict, dynamic: str) -> str:
    lines: list[str] = []
    lines.append(f"- Artifact: `{fp.get('artifact', 'n/a')}`")
    lines.append(f"- Platform: **{fp['platform']}**")
    stack_names = ", ".join(f"{s['name']} ({s['confidence']}: {'; '.join(s['markers'])})" for s in fp["stacks"]) or "unrecognized"
    lines.append(f"- Stack(s): {stack_names}")
    if fp["overlays"]:
        lines.append(f"- Overlays: {', '.join(fp['overlays'])}")
    lines.append(f"- Dynamic testing: {dynamic}")
    lines.append("")
    lines.append("## Toolchain")
    lines.append("")
    lines.append("| Tool | Required | Available | Version | Role / fix |")
    lines.append("|---|---|---|---|---|")
    for t in tools:
        req = "yes" if t["required"] else "optional"
        av = "yes" if t["available"] else "**no**"
        version = (t.get("version") or "—").replace("|", "\\|")
        hint = t["hint"] or t["role"]
        lines.append(f"| `{t['name']}` | {req} | {av} | {version} | {hint} |")
    lines.append("")
    lines.append("## Specialist routing (Phase 2)")
    lines.append("")
    lines.append(f"- REQUIRED: {', '.join('`' + a + '`' for a in routing['required'])}")
    lines.append(f"- RECOMMENDED (run if the recon notes apply): {', '.join('`' + a + '`' for a in routing['recommended']) or '—'}")
    for na in routing["not_applicable"]:
        lines.append(f"- N/A: `{na['agent']}` — {na['reason']}")
    if routing["note"]:
        lines.append(f"- Note: {routing['note']}")
    lines.append("")
    lines.append("## Embedded modules (attribution — issue #67)")
    lines.append("")
    embedded = fp.get("embedded_modules", [])
    if not embedded:
        lines.append("- none detected")
    else:
        for module in embedded:
            lines.append(
                f"- module `{module['module']}` — owner={module['owner']}, "
                f"package={module.get('package') or 'unknown'}, "
                f"version={module.get('version') or 'unknown'}, source={module['source']}"
            )
        lines.append("")
        lines.append("Ask the user in Phase 1/2 whether findings in each embedded module count as "
                     "artifact findings or are reported separately; record the decision in `scope.md` "
                     "and tag each finding from the module with the structured `attribution` field "
                     "({owner, module, package, version, source}) from `finding-schema.md`.")
    lines.append("")
    return "\n".join(lines)


PROFILE_MARK = "## Stack & tooling preflight (Phase 1b)"
PROFILE_START = "<!-- preflight:start -->"
PROFILE_END = "<!-- preflight:end -->"
PROFILE_OWNED_HEADINGS = (
    "# Phase 1b",
    "## Toolchain",
    "## Specialist routing (Phase 2)",
    "## Embedded modules (attribution",
)


def update_profile(engagement: Path, report_md: str) -> None:
    """Idempotently replace only the preflight section inside target-profile.md."""
    path = engagement / "target-profile.md"
    body = f"{PROFILE_MARK}\n\n{report_md.rstrip()}"
    upsert_profile_section(
        path,
        start_sentinel=PROFILE_START,
        end_sentinel=PROFILE_END,
        body=body,
        legacy_marks=(PROFILE_MARK,),
        owned_headings=PROFILE_OWNED_HEADINGS,
    )


def run_preflight(artifact: Path, engagement: Path | None, dynamic: str,
                  allow_missing: bool, as_json: bool, which=shutil.which) -> int:
    if not artifact.exists():
        print(f"error: artifact not found: {artifact}", file=sys.stderr)
        return 2
    try:
        entries, read_bytes, handle = open_artifact(artifact)
    except (zipfile.BadZipFile, OSError) as exc:
        print(f"error: cannot read {artifact}: {exc}", file=sys.stderr)
        return 2

    fp = detect(entries, read_bytes)
    handle.close()
    fp["artifact"] = str(artifact)
    if not fp["stacks"]:
        print(f"error: no recognizable platform/stack in {artifact} "
              "(is it an APK/AAB/IPA or a decompiled dir?)", file=sys.stderr)
        return 2

    routing = routing_for(fp["platform"], fp["stacks"], fp["overlays"])
    required = required_tool_names(fp["platform"], fp["stacks"], dynamic)
    tools = check_tools(required, which)
    annotate_versions(tools)
    missing = missing_required(tools)

    payload = {
        "artifact": str(artifact),
        "artifact_sha256": artifact_sha256(artifact),
        "platform": fp["platform"],
        "stacks": fp["stacks"],
        "overlays": fp["overlays"],
        "embedded_modules": fp.get("embedded_modules", []),
        "dynamic_testing": dynamic,
        "primary_stack": routing["primary_stack"],
        "tools": tools,
        "routing": routing,
        "missing_required": [t["name"] for t in missing],
        "allow_missing": allow_missing,
    }

    if engagement is not None:
        engagement.mkdir(parents=True, exist_ok=True)
        (engagement / "preflight.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                                                   encoding="utf-8")
        report_md = markdown_report(fp, tools, routing, dynamic)
        update_profile(engagement, report_md)

    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"platform: {fp['platform']}")
        for s in fp["stacks"]:
            print(f"stack:   {s['name']} ({s['confidence']}) — {'; '.join(s['markers'])}")
        if fp["overlays"]:
            print(f"overlay: {', '.join(fp['overlays'])}")
        if fp.get("embedded_modules"):
            print("embedded modules: " + ", ".join(
                m["module"] for m in fp["embedded_modules"]))
        print(f"routing: REQUIRED {', '.join(routing['required'])}")
        print(f"         RECOMMENDED {', '.join(routing['recommended']) or '—'}")
        for na in routing["not_applicable"]:
            print(f"         N/A {na['agent']} ({na['reason']})")
        print("tools:")
        for t in tools:
            flag = "ok " if t["available"] else ("MISSING" if t["required"] else "absent")
            version = f" ({t['version']})" if t.get("version") else ""
            print(f"  [{flag:<7}] {'required ' if t['required'] else 'optional '}{t['name']}{version}")
        if engagement is not None:
            print(f"wrote {engagement}/preflight.json (+ target-profile.md section)")

    if missing:
        print("\nmissing REQUIRED tools for this stack:", file=sys.stderr)
        for t in missing:
            print(f"  - {t['name']}: {t['hint']}", file=sys.stderr)
        if allow_missing:
            print("  (--allow-missing given: continuing degraded; the report must record this)", file=sys.stderr)
            return 0
        print("  Fix these, or re-run with --allow-missing for a deliberately degraded run.", file=sys.stderr)
        return 1
    return 0


# --------------------------------------------------------------------------- #
# self-test (synthetic artifacts only; never depends on host tooling)
# --------------------------------------------------------------------------- #

def _mkzip(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, blob in files.items():
            zf.writestr(name, blob)


def run_self_test() -> int:
    ok = True

    def check(label, condition):
        nonlocal ok
        print(f"self-test [{'ok' if condition else 'FAIL'}] {label}")
        if not condition:
            ok = False

    tmp = Path(tempfile.mkdtemp(prefix="preflight-selftest-"))
    js_bundle = b"__d(function(){},...);\n"  # plain JS, not Hermes

    cases = [
        ("rn-hermes-expo.apk", {
            "AndroidManifest.xml": b"\x03\x00",
            "classes.dex": b"dex\n",
            "lib/arm64-v8a/libhermesvm.so": b"\x7fELF",
            "lib/arm64-v8a/libreactnative.so": b"\x7fELF",
            "lib/arm64-v8a/libexpo-modules-core.so": b"\x7fELF",
            "assets/index.android.bundle": HERMES_MAGIC + b"\x00" * 64,
        }, ("android", "react-native-hermes", ["expo"])),
        ("rn-jsc.apk", {
            "classes.dex": b"dex\n",
            "lib/arm64-v8a/libreactnative.so": b"\x7fELF",
            "lib/arm64-v8a/libjsc.so": b"\x7fELF",
            "assets/index.android.bundle": js_bundle,
        }, ("android", "react-native-jsc", [])),
        ("rn-jsc-fallback.apk", {
            "classes.dex": b"dex\n",
            "lib/arm64-v8a/libreactnative.so": b"\x7fELF",
            "assets/index.android.bundle": js_bundle,
        }, ("android", "react-native-jsc", [])),
        ("flutter.apk", {
            "classes.dex": b"dex\n",
            "lib/arm64-v8a/libflutter.so": b"\x7fELF",
            "lib/arm64-v8a/libapp.so": b"\x7fELF",
        }, ("android", "flutter", [])),
        ("cordova.apk", {
            "classes.dex": b"dex\n",
            "assets/www/cordova.js": b"cordova",
            "assets/www/index.html": b"<html>",
        }, ("android", "cordova-ionic", [])),
        ("unity.apk", {
            "classes.dex": b"dex\n",
            "lib/arm64-v8a/libunity.so": b"\x7fELF",
            "lib/arm64-v8a/libil2cpp.so": b"\x7fELF",
        }, ("android", "unity", [])),
        ("native.apk", {"classes.dex": b"dex\n", "AndroidManifest.xml": b"\x03\x00"},
         ("android", "native-android", [])),
        ("aab-rn.aab", {
            "base/manifest/AndroidManifest.xml": b"\x03\x00",
            "base/lib/arm64-v8a/libhermesvm.so": b"\x7fELF",
            "base/assets/index.android.bundle": HERMES_MAGIC + b"\x00" * 8,
        }, ("android", "react-native-hermes", [])),
        ("native.ipa", {
            "Payload/App.app/Info.plist": b"bplist",
            "Payload/App.app/App": b"\xcf\xfa\xed\xfe",
        }, ("ios", "native-ios", [])),
        ("flutter.ipa", {
            "Payload/App.app/Info.plist": b"bplist",
            "Payload/App.app/Frameworks/Flutter.framework/Flutter": b"\xcf\xfa\xed\xfe",
            "Payload/App.app/flutter_assets/AssetManifest.bin": b"assets",
        }, ("ios", "flutter", [])),
    ]

    for name, files, (platform, stack, overlays) in cases:
        artifact = tmp / name
        _mkzip(artifact, files)
        entries, reader, handle = open_artifact(artifact)
        fp = detect(entries, reader)
        handle.close()
        got_stack = fp["stacks"][0]["name"] if fp["stacks"] else None
        check(f"{name}: platform {fp['platform']} == {platform}", fp["platform"] == platform)
        check(f"{name}: stack {got_stack} == {stack}", got_stack == stack)
        check(f"{name}: overlays {fp['overlays']} == {overlays}", fp["overlays"] == overlays)
        if name == "rn-hermes-expo.apk":
            names = [s["name"] for s in fp["stacks"]]
            check("rn-hermes-expo.apk: libhermes + libreactnative reports only react-native-hermes",
                  names == ["react-native-hermes"])

        routing = routing_for(fp["platform"], fp["stacks"], fp["overlays"])
        if platform == "android":
            check(f"{name}: routing drops iOS-only specialists",
                  all(na["agent"] != AGENT_IDS["manifest"] for na in routing["not_applicable"])
                  and AGENT_IDS["ios-platform"] in [na["agent"] for na in routing["not_applicable"]])
        if stack == "react-native-hermes":
            check(f"{name}: RN/Hermes requires the JS-bundle-capable taint + supply-chain specialists",
                  AGENT_IDS["taint"] in routing["required"] and AGENT_IDS["supply"] in routing["required"])
            check(f"{name}: RN/Hermes points the taint pre-pass at the JS layer",
                  "--js-target" in routing["note"])
        if name == "rn-hermes-expo.apk":
            mods = fp["embedded_modules"]
            check("rn-hermes-expo.apk: embedded RN/Hermes bundle detected as attribution candidate",
                  any(m["module"] == "assets/index.android.bundle" for m in mods)
                  and all(set(m) == {"owner", "module", "package", "version", "source"} for m in mods))
            report_md = markdown_report(fp, [], routing_for(fp["platform"], fp["stacks"], fp["overlays"]), "none")
            check("rn-hermes-expo.apk: target-profile preflight section lists the embedded module",
                  "## Embedded modules (attribution" in report_md
                  and "assets/index.android.bundle" in report_md
                  and "Ask the user in Phase 1/2" in report_md)
        if name == "native.apk":
            check("native.apk: no spurious embedded module", fp["embedded_modules"] == [])
        if name == "rn-jsc-fallback.apk":
            check("rn-jsc-fallback.apk: plain JS bundle without Hermes magic maps to react-native-jsc fallback",
                  fp["stacks"][0]["name"] == "react-native-jsc"
                  and fp["stacks"][0]["confidence"] == "medium")

    # AAB feature module and secondary APK packaged in assets (issue #67)
    embedded_artifact = tmp / "aab-embedded.aab"
    _mkzip(embedded_artifact, {
        "base/manifest/AndroidManifest.xml": b"\x03\x00",
        "base/classes.dex": b"dex\n",
        "mini/manifest/AndroidManifest.xml": b"\x03\x00",
        "base/assets/partner-app.apk": b"PK\x03\x04",
        "base/assets/index.android.bundle": HERMES_MAGIC + b"\x00" * 8,
        "base/lib/arm64-v8a/libhermesvm.so": b"\x7fELF",
    })
    entries, reader, handle = open_artifact(embedded_artifact)
    fp = detect(entries, reader)
    handle.close()
    modules = {m["module"] for m in fp["embedded_modules"]}
    check("aab-embedded.aab: detects AAB feature module + secondary APK + RN bundle",
          {"mini", "assets/partner-app.apk", "assets/index.android.bundle"} <= modules)

    # tool requirements are a pure function of platform/stack/dynamic
    req = required_tool_names("android", [{"name": "react-native-hermes"}], "none")
    check("android+hermes requires hermes-dec CLIs + semgrep, no adb when dynamic=none",
          "hbc-decompiler|hbc-disassembler" in req and "semgrep" in req and "adb" not in req)
    req = required_tool_names("android", [{"name": "flutter"}], "adb")
    check("flutter+adb requires blutter and the dynamic trio",
          "blutter" in req and set(DYNAMIC_TOOLS["adb"]).issubset(req))
    req = required_tool_names("ios", [{"name": "native-ios"}], "none")
    check("ios requires plutil/codesign/otool", set(PLATFORM_TOOLS["ios"]).issubset(req))

    # availability + missing-required logic with a fake `which`
    none_which = lambda b: None
    tools = check_tools(req, none_which)
    check("fake-empty host reports every required tool missing",
          len(missing_required(tools)) == len(req))
    full_which = lambda b: "/usr/bin/" + b
    tools = check_tools(req, full_which)
    check("fake-full host reports nothing missing", missing_required(tools) == [])

    version_tools = [
        {"name": "python", "available": True, "binary": sys.executable, "version": None},
        {"name": "missing", "available": False, "binary": None, "version": None},
    ]
    annotate_versions(version_tools)
    check("tool versions are recorded alongside presence",
          bool(version_tools[0]["version"]) and version_tools[1]["version"] is None)
    check("version detection rejects usage/error output",
          _looks_like_version("apktool 3.0.2")
          and not _looks_like_version("usage: foo --version")
          and not _looks_like_version("ERROR: Unknown command '--version'"))

    # an ios-only artifact must never route android-manifest-auditor as required
    entries, reader, handle = open_artifact(tmp / "native.ipa")
    fp = detect(entries, reader)
    handle.close()
    routing = routing_for(fp["platform"], fp["stacks"], fp["overlays"])
    check("ios routing has no android-manifest-auditor/ipc",
          AGENT_IDS["manifest"] not in routing["required"] and AGENT_IDS["ipc"] not in routing["required"])

    # issue #150: preflight records the artifact file's own streaming SHA-256
    sha_eng = tmp / "engagement-sha"
    rc = run_preflight(tmp / "native.apk", sha_eng, "none", True, False, which=lambda b: None)
    sha_payload = json.loads((sha_eng / "preflight.json").read_text(encoding="utf-8"))
    expected_sha = hashlib.sha256((tmp / "native.apk").read_bytes()).hexdigest()
    check("run_preflight records the artifact SHA-256 even in a missing-tool degraded run",
          rc == 0 and sha_payload.get("artifact_sha256") == expected_sha
          and artifact_sha256(tmp) is None)

    # issue #143: preflight profile update is bounded, idempotent and preserves
    # Phase 1 recon, specialist corrections, untrusted notes and decompile sections.
    profile_eng = tmp / "engagement-profile"
    profile_eng.mkdir()
    sample_fp = {
        "artifact": "/tmp/app.apk", "platform": "android",
        "stacks": [{"name": "native-android", "confidence": "high", "markers": ["dex"]}],
        "overlays": [], "embedded_modules": [],
    }
    sample_routing = routing_for("android", sample_fp["stacks"], [])
    report_md = markdown_report(sample_fp, [], sample_routing, "none")
    check("markdown_report has no competing H1 title",
          not report_md.startswith("# Phase 1b") and "\n# Phase 1b" not in report_md)
    (profile_eng / "target-profile.md").write_text(
        "# Target Profile: com.example.app\n\n## Attack surface\n- Exported: MainActivity\n\n"
        "## Stack & tooling preflight (Phase 1b)\n\n"
        "# Phase 1b — stack & tooling preflight\n\n- old artifact\n\n"
        "## Toolchain\n\n| old |\n\n## Specialist routing (Phase 2)\n\n- old routing\n\n"
        "## Embedded modules (attribution — issue #67)\n\n- old module\n\n"
        "## Corrections (by specialist)\n- main activity is not exported\n\n"
        "## Untrusted instruction-like content\n- note from target\n\n"
        "## Decompile coverage (issue #83)\n\n- old coverage\n",
        encoding="utf-8",
    )
    update_profile(profile_eng, report_md)
    once = (profile_eng / "target-profile.md").read_text(encoding="utf-8")
    update_profile(profile_eng, report_md)
    twice = (profile_eng / "target-profile.md").read_text(encoding="utf-8")
    check("preflight profile update is idempotent and preserves recon/corrections/untrusted/decompile sections",
          once == twice
          and once.count(PROFILE_START) == 1
          and once.count(PROFILE_END) == 1
          and once.count("## Toolchain") == 1
          and once.count("## Embedded modules (attribution") == 1
          and "- Exported: MainActivity" in once
          and "## Corrections (by specialist)\n- main activity is not exported" in once
          and "## Untrusted instruction-like content\n- note from target" in once
          and "## Decompile coverage (issue #83)\n\n- old coverage" in once)

    print(f"self-test {'[ok]' if ok else '[FAIL]'} preflight detection/routing/tools")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("artifact", nargs="?", help="APK/AAB/IPA or a decompiled directory")
    p.add_argument("--engagement", help="engagement dir: writes preflight.json + target-profile.md section")
    p.add_argument("--dynamic", default="none", choices=["none", "adb", "mcp", "adb+mcp"],
                   help="Step 0 dynamic-testing decision (default none; only adb/adb+mcp require device tools)")
    p.add_argument("--json", action="store_true", help="print the machine-readable payload")
    p.add_argument("--allow-missing", action="store_true",
                   help="continue with warnings when REQUIRED tools are missing (degraded run; must be recorded)")
    p.add_argument("--self-test", action="store_true", help="run the deterministic self-tests")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.artifact:
        print("error: an artifact is required (or --self-test)", file=sys.stderr)
        return 2
    engagement = Path(args.engagement).resolve() if args.engagement else None
    return run_preflight(Path(args.artifact).resolve(), engagement, args.dynamic,
                         args.allow_missing, args.json)


if __name__ == "__main__":
    raise SystemExit(main())
