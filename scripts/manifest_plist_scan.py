#!/usr/bin/env python3
"""Deterministic base pre-pass for AndroidManifest.xml and iOS Info.plist/entitlements (issue #118).

Stdlib-only candidate generator for the mechanical MAN-*/PLS-* rows in
``references/manifest-plist.md``. Candidates are leads for the manifest/plist
specialists, never findings or verdicts. It accepts a decompiled tree (XML
manifest / plist + entitlements) or a raw APK/AAB/IPA archive (degraded mode:
binary Android AXMl is not decoded and limitations are recorded in warnings).

Usage:
    python3 scripts/manifest_plist_scan.py <decompiled-dir|apk|aab|ipa> \
        --engagement engagement-<slug>/ [--platform auto|android|ios|both] \
        [--min-confidence low|medium|high]
    python3 scripts/manifest_plist_scan.py --self-test

Outputs into ``<engagement>/findings/``:
    manifest-plist.jsonl       one candidate per rule hit
    manifest-plist.md          readable grouped report
    manifest-plist.meta.json   input_mode, identity, files_scanned, counts, warnings
"""

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import re
import sys
import tempfile
import xml.parsers.expat as expat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

CONF_ORDER = {"low": 0, "medium": 1, "high": 2}
RULES_VERSION = "manifest-plist-v1"
REFERENCES_PATH = Path(__file__).resolve().parent.parent / "skills" / "mobile-analysis-skill" / "references" / "manifest-plist.md"
DANGEROUS_PERMISSIONS = {
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_MMS", "RECEIVE_MMS",
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_CALL_LOG",
    "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "CAMERA", "RECORD_AUDIO", "BODY_SENSORS", "ACTIVITY_RECOGNITION",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES",
    "READ_LOGS", "WRITE_SETTINGS", "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT",
    "BLUETOOTH_ADVERTISE", "POST_NOTIFICATIONS", "SCHEDULE_EXACT_ALARM",
}
SECRET_RE = re.compile(
    r"(AIza[0-9A-Za-z_\-]{20,}|sk_(?:live|test)_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{20,})"
)
# Synthetic fixture token, assembled at runtime so the repository does not contain
# a literal that looks like a real Google API key (secret-scanning false positive).
FAKE_GOOGLE_KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
ANDS = "http://schemas.android.com/apk/res/android"


@dataclass
class Node:
    tag: str
    attrs: dict[str, str]
    line: int
    children: list["Node"] = field(default_factory=list)

    def attr(self, name: str) -> str | None:
        for key in (f"android:{name}", name, f"{{{ANDS}}}{name}"):
            if key in self.attrs:
                return self.attrs[key]
        return None

    def find(self, tag: str) -> "Node | None":
        return next((c for c in self.children if c.tag == tag), None)

    def findall(self, tag: str) -> list["Node"]:
        return [c for c in self.children if c.tag == tag]


def parse_xml_nodes(data: bytes) -> tuple[Node | None, str | None]:
    """Parse XML into nodes carrying 1-based source lines (expat, stdlib)."""
    parser = expat.ParserCreate()
    stack: list[Node] = []
    root: list[Node] = []
    pending_line = 1

    def start(name: str, attrs: dict[str, str]) -> None:
        node = Node(name, attrs, parser.CurrentLineNumber)
        if stack:
            stack[-1].children.append(node)
        else:
            root.append(node)
        stack.append(node)

    def end(_name: str) -> None:
        if stack:
            stack.pop()

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        return None, f"malformed XML: {exc}"
    if not root:
        return None, "malformed XML: empty document"
    return root[0], None


def parse_plist_bytes(data: bytes) -> tuple[dict | None, bool, str | None]:
    """Return (dict, is_binary, error)."""
    is_binary = data.startswith(b"bplist00")
    try:
        value = plistlib.loads(data)
    except Exception as exc:  # noqa: BLE001 - malformed plist must degrade, not crash
        return None, is_binary, f"malformed plist: {exc}"
    if not isinstance(value, dict):
        return None, is_binary, "malformed plist: root is not a dictionary"
    return value, is_binary, None


def plist_line(text: str | None, key: str) -> int | None:
    if not text:
        return None
    for lineno, line in enumerate(text.splitlines(), 1):
        if f"<key>{key}</key>" in line or re.search(rf"<key>\s*{re.escape(key)}\s*</key>", line):
            return lineno
    return None


def mask_secret(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]
    prefix = value[:4] if len(value) > 4 else ""
    return f"{prefix}... [masked sha256:{digest}]"


def parse_xml_strings(path: Path) -> dict[str, str]:
    try:
        data = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}
    return {name: value for name, value in re.findall(r"<string[^>]*name=\"([^\"]+)\"[^>]*>(.*?)</string>", data, re.S)}


class Scanner:
    def __init__(self, target: Path, engagement: Path, platform: str, min_conf: str):
        self.target = target
        self.engagement = engagement
        self.requested_platform = platform
        self.min_conf = min_conf
        self.candidates: list[dict] = []
        self.warnings: list[str] = []
        self.files_scanned = 0
        self.input_mode = "decompiled-tree"
        self.identity: dict[str, str] = {}
        self.privacy_manifest_present = False
        self.archive: zipfile.ZipFile | None = None
        self.entries: list[str] = []

    # ---- source refs -----------------------------------------------------
    def ref(self, path: Path | str, line: int | None = None) -> str:
        if isinstance(path, Path):
            try:
                display = path.resolve().relative_to(self.engagement.resolve()).as_posix()
            except ValueError:
                try:
                    display = path.resolve().relative_to(self.target.resolve()).as_posix()
                except ValueError:
                    display = path.name
        else:
            display = path
        return f"{display}:{line}" if line else display

    def add(self, rule_id: str, platform: str, component: str, attribute: str,
            value: str, confidence: str, basis: str, source_ref: str,
            source_refs: list[str] | None = None, notes: str = "") -> None:
        if CONF_ORDER[confidence] < CONF_ORDER[self.min_conf]:
            return
        refs = source_refs or [source_ref]
        if source_ref not in refs:
            refs = [source_ref] + refs
        self.candidates.append({
            "rule_id": rule_id,
            "platform": platform,
            "component": component,
            "attribute": attribute,
            "value": str(value),
            "confidence": confidence,
            "confidence_basis": basis,
            "source_ref": source_ref,
            "source_refs": refs,
            "notes": notes,
        })

    # ---- input discovery -------------------------------------------------
    def scan(self) -> dict:
        if self.target.is_file() and zipfile.is_zipfile(self.target):
            self.input_mode = "degraded-archive"
            with zipfile.ZipFile(self.target) as archive:
                self.archive = archive
                self.entries = [n for n in archive.namelist() if not n.endswith("/")]
                self._scan_archive()
            self.archive = None
        elif self.target.is_dir():
            self.input_mode = "decompiled-tree"
            self._scan_directory()
        else:
            raise SystemExit(f"error: target not found or not a directory/archive: {self.target}")
        self.candidates.sort(key=lambda c: (
            c["rule_id"], c["source_ref"], c["component"], c["attribute"], c["value"]))
        return self._result()

    def _result(self) -> dict:
        counts: dict[str, int] = {}
        for candidate in self.candidates:
            counts[candidate["rule_id"]] = counts.get(candidate["rule_id"], 0) + 1
        platforms = sorted({c["platform"] for c in self.candidates})
        if self.requested_platform != "auto":
            platform_value = self.requested_platform
        else:
            scanned = self._detected_platforms
            platform_value = "both" if len(scanned) > 1 else (next(iter(scanned)) if scanned else "unknown")
        return {
            "input_mode": self.input_mode,
            "platform": platform_value,
            "files_scanned": self.files_scanned,
            "counts": dict(sorted(counts.items())),
            "warnings": list(dict.fromkeys(self.warnings)),
            "rules_version": RULES_VERSION,
            "identity": self.identity,
            "candidates": self.candidates,
        }

    def _scan_directory(self) -> None:
        self._detected_platforms: set[str] = set()
        roots = [self.target]
        # Accept an engagement directory containing decompiled/ or extracted/.
        for sub in ("decompiled", "extracted"):
            if (self.target / sub).is_dir():
                roots.append(self.target / sub)
        manifest = None
        for root in roots:
            for candidate in sorted(root.rglob("AndroidManifest.xml")):
                if candidate.is_file():
                    manifest = candidate
                    break
            if manifest:
                break
        info_plist = None
        for root in roots:
            candidates = (sorted(root.glob("Payload/*.app/Info.plist"))
                          + sorted(root.glob("*.app/Info.plist"))
                          + sorted(root.glob("Info.plist")))
            if candidates:
                info_plist = candidates[0]
                break
        if manifest and self.requested_platform in ("auto", "android", "both"):
            self._scan_android_manifest_file(manifest)
        if info_plist and self.requested_platform in ("auto", "ios", "both"):
            self._scan_ios_dir(info_plist)
        if not manifest and not info_plist:
            self.warnings.append("no AndroidManifest.xml or Info.plist found in target directory")
        if manifest is None and info_plist is not None and self.requested_platform in ("auto", "both"):
            self._detected_platforms.add("ios")
        if info_plist is None and manifest is not None and self.requested_platform in ("auto", "both"):
            self._detected_platforms.add("android")
        if self.requested_platform in ("android", "ios", "both"):
            self._detected_platforms.add(self.requested_platform)

    def _scan_archive(self) -> None:
        self._detected_platforms: set[str] = set()
        manifest_entry = next((e for e in self.entries if e in ("AndroidManifest.xml", "base/AndroidManifest.xml")), None)
        info_entry = next((e for e in self.entries if e.startswith("Payload/") and e.endswith(".app/Info.plist")), None)
        if self.requested_platform in ("auto", "both"):
            if manifest_entry:
                self._detected_platforms.add("android")
            if info_entry:
                self._detected_platforms.add("ios")
            if not manifest_entry and any(e.endswith(".dex") for e in self.entries):
                self._detected_platforms.add("android")
        elif self.requested_platform in ("android", "ios"):
            self._detected_platforms.add(self.requested_platform)

        if self.requested_platform in ("auto", "android", "both"):
            if manifest_entry:
                data = self.archive.read(manifest_entry)
                self.files_scanned += 1
                if data.lstrip().startswith(b"<"):
                    root, err = parse_xml_nodes(data)
                    if err:
                        self.warnings.append(f"{manifest_entry}: {err}")
                    elif root is not None:
                        self._scan_android_manifest_node(root, manifest_entry, archive_manifest=manifest_entry)
                else:
                    self.warnings.append(
                        f"{manifest_entry} is binary AXML in a raw archive and was not decoded; "
                        "run apktool/jadx and re-run on the decompiled tree for Android manifest checks")
            elif self.requested_platform in ("android", "both") and any(e.endswith(".dex") for e in self.entries):
                self.warnings.append("raw Android archive: binary AndroidManifest.xml not decoded (degraded archive mode)")

        if self.requested_platform in ("auto", "ios", "both") and info_entry:
            data = self.archive.read(info_entry)
            self.files_scanned += 1
            self._scan_ios_info(info_entry, data, archive=True)
            self._scan_ios_archive_extras(info_entry)

    # ---- Android manifest ------------------------------------------------
    def _scan_android_manifest_file(self, manifest: Path) -> None:
        self._detected_platforms.add("android")
        raw = manifest.read_bytes()
        self.files_scanned += 1
        if not raw.lstrip().startswith(b"<"):
            self.warnings.append(
                f"{self.ref(manifest)} is binary AXML and was not decoded; run apktool/jadx and re-run")
            return
        root, err = parse_xml_nodes(raw)
        if err:
            self.warnings.append(f"{self.ref(manifest)}: {err}")
            return
        if root is not None:
            self._scan_android_manifest_node(root, None, manifest_file=manifest)

    def _resolve_resource(self, manifest_file: Path | None, reference: str | None,
                          suffix_glob: str) -> Path | None:
        if not reference or manifest_file is None:
            return None
        match = re.match(r"@xml/([A-Za-z0-9_]+)", reference)
        if not match:
            return None
        name = match.group(1) + ".xml"
        for base in (manifest_file.parent, manifest_file.parent / "res" / "xml"):
            candidate = base / name
            if candidate.is_file():
                return candidate
        for candidate in sorted(manifest_file.parent.rglob(suffix_glob)):
            if candidate.name == name and candidate.is_file():
                return candidate
        return None

    def _scan_android_manifest_node(self, root: Node, entry: str | None = None,
                                    manifest_file: Path | None = None,
                                    archive_manifest: str | None = None) -> None:
        base_ref = entry or self.ref(manifest_file) if manifest_file else entry
        if root.tag != "manifest":
            self.warnings.append(f"{base_ref}: root element is not <manifest>")
            return
        package = root.attr("package")
        version_name = root.attr("versionName")
        version_code = root.attr("versionCode")
        self.identity.update({
            "package": package or "",
            "versionName": version_name or "",
            "versionCode": version_code or "",
        })
        uses_sdk = root.find("uses-sdk")
        target_sdk = None
        min_sdk = None
        if uses_sdk is not None:
            m = re.match(r"(\d+)", uses_sdk.attr("targetSdkVersion") or "")
            target_sdk = int(m.group(1)) if m else None
            m = re.match(r"(\d+)", uses_sdk.attr("minSdkVersion") or "")
            min_sdk = int(m.group(1)) if m else None
        app = root.find("application")
        if app is None:
            return
        app_ref = self._node_ref(manifest_file, entry, app.line)

        # MAN-01 debuggable
        if (app.attr("debuggable") or "").lower() == "true":
            self.add("MAN-01", "android", "application", "android:debuggable", "true",
                     "high", "explicit android:debuggable=true in manifest", app_ref)

        # MAN-02 backup defaults/rules
        allow_backup = app.attr("allowBackup")
        if (allow_backup or "").lower() == "true":
            self.add("MAN-02", "android", "application", "android:allowBackup", "true",
                     "high", "explicit allowBackup=true", app_ref)
        elif allow_backup is None:
            self.add("MAN-02", "android", "application", "android:allowBackup", "default(true)",
                     "medium", "allowBackup omitted; Android default is true",
                     app_ref, notes="default applied")
        for style in ("dataExtractionRules", "fullBackupContent"):
            value = app.attr(style)
            if value:
                self.add("MAN-02", "android", "application", f"android:{style}", value,
                         "low", "backup rules declared; review whether sensitive files are excluded",
                         app_ref)

        # MAN-03 cleartext / network security config
        cleartext = app.attr("usesCleartextTraffic")
        if (cleartext or "").lower() == "true":
            self.add("MAN-03", "android", "application", "android:usesCleartextTraffic", "true",
                     "high", "explicit cleartext traffic permitted", app_ref)
        elif cleartext is None and target_sdk is not None and target_sdk < 28:
            self.add("MAN-03", "android", "application", "android:usesCleartextTraffic", "default(true)",
                     "medium", "usesCleartextTraffic omitted and targetSdk<28 defaults to true",
                     app_ref, notes="targetSdk default applied")
        nsc_ref = app.attr("networkSecurityConfig")
        if nsc_ref:
            nsc_path = self._resolve_resource(manifest_file, nsc_ref, "res/xml/*.xml")
            if nsc_path is None:
                self.warnings.append(
                    f"networkSecurityConfig {nsc_ref} referenced but XML file not found in decoded tree")
            else:
                self._scan_network_security_config(nsc_path, app_ref, nsc_ref)

        # MAN-11 dangerous permissions
        for tag in ("uses-permission", "uses-permission-sdk-23"):
            for perm in root.findall(tag):
                name = perm.attr("name") or ""
                short = name.rsplit(".", 1)[-1]
                if short in DANGEROUS_PERMISSIONS:
                    self.add("MAN-11", "android", "permission", name, name,
                             "medium", "dangerous permission requested", self._node_ref(manifest_file, entry, perm.line))

        # MAN-12 target/min SDK thresholds
        if target_sdk is not None and target_sdk < 34:
            self.add("MAN-12", "android", "uses-sdk", "android:targetSdkVersion", str(target_sdk),
                     "medium", "old targetSdk relaxes platform protections",
                     self._node_ref(manifest_file, entry, uses_sdk.line),
                     notes="protections change at <28 cleartext, <31 exported defaults, <33 notifications, <34 FGS")

        # MAN-13 sharedUserId
        shared = root.attr("sharedUserId")
        if shared:
            self.add("MAN-13", "android", "manifest", "android:sharedUserId", shared,
                     "high", "sharedUserId shares UID/data with other apps", base_ref)

        # MAN-14 test/debug leftovers
        for attr, bad in (("testOnly", "true"), ("largeHeap", "true")):
            if (app.attr(attr) or "").lower() == bad:
                self.add("MAN-14", "android", "application", f"android:{attr}", bad,
                         "medium", f"production manifest carries android:{attr}", app_ref)
        if (app.attr("extractNativeLibs") or "").lower() == "true":
            self.add("MAN-14", "android", "application", "android:extractNativeLibs", "true",
                     "low", "extractNativeLibs=true", app_ref)
        if (app.attr("hasCode") or "").lower() == "false":
            self.add("MAN-14", "android", "application", "android:hasCode", "false",
                     "low", "hasCode=false", app_ref)

        # MAN-20 profileable / credential provider
        profileable = app.find("profileable")
        if profileable is not None and (profileable.attr("enabled") or "true").lower() == "true":
            self.add("MAN-20", "android", "application/profileable", "android:enabled", "true",
                     "medium", "<profileable> enabled in release manifest",
                     self._node_ref(manifest_file, entry, profileable.line))
        if (app.attr("profileableByShell") or "").lower() == "true":
            self.add("MAN-20", "android", "application", "android:profileableByShell", "true",
                     "medium", "profileableByShell=true", app_ref)

        # MAN-16 queries
        for queries in root.findall("queries"):
            self.add("MAN-16", "android", "queries", "queries", f"{len(queries.children)} entries",
                     "low", "package visibility <queries> declared",
                     self._node_ref(manifest_file, entry, queries.line))

        # MAN-05 custom permissions
        for perm in root.findall("permission"):
            level = (perm.attr("protectionLevel") or "normal").lower()
            if any(part in level for part in ("normal", "dangerous")) or perm.attr("protectionLevel") is None:
                self.add("MAN-05", "android", "permission", perm.attr("name") or "",
                         perm.attr("protectionLevel") or "normal(default)", "medium",
                         "custom permission protectionLevel normal/dangerous/default",
                         self._node_ref(manifest_file, entry, perm.line),
                         notes="default applied" if perm.attr("protectionLevel") is None else "")

        # Components
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                self._scan_component(comp, tag, manifest_file, entry, target_sdk, app_ref)

        # MAN-21 Firebase/google-services values in meta-data
        for md in app.findall("meta-data"):
            name = md.attr("name") or ""
            value = md.attr("value") or md.attr("resource") or ""
            if any(tok in name.lower() for tok in ("google_api_key", "firebase_database_url", "google_app_id", "firebase_url")):
                shown = mask_secret(value) if SECRET_RE.search(value) else value
                self.add("MAN-21", "android", "meta-data", name, shown, "medium",
                         "Firebase/Google configuration embedded in manifest",
                         self._node_ref(manifest_file, entry, md.line),
                         notes="value masked" if shown != value else "")
        if manifest_file is not None:
            for strings in sorted(manifest_file.parent.rglob("strings.xml")):
                self.files_scanned += 1
                for name, value in parse_xml_strings(strings).items():
                    if SECRET_RE.search(value) or any(tok in name.lower() for tok in (
                            "google_api_key", "firebase_database_url", "google_app_id")):
                        shown = mask_secret(value) if SECRET_RE.search(value) else value
                        line = self._line_of_text(strings, value)
                        self.add("MAN-21", "android", "string", name, shown, "medium",
                                 "Firebase/Google secret or config embedded in resources",
                                 self.ref(strings, line),
                                 notes="value masked" if shown != value else "")

    def _node_ref(self, manifest_file: Path | None, entry: str | None, line: int) -> str:
        if manifest_file is not None:
            return self.ref(manifest_file, line)
        return f"{entry}:{line}"

    def _line_of_text(self, path: Path, needle: str) -> int | None:
        try:
            for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if needle and needle in line:
                    return lineno
        except OSError:
            return None
        return None

    def _scan_component(self, comp: Node, tag: str, manifest_file: Path | None,
                        entry: str | None, target_sdk: int | None, app_ref: str) -> None:
        name = comp.attr("name") or "(unnamed)"
        ref = self._node_ref(manifest_file, entry, comp.line)
        exported_attr = comp.attr("exported")
        has_filter = bool(comp.findall("intent-filter"))
        explicit_export = (exported_attr or "").lower() == "true"
        implicit_export = exported_attr is None and has_filter and target_sdk is not None and target_sdk < 31
        if explicit_export or implicit_export:
            basis = ("explicit android:exported=true" if explicit_export
                     else "intent-filter without exported and targetSdk<31 defaults true")
            conf = "high" if explicit_export else "medium"
            self.add("MAN-04", "android", tag, name, "exported",
                     conf, basis, ref,
                     notes="" if explicit_export else "targetSdk default applied")
            if tag == "receiver":
                self.add("MAN-07", "android", tag, name, "exported",
                         conf, basis + " (receiver)", ref)
            if tag == "service" and not comp.attr("permission"):
                self.add("MAN-08", "android", tag, name, "exported",
                         conf, basis + " and no permission gate", ref)

        if tag == "provider":
            grant = comp.attr("grantUriPermissions")
            if (grant or "").lower() == "true":
                self.add("MAN-06", "android", "provider", name, "grantUriPermissions=true",
                         "high", "provider grants URI permissions", ref)
            if (explicit_export or implicit_export) and not (comp.attr("readPermission") or comp.attr("writePermission")):
                self.add("MAN-06", "android", "provider", name, "exported without read/writePermission",
                         "medium", "exported provider lacks explicit read/writePermission", ref)
            if manifest_file is not None:
                for md in comp.findall("meta-data"):
                    md_name = md.attr("name") or ""
                    md_value = md.attr("value") or ""
                    if "FILE_PROVIDER_PATHS" in md_name:
                        paths = self._resolve_resource(manifest_file, md_value, "res/xml/*.xml")
                        if paths is not None:
                            self.files_scanned += 1
                            root, err = parse_xml_nodes(paths.read_bytes())
                            if err:
                                self.warnings.append(f"{self.ref(paths)}: {err}")
                            elif root is not None:
                                self._scan_file_paths(root, paths, ref)

        # MAN-09 intent filters
        for filt in comp.findall("intent-filter"):
            fref = self._node_ref(manifest_file, entry, filt.line)
            actions = {(a.attr("name") or "") for a in filt.findall("action")}
            categories = {(c.attr("name") or "") for c in filt.findall("category")}
            for data in filt.findall("data"):
                scheme = data.attr("scheme") or ""
                host = data.attr("host") or ""
                if scheme in ("http", "https"):
                    if not host:
                        self.add("MAN-09", "android", "intent-filter", name, "scheme without host",
                                 "medium", "App Link filter has scheme but no host", fref)
                    elif (comp.attr("autoVerify") or "").lower() != "true":
                        self.add("MAN-09", "android", "intent-filter", name,
                                 f"autoVerify missing for {scheme}://{host}", "medium",
                                 "BROWSABLE http(s) link without android:autoVerify=true", fref)
                elif scheme and "android.intent.category.BROWSABLE" in categories:
                    self.add("MAN-09", "android", "intent-filter", name,
                             f"custom BROWSABLE scheme {scheme}", "medium",
                             "custom scheme reachable from browser/other apps", fref)

        # MAN-10 task hijack attrs
        if (comp.attr("allowTaskReparenting") or "").lower() == "true":
            self.add("MAN-10", "android", tag, name, "allowTaskReparenting=true",
                     "high", "activity allows task reparenting", ref)
        launch_mode = comp.attr("launchMode") or ""
        if launch_mode in ("singleTask", "singleInstance"):
            self.add("MAN-10", "android", tag, name, f"launchMode={launch_mode}",
                     "medium", "task-hijack-prone launchMode", ref)
        affinity = comp.attr("taskAffinity")
        if affinity:
            self.add("MAN-10", "android", tag, name, f"taskAffinity={affinity}",
                     "low", "explicit taskAffinity declared", ref)

        # MAN-15 directBootAware
        if (comp.attr("directBootAware") or "").lower() == "true":
            self.add("MAN-15", "android", tag, name, "directBootAware=true",
                     "medium", "component handles data before user unlock", ref)

        # MAN-19 recents/lockscreen/window flags
        for attr in ("showWhenLocked", "turnScreenOn"):
            if (comp.attr(attr) or "").lower() == "true":
                self.add("MAN-19", "android", tag, name, f"{attr}=true",
                         "medium", "activity can display/turn on over lockscreen", ref)
        for attr in ("excludeFromRecents", "autoRemoveFromRecents"):
            if (comp.attr(attr) or "").lower() == "false":
                self.add("MAN-19", "android", tag, name, f"{attr}=false",
                         "low", "recents behavior left at default/exposed", ref)
        if tag == "activity" and comp.attr("windowSoftInputMode"):
            self.add("MAN-19", "android", tag, name, f"windowSoftInputMode={comp.attr('windowSoftInputMode')}",
                     "low", "windowSoftInputMode declared; review leak/lockscreen behavior", ref)

        # MAN-20 passkey provider service
        if tag == "service":
            for filt in comp.findall("intent-filter"):
                if any((a.attr("name") or "") == "android.service.credential.CredentialProviderService"
                       for a in filt.findall("action")):
                    self.add("MAN-20", "android", tag, name, "CredentialProviderService",
                             "low", "passkey/credential provider service declared", ref)

    def _scan_file_paths(self, root: Node, path: Path, provider_ref: str) -> None:
        for node in root.children:
            attrs = {k.split(":")[-1]: v for k, v in node.attrs.items()}
            for key in ("path", "name"):
                value = attrs.get(key, "")
                if value in (".", "/", "") and node.tag in ("root-path", "files-path", "cache-path", "external-path", "external-files-path"):
                    self.add("MAN-06", "android", "FileProvider", node.tag,
                             f"{node.tag} path={value or '(empty)'}", "medium",
                             "broad FileProvider root/path declared",
                             self.ref(path, node.line), source_refs=[provider_ref, self.ref(path, node.line)])
            if node.tag == "root-path":
                self.add("MAN-06", "android", "FileProvider", "root-path",
                         attrs.get("path", "/"), "medium", "FileProvider root-path grants broad filesystem scope",
                         self.ref(path, node.line), source_refs=[provider_ref, self.ref(path, node.line)])

    def _scan_network_security_config(self, path: Path, app_ref: str, nsc_ref: str) -> None:
        self.files_scanned += 1
        root, err = parse_xml_nodes(path.read_bytes())
        if err:
            self.warnings.append(f"{self.ref(path)}: {err}")
            return
        if root is None:
            return
        for config in root.findall("base-config") + root.findall("domain-config"):
            tag = config.tag
            ref = self.ref(path, config.line)
            if (config.attr("cleartextTrafficPermitted") or "").lower() == "true":
                self.add("MAN-03", "android", tag, "cleartextTrafficPermitted", "true",
                         "high", f"{tag} permits cleartext traffic",
                         ref, source_refs=[app_ref, ref])
            for anchors in config.findall("trust-anchors"):
                for cert in anchors.findall("certificates"):
                    src = cert.attr("src") or ""
                    if src == "user":
                        self.add("MAN-03", "android", tag, "trust-anchors", "user CA trusted",
                                 "high", f"{tag} trusts user-installed CAs",
                                 self.ref(path, cert.line), source_refs=[app_ref, self.ref(path, cert.line)])
            for pin_set in config.findall("pin-set"):
                if pin_set.attr("expiration"):
                    self.add("MAN-03", "android", tag, "pin-set expiration", pin_set.attr("expiration") or "",
                             "low", "pin-set has an expiration date; verify it is not expired",
                             self.ref(path, pin_set.line), source_refs=[app_ref, self.ref(path, pin_set.line)])
        for overrides in root.findall("debug-overrides"):
            ref = self.ref(path, overrides.line)
            self.add("MAN-03", "android", "debug-overrides", "debug-overrides", "present",
                     "medium", "debug-overrides present in release network security config",
                     ref, source_refs=[app_ref, ref])

    # ---- iOS plist/entitlements -----------------------------------------
    def _scan_ios_dir(self, info_plist: Path) -> None:
        self._detected_platforms.add("ios")
        raw = info_plist.read_bytes()
        self.files_scanned += 1
        self._scan_ios_info(str(info_plist), raw, archive=False)
        app_dir = info_plist.parent
        entitlements_path = None
        for pattern in ("*.entitlements", "entitlements.plist", "*.xcent", "entitlements.*"):
            found = sorted(app_dir.glob(pattern)) + sorted(self.target.glob(pattern))
            if found:
                entitlements_path = found[0]
                break
        entitlements = None
        if entitlements_path is not None:
            self.files_scanned += 1
            entitlements, _, err = parse_plist_bytes(entitlements_path.read_bytes())
            if err:
                self.warnings.append(f"{self.ref(entitlements_path)}: {err}")
            else:
                self._scan_entitlements(entitlements, self.ref(entitlements_path), entitlements_path)
        else:
            self.warnings.append(
                "entitlements not found in iOS tree (extract with codesign -d --entitlements :- or provide a pre-extracted entitlements plist)")
        profile = next((p for p in sorted(app_dir.glob("embedded.mobileprovision"))), None) or \
            next((p for p in sorted(self.target.rglob("embedded.mobileprovision"))), None)
        if profile is not None:
            self.files_scanned += 1
            self._scan_mobileprovision(profile)
        else:
            self.warnings.append("embedded.mobileprovision not found; provisioning profile checks skipped")
        if any(app_dir.rglob("PrivacyInfo.xcprivacy")) or any(self.target.rglob("PrivacyInfo.xcprivacy")):
            self.privacy_manifest_present = True

    def _scan_ios_archive_extras(self, info_entry: str) -> None:
        app_prefix = info_entry.rsplit("/", 1)[0] + "/"
        entitlements_entry = next((e for e in self.entries if e.startswith(app_prefix) and (
            e.endswith(".entitlements") or e.endswith("entitlements.plist") or e.endswith(".xcent"))), None)
        if entitlements_entry:
            data = self.archive.read(entitlements_entry)
            self.files_scanned += 1
            entitlements, _, err = parse_plist_bytes(data)
            if err:
                self.warnings.append(f"{entitlements_entry}: {err}")
            else:
                self._scan_entitlements(entitlements, entitlements_entry, None)
        else:
            self.warnings.append(
                "entitlements not found in iOS archive; extract with codesign or provide a pre-extracted entitlements plist")
        profile_entry = app_prefix + "embedded.mobileprovision"
        if profile_entry in self.entries:
            self.files_scanned += 1
            self._scan_mobileprovision_bytes(self.archive.read(profile_entry), profile_entry)
        else:
            self.warnings.append("embedded.mobileprovision not found in iOS archive; provisioning profile checks skipped")
        if any(e.startswith(app_prefix) and e.endswith("PrivacyInfo.xcprivacy") for e in self.entries):
            self.privacy_manifest_present = True

    def _scan_ios_info(self, ref_base: str, raw: bytes, archive: bool) -> None:
        data, is_binary, err = parse_plist_bytes(raw)
        if err:
            self.warnings.append(f"{ref_base}: {err}")
            return
        text = None if is_binary else raw.decode("utf-8", errors="ignore")
        if archive:
            self.warnings.append(f"{ref_base}: parsed from raw archive (degraded archive mode)")

        def src(key: str) -> str:
            line = plist_line(text, key)
            return f"{ref_base}:{line}" if line else ref_base

        self.identity.update({
            "package": str(data.get("CFBundleIdentifier") or ""),
            "versionName": str(data.get("CFBundleShortVersionString") or ""),
            "versionCode": str(data.get("CFBundleVersion") or ""),
        })

        # PLS-01 ATS
        ats = data.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            for key in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent",
                        "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"):
                if ats.get(key) is True:
                    self.add("PLS-01", "ios", "Info.plist", key, "true", "high",
                             f"NSAppTransportSecurity.{key}=true", src(key))
            exceptions = ats.get("NSExceptionDomains")
            if isinstance(exceptions, dict):
                for domain, cfg in sorted(exceptions.items()):
                    if not isinstance(cfg, dict):
                        continue
                    if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                        self.add("PLS-01", "ios", "Info.plist", f"NSExceptionDomains.{domain}.NSExceptionAllowsInsecureHTTPLoads",
                                 "true", "high", "ATS per-domain insecure HTTP exception", src("NSExceptionDomains"))
                    tls = str(cfg.get("NSExceptionMinimumTLSVersion") or "")
                    if tls and tls.upper() in ("TLSV1.0", "TLSV1.1", "TLSV1"):
                        self.add("PLS-01", "ios", "Info.plist", f"NSExceptionDomains.{domain}.NSExceptionMinimumTLSVersion",
                                 tls, "medium", "ATS exception allows old TLS", src("NSExceptionDomains"))
            if ats.get("NSRequiresCertificateTransparency") is False:
                self.add("PLS-01", "ios", "Info.plist", "NSRequiresCertificateTransparency", "false",
                         "low", "ATS certificate transparency requirement disabled", src("NSRequiresCertificateTransparency"))

        # PLS-02 URL schemes
        url_types = data.get("CFBundleURLTypes")
        if isinstance(url_types, list) and url_types:
            schemes = []
            for item in url_types:
                if isinstance(item, dict):
                    schemes.extend(str(s) for s in (item.get("CFBundleURLSchemes") or []))
            self.add("PLS-02", "ios", "Info.plist", "CFBundleURLTypes",
                     ", ".join(sorted(schemes)) or f"{len(url_types)} type(s)", "medium",
                     "custom URL schemes registered", src("CFBundleURLTypes"))

        # PLS-03 queries schemes / shortcut items
        queries = data.get("LSApplicationQueriesSchemes")
        if isinstance(queries, list) and queries:
            self.add("PLS-03", "ios", "Info.plist", "LSApplicationQueriesSchemes",
                     ", ".join(str(x) for x in queries), "low", "scheme probing surface declared",
                     src("LSApplicationQueriesSchemes"))
        if isinstance(data.get("UIApplicationShortcutItems"), list) and data.get("UIApplicationShortcutItems"):
            self.add("PLS-03", "ios", "Info.plist", "UIApplicationShortcutItems",
                     f"{len(data['UIApplicationShortcutItems'])} item(s)", "low",
                     "home-screen shortcut items declared", src("UIApplicationShortcutItems"))

        # PLS-05 usage descriptions
        for key in sorted(data):
            if key.endswith("UsageDescription") and data.get(key):
                self.add("PLS-05", "ios", "Info.plist", key, str(data[key]), "low",
                         "usage description / permission declared; review least privilege", src(key))

        # PLS-06 background modes
        modes = data.get("UIBackgroundModes")
        if isinstance(modes, list) and modes:
            self.add("PLS-06", "ios", "Info.plist", "UIBackgroundModes",
                     ", ".join(str(m) for m in modes), "medium", "background execution modes declared",
                     src("UIBackgroundModes"))

        # PLS-07 file sharing
        for key in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace"):
            if data.get(key) is True:
                self.add("PLS-07", "ios", "Info.plist", key, "true", "high",
                         "sandbox documents exposed to Files/iTunes", src(key))

        # PLS-08 document types
        doc_types = data.get("CFBundleDocumentTypes")
        if isinstance(doc_types, list) and doc_types:
            self.add("PLS-08", "ios", "Info.plist", "CFBundleDocumentTypes",
                     f"{len(doc_types)} type(s)", "medium", "file-open handler declared", src("CFBundleDocumentTypes"))
        for key in ("UTExportedTypeDeclarations", "UTImportedTypeDeclarations"):
            if isinstance(data.get(key), list) and data.get(key):
                self.add("PLS-08", "ios", "Info.plist", key, f"{len(data[key])} type(s)",
                         "low", "document/UTI declaration", src(key))

        # PLS-14 extensions / Handoff
        activities = data.get("NSUserActivityTypes")
        if isinstance(activities, list) and activities:
            self.add("PLS-14", "ios", "Info.plist", "NSUserActivityTypes",
                     ", ".join(str(x) for x in activities), "low", "Handoff/UserActivity types declared",
                     src("NSUserActivityTypes"))
        extensions = data.get("NSExtension")
        if isinstance(extensions, dict) and extensions:
            open_access = extensions.get("RequestsOpenAccess") is True
            self.add("PLS-14", "ios", "Info.plist", "NSExtension",
                     "RequestsOpenAccess=true" if open_access else "present",
                     "high" if open_access else "medium",
                     "app extension / keyboard declared", src("NSExtension"))
        for item in data.get("NSExtension") if isinstance(data.get("NSExtension"), list) else []:
            if isinstance(item, dict) and isinstance(item.get("Attributes"), dict) and \
                    item["Attributes"].get("RequestsOpenAccess") is True:
                self.add("PLS-14", "ios", "Info.plist", "NSExtension.RequestsOpenAccess", "true",
                         "high", "keyboard extension requests open access", src("NSExtension"))

        # PLS-15 scene/document browser flags
        for key in ("UISupportsDocumentBrowser", "UIRequiresPersistentWiFi"):
            if data.get(key) is True:
                self.add("PLS-15", "ios", "Info.plist", key, "true", "low",
                         "informational scene/document-browser flag", src(key))

        # PLS-16 hardcoded secrets in plist values
        for key, value in sorted(data.items()):
            for found in self._iter_strings(value):
                if SECRET_RE.search(found) or key in ("API_KEY", "CLIENT_SECRET", "client_secret"):
                    shown = mask_secret(found)
                    self.add("PLS-16", "ios", "Info.plist", key, shown, "medium",
                             "hardcoded secret/key value in plist", src(key),
                             notes="raw value withheld; masked digest only")

        # PLS-17 app-bound domains / local network / Apple events
        for key in ("WKAppBoundDomains", "NSBonjourServices"):
            if isinstance(data.get(key), list) and data.get(key):
                self.add("PLS-17", "ios", "Info.plist", key, ", ".join(str(x) for x in data[key]),
                         "low", "domain/service allow-list declared for review", src(key))
        for key in ("NSAppleEventsUsageDescription", "NSLocalNetworkUsageDescription"):
            if data.get(key):
                self.add("PLS-17", "ios", "Info.plist", key, str(data[key]), "low",
                         "sensitive local-network/Apple-events permission declared", src(key))

    def _iter_strings(self, value: object):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for v in value.values():
                yield from self._iter_strings(v)
        elif isinstance(value, list):
            for v in value:
                yield from self._iter_strings(v)

    def _scan_entitlements(self, entitlements: dict | None, ref_base: str, path: Path | None) -> None:
        if not isinstance(entitlements, dict):
            return
        text = None
        if path is not None:
            try:
                raw = path.read_bytes()
                text = None if raw.startswith(b"bplist00") else raw.decode("utf-8", errors="ignore")
            except OSError:
                text = None

        def src(key: str) -> str:
            line = plist_line(text, key)
            return f"{ref_base}:{line}" if line else ref_base

        associated = entitlements.get("com.apple.developer.associated-domains")
        if isinstance(associated, list) and associated:
            self.add("PLS-04", "ios", "entitlements", "com.apple.developer.associated-domains",
                     ", ".join(str(x) for x in associated), "medium",
                     "associated domains entitlement (offline: AASA is not fetched by this pre-pass)",
                     src("com.apple.developer.associated-domains"),
                     notes="offline check reports local entitlement only; live AASA verification stays in scope")

        checks = [
            ("get-task-allow", lambda v: v is True, "high", "get-task-allow=true makes release debuggable"),
            ("com.apple.security.application-groups", lambda v: isinstance(v, list) and bool(v), "medium",
             "application-groups sharing declared"),
            ("keychain-access-groups", lambda v: isinstance(v, list) and bool(v), "medium",
             "keychain-access-groups declared"),
            ("aps-environment", lambda v: bool(v), "low", "push environment entitlement declared"),
            ("dynamic-codesigning", lambda v: v is True, "medium", "dynamic-codesigning entitlement"),
            ("cs.allow-jit", lambda v: v is True, "medium", "JIT entitlement declared"),
            ("disable-library-validation", lambda v: v is True, "medium", "library validation disabled"),
        ]
        for key, predicate, confidence, basis in checks:
            if key in entitlements and predicate(entitlements[key]):
                value = entitlements[key]
                shown = ", ".join(str(x) for x in value) if isinstance(value, list) else str(value).lower()
                self.add("PLS-09", "ios", "entitlements", key, shown, confidence, basis, src(key))
        for key, value in sorted(entitlements.items()):
            if key.startswith("com.apple.private.") and value:
                shown = ", ".join(str(x) for x in value) if isinstance(value, list) else str(value).lower()
                self.add("PLS-09", "ios", "entitlements", key, shown, "high",
                         "Apple-private entitlement present in non-Apple app", src(key))

    def _scan_mobileprovision(self, path: Path) -> None:
        try:
            data = path.read_bytes()
        except OSError as exc:
            self.warnings.append(f"{self.ref(path)}: cannot read: {exc}")
            return
        self._scan_mobileprovision_bytes(data, self.ref(path))

    def _scan_mobileprovision_bytes(self, data: bytes, ref_base: str) -> None:
        profile = None
        start = data.find(b"<?xml")
        if start != -1:
            end = data.find(b"</plist>", start)
            if end != -1:
                profile, _, _ = parse_plist_bytes(data[start:end + len(b"</plist>")])
        if profile is None:
            for match in re.finditer(b"bplist00", data):
                profile, _, _ = parse_plist_bytes(data[match.start():])
                if profile is not None:
                    break
        if not isinstance(profile, dict):
            self.warnings.append(f"{ref_base}: cannot extract plist payload from mobileprovision")
            return
        name = str(profile.get("Name") or "")
        all_devices = profile.get("ProvisionsAllDevices") is True
        if all_devices:
            self.add("PLS-10", "ios", "mobileprovision", "ProvisionsAllDevices", "true",
                     "high", "enterprise provisioning profile allows all devices", ref_base)
        if any(tok in name.lower() for tok in ("development", "adhoc", "ad hoc", "enterprise")):
            self.add("PLS-10", "ios", "mobileprovision", "Name", name, "medium",
                     "non-App-Store provisioning profile shipped", ref_base)
        expiry = profile.get("ExpirationDate")
        if expiry:
            self.add("PLS-10", "ios", "mobileprovision", "ExpirationDate", str(expiry), "low",
                     "profile expiry present; verify it is not expired", ref_base)

    # ---- outputs ---------------------------------------------------------
    def write_outputs(self, result: dict, engagement: Path) -> dict[str, Path]:
        findings_dir = engagement / "findings"
        findings_dir.mkdir(parents=True, exist_ok=True)
        jsonl = findings_dir / "manifest-plist.jsonl"
        md = findings_dir / "manifest-plist.md"
        meta_path = findings_dir / "manifest-plist.meta.json"

        jsonl.write_text(
            "".join(json.dumps(c, ensure_ascii=False, sort_keys=True) + "\n" for c in result["candidates"]),
            encoding="utf-8",
        )
        lines = [
            "# Manifest / plist deterministic pre-pass (issue #118)",
            "",
            f"- Input mode: **{result['input_mode']}**",
            f"- Platform: **{result['platform']}**",
            f"- Files scanned: {result['files_scanned']}",
            f"- Candidates: {len(result['candidates'])}",
            "",
        ]
        if result["warnings"]:
            lines.append("## Coverage warnings")
            lines.append("")
            for warning in result["warnings"]:
                lines.append(f"- {warning}")
            lines.append("")
        for platform, title, specialist in (
            ("android", "Android (MAN-*)", "android-manifest-auditor"),
            ("ios", "iOS (PLS-*)", "ios-plist-entitlements-auditor"),
        ):
            rows = [c for c in result["candidates"] if c["platform"] == platform]
            lines.append(f"## {title} — review with `{specialist}`")
            lines.append("")
            if not rows:
                lines.append("No candidates emitted for this platform in the scanned input.")
                lines.append("")
                continue
            lines.append("| Rule | Component | Attribute | Value | Confidence | Source | Notes |")
            lines.append("|---|---|---|---|---|---|---|")
            for c in rows:
                value = str(c["value"]).replace("|", "\\|")
                notes = str(c["notes"]).replace("|", "\\|")
                lines.append(
                    f"| {c['rule_id']} | {c['component']} | {c['attribute']} | {value} | "
                    f"{c['confidence']} ({c['confidence_basis']}) | `{c['source_ref']}` | {notes} |"
                )
            lines.append("")
        lines.append("Candidates are leads only; verify each hit in the decoded source and leave status/severity to the specialist/panel.")
        md.write_text("\n".join(lines) + "\n", encoding="utf-8")

        meta = {
            "input_mode": result["input_mode"],
            "platform": result["platform"],
            "files_scanned": result["files_scanned"],
            "counts": result["counts"],
            "warnings": result["warnings"],
            "rules_version": result["rules_version"],
            "identity": result["identity"],
            "candidate_count": len(result["candidates"]),
            "privacy_manifest_present": self.privacy_manifest_present,
            "deferred_manual_rules": ["PLS-11", "PLS-12", "PLS-13", "MAN-18", "PLS-18"],
        }
        meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                             encoding="utf-8")
        return {"jsonl": jsonl, "md": md, "meta": meta_path}


def known_rule_ids() -> set[str]:
    if not REFERENCES_PATH.is_file():
        return set()
    text = REFERENCES_PATH.read_text(encoding="utf-8")
    return set(re.findall(r"^\|\s*((?:MAN|PLS)-\d{2})\s*\|", text, re.MULTILINE))


def scan_target(target: Path, engagement: Path, platform: str = "auto",
                min_conf: str = "low") -> tuple[dict, dict[str, Path]]:
    scanner = Scanner(target, engagement, platform, min_conf)
    result = scanner.scan()
    written = scanner.write_outputs(result, engagement)
    return result, written


def run_self_test() -> int:
    failures = 0
    known = known_rule_ids()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # ---- Android decompiled fixture ----
        eng = root / "engagement-android"
        dec = eng / "decompiled"
        (dec / "res" / "xml").mkdir(parents=True)
        (dec / "res" / "values").mkdir(parents=True)
        manifest = f'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.mini" android:versionCode="7" android:versionName="1.0" android:sharedUserId="shared.uid">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="29" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <permission android:name="com.example.mini.CUSTOM" android:protectionLevel="normal" />
    <queries><package android:name="com.other.app" /></queries>
    <application android:debuggable="true" android:allowBackup="true"
        android:networkSecurityConfig="@xml/network_security_config"
        android:testOnly="true" android:extractNativeLibs="true">
        <profileable android:enabled="true" />
        <activity android:name=".ExportedActivity" android:exported="true"
            android:showWhenLocked="true" android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="myapp" />
            </intent-filter>
        </activity>
        <activity android:name=".ImplicitActivity">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="example.com" />
            </intent-filter>
        </activity>
        <receiver android:name=".ExportedReceiver" android:exported="true" />
        <service android:name=".ExportedService" android:exported="true" />
        <service android:name=".PasskeyService" android:exported="false">
            <intent-filter><action android:name="android.service.credential.CredentialProviderService" /></intent-filter>
        </service>
        <provider android:name=".LeakyProvider" android:exported="true"
            android:grantUriPermissions="true">
            <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:value="@xml/file_paths" />
        </provider>
        <meta-data android:name="com.google.android.gms.google_api_key" android:value="{FAKE_GOOGLE_KEY}" />
    </application>
</manifest>
'''
        (dec / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")
        (dec / "res" / "xml" / "network_security_config.xml").write_text(
            '<?xml version="1.0"?>\n<network-security-config>\n'
            '  <base-config cleartextTrafficPermitted="true">\n'
            '    <trust-anchors><certificates src="user" /></trust-anchors>\n'
            '  </base-config>\n  <debug-overrides />\n</network-security-config>\n',
            encoding="utf-8")
        (dec / "res" / "xml" / "file_paths.xml").write_text(
            '<?xml version="1.0"?>\n<paths>\n  <root-path name="root" path="." />\n</paths>\n',
            encoding="utf-8")
        (dec / "res" / "values" / "strings.xml").write_text(
            f'<resources>\n  <string name="google_api_key">{FAKE_GOOGLE_KEY}</string>\n</resources>\n',
            encoding="utf-8")
        result, written = scan_target(dec, eng)
        rules = {c["rule_id"] for c in result["candidates"]}
        expected_rules = {"MAN-01", "MAN-02", "MAN-03", "MAN-04", "MAN-05", "MAN-06", "MAN-07",
                          "MAN-08", "MAN-09", "MAN-10", "MAN-11", "MAN-12", "MAN-13", "MAN-14",
                          "MAN-16", "MAN-19", "MAN-20", "MAN-21"}
        ok = expected_rules <= rules and rules <= known
        print(f"self-test [{'ok' if ok else 'FAIL'}] Android decompiled tree emits expected MAN-* candidates")
        if not ok:
            print("  missing:", sorted(expected_rules - rules), "unexpected:", sorted(rules - known))
            failures += 1
        jsonl_text = written["jsonl"].read_text(encoding="utf-8")
        md_text = written["md"].read_text(encoding="utf-8")
        manual = [c for c in result["candidates"] if c["rule_id"] == "MAN-04"]
        ok = (bool(manual) and all(c["source_ref"].startswith("decompiled/AndroidManifest.xml:") for c in manual)
              and FAKE_GOOGLE_KEY not in jsonl_text
              and FAKE_GOOGLE_KEY not in md_text
              and "[masked sha256:" in jsonl_text)
        print(f"self-test [{'ok' if ok else 'FAIL'}] Android source_refs carry lines, defaults and masked secrets")
        if not ok:
            failures += 1
        first = jsonl_text
        scan_target(dec, eng)
        ok = first == written["jsonl"].read_text(encoding="utf-8")
        print(f"self-test [{'ok' if ok else 'FAIL'}] manifest-plist output ordering is deterministic")
        if not ok:
            failures += 1
        meta = json.loads(written["meta"].read_text(encoding="utf-8"))
        ok = (meta["input_mode"] == "decompiled-tree" and meta["platform"] == "android"
              and meta["files_scanned"] >= 4 and meta["counts"].get("MAN-01") == 1)
        print(f"self-test [{'ok' if ok else 'FAIL'}] manifest-plist meta records input mode, counts and files")
        if not ok:
            print(" ", meta)
            failures += 1

        # min-confidence filter
        result_high, _ = scan_target(dec, eng, min_conf="high")
        ok = all(c["confidence"] == "high" for c in result_high["candidates"]) and result_high["candidates"]
        print(f"self-test [{'ok' if ok else 'FAIL'}] --min-confidence filters candidates")
        if not ok:
            failures += 1

        # ---- iOS XML plist + entitlements + mobileprovision ----
        eng2 = root / "engagement-ios"
        app = eng2 / "decompiled" / "Payload" / "Mini.app"
        app.mkdir(parents=True)
        info = {
            "CFBundleIdentifier": "com.example.mini",
            "CFBundleShortVersionString": "2.0",
            "CFBundleVersion": "20",
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoads": True,
                "NSExceptionDomains": {"legacy.example.com": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.0"}},
            },
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["mini"]}],
            "LSApplicationQueriesSchemes": ["other"],
            "NSCameraUsageDescription": "Camera used to scan codes",
            "UIBackgroundModes": ["fetch"],
            "UIFileSharingEnabled": True,
            "CFBundleDocumentTypes": [{"CFBundleTypeName": "Doc"}],
            "NSUserActivityTypes": ["com.example.mini.view"],
            "NSExtension": {"RequestsOpenAccess": True},
            "WKAppBoundDomains": ["example.com"],
            "API_KEY": FAKE_GOOGLE_KEY,
        }
        (app / "Info.plist").write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_XML))
        entitlements = {
            "get-task-allow": True,
            "com.apple.security.application-groups": ["group.com.example.mini"],
            "com.apple.developer.associated-domains": ["applinks:example.com"],
            "com.apple.private.tcc.allow": ["kTCCServiceCamera"],
        }
        (app / "Mini.entitlements").write_bytes(plistlib.dumps(entitlements, fmt=plistlib.FMT_XML))
        profile_payload = plistlib.dumps({
            "Name": "Mini Development Profile", "ProvisionsAllDevices": True,
            "ExpirationDate": "2030-01-01T00:00:00Z",
        }, fmt=plistlib.FMT_XML)
        (app / "embedded.mobileprovision").write_bytes(b"CMS" + profile_payload + b"CMSEND")
        result_ios, written_ios = scan_target(app.parent, eng2)
        rules_ios = {c["rule_id"] for c in result_ios["candidates"]}
        expected_ios = {"PLS-01", "PLS-02", "PLS-03", "PLS-04", "PLS-05", "PLS-06", "PLS-07",
                        "PLS-08", "PLS-09", "PLS-10", "PLS-14", "PLS-16", "PLS-17"}
        ok = expected_ios <= rules_ios and rules_ios <= known and result_ios["platform"] == "ios"
        print(f"self-test [{'ok' if ok else 'FAIL'}] iOS XML plist/entitlements/profile emits expected PLS-* candidates")
        if not ok:
            print("  missing:", sorted(expected_ios - rules_ios), "unexpected:", sorted(rules_ios - known))
            failures += 1
        ios_jsonl = written_ios["jsonl"].read_text(encoding="utf-8")
        ok = FAKE_GOOGLE_KEY not in ios_jsonl
        print(f"self-test [{'ok' if ok else 'FAIL'}] iOS plist secrets are masked in output")
        if not ok:
            failures += 1

        # Binary Info.plist variant
        app_bin = eng2 / "decompiled" / "Payload" / "Bin.app"
        app_bin.mkdir(parents=True)
        (app_bin / "Info.plist").write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        (app_bin / "Bin.entitlements").write_bytes(plistlib.dumps(entitlements, fmt=plistlib.FMT_BINARY))
        result_bin, _ = scan_target(app_bin.parent, eng2)
        ok = {"PLS-01", "PLS-02", "PLS-09"} <= {c["rule_id"] for c in result_bin["candidates"]}
        print(f"self-test [{'ok' if ok else 'FAIL'}] binary Info.plist and entitlements are parsed")
        if not ok:
            failures += 1

        # ---- Degraded raw archive mode ----
        eng3 = root / "engagement-archive"
        eng3.mkdir(parents=True)
        apk = root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-axml")
            zf.writestr("classes.dex", b"dex\n035\x00")
        result_arc, written_arc = scan_target(apk, eng3)
        meta_arc = json.loads(written_arc["meta"].read_text(encoding="utf-8"))
        ok = (result_arc["input_mode"] == "degraded-archive"
              and any("binary AXML" in w or "not decoded" in w for w in result_arc["warnings"])
              and result_arc["candidates"] == [])
        print(f"self-test [{'ok' if ok else 'FAIL'}] raw archive degrades loudly without false not-present claims")
        if not ok:
            print(" ", result_arc)
            failures += 1

        # ---- Malformed inputs do not crash ----
        eng4 = root / "engagement-malformed"
        bad = eng4 / "decompiled"
        bad.mkdir(parents=True)
        (bad / "AndroidManifest.xml").write_text("<manifest><application>", encoding="utf-8")
        (bad / "Info.plist").write_bytes(b"not a plist")
        result_bad, written_bad = scan_target(bad, eng4)
        ok = (any("malformed XML" in w for w in result_bad["warnings"])
              and any("malformed plist" in w for w in result_bad["warnings"])
              and written_bad["meta"].exists())
        print(f"self-test [{'ok' if ok else 'FAIL'}] malformed XML/plist are recorded as warnings")
        if not ok:
            print(" ", result_bad["warnings"])
            failures += 1

        # ---- Rule IDs match the reference table ----
        ok = {"MAN-01", "MAN-21", "PLS-01", "PLS-18"} <= known and len(known) == 39
        print(f"self-test [{'ok' if ok else 'FAIL'}] emitted rule IDs match manifest-plist.md ({len(known)} rows)")
        if not ok:
            print(" ", sorted(known))
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", type=Path, help="decompiled directory or raw APK/AAB/IPA")
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--platform", default="auto", choices=["auto", "android", "ios", "both"])
    parser.add_argument("--min-confidence", default="low", choices=["low", "medium", "high"])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.target or not args.engagement:
        parser.error("pass <decompiled-dir|apk|aab|ipa> --engagement engagement-<slug>/")
    result, written = scan_target(args.target.resolve(), args.engagement.resolve(),
                                  args.platform, args.min_confidence)
    print(f"wrote {written['jsonl']} ({len(result['candidates'])} candidate(s)), "
          f"{written['md']}, {written['meta']} [input_mode={result['input_mode']}, "
          f"warnings={len(result['warnings'])}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
