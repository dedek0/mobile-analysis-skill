#!/usr/bin/env python3
"""Deterministic third-party SDK inventory/attribution pre-pass for sdk-audit (issue #47).

This is a *candidate generator*, not a verdict. It enumerates an APK/AAB/IPA or a
decompiled tree, builds a composite fingerprint per SDK (package roots, class
names, provider authorities, sonames, asset dirs, META-INF versions, endpoint
domains, documented permissions) and emits a confidence plus the concrete
artifact that produced it. R8/ProGuard renaming defeats package-prefix
heuristics, so indirect evidence (authority, soname, asset, domain) is kept and
capped at medium unless a strong artifact supports it.

Usage:
    python3 sdk_inventory.py <apk|aab|ipa|decompiled-dir> --engagement engagement-<slug>/ \
        [--min-confidence low|medium|high]
    python3 sdk_inventory.py --self-test

Outputs into ``<engagement>/findings/``:
    sdk-inventory.jsonl     one record per attributed SDK
    sdk-inventory.md        readable inventory with per-SDK surface and evidence
    sdk-inventory.meta.json manifest mode, global permissions, counts, warnings

A binary AndroidManifest.xml in a raw archive is not parsed (run apktool/jadx for
component/permission attribution); the run is recorded as degraded. DEX string
descriptors, assets, native libs and META-INF versions still work in that mode.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

RULES_PATH = Path(__file__).resolve().parent / "sdk_rules.json"

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_TEXT_TOTAL_BYTES = 64 * 1024 * 1024
MAX_STRING_SCAN_BYTES = 32 * 1024 * 1024
MAX_VERSION_FILE_BYTES = 64 * 1024
CONF_ORDER = {"low": 0, "medium": 1, "high": 2}
TEXT_SUFFIXES = {
    ".smali", ".java", ".kt", ".kts", ".xml", ".json", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".plist", ".props", ".txt", ".gradle", ".yaml", ".yml",
    ".html", ".htm", ".dart", ".cs", ".m", ".mm", ".swift", ".xcprivacy",
}
URL = re.compile(r"https?://[^\s\"'<>]{4,200}", re.I)
DOMAIN = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|co|br|cn|ru|xyz|me|info|cloud|site|tv|ai))\b", re.I)
PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
DESCRIPTOR = re.compile(r"L([A-Za-z][\w$]*(?:/[\w$]+)*);")
TAG = re.compile(r"<(provider|service|receiver|activity|uses-permission|application)\b([^>]*)>", re.I)
ATTR = re.compile(r"android:(\w+)\s*=\s*\"([^\"]*)\"")
ACTION = re.compile(r"<action\b[^>]*android:name\s*=\s*\"([^\"]+)\"", re.I)
META_DATA = re.compile(r"<meta-data\b([^>]*)>", re.I)


# --------------------------------------------------------------------------- #
# input
# --------------------------------------------------------------------------- #

def load_rules(path: Path = RULES_PATH) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rules = data.get("sdks", [])
    for rule in rules:
        for field in ("packages", "classes", "authorities", "sonames", "assets",
                      "domains", "meta_inf", "permissions"):
            rule.setdefault(field, [])
    return rules


def load_shared_domains(path: Path = RULES_PATH) -> set[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    return {str(d).lower() for d in data.get("shared_infrastructure_domains", [])}


PERMISSION_COMPLIANCE = {
    "com.google.android.gms.permission.AD_ID": ("advertising-identifier", "Advertising ID / tracking identifier; verify consent/ATT gate (SDK-11/16)."),
    "android.permission.ACCESS_FINE_LOCATION": ("location", "Precise location; verify purpose and foreground/background gating (SDK-07/09/16)."),
    "android.permission.ACCESS_COARSE_LOCATION": ("location", "Approximate location; data-safety declaration coverage note (SDK-07/16)."),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("location-background", "Background location; background-execution and declaration review (SDK-09/16)."),
    "android.permission.READ_CONTACTS": ("contacts", "Contacts access; check purpose limitation (SDK-07/16)."),
    "android.permission.CAMERA": ("camera", "Camera/media capture; surface for privacy manifest/Data Safety review (SDK-16/17)."),
    "android.permission.RECORD_AUDIO": ("microphone", "Microphone/audio; check purpose and consent (SDK-07/16)."),
    "android.permission.READ_PHONE_STATE": ("device-identifiers", "Phone state/device identifiers; high-sensitivity review (SDK-06/16)."),
    "android.permission.QUERY_ALL_PACKAGES": ("installed-apps", "Installed-app inventory; policy-sensitive data source (SDK-07/16)."),
    "com.android.vending.BILLING": ("payments", "Billing/purchase surface; compliance note only (SDK-16)."),
    "android.permission.POST_NOTIFICATIONS": ("notifications", "Notification permission; engagement/marketing review (SDK-09/16)."),
    "android.permission.READ_EXTERNAL_STORAGE": ("files-media", "External storage/media access; scoped-storage declaration note (SDK-16/17)."),
    "android.permission.READ_MEDIA_IMAGES": ("photos-media", "Photos/media access; privacy manifest/Data Safety note (SDK-16/17)."),
    "android.permission.READ_MEDIA_VIDEO": ("photos-media", "Videos/media access; privacy manifest/Data Safety note (SDK-16/17)."),
    "android.permission.BLUETOOTH": ("bluetooth", "Bluetooth/device discovery; nearby-devices declaration note (SDK-16)."),
    "android.permission.BLUETOOTH_CONNECT": ("bluetooth", "Bluetooth connect; nearby-devices declaration note (SDK-16)."),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("background-start", "Boot receiver/background start; background-execution review (SDK-09)."),
}


def permission_compliance_notes(permissions: list[str]) -> list[dict]:
    notes = []
    for name in sorted(set(permissions)):
        if name in PERMISSION_COMPLIANCE:
            category, note = PERMISSION_COMPLIANCE[name]
            notes.append({"permission": name, "category": category, "note": note,
                          "legal_conclusion": False})
        elif name.startswith(("android.permission.READ_", "android.permission.ACCESS_", "com.google.android.gms.permission.")):
            notes.append({"permission": name, "category": "other-sensitive",
                          "note": "Review against privacy declaration/Data Safety categories (coverage note, not legal advice).",
                          "legal_conclusion": False})
    return notes


def parse_privacy_manifest(text: str, path: str = "") -> dict:
    """Parse an Apple PrivacyInfo.xcprivacy XML plist into structured fields (issue #78)."""
    result = {
        "path": path,
        "valid": False,
        "accessed_api_types": [],
        "collected_data_types": [],
        "tracking": False,
        "tracking_domains": [],
        "framework": None,
    }
    parts = Path(path).parts
    for part in parts:
        if part.endswith(".framework"):
            result["framework"] = part[:-len(".framework")]
            break
    try:
        raw = plistlib.loads(text.encode("utf-8"))
    except Exception as exc:  # plistlib can raise several exception types on malformed XML
        result["error"] = str(exc)
        return result
    if not isinstance(raw, dict):
        result["error"] = "privacy manifest root is not a dictionary"
        return result
    result["valid"] = True
    for item in raw.get("NSPrivacyAccessedAPITypes", []) or []:
        if isinstance(item, dict):
            result["accessed_api_types"].append({
                "type": item.get("NSPrivacyAccessedAPIType"),
                "reasons": list(item.get("NSPrivacyAccessedAPITypeReasons", []) or []),
            })
    for item in raw.get("NSPrivacyCollectedDataTypes", []) or []:
        if isinstance(item, dict):
            result["collected_data_types"].append({
                "type": item.get("NSPrivacyCollectedDataType"),
                "linked": bool(item.get("NSPrivacyCollectedDataTypeLinked", False)),
                "tracking": bool(item.get("NSPrivacyCollectedDataTypeTracking", False)),
                "purposes": list(item.get("NSPrivacyCollectedDataTypePurposes", []) or []),
            })
    result["tracking"] = bool(raw.get("NSPrivacyTracking", False))
    result["tracking_domains"] = sorted(str(d) for d in raw.get("NSPrivacyTrackingDomains", []) or [])
    return result


def privacy_manifests(data: dict) -> list[dict]:
    manifests = []
    for path, text in data.get("texts", []):
        if path.lower().endswith("privacyinfo.xcprivacy"):
            manifests.append(parse_privacy_manifest(text, path))
    return manifests


class Evidence:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(self, kind: str, value: str, path: str = "", line: int | None = None) -> None:
        if any(item["kind"] == kind and item["value"] == value for item in self.items):
            return
        item = {"kind": kind, "value": value}
        if path:
            item["path"] = path
        if line:
            item["line"] = line
        self.items.append(item)


def _read_archive(target: Path) -> dict:
    paths: list[str] = []
    texts: list[tuple[str, str]] = []
    versions: list[tuple[str, str]] = []
    manifest = ""
    manifest_mode = "absent"
    warnings: list[str] = []
    dex_strings: list[str] = []
    total_text = 0
    try:
        zf = zipfile.ZipFile(target)
    except (zipfile.BadZipFile, OSError) as exc:
        raise SystemExit(f"error: cannot open archive {target}: {exc}") from exc
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            paths.append(name)
            lower = name.lower()
            if lower.endswith(".dex") or lower.endswith(".odex"):
                data = zf.read(info)[:MAX_STRING_SCAN_BYTES]
                dex_strings.extend(m.group().decode("latin-1") for m in PRINTABLE.finditer(data))
                continue
            if name.endswith("AndroidManifest.xml"):
                data = zf.read(info)
                if b"\x00" in data[:64]:
                    manifest_mode = "binary-unsupported"
                    warnings.append(
                        "binary AndroidManifest.xml not parsed: run apktool/jadx for component and "
                        "permission attribution; DEX/assets/libs/META-INF still inventoried"
                    )
                else:
                    manifest = data.decode("utf-8", "replace")
                    manifest_mode = "decoded"
                continue
            if name.startswith("META-INF/") and lower.endswith(".version") and info.file_size <= MAX_VERSION_FILE_BYTES:
                versions.append((name, zf.read(info).decode("utf-8", "replace").strip()))
                continue
            if Path(lower).suffix in TEXT_SUFFIXES and info.file_size <= MAX_TEXT_FILE_BYTES and total_text < MAX_TEXT_TOTAL_BYTES:
                text = zf.read(info).decode("utf-8", "replace")
                texts.append((name, text))
                total_text += len(text)
    return {"paths": paths, "texts": texts, "versions": versions, "manifest": manifest,
            "manifest_mode": manifest_mode, "warnings": warnings, "dex_strings": dex_strings}


def _read_directory(target: Path) -> dict:
    paths: list[str] = []
    texts: list[tuple[str, str]] = []
    versions: list[tuple[str, str]] = []
    manifest = ""
    manifest_mode = "absent"
    warnings: list[str] = []
    dex_strings: list[str] = []
    total_text = 0
    for path in sorted(target.rglob("*")):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(target).as_posix()
        paths.append(rel)
        lower = rel.lower()
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if lower.endswith((".dex", ".odex")):
            dex_strings.extend(
                m.group().decode("latin-1") for m in PRINTABLE.finditer(path.read_bytes()[:MAX_STRING_SCAN_BYTES])
            )
            continue
        if lower.endswith("androidmanifest.xml"):
            data = path.read_bytes()
            if b"\x00" in data[:64]:
                manifest_mode = "binary-unsupported"
                warnings.append(f"binary manifest not parsed: {rel} (run apktool/jadx)")
            else:
                manifest = data.decode("utf-8", "replace")
                manifest_mode = "decoded"
            continue
        if lower.startswith("meta-inf/") and lower.endswith(".version") and size <= MAX_VERSION_FILE_BYTES:
            versions.append((rel, path.read_text(encoding="utf-8", errors="replace").strip()))
            continue
        if path.suffix.lower() in TEXT_SUFFIXES and size <= MAX_TEXT_FILE_BYTES and total_text < MAX_TEXT_TOTAL_BYTES:
            text = path.read_text(encoding="utf-8", errors="replace")
            texts.append((rel, text))
            total_text += len(text)
    return {"paths": paths, "texts": texts, "versions": versions, "manifest": manifest,
            "manifest_mode": manifest_mode, "warnings": warnings, "dex_strings": dex_strings}


def read_target(target: Path) -> dict:
    target = target.resolve()
    if target.is_dir():
        result = _read_directory(target)
        result["input_mode"] = "decompiled-tree"
    elif target.is_file():
        result = _read_archive(target)
        result["input_mode"] = "raw-archive"
    else:
        raise SystemExit(f"error: target does not exist: {target}")
    result["target"] = str(target)
    return result


# --------------------------------------------------------------------------- #
# manifest surface
# --------------------------------------------------------------------------- #

def parse_manifest(text: str) -> dict:
    components: list[dict] = []
    permissions: list[dict] = []
    startup_initializers: list[dict] = []
    application: dict = {}
    if not text:
        return {"components": components, "permissions": permissions,
                "startup_initializers": startup_initializers, "application": application}
    for meta in META_DATA.finditer(text):
        attrs = {name.lower(): value for name, value in ATTR.findall(meta.group(1))}
        if attrs.get("value") == "androidx.startup" and attrs.get("name"):
            line = text.count("\n", 0, meta.start()) + 1
            startup_initializers.append({
                "name": attrs["name"], "value": attrs["value"],
                "line": line, "evidence": f"AndroidManifest.xml:{line}",
            })
    for match in TAG.finditer(text):
        tag = match.group(1).lower()
        attrs = {name.lower(): value for name, value in ATTR.findall(match.group(2))}
        line = text.count("\n", 0, match.start()) + 1
        if tag == "uses-permission":
            name = attrs.get("name")
            if name:
                permissions.append({"name": name, "line": line})
            continue
        if tag == "application":
            application = {"name": attrs.get("name"), "process": attrs.get("process"),
                           "line": line}
            continue
        block_end = text.find(f"</{tag}>", match.end())
        snippet = text[match.end(): block_end if block_end != -1 else match.end() + 800]
        actions = []
        for action in ACTION.finditer(snippet):
            if action.group(1) not in actions:
                actions.append(action.group(1))
        components.append({
            "type": tag,
            "name": attrs.get("name"),
            "authorities": attrs.get("authorities"),
            "process": attrs.get("process"),
            "exported": attrs.get("exported"),
            "permission": attrs.get("permission"),
            "direct_boot_aware": attrs.get("directbootaware"),
            "actions": actions[:10],
            "line": line,
        })
    return {"components": components, "permissions": permissions,
            "startup_initializers": startup_initializers, "application": application}


def endpoint_index(texts: list[tuple[str, str]], dex_strings: list[str]) -> dict[str, str]:
    """Return {domain_lower: first path that mentions it}."""
    found: dict[str, str] = {}
    for path, text in texts:
        for match in URL.finditer(text):
            host = re.sub(r"^https?://", "", match.group(0), flags=re.I).split("/")[0].split(":")[0].lower()
            if host and host not in found:
                found[host] = path
        for match in DOMAIN.finditer(text):
            domain = match.group(1).lower()
            if domain not in found:
                found[domain] = path
    for value in dex_strings:
        for match in URL.finditer(value):
            host = re.sub(r"^https?://", "", match.group(0), flags=re.I).split("/")[0].split(":")[0].lower()
            if host and host not in found:
                found[host] = "classes.dex"
    return found


# --------------------------------------------------------------------------- #
# attribution
# --------------------------------------------------------------------------- #

WEIGHTS = {
    "package": 2.5, "dex_package": 1.5, "authority": 2.0, "soname": 2.0,
    "meta_inf": 2.0, "class": 1.0, "asset": 1.0, "domain": 0.5, "permission": 1.0,
}
STRONG = {"package", "authority", "soname", "meta_inf"}


def confidence_for(kinds: set[str], shared_domain_hit: bool = False) -> str:
    score = sum(WEIGHTS.get(kind, 0) for kind in kinds)
    if shared_domain_hit:
        # Shared infrastructure (e.g. googleapis.com) needs a real second
        # artifact (package/soname/asset) before high confidence (issue #78).
        score = min(score, 3.9) if not (kinds & {"package", "soname", "asset"}) else score
        if not (kinds & {"package", "soname", "asset"}) and score >= 4:
            score = 3.9
    if score >= 4 and (kinds & STRONG):
        return "high"
    if score >= 2:
        return "medium"
    return "low"


def _domain_match(host: str, domains: list[str]) -> str | None:
    for domain in domains:
        low = domain.lower()
        if host == low or host.endswith("." + low):
            return domain
    return None


def attribute(data: dict, rules: list[dict]) -> tuple[list[dict], list[str]]:
    paths = data["paths"]
    path_blob = "\n".join(paths)
    path_lower = path_blob.lower()
    dex_blob = "\n".join(data["dex_strings"]).lower()
    text_blob = "\n".join(text for _, text in data["texts"]).lower()
    manifest = parse_manifest(data["manifest"])
    manifest_authorities = set()
    for component in manifest["components"]:
        for authority in (component.get("authorities") or "").split(";"):
            if authority.strip():
                manifest_authorities.add(authority.strip().lower())
    endpoints = endpoint_index(data["texts"], data["dex_strings"])
    shared_domains = load_shared_domains()
    all_privacy = privacy_manifests(data)
    path_by_lower = {p.lower(): p for p in paths}

    def find_path(needle: str) -> str:
        low = needle.lower()
        for path_low, original in path_by_lower.items():
            if low in path_low:
                return original
        return ""

    records: list[dict] = []
    matched_ids: set[str] = set()
    for rule in rules:
        evidence = Evidence()
        kinds: set[str] = set()

        for package in rule["packages"]:
            dotted = package.lower()
            slashed = dotted.replace(".", "/")
            hit_path = find_path(slashed.replace("/", "/"))
            if hit_path and ("smali" in hit_path.lower() or hit_path.lower().endswith((".jar", ".aar"))):
                evidence.add("package", package, hit_path)
                kinds.add("package")
            elif dotted in text_blob or f"l{slashed}" in text_blob:
                evidence.add("package", package, "text")
                kinds.add("package")
            elif f"l{slashed}" in dex_blob:
                evidence.add("dex_package", package, "classes.dex")
                kinds.add("dex_package")

        for name in rule["classes"]:
            hit = find_path(name)
            if hit:
                evidence.add("class", name, hit)
                kinds.add("class")
            elif name.lower() in text_blob:
                evidence.add("class", name, "text")
                kinds.add("class")

        for authority in rule["authorities"]:
            low = authority.lower()
            hit = next((a for a in manifest_authorities if a == low or a.startswith(low + ".")), None)
            if hit:
                evidence.add("authority", authority, "AndroidManifest.xml")
                kinds.add("authority")

        for soname in rule["sonames"]:
            hit = find_path(soname)
            if hit:
                evidence.add("soname", soname, hit)
                kinds.add("soname")

        for asset in rule["assets"]:
            hits = [p for p in paths if "assets/" in p.lower() and asset.lower() in p.lower()]
            if hits:
                evidence.add("asset", asset, hits[0])
                kinds.add("asset")

        shared_domain_hit = False
        for domain in rule["domains"]:
            for host, path in endpoints.items():
                if _domain_match(host, [domain]):
                    evidence.add("domain", domain, path)
                    kinds.add("domain")
                    if domain.lower() in shared_domains:
                        shared_domain_hit = True
                    break

        version = None
        for name, content in data["versions"]:
            low_name = name.lower()
            if any(token.lower() in low_name for token in rule["meta_inf"]) or any(
                token.lower() in low_name for token in rule["packages"]
            ):
                evidence.add("meta_inf", name, name)
                kinds.add("meta_inf")
                if content:
                    version = content.splitlines()[0].strip()[:80]

        for permission in rule["permissions"]:
            if permission in {p["name"] for p in manifest["permissions"]}:
                evidence.add("permission", permission, "AndroidManifest.xml")
                kinds.add("permission")

        if not kinds:
            continue
        # A lone generic domain or a documented permission is too weak to
        # attribute an SDK; require at least one artifact-like signal.
        if kinds <= {"domain", "permission"}:
            continue

        confidence = confidence_for(kinds, shared_domain_hit=shared_domain_hit)
        if not (kinds & STRONG) and confidence == "high":
            confidence = "medium"

        packages = [p for p in rule["packages"] if any(e["value"] == p for e in evidence.items)]
        components = []
        for component in manifest["components"]:
            haystack = f"{component.get('name') or ''} {component.get('authorities') or ''}".lower()
            if any(pkg.lower() in haystack for pkg in rule["packages"]) or any(
                authority.lower() in haystack for authority in rule["authorities"]
            ):
                components.append({**component, "path": "AndroidManifest.xml"})
        permissions = [
            {"name": p["name"], "line": p["line"], "note": "documented SDK requirement, not a manifest owner field"}
            for p in manifest["permissions"] if p["name"] in rule["permissions"]
        ]
        native_libs = [p for p in paths if p.lower().endswith(".so") and (
            any(soname.lower() in p.lower() for soname in rule["sonames"])
        )]
        assets = [p for p in paths if p.lower().startswith("assets/") and any(
            token.lower() in p.lower() for token in rule["assets"]
        )][:10]
        sdk_endpoints = sorted({
            domain for domain in rule["domains"]
            if any(_domain_match(host, [domain]) for host in endpoints)
        })[:10]

        # Issue #74: static init surfaces per SDK (runs_at_app_start candidates).
        token_hits = [pkg.lower() for pkg in rule["packages"]] + [c.lower() for c in rule["classes"]]
        startup = [
            item for item in manifest.get("startup_initializers", [])
            if any(token in item["name"].lower() for token in token_hits)
        ]
        application = manifest.get("application") or {}
        application_classes = []
        if application.get("name") and any(
            token in application["name"].lower() or token in str(application.get("process") or "").lower()
            for token in token_hits
        ):
            application_classes.append({
                "name": application["name"],
                "evidence": f"AndroidManifest.xml:{application.get('line')}",
            })
        meta_inf_services = [
            p for p in paths
            if p.lower().startswith("meta-inf/services/")
            and any(token in p.lower() for token in token_hits)
        ]
        init_components = []
        for component in components:
            init_components.append({
                "type": component.get("type"),
                "name": component.get("name"),
                "authorities": component.get("authorities"),
                "actions": component.get("actions", []),
                "process": component.get("process"),
                "exported": component.get("exported"),
                "evidence": f"AndroidManifest.xml:{component.get('line')}",
            })
        providers = [c for c in init_components if c["type"] == "provider"]
        receivers = [c for c in init_components if c["type"] == "receiver"]
        services = [c for c in init_components if c["type"] == "service"]
        # Providers/ContentProviders and androidx.startup run during process
        # start; services/receivers are not automatically run at app start.
        if startup or providers or application_classes:
            runs_at_start: object = True
            start_confidence = "high"
        elif receivers or services or meta_inf_services:
            runs_at_start = "unknown"
            start_confidence = "low"
        else:
            runs_at_start = False
            start_confidence = "low"
        rule_tokens = [pkg.lower() for pkg in rule["packages"]] + [c.lower() for c in rule["classes"]]
        matched_privacy = [
            pm for pm in all_privacy
            if any(token in pm["path"].lower() for token in rule_tokens)
            or (rule["name"].lower().replace(" ", "") in pm["path"].lower().replace(" ", ""))
            or (str(rule.get("vendor") or "").lower().replace(" ", "") in pm["path"].lower().replace(" ", ""))
        ]
        app_privacy = [pm for pm in all_privacy if ".framework/" not in pm["path"].lower()]
        combined_privacy = []
        for pm in matched_privacy + app_privacy:
            if pm not in combined_privacy:
                combined_privacy.append(pm)
        compliance_notes = permission_compliance_notes([p["name"] for p in permissions])
        init_surface = {
            "startup_initializers": startup,
            "providers": providers,
            "receivers": receivers,
            "services": services,
            "application_classes": application_classes,
            "meta_inf_services": meta_inf_services[:10],
            "runs_at_app_start": runs_at_start,
            "confidence": start_confidence,
            "static_candidate": "SDK-10" if runs_at_start is True else None,
        }

        records.append({
            "sdk_id": rule["id"],
            "name": rule["name"],
            "vendor": rule.get("vendor"),
            "category": rule.get("category"),
            "confidence": confidence,
            "evidence": evidence.items[:8],
            "packages": packages,
            "components": components[:12],
            "permissions": permissions[:6],
            "native_libs": native_libs[:8],
            "assets": assets,
            "endpoints": sdk_endpoints,
            "version": version,
            "version_indeterminate": version is None,
            "init_surface": init_surface,
            "privacy_manifests": combined_privacy,
            "compliance_notes": compliance_notes,
            "shared_infrastructure_domains": sorted(
                d for d in rule["domains"] if d.lower() in shared_domains
                and any(_domain_match(host, [d]) for host in endpoints)),
            "parent": rule.get("parent"),
        })
        matched_ids.add(rule["id"])

    suppressed = set()
    for record in records:
        if record.get("parent") and record["parent"] in matched_ids and record["sdk_id"] != record["parent"]:
            suppressed.add(record["parent"])
    records = [r for r in records if r["sdk_id"] not in suppressed]
    for record in records:
        record.pop("parent", None)
    return records, sorted(suppressed)


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #

def _md(value: object) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def write_outputs(engagement: Path, data: dict, records: list[dict],
                  suppressed: list[str], min_confidence: str) -> tuple[list[dict], Path, Path, Path]:
    findings = engagement / "findings"
    findings.mkdir(parents=True, exist_ok=True)
    floor = CONF_ORDER[min_confidence]
    records = [r for r in records if CONF_ORDER[r["confidence"]] >= floor]
    records.sort(key=lambda r: (-CONF_ORDER[r["confidence"]], r["name"].lower()))

    jsonl = findings / "sdk-inventory.jsonl"
    with open(jsonl, "w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    manifest = parse_manifest(data["manifest"])
    pm_all = privacy_manifests(data)
    permission_notes = permission_compliance_notes([p["name"] for p in manifest["permissions"]])
    md = findings / "sdk-inventory.md"
    lines = [
        "# Third-party SDK inventory",
        "",
        f"- Input: `{data['target']}`",
        f"- Input mode: **{data['input_mode']}**",
        f"- Manifest: **{data['manifest_mode']}**",
        f"- SDKs attributed: {len(records)} (min confidence: {min_confidence})",
        f"- Permissions in manifest: {len(manifest['permissions'])}",
        "",
        "Attribution is a **candidate with evidence and confidence**, not a verdict. ",
        "R8 can rename every package: indirect evidence (authority, soname, asset, ",
        "domain) is capped at medium unless a strong artifact supports it. A low-",
        "confidence attribution must not carry a CVE claim (see `references/finding-guide.md`).",
        "",
    ]
    if data["warnings"] or suppressed:
        lines.append("## Coverage notes")
        lines.append("")
        for warning in data["warnings"]:
            lines.append(f"- {warning}")
        if suppressed:
            lines.append(f"- Generic parent SDKs suppressed by a more specific match: {', '.join(suppressed)}")
        lines.append("")
    if pm_all:
        lines.append("## Apple PrivacyInfo.xcprivacy manifests (coverage notes)")
        lines.append("")
        for pm in pm_all:
            lines.append(f"- `{pm['path']}` — valid={pm['valid']}, tracking={pm['tracking']}, "
                         f"accessed_api_types={len(pm['accessed_api_types'])}, "
                         f"collected_data_types={len(pm['collected_data_types'])}, "
                         f"tracking_domains={', '.join(pm['tracking_domains']) or 'none'}")
            for item in pm["accessed_api_types"]:
                lines.append(f"  - API `{item['type']}` reasons: {', '.join(item['reasons']) or 'none'}")
            for item in pm["collected_data_types"]:
                lines.append(f"  - Data `{item['type']}` linked={item['linked']} tracking={item['tracking']} "
                             f"purposes={', '.join(item['purposes']) or 'none'}")
        lines.append("")
    if permission_notes:
        lines.append("## Permission compliance coverage notes (not legal conclusions)")
        lines.append("")
        for note in permission_notes:
            lines.append(f"- `{note['permission']}` → {note['category']}: {note['note']}")
        lines.append("")
    if not records:
        lines.append("No SDK matched the rule set. This does **not** prove the app has no third-party SDKs.")
        lines.append("")
    else:
        lines.append("| id | SDK | vendor | category | confidence | version | evidence |")
        lines.append("|---|---|---|---|---|---|---|")
        for record in records:
            evidence = ", ".join(f"{e['kind']}={e['value']}" for e in record["evidence"][:4])
            lines.append(
                f"| `{record['sdk_id']}` | {_md(record['name'])} | {_md(record['vendor'])} | "
                f"{_md(record['category'])} | {record['confidence']} | "
                f"{_md(record['version'] or 'indeterminate')} | {_md(evidence)} |"
            )
        lines.append("")
        for record in records:
            lines.append(f"## {record['name']} (`{record['sdk_id']}`)")
            lines.append("")
            lines.append(f"- Vendor: {record['vendor']} — category: {record['category']}")
            lines.append(f"- Attribution confidence: **{record['confidence']}**")
            lines.append(f"- Version: {record['version'] or 'indeterminate'}")
            lines.append("- Evidence:")
            for item in record["evidence"]:
                location = item.get("path") or ""
                if item.get("line"):
                    location += f":{item['line']}"
                lines.append(f"  - {item['kind']} `{item['value']}` {('— ' + location) if location else ''}".rstrip())
            init_surface = record.get("init_surface") or {}
            lines.append(f"- Static init surface: runs_at_app_start={init_surface.get('runs_at_app_start')} "
                         f"(confidence {init_surface.get('confidence')}), "
                         f"providers={len(init_surface.get('providers', []))}, "
                         f"receivers={len(init_surface.get('receivers', []))}, "
                         f"services={len(init_surface.get('services', []))}, "
                         f"startup_initializers={len(init_surface.get('startup_initializers', []))}")
            if init_surface.get("providers"):
                lines.append("- Init providers: " + ", ".join(
                    f"`{p.get('name') or p.get('authorities')}` ({p.get('evidence')})"
                    for p in init_surface["providers"]))
            if init_surface.get("startup_initializers"):
                lines.append("- androidx.startup initializers: " + ", ".join(
                    f"`{i['name']}` ({i['evidence']})" for i in init_surface["startup_initializers"]))
            if init_surface.get("application_classes"):
                lines.append("- Application classes: " + ", ".join(
                    f"`{a['name']}` ({a['evidence']})" for a in init_surface["application_classes"]))
            if record["components"]:
                lines.append("- Components: " + ", ".join(
                    f"{c['type']} `{c.get('name') or c.get('authorities')}`" for c in record["components"]
                ))
            if record["permissions"]:
                lines.append("- Permissions (documented requirement): " + ", ".join(
                    f"`{p['name']}`" for p in record["permissions"]
                ))
            if record["native_libs"]:
                lines.append("- Native libs: " + ", ".join(f"`{p}`" for p in record["native_libs"]))
            if record["assets"]:
                lines.append("- Assets: " + ", ".join(f"`{p}`" for p in record["assets"]))
            if record["endpoints"]:
                lines.append("- Endpoint domains: " + ", ".join(record["endpoints"]))
            if record.get("shared_infrastructure_domains"):
                lines.append("- Shared-infrastructure domains (confidence capped without second artifact): "
                             + ", ".join(record["shared_infrastructure_domains"]))
            if record.get("privacy_manifests"):
                lines.append("- Privacy manifests: " + ", ".join(
                    f"`{pm['path']}` (tracking={pm['tracking']}, "
                    f"api_types={len(pm['accessed_api_types'])}, data_types={len(pm['collected_data_types'])})"
                    for pm in record["privacy_manifests"]))
            if record.get("compliance_notes"):
                lines.append("- Permission compliance coverage notes: " + "; ".join(
                    f"`{n['permission']}`→{n['category']}" for n in record["compliance_notes"]))
            lines.append("")
    md.write_text("\n".join(lines), encoding="utf-8")

    meta = findings / "sdk-inventory.meta.json"
    meta.write_text(json.dumps({
        "target": data["target"],
        "input_mode": data["input_mode"],
        "manifest_mode": data["manifest_mode"],
        "sdk_count": len(records),
        "by_confidence": dict(Counter(r["confidence"] for r in records)),
        "by_category": dict(Counter(r["category"] or "unknown" for r in records)),
        "suppressed_parents": suppressed,
        "sdk_runs_at_app_start": sorted(
            r["sdk_id"] for r in records
            if (r.get("init_surface") or {}).get("runs_at_app_start") is True),
        "privacy_manifests": pm_all,
        "permission_compliance_notes": permission_notes,
        "permissions": [p["name"] for p in manifest["permissions"]],
        "warnings": data["warnings"],
        "min_confidence": min_confidence,
        "files_seen": len(data["paths"]),
        "texts_scanned": len(data["texts"]),
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return records, jsonl, md, meta


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

def sbom_component(record: dict) -> dict:
    component = {
        "type": "library",
        "bom-ref": record["sdk_id"],
        "name": record["name"],
        "supplier": {"name": record.get("vendor") or "unknown"},
        "properties": [
            {"name": "sdk-audit:confidence", "value": record.get("confidence") or "low"},
            {"name": "sdk-audit:vendor", "value": record.get("vendor") or "unknown"},
            {"name": "sdk-audit:version_indeterminate", "value": "true" if record.get("version") is None else "false"},
            {"name": "sdk-audit:evidence", "value": json.dumps(record.get("evidence", []), ensure_ascii=False, sort_keys=True)},
        ],
    }
    if record.get("version"):
        component["version"] = record["version"]
    locations = []
    for item in record.get("evidence", []):
        if item.get("path") and item["path"] not in locations:
            locations.append(item["path"])
    for path in record.get("native_libs", []) + record.get("assets", []):
        if path not in locations:
            locations.append(path)
    if locations:
        component["evidence"] = {"occurrences": [{"location": loc} for loc in locations[:10]]}
    return component


def write_sbom(path: Path, data: dict, records: list[dict]) -> dict:
    """Emit CycloneDX 1.5 JSON for the attributed SDKs (issue #77)."""
    target = Path(data["target"])
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{"name": "sdk_inventory.py", "vendor": "mobile-analysis-skill"}],
            "component": {"type": "application", "name": target.name},
        },
        "components": [sbom_component(r) for r in sorted(records, key=lambda r: r["sdk_id"])],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                    encoding="utf-8")
    return document


def run_osv_hook(engagement: Path, records: list[dict], sbom_path: Path,
                 mode: str = "offline", which=shutil.which, runner=subprocess.run) -> dict:
    """Optional OSV hook: only confirmed-version, non-low-confidence components."""
    eligible = []
    notes = []
    for record in sorted(records, key=lambda r: r["sdk_id"]):
        if not record.get("version"):
            notes.append(f"{record['sdk_id']} ({record['name']}): no version determined; not queried for CVEs")
            continue
        if record.get("confidence") == "low":
            notes.append(f"{record['sdk_id']} ({record['name']}): low attribution confidence; not queried for CVEs")
            continue
        eligible.append(record)
    result = {
        "mode": mode,
        "status": "pending",
        "eligible_components": [f"{r['sdk_id']}:{r['name']}@{r['version']}" for r in eligible],
        "coverage_notes": notes,
        "claims": [],
        "tool": "osv-scanner",
    }
    if not eligible:
        result["status"] = "no-confirmed-version-components"
    else:
        binary = which("osv-scanner")
        if not binary:
            result["status"] = "degraded: osv-scanner not found"
            result["reason"] = "optional osv-scanner is not installed; no CVE claim was made"
        else:
            with tempfile.TemporaryDirectory() as tmp:
                filtered = {
                    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                    "components": [sbom_component(r) for r in eligible],
                }
                filtered_path = Path(tmp) / "confirmed-sdk.cdx.json"
                filtered_path.write_text(json.dumps(filtered, indent=2, ensure_ascii=False),
                                         encoding="utf-8")
                command = [binary, "--sbom", str(filtered_path), "--format", "json"]
                if mode == "offline":
                    command.append("--offline")
                try:
                    proc = runner(command, capture_output=True, text=True, timeout=120)
                except (OSError, subprocess.SubprocessError) as exc:
                    result["status"] = "degraded: osv-scanner failed to run"
                    result["reason"] = str(exc)
                else:
                    if proc.returncode != 0:
                        result["status"] = f"degraded: osv-scanner exit {proc.returncode}"
                        result["reason"] = (proc.stderr or proc.stdout or "").strip()[:400]
                    else:
                        result["status"] = "completed"
                        try:
                            parsed = json.loads(proc.stdout or "{}")
                            if isinstance(parsed, dict):
                                result["raw_summary_keys"] = sorted(parsed.keys())
                        except json.JSONDecodeError:
                            result["raw_stdout_bytes"] = len(proc.stdout or "")
    out = engagement / "findings" / "sdk-osv.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                   encoding="utf-8")
    result["_path"] = str(out)
    return result


def run_self_test() -> int:
    failures = 0

    def check(label: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        print(f"self-test [{'ok' if condition else 'FAIL'}] {label}{(': ' + detail) if detail and not condition else ''}")
        if not condition:
            failures += 1

    rules = load_rules()
    check("rules load with unique ids and package roots",
          bool(rules) and len({r['id'] for r in rules}) == len(rules)
          and all(r['packages'] for r in rules))

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "tree"
        files = {
            "AndroidManifest.xml": (
                "<manifest>"
                "<application android:name=\"com.example.App\">"
                "<provider android:name=\"com.google.firebase.provider.FirebaseInitProvider\" "
                "android:authorities=\"com.google.firebase.provider.FirebaseInitProvider\" "
                "android:process=\":main\"/>"
                "<provider android:name=\"androidx.startup.InitializationProvider\" "
                "android:authorities=\"com.example.androidx-startup\">"
                "<meta-data android:name=\"com.google.firebase.FirebaseInitializer\" "
                "android:value=\"androidx.startup\"/>"
                "</provider>"
                "<receiver android:name=\"com.appsflyer.AppsFlyer\">"
                "<intent-filter><action android:name=\"com.appsflyer.AF_BROADCAST\"/></intent-filter>"
                "</receiver>"
                "<service android:name=\"com.appsflyer.AppsFlyer\"/>"
                "</application>"
                "<uses-permission android:name=\"com.google.android.gms.permission.AD_ID\"/>"
                "<uses-permission android:name=\"com.android.vending.BILLING\"/>"
                "</manifest>"
            ),
            "META-INF/services/com.google.firebase.spi.Initializer": "com.google.firebase.FirebaseInitializer\n",
            "smali/com/google/firebase/FirebaseApp.smali": "FirebaseApp\n",
            "smali/com/appsflyer/AppsFlyerLib.smali": "AppsFlyerLib\n",
            "smali/com/google/android/gms/ads/MobileAds.smali": "MobileAds\n",
            "smali/com/google/android/gms/GoogleApiAvailability.smali": "GoogleApiAvailability\n",
            "smali/com/example/Main.smali": "const-string v0, \"hello\"\n",
            "META-INF/com.google.firebase_firebase-common.version": "21.1.0\n",
            "assets/com.adjust.sdk/settings.json": "{\"url\":\"https://app.adjust.com/session\"}\n",
            "lib/arm64-v8a/libadjust.so": "not an elf\n",
            "assets/notes.txt": "plain app text\n",
            "PrivacyInfo.xcprivacy": (
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
                "<plist version=\"1.0\"><dict>"
                "<key>NSPrivacyTracking</key><true/>"
                "<key>NSPrivacyTrackingDomains</key><array><string>track.example.com</string></array>"
                "<key>NSPrivacyAccessedAPITypes</key><array><dict>"
                "<key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>"
                "<key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>"
                "</dict></array>"
                "<key>NSPrivacyCollectedDataTypes</key><array><dict>"
                "<key>NSPrivacyCollectedDataType</key><string>NSPrivacyCollectedDataTypeDeviceID</string>"
                "<key>NSPrivacyCollectedDataTypeLinked</key><true/>"
                "<key>NSPrivacyCollectedDataTypeTracking</key><true/>"
                "<key>NSPrivacyCollectedDataTypePurposes</key><array><string>NSPrivacyCollectedDataTypePurposeAnalytics</string></array>"
                "</dict></array>"
                "</dict></plist>"
            ),
        }
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        data = read_target(root)
        records, suppressed = attribute(data, rules)
        by_id = {r["sdk_id"]: r for r in records}
        check("Firebase attributed from package + authority + version",
              by_id.get("firebase", {}).get("confidence") == "high"
              and by_id["firebase"]["version"] == "21.1.0",
              str(by_id.get("firebase")))
        check("merged-manifest component attributed to Firebase with evidence",
              any(c["type"] == "provider" and "FirebaseInitProvider" in (c.get("name") or "")
                  for c in by_id["firebase"]["components"]),
              str(by_id["firebase"].get("components")))
        check("documented permission attributed to the SDK that requires it",
              any(p["name"] == "com.google.android.gms.permission.AD_ID"
                  for p in by_id["admob"]["permissions"]),
              str(by_id.get("admob", {}).get("permissions")))
        check("AppsFlyer attributed from package, authority and component",
              by_id.get("appsflyer", {}).get("confidence") == "high"
              and any(c["type"] == "service" for c in by_id["appsflyer"]["components"]),
              str(by_id.get("appsflyer")))
        check("R8-style indirect evidence is capped below high",
              by_id.get("adjust", {}).get("confidence") == "medium"
              and by_id["adjust"]["version"] is None
              and by_id["adjust"]["version_indeterminate"] is True
              and any(e["kind"] == "soname" for e in by_id["adjust"]["evidence"]),
              str(by_id.get("adjust")))
        check("specific child suppresses the generic parent SDK",
              "admob" in by_id and "play-services" not in by_id and "play-services" in suppressed,
              f"ids={sorted(by_id)} suppressed={suppressed}")
        check("app-owned package is not attributed to an SDK",
              "com.example" not in json.dumps(records))
        fb_init = by_id["firebase"].get("init_surface", {})
        check("Firebase init_surface lists provider + androidx.startup initializer with evidence",
              fb_init.get("runs_at_app_start") is True
              and fb_init.get("confidence") == "high"
              and any("FirebaseInitProvider" in (p.get("name") or "") for p in fb_init.get("providers", []))
              and any("FirebaseInitializer" in i["name"] for i in fb_init.get("startup_initializers", []))
              and fb_init.get("static_candidate") == "SDK-10",
              str(fb_init))
        privacy = by_id["firebase"].get("privacy_manifests", [])
        check("PrivacyInfo.xcprivacy parsed into inventory record fields",
              privacy and privacy[0]["valid"]
              and privacy[0]["tracking"] is True
              and privacy[0]["tracking_domains"] == ["track.example.com"]
              and privacy[0]["accessed_api_types"][0]["type"].endswith("UserDefaults")
              and privacy[0]["accessed_api_types"][0]["reasons"] == ["CA92.1"]
              and privacy[0]["collected_data_types"][0]["type"].endswith("DeviceID")
              and privacy[0]["collected_data_types"][0]["tracking"] is True,
              str(privacy))
        check("permission compliance notes map AD_ID/BILLING as coverage notes (not legal)",
              any(n["permission"] == "com.google.android.gms.permission.AD_ID"
                  and n["category"] == "advertising-identifier"
                  and n["legal_conclusion"] is False for n in by_id["admob"].get("compliance_notes", [])))
        check("shared-infra domains are marked and capped without a second artifact",
              "googleapis.com" in load_shared_domains()
              and confidence_for({"authority", "meta_inf", "domain"}, shared_domain_hit=True) == "medium"
              and confidence_for({"domain"}, shared_domain_hit=True) == "low"
              and confidence_for({"package", "meta_inf", "domain"}, shared_domain_hit=True) == "high")
        af_init = by_id["appsflyer"].get("init_surface", {})
        check("receiver/service-only SDK records unknown app-start status and receiver actions",
              af_init.get("runs_at_app_start") == "unknown"
              and any(rec.get("actions") for rec in af_init.get("receivers", [])),
              str(af_init))

        engagement = Path(tmp) / "engagement-sdk"
        written, jsonl, md, meta = write_outputs(engagement, data, records, suppressed, "low")
        sbom_path = Path(tmp) / "out.cdx.json"
        sbom = write_sbom(sbom_path, data, records)
        comps = {c["bom-ref"]: c for c in sbom["components"]}
        check("CycloneDX SBOM has valid shape, version, confidence/evidence and omits guessed version",
              sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.5"
              and comps["firebase"].get("version") == "21.1.0"
              and any(p["name"] == "sdk-audit:confidence" for p in comps["firebase"]["properties"])
              and "version" not in comps.get("adjust", {})
              and comps.get("adjust", {}).get("properties"))
        osv_missing = run_osv_hook(engagement, records, sbom_path, "offline",
                                   which=lambda _name: None)
        check("OSV hook degrades on missing tool and never queries unversioned/low-confidence SDKs",
              osv_missing["status"].startswith("degraded: osv-scanner not found")
              and any("adjust" in n for n in osv_missing["coverage_notes"])
              and osv_missing["claims"] == [])
        calls = []
        def fake_runner(command, **kwargs):
            calls.append(command)
            class Proc:
                returncode = 0
                stdout = '{"results": []}'
                stderr = ""
            return Proc()
        osv_ok = run_osv_hook(engagement, records, sbom_path, "offline",
                              which=lambda _name: "/usr/bin/osv-scanner", runner=fake_runner)
        check("OSV hook runs only with confirmed components and offline flag by default",
              osv_ok["status"] == "completed" and calls and "--offline" in calls[0]
              and any("firebase:" in e.lower() and "@21.1.0" in e for e in osv_ok["eligible_components"])
              and not any("adjust:" in e.lower() for e in osv_ok["eligible_components"]))
        check("write_outputs creates JSONL, markdown and metadata",
              jsonl.is_file() and md.is_file() and meta.is_file() and written)
        check("markdown records the manifest mode and confidence",
              "Manifest: **decoded**" in md.read_text(encoding="utf-8")
              and "confidence" in md.read_text(encoding="utf-8"))

        # Raw archive: DEX descriptors + assets + libs work; binary manifest is degraded.
        apk = Path(tmp) / "demo.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", b"dex\n\x00Lcom/appsflyer/AppsFlyerLib;\x00")
            zf.writestr("assets/appsflyer/config.json", "{\"endpoint\":\"https://api2.appsflyer.com\"}")
            zf.writestr("lib/arm64-v8a/libappsflyer.so", b"\x7fELF")
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x00\x00binary")
        data = read_target(apk)
        records, suppressed = attribute(data, rules)
        by_id = {r["sdk_id"]: r for r in records}
        check("raw archive detects an SDK from DEX/assets/libs",
              by_id.get("appsflyer", {}).get("confidence") == "high"
              and any(e["kind"] == "dex_package" for e in by_id["appsflyer"]["evidence"]),
              str(by_id.get("appsflyer")))
        check("binary manifest is warned, not silently treated as no components",
              data["manifest_mode"] == "binary-unsupported" and data["warnings"])

        # Clean fixture.
        clean = Path(tmp) / "clean"
        (clean / "smali" / "com" / "example").mkdir(parents=True)
        (clean / "smali" / "com" / "example" / "Main.smali").write_text("hello\n", encoding="utf-8")
        data = read_target(clean)
        records, _ = attribute(data, rules)
        check("clean fixture attributes no SDK", records == [], str(records))

    print(f"\n{len(rules)} SDK rule(s) loaded; {'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 1 if failures else 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", type=Path, help="APK/AAB/IPA or decompiled tree")
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory that receives findings/")
    parser.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low",
                        help="drop attributions below this confidence (default: low)")
    parser.add_argument("--sbom", type=Path, help="write CycloneDX 1.5 JSON SBOM to this path")
    parser.add_argument("--osv", action="store_true",
                        help="run optional osv-scanner only on confirmed-version, non-low-confidence SDKs")
    parser.add_argument("--osv-mode", choices=["offline", "remote"], default="offline",
                        help="osv-scanner mode (offline default; remote must be explicit)")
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
    data = read_target(args.target)
    records, suppressed = attribute(data, load_rules())
    records, jsonl, md, meta = write_outputs(engagement, data, records, suppressed, args.min_confidence)
    if args.sbom:
        sbom_path = args.sbom.resolve()
        write_sbom(sbom_path, data, records)
        print(f"wrote CycloneDX SBOM to {sbom_path}")
    if args.osv:
        sbom_path = args.sbom.resolve() if args.sbom else (engagement / "findings" / "sdk-inventory.cdx.json")
        if not sbom_path.exists():
            write_sbom(sbom_path, data, records)
        osv_result = run_osv_hook(engagement, records, sbom_path, args.osv_mode)
        print(f"osv hook: {osv_result['status']} (eligible={len(osv_result.get('eligible_components', []))}, "
              f"notes={len(osv_result.get('coverage_notes', []))})")
    print(f"wrote {len(records)} SDK record(s) to {jsonl.relative_to(engagement.parent)}")
    print(f"wrote {md}")
    print(f"input mode: {data['input_mode']}  manifest: {data['manifest_mode']}  files: {len(data['paths'])}")
    for warning in data["warnings"][:6]:
        print(f"  warning: {warning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
