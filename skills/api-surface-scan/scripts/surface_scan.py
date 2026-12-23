#!/usr/bin/env python3
"""Deterministic static pre-pass for client-derived backend/API surface (issue #116).

Stdlib-only candidate generator for the API-01..20 checklist in
``references/api-surface.md``. It never sends a network request: every result is
a static candidate with evidence and a confirmation/refutation plan. Outputs go
to ``<engagement>/findings/api-surface.{jsonl,md,meta.json}``.

Usage:
    python3 surface_scan.py <decompiled-dir|apk|aab|ipa> --engagement engagement-<slug>/ \
        [--platform auto|android|ios|both] [--min-confidence low|medium|high] \
        [--js-target DIR ...] [--sdk-inventory findings/sdk-inventory.jsonl] \
        [--first-party example.com ...]
    python3 surface_scan.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

RULES_PATH = Path(__file__).resolve().parent / "surface_rules.json"
CONF_ORDER = {"low": 0, "medium": 1, "high": 2}
TEXT_SUFFIXES = {
    ".java", ".kt", ".kts", ".smali", ".swift", ".m", ".mm", ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx", ".json", ".jsonl", ".xml", ".plist", ".properties", ".gradle", ".xcconfig",
    ".env", ".txt", ".html", ".htm", ".yml", ".yaml", ".config", ".cfg", ".md", ".map",
    ".entitlements",
}
URL_RE = re.compile(r"(?:https?|wss?|grpc|mqtts?|sse|tcp)://[^\s\"'`<>)\]}]+", re.IGNORECASE)
QUOTED_KEY_RE = re.compile(r"[\"']([A-Za-z_][A-Za-z0-9_-]*)[\"']\s*[:=]")
ANNOTATION_RE = re.compile(r"@(?:Query|Path|Field|SerializedName)\s*\(\s*\"([^\"]+)\"\s*\)")
CLIENT_GATE_RE = re.compile(r"\bif\s*\([^\n]*(isPremium|isAdmin|isPro|role|subscription|entitlement|hasPaid|balance)[^\n]*\)")
GENERIC_SECRET_RE = re.compile(
    r"(?i)\b(secret|api[_-]?key|apikey|token|password|client[_-]?secret|private[_-]?key)\b"
    r"\s*[:=]\s*[\"']?([^\"'\s,;]{8,})[\"']?")
JWT_HINT_RE = re.compile(r"(?i)\b(Bearer\s+[A-Za-z0-9._-]{10,}|decodeJWT|jwt\.decode|verifySignature|alg\s*[:=])")
SIGNING_RE = re.compile(r"(?i)\b(HMAC|X-Signature|signature|nonce|timestamp)\b.{0,80}\b(key|secret|hmac|sha256)\b")
ERROR_LOG_RE = re.compile(r"(?i)(Log\.[dive]\([^\n]*response|console\.log\([^\n]*response|printStackTrace\()")
DEEP_LINK_XML_RE = re.compile(r"<data[^>]*android:scheme=\"(https?)\"[^>]*android:host=\"([^\"]+)\"", re.IGNORECASE)
ASSOCIATED_DOMAIN_RE = re.compile(r"(applinks|webcredentials):([A-Za-z0-9.-]+)")


def load_rules(path: Path | None = None) -> dict:
    rules_path = path or RULES_PATH
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"error: cannot load {rules_path}: {exc}")
    if not isinstance(data, dict) or "rule_meta" not in data:
        raise SystemExit(f"error: invalid rules database {rules_path}")
    return data


def mask_value(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]
    prefix = value[:4] if len(value) > 4 else ""
    return f"{prefix}... [masked sha256:{digest}]"


def normalize_path(path: str) -> str:
    path = path.split("?", 1)[0].split("#", 1)[0]
    path = re.sub(r"/{2,}", "/", path)
    segments = path.split("/")
    out: list[str] = []
    for seg in segments:
        if not seg:
            out.append(seg)
        elif re.fullmatch(r"\d+", seg):
            out.append("{id}")
        elif re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg):
            out.append("{uuid}")
        elif re.fullmatch(r"[0-9a-fA-F]{8,}", seg):
            out.append("{id}")
        elif re.fullmatch(r"\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*|%s", seg):
            out.append("{id}")
        else:
            out.append(seg)
    result = "/".join(out)
    if len(result) > 1:
        result = result.rstrip("/")
    return result or "/"


def parse_url(raw: str, rules: dict, first_party: set[str], sdk_domains: dict[str, str],
              platform_packages: set[str] | None = None) -> dict | None:
    raw = raw.rstrip(".,;:!?\"')]}>")
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return None
    port = parts.port
    if port in (80, 443) or port is None:
        port_part = ""
    else:
        port_part = f":{port}"
    path = normalize_path(parts.path or "/")
    host_env = "local" if host in set(rules.get("environments", {}).get("local", [])) else "prod"
    if host_env == "local" or _is_ip(host):
        environment = "local" if host_env == "local" else "prod"
    else:
        tokens = set(re.split(r"[.\-_/]", host + " " + path.lower()))
        non_prod = set(rules.get("environments", {}).get("non_prod", []))
        environment = "non_prod" if tokens & non_prod or any(
            host.startswith(tok + ".") or ("." + tok + ".") in host for tok in non_prod) else "prod"

    sdk_hosts = rules.get("sdk_hosts", [])
    platform_hosts = set(rules.get("platform_hosts", []))
    tracker_keywords = rules.get("tracker_keywords", [])
    sdk_name = None
    for domain, name in sdk_domains.items():
        if host == domain or host.endswith("." + domain):
            sdk_name = name
            break
    if any(host == d or host.endswith("." + d) for d in platform_hosts):
        attribution, confidence, basis = "platform", "high", "platform host allow-list"
    elif any(host == d or host.endswith("." + d) for d in first_party):
        attribution, confidence, basis = "first_party", "high", "explicit --first-party allow-list"
    elif sdk_name:
        attribution, confidence, basis = "sdk", "high", f"--sdk-inventory attribution ({sdk_name})"
    elif any(host == d or host.endswith("." + d) for d in sdk_hosts):
        attribution, confidence, basis = "sdk", "medium", "known SDK/tracker host list"
    elif any(word in host for word in tracker_keywords):
        attribution, confidence, basis = "sdk", "medium", "tracker-keyword host heuristic"
    elif platform_packages and any(host.endswith("." + p) or host == p for p in platform_packages):
        attribution, confidence, basis = "first_party", "medium", "manifest package reverse-domain match"
    else:
        attribution, confidence, basis = "first_party", "low", "heuristic: no SDK/platform match (pass --first-party to confirm)"
    return {
        "raw": raw,
        "scheme": scheme,
        "host": host,
        "port_part": port_part,
        "path_template": path,
        "environment": environment,
        "protocol": scheme,
        "attribution": attribution,
        "attribution_confidence": confidence,
        "attribution_basis": basis,
        "normalized": f"{scheme}://{host}{port_part}{path}",
    }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class SurfaceScanner:
    def __init__(self, target: Path, engagement: Path, platform: str = "auto",
                 min_conf: str = "low", js_targets: list[Path] | None = None,
                 sdk_inventory: Path | None = None, first_party: list[str] | None = None,
                 rules: dict | None = None):
        self.target = target
        self.engagement = engagement
        self.requested_platform = platform
        self.min_conf = min_conf
        self.rules = rules or load_rules()
        self.js_targets = [p.resolve() for p in (js_targets or [])]
        self.sdk_inventory = sdk_inventory
        self.first_party = {h.strip().lower().rstrip(".") for h in (first_party or []) if h.strip()}
        self.first_party |= {h.lower() for h in self.rules.get("first_party_allowlist", [])}
        self.candidates: list[dict] = []
        self.warnings: list[str] = []
        self.attribution_notes: list[str] = []
        self.files_scanned = 0
        self.input_mode = "decompiled-tree"
        self.sdk_inventory_used = False
        self.sdk_domains: dict[str, str] = {}
        self.layers_visible = {
            "source_or_smali": False,
            "js": False,
            "plist_xml_config": False,
            "native_strings": False,
            "flutter_aot_decompiled": False,
            "il2cpp_decompiled": False,
        }
        self._seen: dict[tuple, dict] = {}
        self._platforms: set[str] = set()
        self._platform_packages: set[str] = set()

    # ---- helpers ---------------------------------------------------------
    def _display(self, path: Path | str, line: int | None = None) -> str:
        if isinstance(path, Path):
            try:
                rel = path.resolve().relative_to(self.engagement.resolve()).as_posix()
            except ValueError:
                try:
                    rel = path.resolve().relative_to(self.target.resolve()).as_posix()
                except ValueError:
                    rel = path.name
        else:
            rel = path
        return f"{rel}:{line}" if line else rel

    def _rule_meta(self, rule_id: str) -> dict:
        return self.rules.get("rule_meta", {}).get(rule_id, {
            "related_refs": [], "confirmation": "Confirm in scope.", "refutation": "Unknown."})

    def _emit(self, rule_id: str, kind: str, platform: str, value: str, *,
              host: str | None = None, path_template: str | None = None,
              environment: str | None = None, attribution: str | None = None,
              attribution_confidence: str | None = None, attribution_basis: str | None = None,
              protocol: str | None = None, source_ref: str,
              source_refs: list[str] | None = None, notes: str = "",
              confirmation_plan: str | None = None, refutation: str | None = None,
              related_refs: list[str] | None = None) -> None:
        if CONF_ORDER.get(attribution_confidence or "high", 0) < CONF_ORDER[self.min_conf]:
            return
        meta = self._rule_meta(rule_id)
        refs = source_refs or [source_ref]
        if source_ref not in refs:
            refs = [source_ref] + refs
        key = (rule_id, kind, host or "", path_template or "", value)
        if key in self._seen:
            existing = self._seen[key]
            for ref in refs:
                if ref not in existing["source_refs"] and len(existing["source_refs"]) < int(
                        self.rules.get("max_source_refs", 8)):
                    existing["source_refs"].append(ref)
            return
        candidate = {
            "rule_id": rule_id,
            "kind": kind,
            "platform": platform,
            "value": value,
            "host": host,
            "path_template": path_template,
            "environment": environment,
            "attribution": attribution,
            "attribution_confidence": attribution_confidence,
            "attribution_basis": attribution_basis,
            "protocol": protocol,
            "related_refs": sorted(set(related_refs if related_refs is not None else meta.get("related_refs", []))),
            "source_refs": refs,
            "confirmation_plan": confirmation_plan or meta.get("confirmation", ""),
            "refutation": refutation or meta.get("refutation", ""),
            "notes": notes,
        }
        self._seen[key] = candidate
        self.candidates.append(candidate)

    def _load_sdk_inventory(self) -> None:
        if not self.sdk_inventory:
            return
        if not self.sdk_inventory.is_file():
            self.warnings.append(f"--sdk-inventory not found: {self.sdk_inventory}")
            return
        self.sdk_inventory_used = True
        domains: list[tuple[str, str]] = []
        try:
            for line in self.sdk_inventory.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(record, dict):
                    continue
                name = str(record.get("sdk_name") or record.get("name") or record.get("vendor") or record.get("sdk_id") or "sdk")
                found: set[str] = set()
                for key in ("domains", "endpoints", "hosts", "network_domains"):
                    for item in record.get(key, []) or []:
                        found.add(str(item).lower())
                stack = [record]
                while stack:
                    item = stack.pop()
                    if isinstance(item, dict):
                        stack.extend(item.values())
                    elif isinstance(item, list):
                        stack.extend(item)
                    elif isinstance(item, str) and ("://" in item or re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", item.lower())):
                        found.add(item.lower())
                for domain in found:
                    domains.append((domain, name))
        except OSError as exc:
            self.warnings.append(f"cannot read --sdk-inventory {self.sdk_inventory}: {exc}")
            return
        for domain, name in domains:
            host = urlsplit(domain if "://" in domain else f"https://{domain}").hostname or ""
            host = host.lower().lstrip("www.")
            if host:
                self.sdk_domains.setdefault(host, name)

    def _platform_for_path(self, name: str) -> str:
        low = name.lower()
        if "/payload/" in low or low.endswith("info.plist") or low.endswith(".plist") or low.endswith(".swift"):
            return "ios"
        return "android"

    # ---- input iteration -------------------------------------------------
    def _iter_zip_entries(self):
        with zipfile.ZipFile(self.target) as zf:
            names = sorted(n for n in zf.namelist() if not n.endswith("/"))
            max_files = int(self.rules.get("max_files", 20000))
            max_bytes = int(self.rules.get("max_file_bytes", 1048576))
            for name in names[:max_files]:
                low = name.lower()
                if any(tok in low for tok in ("libapp.so", "libil2cpp.so", "libflutter.so", "global-metadata.dat")):
                    self._note_invisible_layer(name)
                if self.requested_platform in ("auto", "both"):
                    if name in ("AndroidManifest.xml", "base/AndroidManifest.xml") or name.endswith(".dex"):
                        self._platforms.add("android")
                    if name.startswith("Payload/") and name.endswith("Info.plist"):
                        self._platforms.add("ios")
                suffix = Path(name).suffix.lower()
                is_native = low.endswith((".so", ".dylib")) or "/lib/" in low
                if suffix not in TEXT_SUFFIXES and not is_native and Path(name).name not in (
                        "google-services.json", "GoogleService-Info.plist", ".env", "assetlinks.json"):
                    continue
                try:
                    data = zf.read(name)[: int(self.rules.get("max_strings_bytes" if is_native else "max_file_bytes", 524288))]
                except (KeyError, OSError, zipfile.BadZipFile):
                    continue
                yield name, is_native, data

    def _iter_directory(self, root: Path):
        max_files = int(self.rules.get("max_files", 20000))
        max_bytes = int(self.rules.get("max_file_bytes", 1048576))
        count = 0
        for path in sorted(root.rglob("*")):
            if not path.is_file() or count >= max_files:
                continue
            name = path.relative_to(root).as_posix()
            low = name.lower()
            if any(tok in low for tok in ("libapp.so", "libil2cpp.so", "libflutter.so", "global-metadata.dat")):
                self._note_invisible_layer(name)
            if self.requested_platform in ("auto", "both"):
                if path.name == "AndroidManifest.xml" or path.suffix in (".dex", ".smali") or path.suffix in (".java", ".kt"):
                    self._platforms.add("android")
                if path.name == "Info.plist" or "Payload/" in name or path.suffix == ".swift":
                    self._platforms.add("ios")
            suffix = path.suffix.lower()
            is_native = suffix in (".so", ".dylib") or low.endswith((".so", ".dylib"))
            if suffix not in TEXT_SUFFIXES and not is_native and path.name not in (
                    "google-services.json", "GoogleService-Info.plist", ".env", "assetlinks.json"):
                continue
            try:
                data = path.read_bytes()[: int(self.rules.get("max_strings_bytes" if is_native else "max_file_bytes", 524288))]
            except OSError:
                continue
            count += 1
            yield self._display(path), is_native, data

    def _note_invisible_layer(self, name: str) -> None:
        low = name.lower()
        if "libapp.so" in low or "libflutter.so" in low:
            if "Flutter libapp.so AOT snapshot not decompiled; Dart runtime-assembled strings may be invisible" not in self.warnings:
                self.warnings.append("Flutter libapp.so AOT snapshot not decompiled; Dart runtime-assembled strings may be invisible")
        if "libil2cpp.so" in low or "global-metadata.dat" in low:
            if "IL2CPP/global-metadata not decompiled; C# runtime-assembled strings may be invisible" not in self.warnings:
                self.warnings.append("IL2CPP/global-metadata not decompiled; C# runtime-assembled strings may be invisible")

    # ---- scanning --------------------------------------------------------
    def scan(self) -> dict:
        self._load_sdk_inventory()
        if self.target.is_file() and zipfile.is_zipfile(self.target):
            self.input_mode = "degraded-archive"
            self.warnings.append("raw archive input: binary manifest/DEX/Info.plist not decompiled (degraded archive mode)")
            iterable = self._iter_zip_entries()
        elif self.target.is_dir():
            iterable = self._iter_directory(self.target)
            for companion in ("decompiled-js", "hermes-out", "js", "assets/www"):
                path = self.target / companion
                if path.is_dir() and path.resolve() not in self.js_targets:
                    self.js_targets.append(path.resolve())
        else:
            raise SystemExit(f"error: target not found or not a directory/archive: {self.target}")

        for display, is_native, data in iterable:
            self._scan_blob(display, is_native, data)

        for js_root in self.js_targets:
            if not js_root.exists():
                self.warnings.append(f"--js-target not found: {js_root}")
                continue
            if js_root.is_file():
                files = [js_root]
            else:
                files = sorted(p for p in js_root.rglob("*") if p.is_file() and p.suffix.lower() in
                               (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"))
            for path in files:
                self.files_scanned += 1
                self.layers_visible["js"] = True
                try:
                    data = path.read_bytes()[: int(self.rules.get("max_file_bytes", 1048576))]
                except OSError:
                    continue
                self._scan_blob(self._display(path), False, data)

        if self.target.is_dir():
            # Read manifest package for optional first-party reverse-domain heuristic.
            for manifest in sorted(self.target.rglob("AndroidManifest.xml")):
                try:
                    match = re.search(r"package=\"([A-Za-z0-9_.]+)\"", manifest.read_text(encoding="utf-8", errors="ignore"))
                except OSError:
                    match = None
                if match:
                    parts = match.group(1).split(".")
                    if len(parts) >= 2:
                        self._platform_packages.add(".".join(parts[:2]).lower())
                    break

        if self.requested_platform in ("android", "ios", "both"):
            platform_value = self.requested_platform
        elif len(self._platforms) > 1:
            platform_value = "both"
        elif self._platforms:
            platform_value = next(iter(self._platforms))
        else:
            platform_value = "unknown"
        capped = self._apply_caps(self.candidates)
        counts: dict[str, int] = {}
        for c in capped:
            counts[c["rule_id"]] = counts.get(c["rule_id"], 0) + 1
        self.attribution_notes = sorted(set(self.attribution_notes))
        return {
            "input_mode": self.input_mode,
            "platform": platform_value,
            "files_scanned": self.files_scanned,
            "layers_visible": dict(self.layers_visible),
            "rules_version": self.rules.get("version"),
            "counts": dict(sorted(counts.items())),
            "warnings": list(dict.fromkeys(self.warnings)),
            "attribution_notes": self.attribution_notes,
            "sdk_inventory_used": self.sdk_inventory_used,
            "candidates": capped,
        }

    def _scan_blob(self, display: str, is_native: bool, data: bytes) -> None:
        self.files_scanned += 1
        low = display.lower()
        if is_native:
            self.layers_visible["native_strings"] = True
        suffix = Path(low).suffix
        if suffix in (".java", ".kt", ".kts", ".smali", ".swift", ".m", ".mm"):
            self.layers_visible["source_or_smali"] = True
        elif suffix in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
            self.layers_visible["js"] = True
        elif suffix in (".xml", ".plist", ".json", ".properties", ".gradle", ".xcconfig", ".env", ".yml", ".yaml", ".config", ".cfg"):
            self.layers_visible["plist_xml_config"] = True

        if is_native:
            strings = re.findall(rb"[\x20-\x7e]{6,}", data[: int(self.rules.get("max_strings_bytes", 524288))])
            text_lines = [(i + 1, s.decode("ascii", errors="ignore")) for i, s in enumerate(strings)]
            display_base = display + "!strings"
        else:
            if b"\x00" in data[:2048]:
                return
            text = data.decode("utf-8", errors="ignore")
            text_lines = list(enumerate(text.splitlines(), 1))
            display_base = display

        platform = self._platform_for_path(display)
        if self.requested_platform == "android":
            platform = "android"
        elif self.requested_platform == "ios":
            platform = "ios"

        for lineno, line in enumerate((line for _, line in text_lines), 1):
            self._scan_line(display_base, lineno, line, platform)

    def _scan_line(self, display: str, lineno: int, line: str, platform: str) -> None:
        source_ref = f"{display}:{lineno}"
        urls: list[dict] = []
        for raw in URL_RE.findall(line):
            parsed = parse_url(raw, self.rules, self.first_party, self.sdk_domains, self._platform_packages)
            if parsed is None:
                continue
            urls.append(parsed)
            self._emit_url_candidates(parsed, platform, source_ref, line)
        # Cloud identifier patterns (even when URL regex already found it).
        for pattern in self.rules.get("cloud_identifier_patterns", []):
            for match in re.finditer(pattern["regex"], line):
                parsed = parse_url(match.group(0), self.rules, self.first_party, self.sdk_domains, self._platform_packages)
                if parsed is None:
                    continue
                self._emit(pattern["rule_id"], "cloud_identifier", platform, parsed["normalized"],
                           host=parsed["host"], path_template=parsed["path_template"],
                           environment=parsed["environment"], attribution=parsed["attribution"],
                           attribution_confidence=parsed["attribution_confidence"],
                           attribution_basis=parsed["attribution_basis"], protocol=parsed["protocol"],
                           source_ref=source_ref,
                           notes=f"cloud backend identifier ({pattern['name']}); blast-radius class, never key-presence alone")
        # Secret/config sweep.
        matched_secret_spans: list[str] = []
        for pattern in self.rules.get("secret_patterns", []):
            try:
                regex = re.compile(pattern["regex"])
            except re.error:
                continue
            for match in regex.finditer(line):
                raw_value = match.group(1) if match.lastindex else match.group(0)
                if not raw_value:
                    continue
                masked = mask_value(raw_value)
                matched_secret_spans.append(raw_value)
                host_info = urls[0] if urls else {}
                self._emit(
                    pattern["rule_id"], f"secret:{pattern['name']}", platform, masked,
                    host=host_info.get("host"), path_template=host_info.get("path_template"),
                    environment=host_info.get("environment"), attribution=host_info.get("attribution"),
                    attribution_confidence=host_info.get("attribution_confidence", "medium"),
                    attribution_basis=host_info.get("attribution_basis") or "secret pattern match",
                    protocol=host_info.get("protocol"), source_ref=source_ref,
                    notes=f"{pattern['blast_radius']}; value masked (sha256 digest only)")
        for match in GENERIC_SECRET_RE.finditer(line):
            key_name, raw_value = match.group(1), match.group(2)
            if any(tok in raw_value.lower() for tok in ("example", "placeholder", "your_", "changeme", "dummy", "xxx", "${", "<")) or \
                    any(raw_value in span for span in matched_secret_spans):
                continue
            rule = "API-13" if "secret" in key_name.lower() else "API-16"
            self._emit(rule, "secret:config", platform, mask_value(raw_value),
                       source_ref=source_ref,
                       notes=f"shipped secret/config keyword {key_name!r}; value masked (sha256 digest only)")

        # Object-id parameters and trust/over-posting fields.
        names: list[str] = []
        for raw in URL_RE.findall(line):
            try:
                query = urlsplit(raw.rstrip(".,;:!?\"')]}>")).query
            except ValueError:
                query = ""
            for param in re.findall(r"[?&]([A-Za-z_][A-Za-z0-9_]*)=", "?" + query):
                names.append(param)
        names.extend(QUOTED_KEY_RE.findall(line))
        names.extend(ANNOTATION_RE.findall(line))
        first_url = urls[0] if urls else {}
        for name in sorted(set(names)):
            low = name.lower()
            if low in {p.lower() for p in self.rules.get("object_id_params", [])}:
                self._emit("API-07", "object_id_param", platform, name,
                           host=first_url.get("host"), path_template=first_url.get("path_template"),
                           environment=first_url.get("environment"), attribution=first_url.get("attribution"),
                           attribution_confidence=first_url.get("attribution_confidence", "medium"),
                           attribution_basis=first_url.get("attribution_basis") or "request/parameter extraction",
                           protocol=first_url.get("protocol"), source_ref=source_ref,
                           notes="object-identifier parameter; confirm cross-account ownership in scope")
            if name in self.rules.get("trust_fields", []) or low in {f.lower() for f in self.rules.get("trust_fields", [])}:
                if low in {f.lower() for f in self.rules.get("amount_fields", [])}:
                    rule_id, note = "API-10", "client-supplied amount/price/coupon/status field"
                elif low in {f.lower() for f in self.rules.get("flow_state_fields", [])}:
                    rule_id, note = "API-19", "client-trusted flow state / step field"
                elif low in {"role", "is_admin", "isadmin", "admin", "is_premium", "ispremium", "premium", "permissions", "balance", "owner", "price", "discount", "coupon", "plan", "subscription", "credits"}:
                    rule_id, note = "API-08", "privileged/over-posting field candidate"
                else:
                    rule_id, note = "API-08", "trust field candidate"
                self._emit(rule_id, "trust_field", platform, name,
                           host=first_url.get("host"), path_template=first_url.get("path_template"),
                           environment=first_url.get("environment"), attribution=first_url.get("attribution"),
                           attribution_confidence=first_url.get("attribution_confidence", "medium"),
                           attribution_basis=first_url.get("attribution_basis") or "request/model field extraction",
                           protocol=first_url.get("protocol"), source_ref=source_ref, notes=note)
        if CLIENT_GATE_RE.search(line):
            self._emit("API-09", "client_trust_gate", platform, CLIENT_GATE_RE.search(line).group(1),
                       host=first_url.get("host"), path_template=first_url.get("path_template"),
                       environment=first_url.get("environment"), attribution=first_url.get("attribution"),
                       attribution_confidence=first_url.get("attribution_confidence", "medium"),
                       attribution_basis=first_url.get("attribution_basis") or "client-side gate extraction",
                       protocol=first_url.get("protocol"), source_ref=source_ref,
                       notes="client-side-only authorization/entitlement gate candidate")
        if JWT_HINT_RE.search(line):
            match = JWT_HINT_RE.search(line)
            value = mask_value(match.group(1)) if match and "bearer" in match.group(1).lower() else (match.group(1) if match else "jwt")
            self._emit("API-11", "session_token", platform, value[:200],
                       host=first_url.get("host"), path_template=first_url.get("path_template"),
                       source_ref=source_ref, notes="session/JWT handling candidate; defer OAuth verdicts")
        if SIGNING_RE.search(line):
            self._emit("API-12", "request_signing", platform, "signing/HMAC hint",
                       host=first_url.get("host"), path_template=first_url.get("path_template"),
                       source_ref=source_ref, notes="request signing/replay surface candidate")
        # Deep-link surface extraction from manifest/plist lines.
        for match in DEEP_LINK_XML_RE.finditer(line):
            host = match.group(2).lower().rstrip(".")
            self._emit("API-18", "deeplink_surface", "android", f"{match.group(1)}://{host}@android:autoVerify",
                       host=host, path_template="/", source_ref=source_ref,
                       notes="deep-link/App-Link host from manifest; redirect/parameter abuse checked in scope")
        for match in ASSOCIATED_DOMAIN_RE.finditer(line):
            kind, host = match.group(1), match.group(2).lower().rstrip(".")
            self._emit("API-18", "deeplink_surface", "ios", f"{kind}:{host}", host=host, path_template="/",
                       source_ref=source_ref, notes="Universal Link/associated-domain host; redirect/parameter abuse checked in scope")
        # GraphQL / OpenAPI / gRPC hints without URL.
        if re.search(r"(?i)\b(query|mutation|subscription)\s+[A-Za-z_][A-Za-z0-9_]*", line) and \
                (suffix_js(display) or "graphql" in line.lower()):
            match = re.search(r"(?i)\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)", line)
            if match:
                self._emit("API-04", "graphql_operation", platform, match.group(2),
                           host=first_url.get("host"), path_template=first_url.get("path_template") or "/graphql",
                           source_ref=source_ref, notes="GraphQL operation/field selection candidate")
        if re.search(r"(?i)\"(openapi|swagger)\"\s*:\s*\"[23]\.", line) or re.search(r"(?i)/(swagger|openapi)\.(json|yaml)", line):
            self._emit("API-04", "openapi_artifact", platform, "OpenAPI/Swagger reference",
                       host=first_url.get("host"), path_template=first_url.get("path_template"),
                       source_ref=source_ref, notes="API contract artifact reference")
        if re.search(r"(?i)\b/service\s+[A-Z][A-Za-z0-9_.]*\s*\{|\"grpc\"", line):
            self._emit("API-03", "grpc_contract", platform, "gRPC service definition",
                       host=first_url.get("host"), path_template=first_url.get("path_template"),
                       protocol="grpc", source_ref=source_ref, notes="gRPC service/contract candidate")
        if ERROR_LOG_RE.search(line):
            self._emit("API-20", "verbose_error_log", platform, "response/error logging candidate",
                       host=first_url.get("host"), path_template=first_url.get("path_template"),
                       source_ref=source_ref, notes="verbose error/log contract candidate")

    def _emit_url_candidates(self, parsed: dict, platform: str, source_ref: str, line: str) -> None:
        host = parsed["host"]
        path_template = parsed["path_template"]
        env = parsed["environment"]
        attribution = parsed["attribution"]
        conf = parsed["attribution_confidence"]
        basis = parsed["attribution_basis"]
        scheme = parsed["scheme"]
        if attribution == "first_party" and conf == "low":
            self.attribution_notes.append(
                f"low-confidence first-party attribution for {host}: {basis}")
        if attribution == "sdk":
            self._emit("API-06", "endpoint_attribution", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref,
                       notes="SDK/tracker/platform endpoint attribution split")
        else:
            self._emit("API-01", "endpoint", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref)
        if env == "non_prod":
            self._emit("API-02", "non_prod_host", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref,
                       notes="non-production/legacy environment host reachable from production build")
        if scheme not in ("http", "https"):
            self._emit("API-03", "non_http_protocol", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref)
        segments = {s.lower().strip("{}") for s in path_template.split("/") if s}
        hidden = segments & {t.lower() for t in self.rules.get("hidden_path_tokens", [])}
        if hidden:
            self._emit("API-17", "hidden_path", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref,
                       notes=f"hidden/admin/debug/legacy path token(s): {', '.join(sorted(hidden))}")
        if "graphql" in path_template.lower() or "graphql" in line.lower():
            self._emit("API-04", "graphql_endpoint", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref)
        if re.search(r"(?i)/(swagger|openapi)", path_template):
            self._emit("API-04", "openapi_url", platform, parsed["normalized"],
                       host=host, path_template=path_template, environment=env,
                       attribution=attribution, attribution_confidence=conf,
                       attribution_basis=basis, protocol=parsed["protocol"], source_ref=source_ref)

    def _apply_caps(self, candidates: list[dict]) -> list[dict]:
        priority = {"first_party": 0, "platform": 1, "unknown": 2, "sdk": 3}

        def rank(c: dict) -> tuple:
            return (priority.get(c.get("attribution") or "", 2), c["rule_id"], c["kind"],
                    c.get("host") or "", c.get("path_template") or "", c["value"],
                    c["source_refs"][0] if c.get("source_refs") else "")

        ordered = sorted(candidates, key=rank)
        per_rule: dict[str, int] = {}
        out: list[dict] = []
        max_per_rule = int(self.rules.get("max_per_rule", 200))
        max_total = int(self.rules.get("max_total", 2000))
        for c in ordered:
            if len(out) >= max_total:
                break
            count = per_rule.get(c["rule_id"], 0)
            if count >= max_per_rule:
                continue
            per_rule[c["rule_id"]] = count + 1
            out.append(c)
        return sorted(out, key=lambda c: (
            c["rule_id"], c["kind"], c.get("host") or "", c.get("path_template") or "",
            c["value"], c["source_refs"][0] if c.get("source_refs") else ""))

    # ---- output ----------------------------------------------------------
    def write_outputs(self, result: dict, engagement: Path) -> dict[str, Path]:
        findings = engagement / "findings"
        findings.mkdir(parents=True, exist_ok=True)
        jsonl = findings / "api-surface.jsonl"
        md = findings / "api-surface.md"
        meta = findings / "api-surface.meta.json"
        jsonl.write_text("".join(json.dumps(c, ensure_ascii=False, sort_keys=True) + "\n"
                                 for c in result["candidates"]), encoding="utf-8")
        lines = [
            "# API surface static pre-pass (issue #116)",
            "",
            f"- Input mode: **{result['input_mode']}**",
            f"- Platform: **{result['platform']}**",
            f"- Files scanned: {result['files_scanned']}",
            f"- Candidates: {len(result['candidates'])}",
            f"- SDK inventory used: {result['sdk_inventory_used']}",
            "",
        ]
        if result["warnings"]:
            lines += ["## Coverage warnings", ""] + [f"- {w}" for w in result["warnings"]] + [""]
        if result.get("attribution_notes"):
            lines += ["## Attribution notes", ""] + [f"- {n}" for n in result["attribution_notes"]] + [""]
        groups = [
            ("First-party / unknown endpoints (API-01)", {"API-01"}),
            ("Environment sprawl (API-02)", {"API-02"}),
            ("Protocols / contracts (API-03/API-04)", {"API-03", "API-04"}),
            ("Cloud identifiers & secrets (API-05/API-13..16)", {"API-05", "API-13", "API-14", "API-15", "API-16"}),
            ("Attribution split (API-06)", {"API-06"}),
            ("Object identifiers & trust-boundary candidates (API-07..12, API-17, API-19)", {"API-07", "API-08", "API-09", "API-10", "API-11", "API-12", "API-17", "API-19"}),
            ("Deep-link server surface & error contracts (API-18/API-20)", {"API-18", "API-20"}),
        ]
        for title, rule_ids in groups:
            rows = [c for c in result["candidates"] if c["rule_id"] in rule_ids]
            lines += [f"## {title}", ""]
            if not rows:
                lines += ["No candidates for this group.", ""]
                continue
            lines += ["| Rule | Kind | Value | Host/path | Attribution | Source | Confirm / refute |",
                      "|---|---|---|---|---|---|---|"]
            for c in rows:
                hp = (c.get("host") or "-") + (c.get("path_template") or "")
                source = ", ".join(f"`{r}`" for r in c.get("source_refs", []))
                confirm = f"{c['confirmation_plan']} Refute: {c['refutation']}"
                lines.append(
                    f"| {c['rule_id']} | {c['kind']} | {str(c['value']).replace('|', '\\|')} | "
                    f"{hp.replace('|', '\\|')} | {c.get('attribution') or '-'} "
                    f"({c.get('attribution_confidence') or '-'}) | {source} | {confirm.replace('|', '\\|')} |")
            lines.append("")
        lines.append("Static candidates are leads only; no network request was sent by this pre-pass. "
                     "Any live confirmation requires the host on the engagement scope allow-list and the Phase 4 panel.")
        md.write_text("\n".join(lines) + "\n", encoding="utf-8")
        meta.write_text(json.dumps({
            "input_mode": result["input_mode"],
            "platform": result["platform"],
            "files_scanned": result["files_scanned"],
            "layers_visible": result["layers_visible"],
            "rule_version": result["rules_version"],
            "counts": result["counts"],
            "warnings": result["warnings"],
            "attribution_notes": result["attribution_notes"],
            "sdk_inventory_used": result["sdk_inventory_used"],
            "candidate_count": len(result["candidates"]),
        }, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        return {"jsonl": jsonl, "md": md, "meta": meta}


def suffix_js(display: str) -> bool:
    return Path(display).suffix.lower() in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def scan_target(target: Path, engagement: Path, **kwargs) -> tuple[dict, dict[str, Path]]:
    scanner = SurfaceScanner(target, engagement, **kwargs)
    result = scanner.scan()
    written = scanner.write_outputs(result, engagement)
    return result, written


def run_self_test() -> int:
    failures = 0
    # Build synthetic secret values at runtime so the repository carries no
    # literal that looks like a live credential.
    fake_aws = "AKI" + "AIOSFODNN7EXAMPLE"
    fake_stripe = "sk_" + "live_" + "FAKE1234567890abcdef"
    fake_google = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
    fake_pem = "-----BEGIN " + "PRIVATE KEY-----"

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # ---- Android decompiled fixture ----
        eng = root / "engagement-android"
        src = eng / "decompiled" / "com" / "example"
        src.mkdir(parents=True)
        java = src / "ApiClient.java"
        java.write_text(f'''package com.example;
class ApiClient {{
  String base = "https://api.example.com/v1/users/123?user_id=42";
  String other = "https://api.example.com/v1/users/456";
  String staging = "https://staging.example.com/admin/debug";
  String sdk = "https://app.firebaseio.com/";
  String gql = "https://api.example.com/graphql";
  String ws = "wss://api.example.com/socket";
  String swagger = "https://api.example.com/swagger.json";
  String aws = "{fake_aws}";
  String stripe = "{fake_stripe}";
  String google = "{fake_google}";
  String pem = "{fake_pem}";
  String key = "client_secret = \\"{fake_stripe}\\"";
  void call(@Query("account_id") String accountId, @Field("is_admin") boolean admin, @Field("amount") int amount) {{
    if (isPremiumUser) {{ showAds(false); }}
  }}
  JSONObject o = new JSONObject("{{\\"role\\":\\"user\\",\\"verified\\":true,\\"price\\":10}}");
}}''', encoding="utf-8")
        (eng / "decompiled" / "res" / "raw").mkdir(parents=True)
        (eng / "decompiled" / "res" / "raw" / "config.properties").write_text(
            "api_key=abcd1234efgh5678\n", encoding="utf-8")
        (eng / "decompiled" / "res" / "raw" / "model.json").write_text(
            '{"role":"user","verified":true,"price":10,"account_id":"42"}\n', encoding="utf-8")
        manifest = eng / "decompiled" / "AndroidManifest.xml"
        manifest.write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.mini">
  <application><activity android:name=".Main">
    <intent-filter><data android:scheme="https" android:host="links.example.com" /></intent-filter>
  </activity></application>
</manifest>''', encoding="utf-8")
        result, written = scan_target(eng / "decompiled", eng, first_party=["example.com"])
        rules = {c["rule_id"] for c in result["candidates"]}
        expected = {"API-01", "API-02", "API-03", "API-04", "API-05", "API-06", "API-07",
                    "API-08", "API-09", "API-10", "API-13", "API-15", "API-16", "API-17",
                    "API-18", "API-19"}
        ok = expected <= rules and result["platform"] == "android" and result["input_mode"] == "decompiled-tree"
        print(f"self-test [{'ok' if ok else 'FAIL'}] Android decompiled tree emits endpoint/secret/trust candidates")
        if not ok:
            print("  missing:", sorted(expected - rules), "got:", sorted(rules))
            failures += 1
        jsonl_text = written["jsonl"].read_text(encoding="utf-8")
        md_text = written["md"].read_text(encoding="utf-8")
        ok = (fake_aws not in jsonl_text and fake_aws not in md_text
              and fake_stripe not in jsonl_text and fake_google not in jsonl_text
              and fake_pem not in jsonl_text and "[masked sha256:" in jsonl_text)
        print(f"self-test [{'ok' if ok else 'FAIL'}] secrets are masked in JSONL/MD with digest only")
        if not ok:
            failures += 1
        endpoints = [c for c in result["candidates"] if c["kind"] == "endpoint" and c["host"] == "api.example.com"]
        normalized = {c["value"] for c in endpoints}
        ok = ("https://api.example.com/v1/users/{id}" in normalized
              and sum(1 for c in endpoints if c["value"] == "https://api.example.com/v1/users/{id}") == 1
              and sum(1 for c in result["candidates"] if c["host"] == "app.firebaseio.com" and c["rule_id"] == "API-06") >= 1
              and all(c["attribution"] != "first_party" for c in result["candidates"] if c["host"] == "app.firebaseio.com"))
        print(f"self-test [{'ok' if ok else 'FAIL'}] host/path normalisation, dedupe and SDK attribution split")
        if not ok:
            print("  endpoints:", sorted(normalized))
            failures += 1
        first = jsonl_text
        scan_target(eng / "decompiled", eng, first_party=["example.com"])
        ok = first == written["jsonl"].read_text(encoding="utf-8")
        print(f"self-test [{'ok' if ok else 'FAIL'}] output ordering is deterministic")
        if not ok:
            failures += 1
        meta = json.loads(written["meta"].read_text(encoding="utf-8"))
        ok = (meta["counts"].get("API-01", 0) >= 1 and "layers_visible" in meta
              and meta["warnings"] == [] and meta["sdk_inventory_used"] is False)
        print(f"self-test [{'ok' if ok else 'FAIL'}] meta records counts/layers and warnings only for coverage limits")
        if not ok:
            print(" ", meta)
            failures += 1

        # ---- SDK inventory attribution ----
        inv = root / "sdk-inventory.jsonl"
        inv.write_text(json.dumps({"sdk_name": "AcmeSDK", "domains": ["api.acmesdk.test"]}) + "\n", encoding="utf-8")
        eng_sdk = root / "engagement-sdk"
        (eng_sdk / "decompiled").mkdir(parents=True)
        (eng_sdk / "decompiled" / "A.java").write_text('String u = "https://api.acmesdk.test/v2/items/9";\n', encoding="utf-8")
        result_sdk, _ = scan_target(eng_sdk / "decompiled", eng_sdk, sdk_inventory=inv)
        c = next(x for x in result_sdk["candidates"] if x["host"] == "api.acmesdk.test")
        ok = c["attribution"] == "sdk" and c["attribution_confidence"] == "high" and "AcmeSDK" in c["attribution_basis"] \
            and result_sdk["sdk_inventory_used"] is True
        print(f"self-test [{'ok' if ok else 'FAIL'}] --sdk-inventory raises SDK attribution confidence")
        if not ok:
            print(" ", c)
            failures += 1

        # ---- iOS fixture with plist/associated domains ----
        eng_ios = root / "engagement-ios"
        app = eng_ios / "decompiled" / "Payload" / "Mini.app"
        app.mkdir(parents=True)
        (app / "Info.plist").write_text(
            '<plist><dict><key>CFBundleIdentifier</key><string>com.example.mini</string>'
            '<key>NSAppTransportSecurity</key><dict><key>NSExceptionDomains</key><dict>'
            '<key>api.example.com</key><dict><key>NSIncludesSubdomains</key><true/></dict></dict></dict>'
            '</dict></plist>', encoding="utf-8")
        (app / "Mini.entitlements").write_text(
            '<plist><dict><key>com.apple.developer.associated-domains</key>'
            '<array><string>applinks:links.example.com</string></array></dict></plist>', encoding="utf-8")
        (app / "GoogleService-Info.plist").write_text(
            f'<plist><dict><key>API_KEY</key><string>{fake_google}</string></dict></plist>', encoding="utf-8")
        (app / "App.swift").write_text(
            'let url = URL(string: "https://api.example.com/v2/orders/42")!\n'
            'let cb = "https://app.example.com/callback"\n', encoding="utf-8")
        result_ios, _ = scan_target(eng_ios / "decompiled", eng_ios, first_party=["example.com"])
        rules_ios = {c["rule_id"] for c in result_ios["candidates"]}
        ok = result_ios["platform"] == "ios" and {"API-01", "API-15", "API-18"} <= rules_ios \
            and any(c["host"] == "api.example.com" and c["attribution"] == "first_party" for c in result_ios["candidates"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] iOS tree extracts endpoints, associated-domain surface and masked plist key")
        if not ok:
            print(" ", sorted(rules_ios))
            failures += 1

        # ---- JS target ----
        eng_js = root / "engagement-js"
        (eng_js / "decompiled").mkdir(parents=True)
        (eng_js / "decompiled" / "Main.java").write_text("class Main {}\n", encoding="utf-8")
        jstarget = root / "authored-js"
        jstarget.mkdir()
        (jstarget / "app.js").write_text(
            'const api = "https://api.example.com/v1/orders/77";\n'
            'const gql = "https://api.example.com/graphql";\n'
            'const q = `query GetOrder($id: ID!) { order(id: $id) { id owner } }`;\n'
            'if (user.isPremium) { unlock(); }\n'
            f'const token = "{fake_stripe}";\n', encoding="utf-8")
        result_js, _ = scan_target(eng_js / "decompiled", eng_js, js_targets=[jstarget], first_party=["example.com"])
        rules_js = {c["rule_id"] for c in result_js["candidates"]}
        ok = {"API-01", "API-04", "API-09", "API-13"} <= rules_js and result_js["layers_visible"]["js"]
        print(f"self-test [{'ok' if ok else 'FAIL'}] --js-target extracts JS endpoints/GraphQL/trust/secret candidates")
        if not ok:
            print(" ", sorted(rules_js))
            failures += 1

        # ---- Degraded archive mode ----
        eng_arc = root / "engagement-arc"
        eng_arc.mkdir(parents=True)
        apk = root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary")
            zf.writestr("classes.dex", b"dex\n035\x00")
            zf.writestr("assets/config.js", 'const u = "https://api.example.com/v1/items/1";\n')
        result_arc, written_arc = scan_target(apk, eng_arc, first_party=["example.com"])
        meta_arc = json.loads(written_arc["meta"].read_text(encoding="utf-8"))
        ok = (result_arc["input_mode"] == "degraded-archive"
              and any("degraded archive" in w for w in result_arc["warnings"])
              and any(c["rule_id"] == "API-01" for c in result_arc["candidates"]))
        print(f"self-test [{'ok' if ok else 'FAIL'}] raw archive uses degraded mode with coverage warning")
        if not ok:
            print(" ", result_arc)
            failures += 1

        # ---- Caps ----
        rules = load_rules()
        scanner = SurfaceScanner(eng / "decompiled", eng, rules={**rules, "max_per_rule": 1, "max_total": 2})
        many = [{"rule_id": "API-01", "kind": "endpoint", "attribution": "first_party", "value": f"v{i}",
                 "host": "api.example.com", "path_template": "/", "source_refs": [f"f:{i}"]} for i in range(5)]
        capped = scanner._apply_caps(many)
        ok = len(capped) == 1
        scanner2 = SurfaceScanner(eng / "decompiled", eng, rules={**rules, "max_per_rule": 99, "max_total": 2})
        many2 = [{"rule_id": f"API-{i:02d}", "kind": "endpoint", "attribution": "first_party", "value": f"v{i}",
                  "host": "h", "path_template": "/", "source_refs": [f"f:{i}"]} for i in range(1, 6)]
        ok = ok and len(scanner2._apply_caps(many2)) == 2
        print(f"self-test [{'ok' if ok else 'FAIL'}] per-rule and total caps bound candidate output")
        if not ok:
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", type=Path, help="decompiled tree or raw APK/AAB/IPA")
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--platform", default="auto", choices=["auto", "android", "ios", "both"])
    parser.add_argument("--min-confidence", default="low", choices=["low", "medium", "high"])
    parser.add_argument("--js-target", action="append", type=Path, help="decompiled JS/TS target dir (repeatable)")
    parser.add_argument("--sdk-inventory", type=Path, help="optional findings/sdk-inventory.jsonl for attribution")
    parser.add_argument("--first-party", action="append", default=[], help="explicit first-party host/domain allow-list")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.target or not args.engagement:
        parser.error("pass <decompiled-dir|apk|aab|ipa> --engagement engagement-<slug>/")
    result, written = scan_target(
        args.target.resolve(), args.engagement.resolve(), platform=args.platform,
        min_conf=args.min_confidence, js_targets=args.js_target,
        sdk_inventory=args.sdk_inventory.resolve() if args.sdk_inventory else None,
        first_party=args.first_party)
    print(f"wrote {written['jsonl']} ({len(result['candidates'])} candidate(s)), {written['md']}, "
          f"{written['meta']} [input_mode={result['input_mode']}, warnings={len(result['warnings'])}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
