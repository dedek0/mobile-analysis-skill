#!/usr/bin/env python3
"""Deterministic request-signing / anti-tamper crypto pre-pass (issue #149).

Stdlib-only candidate generator for ADV-82 sub-checks: Java/Kotlin
``javax.crypto`` call sites and key-derivation chains. Candidates are leads for
``network-backend-auditor`` / ``storage-crypto-auditor``; never findings or
verdicts. It always writes ``findings/request-signing.jsonl`` (even when empty),
plus a readable ``.md`` and ``.meta.json``.

Usage:
    python3 scripts/request_signing_scan.py <decompiled-dir|apk|aab|ipa> \
        --engagement engagement-<slug>/ [--platform auto|android|ios|both] \
        [--min-confidence low|medium|high]
    python3 scripts/request_signing_scan.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path

RULES_VERSION = "request-signing-v1"
CONTROL_FAMILY = "request_signing"
REF_IDS = ["ADV-82"]
SOURCE_SUFFIXES = {".java", ".kt", ".kts"}
MAX_FILE_BYTES = 2_000_000
CONF_ORDER = {"low": 0, "medium": 1, "high": 2}
KIND_ORDER = ["hmac_call_site", "key_derivation", "cipher_call_site", "signature_verify_site"]

HMAC_INSTANCE_RE = re.compile(r"\b(?:javax\.crypto\.)?Mac\s*\.\s*getInstance\s*\(", re.IGNORECASE)
HMAC_DECL_RE = re.compile(r"\bMac\s+([A-Za-z_$][\w$]*)")
HMAC_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*=\s*(?:javax\.crypto\.)?Mac\s*\.\s*getInstance\s*\("
)
KEY_DERIVATION_RE = re.compile(
    r"\b(?:SecretKeySpec|PBEKeySpec|KeyGenerator|MessageDigest)\b"
    r"|\b(?:HKDF|PBKDF2)\b",
    re.IGNORECASE,
)
CIPHER_INSTANCE_RE = re.compile(r"\b(?:javax\.crypto\.)?Cipher\s*\.\s*getInstance\s*\(", re.IGNORECASE)
CIPHER_DECL_RE = re.compile(r"\bCipher\s+([A-Za-z_$][\w$]*)")
CIPHER_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*=\s*(?:javax\.crypto\.)?Cipher\s*\.\s*getInstance\s*\("
)
SIGNATURE_RE = re.compile(
    r"\b(?:java\.security\.)?Signature\s*\.\s*getInstance\s*\("
    r"|\b[A-Za-z_$][\w$]*(?:signature|verifier)\w*\s*\.\s*verify\s*\(",
    re.IGNORECASE,
)
QUOTED_RE = re.compile(r"\"([A-Za-z0-9_./+-]{1,80})\"")

RELATED_REFS = {
    "hmac_call_site": ["ADV-82", "CRY-02", "ADV-84"],
    "key_derivation": ["ADV-82", "CRY-02", "CRY-10", "CRY-13", "ADV-84", "ADV-86"],
    "cipher_call_site": ["ADV-82", "CRY-02", "CRY-10", "CRY-13"],
    "signature_verify_site": ["ADV-82", "CRY-10", "ADV-86"],
}
NOTES = {
    "hmac_call_site": "HMAC/request-signing call site; confirm key provenance, replay window/nonce and server-side verification.",
    "key_derivation": "key-derivation/secret-key primitive; trace whether the signing key is hardcoded, device-derived or server-issued.",
    "cipher_call_site": "javax.crypto Cipher call site; confirm anti-tamper/encryption role and key/IV provenance.",
    "signature_verify_site": "signature verification call site; check fail-open handling and client-side-only trust.",
}


def strip_comments_preserve_lines(text: str) -> str:
    """Remove comments without changing 1-based line numbers."""
    def block_repl(match: re.Match) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in match.group(0))

    text = re.sub(r"/\*.*?\*/", block_repl, text, flags=re.DOTALL)
    return re.sub(r"(?<!:)//[^\n]*", "", text)


def ref_for(path: Path | str, target: Path, engagement: Path, line: int | None = None) -> str:
    if isinstance(path, Path):
        try:
            display = path.resolve().relative_to(engagement.resolve()).as_posix()
        except ValueError:
            try:
                display = path.resolve().relative_to(target.resolve()).as_posix()
            except ValueError:
                display = path.name
    else:
        display = path
    return f"{display}:{line}" if line else display


class RequestSigningScanner:
    def __init__(self, target: Path, engagement: Path, platform: str = "auto",
                 min_conf: str = "low"):
        self.target = target
        self.engagement = engagement
        self.requested_platform = platform
        self.min_conf = min_conf
        self.candidates: list[dict] = []
        self.warnings: list[str] = []
        self.files_scanned = 0
        self.input_mode = "decompiled-tree"
        self._platform = platform if platform != "auto" else "android"
        self._seen: set[tuple[str, str]] = set()

    def _candidate(self, kind: str, source_ref: str, value: str, confidence: str,
                   basis: str) -> None:
        if CONF_ORDER.get(confidence, 0) < CONF_ORDER.get(self.min_conf, 0):
            return
        key = (kind, source_ref)
        if key in self._seen:
            return
        self._seen.add(key)
        self.candidates.append({
            "rule_id": "ADV-82",
            "kind": kind,
            "platform": self._platform,
            "value": value,
            "source_ref": source_ref,
            "source_refs": [source_ref],
            "ref_ids": list(REF_IDS),
            "related_refs": list(RELATED_REFS[kind]),
            "control_family": CONTROL_FAMILY,
            "confidence": confidence,
            "confidence_basis": basis,
            "notes": NOTES[kind],
            "confirmation_plan": (
                "Verify the call site and key/derivation chain in decoded source; confirm "
                "server-side verification, replay window and key custody before filing."
            ),
            "refutation": (
                "Server-issued per-request key/nonce plus server-side signature enforcement "
                "closes the client-derived signing path."
            ),
        })

    def _scan_text(self, text: str, display: str) -> None:
        code = strip_comments_preserve_lines(text)
        lines = code.splitlines()
        full = "\n".join(lines)
        hmac_vars = set(HMAC_DECL_RE.findall(full)) | set(HMAC_ASSIGN_RE.findall(full))
        cipher_vars = set(CIPHER_DECL_RE.findall(full)) | set(CIPHER_ASSIGN_RE.findall(full))
        hmac_var_call = (
            re.compile(r"\b(?:" + "|".join(re.escape(v) for v in sorted(hmac_vars)) +
                       r")\s*\.\s*(?:init|update|doFinal)\s*\(")
            if hmac_vars else None
        )
        cipher_var_call = (
            re.compile(r"\b(?:" + "|".join(re.escape(v) for v in sorted(cipher_vars)) +
                       r")\s*\.\s*(?:init|update|doFinal)\s*\(")
            if cipher_vars else None
        )
        for line_no, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("import ", "package ")):
                continue
            # Match patterns on code with string literal contents removed so a
            # logged/remembered string like "Mac.getInstance(...)" is not a call site.
            code_line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
            if not code_line.strip():
                continue
            source_ref = f"{display}:{line_no}"
            hmac_match = HMAC_INSTANCE_RE.search(code_line) or (
                hmac_var_call.search(code_line) if hmac_var_call else None
            )
            if hmac_match:
                quoted = QUOTED_RE.search(line)
                algorithm = quoted.group(1) if quoted and "Hmac" in quoted.group(1) else "HMAC call"
                self._candidate("hmac_call_site", source_ref, algorithm, "high",
                                "explicit javax.crypto.Mac call site")
            key_match = KEY_DERIVATION_RE.search(code_line)
            if key_match:
                token = key_match.group(0)
                if "getInstance" in token:
                    token_match = re.search(
                        r"(SecretKeySpec|PBEKeySpec|KeyGenerator|MessageDigest|HKDF|PBKDF2)",
                        line, re.IGNORECASE)
                    token = token_match.group(1) if token_match else "MessageDigest.getInstance"
                self._candidate("key_derivation", source_ref, token, "medium",
                                "key-derivation/secret-key primitive usage")
            cipher_match = CIPHER_INSTANCE_RE.search(code_line) or (
                cipher_var_call.search(code_line) if cipher_var_call else None
            )
            if cipher_match:
                quoted = QUOTED_RE.search(line)
                algorithm = quoted.group(1) if quoted else "Cipher call"
                self._candidate("cipher_call_site", source_ref, algorithm, "high",
                                "explicit javax.crypto.Cipher call site")
            if SIGNATURE_RE.search(code_line):
                self._candidate("signature_verify_site", source_ref, "Signature verify", "high",
                                "signature verification/initialization call site")

    def _scan_source(self, text: str, display: str) -> None:
        self.files_scanned += 1
        self._scan_text(text, display)

    def _scan_directory(self) -> None:
        files = sorted(
            path for path in self.target.rglob("*")
            if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES
        )
        if not files:
            self.warnings.append("no Java/Kotlin source files found in target directory")
        for path in files:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    self.warnings.append(f"skipped oversized source file: {path.name}")
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                self.warnings.append(f"cannot read {path.name}: {exc}")
                continue
            display = ref_for(path, self.target, self.engagement)
            self._scan_source(text, display)

    def _scan_archive(self) -> None:
        self.input_mode = "degraded-archive"
        scanned = 0
        try:
            with zipfile.ZipFile(self.target) as archive:
                for name in sorted(archive.namelist()):
                    if name.endswith("/") or Path(name).suffix.lower() not in SOURCE_SUFFIXES:
                        continue
                    try:
                        data = archive.read(name)
                    except (KeyError, OSError) as exc:
                        self.warnings.append(f"cannot read archive entry {name}: {exc}")
                        continue
                    if len(data) > MAX_FILE_BYTES:
                        self.warnings.append(f"skipped oversized source entry: {name}")
                        continue
                    self._scan_source(data.decode("utf-8", errors="replace"), name)
                    scanned += 1
        except (zipfile.BadZipFile, OSError) as exc:
            self.warnings.append(f"cannot read archive: {exc}")
        if scanned == 0:
            self.warnings.append(
                "raw archive contains no Java/Kotlin source entries; decompile with jadx "
                "or pass a decompiled tree"
            )

    def scan(self) -> dict:
        if self.target.is_dir():
            self._scan_directory()
        elif self.target.is_file() and zipfile.is_zipfile(self.target):
            self._scan_archive()
        else:
            raise SystemExit(f"error: target not found or not a directory/archive: {self.target}")
        if self.requested_platform != "auto":
            self._platform = self.requested_platform
        else:
            self._platform = "android" if self.files_scanned else "unknown"
        self.candidates.sort(key=lambda c: (
            c["rule_id"], c["kind"], c["source_ref"], c["value"]))
        counts = Counter(c["kind"] for c in self.candidates)
        return {
            "input_mode": self.input_mode,
            "platform": self._platform,
            "files_scanned": self.files_scanned,
            "counts": {kind: counts.get(kind, 0) for kind in KIND_ORDER if counts.get(kind, 0)},
            "warnings": list(dict.fromkeys(self.warnings)),
            "rules_version": RULES_VERSION,
            "control_family": CONTROL_FAMILY,
            "ref_ids": list(REF_IDS),
            "candidates": self.candidates,
        }

    def write_outputs(self, result: dict, engagement: Path) -> dict[str, Path]:
        findings = engagement / "findings"
        findings.mkdir(parents=True, exist_ok=True)
        jsonl = findings / "request-signing.jsonl"
        md = findings / "request-signing.md"
        meta_path = findings / "request-signing.meta.json"
        # Always write JSONL, even when empty, so prompt_builder --candidate never misses it.
        jsonl.write_text(
            "".join(json.dumps(c, ensure_ascii=False, sort_keys=True) + "\n"
                    for c in result["candidates"]),
            encoding="utf-8",
        )
        lines = [
            "# Request-signing / anti-tamper crypto pre-pass (issue #149)",
            "",
            f"- Input mode: **{result['input_mode']}**",
            f"- Platform: **{result['platform']}**",
            f"- Files scanned: {result['files_scanned']}",
            f"- Candidates: {len(result['candidates'])}",
            f"- Control family: `{result['control_family']}`",
            "",
        ]
        if result["warnings"]:
            lines += ["## Coverage warnings", ""] + [f"- {w}" for w in result["warnings"]] + [""]
        if not result["candidates"]:
            lines += ["No request-signing candidates emitted for this input.", ""]
        for kind in KIND_ORDER:
            rows = [c for c in result["candidates"] if c["kind"] == kind]
            if not rows:
                continue
            lines += [f"## {kind}", "",
                      "| Rule | Value | Confidence | Source | Notes |",
                      "|---|---|---|---|---|"]
            for c in rows:
                lines.append(
                    f"| {c['rule_id']} | {c['value'].replace('|', '\\|')} | "
                    f"{c['confidence']} ({c['confidence_basis']}) | "
                    f"`{c['source_ref']}` | {c['notes'].replace('|', '\\|')} |"
                )
            lines.append("")
        lines.append(
            "Candidates are deterministic leads only (control_family=`request_signing`); "
            "verify each cited call site and key-derivation chain in decoded source before filing."
        )
        md.write_text("\n".join(lines) + "\n", encoding="utf-8")
        meta = {
            "input_mode": result["input_mode"],
            "platform": result["platform"],
            "files_scanned": result["files_scanned"],
            "counts": result["counts"],
            "warnings": result["warnings"],
            "rules_version": result["rules_version"],
            "control_family": result["control_family"],
            "ref_ids": result["ref_ids"],
            "candidate_count": len(result["candidates"]),
        }
        meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                             encoding="utf-8")
        return {"jsonl": jsonl, "md": md, "meta": meta_path}


def scan_target(target: Path, engagement: Path, **kwargs) -> tuple[dict, dict[str, Path]]:
    scanner = RequestSigningScanner(target, engagement, **kwargs)
    result = scanner.scan()
    written = scanner.write_outputs(result, engagement)
    return result, written


def run_self_test() -> int:
    failures = 0
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "decompiled"
        pkg = src / "com" / "example" / "signing"
        pkg.mkdir(parents=True)
        (pkg / "SigningClient.java").write_text(
            "package com.example.signing;\n"
            "import javax.crypto.Mac;\n"
            "import javax.crypto.spec.SecretKeySpec;\n"
            "import java.security.MessageDigest;\n"
            "class SigningClient {\n"
            "  byte[] sign(byte[] payload, byte[] seed) throws Exception {\n"
            "    byte[] derived = MessageDigest.getInstance(\"SHA-256\").digest(seed);\n"
            "    SecretKeySpec key = new SecretKeySpec(derived, \"HmacSHA256\");\n"
            "    Mac mac = Mac.getInstance(\"HmacSHA256\");\n"
            "    mac.init(key);\n"
            "    mac.update(payload);\n"
            "    return mac.doFinal();\n"
            "  }\n"
            "  byte[] signSecond(byte[] payload, byte[] seed) throws Exception {\n"
            "    SecretKeySpec key = new SecretKeySpec(seed, \"HmacSHA1\");\n"
            "    Mac second = Mac.getInstance(\"HmacSHA1\");\n"
            "    second.init(key);\n"
            "    second.update(payload);\n"
            "    return second.doFinal();\n"
            "  }\n"
            "  // Mac.getInstance(\"HmacSHA256\") in a comment must not be a candidate\n"
            "}\n",
            encoding="utf-8",
        )
        eng = root / "engagement-selftest"
        result, written = scan_target(src, eng)
        counts = result["counts"]
        ok = (counts.get("hmac_call_site") == 8
              and counts.get("key_derivation") == 3
              and len(result["candidates"]) == 11
              and all(c["rule_id"] == "ADV-82" and c["control_family"] == "request_signing"
                      for c in result["candidates"])
              and not any(c["source_ref"].endswith(":21") for c in result["candidates"])
              and written["jsonl"].is_file() and written["meta"].is_file())
        print(f"self-test [{'ok' if ok else 'FAIL'}] detects HMAC call sites (including second use) and key-derivation chains")
        if not ok:
            print(" ", counts)
            failures += 1

        first = written["jsonl"].read_text(encoding="utf-8")
        scan_target(src, eng)
        ok = first == written["jsonl"].read_text(encoding="utf-8")
        print(f"self-test [{'ok' if ok else 'FAIL'}] candidate ordering is deterministic")
        if not ok:
            failures += 1

        empty_dir = root / "empty"
        empty_dir.mkdir()
        result_empty, written_empty = scan_target(empty_dir, eng)
        ok = (written_empty["jsonl"].read_text(encoding="utf-8") == ""
              and result_empty["candidates"] == []
              and any("no Java/Kotlin" in w for w in result_empty["warnings"]))
        print(f"self-test [{'ok' if ok else 'FAIL'}] empty input still writes an empty JSONL with a coverage warning")
        if not ok:
            failures += 1

        high, _ = scan_target(src, eng, min_conf="high")
        ok = high["counts"].get("key_derivation") is None and high["counts"].get("hmac_call_site") == 8
        print(f"self-test [{'ok' if ok else 'FAIL'}] --min-confidence filters medium-confidence derivation leads")
        if not ok:
            failures += 1

        archive = root / "raw.apk"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00")
        result_arc, _ = scan_target(archive, eng)
        ok = (result_arc["input_mode"] == "degraded-archive"
              and result_arc["candidates"] == []
              and any("raw archive contains no Java/Kotlin" in w for w in result_arc["warnings"]))
        print(f"self-test [{'ok' if ok else 'FAIL'}] raw archive with no source entries reports a degraded warning")
        if not ok:
            failures += 1
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", type=Path, help="decompiled tree or raw APK/AAB/IPA")
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--platform", default="auto", choices=["auto", "android", "ios", "both"])
    parser.add_argument("--min-confidence", default="low", choices=["low", "medium", "high"])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.target or not args.engagement:
        parser.error("pass <decompiled-dir|apk|aab|ipa> --engagement engagement-<slug>/")
    result, written = scan_target(
        args.target.resolve(), args.engagement.resolve(),
        platform=args.platform, min_conf=args.min_confidence)
    print(f"wrote {written['jsonl']} ({len(result['candidates'])} candidate(s)), "
          f"{written['md']}, {written['meta']} [input_mode={result['input_mode']}, "
          f"warnings={len(result['warnings'])}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
