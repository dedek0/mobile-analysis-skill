#!/usr/bin/env python3
"""Deterministic ELF inventory / fingerprint pre-pass for native-lib-recon (issue #46).

This is a *candidate generator*, not a verdict. It inventories the native
libraries in an APK/AAB/IPA or a decompiled tree, parses ELF headers/sections with
the standard library, records hardening, symbols, JNI surface, prioritised
strings and vendor/stack fingerprints, and emits risk tags. Every fingerprint and
tag has confidence and evidence; a hardcoded key or weak-crypto claim still needs
the live code path before it becomes a finding.

Usage:
    python3 elf_fingerprint.py <apk|aab|ipa|decompiled-dir|lib.so> \
        --engagement engagement-<slug>/ [--min-confidence low|medium|high]
    python3 elf_fingerprint.py --self-test

Outputs into ``<engagement>/findings/``:
    native-libs.jsonl       one inventory record per unique library (deduped by sha256)
    native-libs.md          human-readable inventory and per-library notes
    native-libs.meta.json   input mode, ABI counts, degraded-input warnings

Only ELF is parsed. Mach-O (iOS .dylib / app binaries) is recorded as skipped
with a warning: this bundle's MVP does not claim to analyse it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

RULES_PATH = Path(__file__).resolve().parent / "elf_rules.json"

MAX_LIBRARY_BYTES = 256 * 1024 * 1024
MAX_STRING_SCAN_BYTES = 32 * 1024 * 1024
MAX_STRINGS = 40000
SNIPPET_MAX = 160

CONF_ORDER = {"low": 0, "medium": 1, "high": 2}

EM_NAMES = {
    3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
    62: "x86-64", 183: "AArch64", 243: "RISC-V",
}
ET_NAMES = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHN_UNDEF = 0

DT_NEEDED = 1
DT_SONAME = 14
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
BUILD_PATH = re.compile(r"(?:/home/|/Users/|/build/|/workspace/|/mnt/|jenkins|[A-Za-z]:\\\\)[^\s\"'<>]{3,120}")
URL = re.compile(r"https?://[^\s\"'<>]{4,160}")
DOMAIN = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|co|br|cn|ru|xyz|me|info|cloud|site))\b", re.I)
VERSION = re.compile(r"(?:OpenSSL|BoringSSL|mbedTLS|libsodium|FFmpeg|WebRTC|SQLCipher|OpenCV|TensorFlow)[^\n]{0,24}?\d+\.\d+(?:\.\d+)?", re.I)
COMPILER = re.compile(r"(?:clang version|Android \([^)]*\) clang|GCC: \(|rustc \d|NDK|Go build)", re.I)
LICENSE = re.compile(r"(?:Copyright|Licensed under|SPDX-License-Identifier|Apache License|MIT License)", re.I)


class ElfError(ValueError):
    pass


# --------------------------------------------------------------------------- #
# rules
# --------------------------------------------------------------------------- #

def load_rules(path: Path = RULES_PATH) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    for rule in data.get("fingerprints", []):
        rule.setdefault("tokens", [])
    for rule in data.get("risk_signals", []):
        rule.setdefault("tokens", [])
    return data


# --------------------------------------------------------------------------- #
# ELF parsing (stdlib only)
# --------------------------------------------------------------------------- #

def _cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


def parse_elf(data: bytes) -> dict:
    """Parse enough ELF to inventory a shared object; raises ElfError on bad input."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ElfError("not an ELF file")
    elf_class = data[4]
    endian = data[5]
    if elf_class not in (1, 2) or endian not in (1, 2):
        raise ElfError("unsupported ELF class/endianness")
    e = "<" if endian == 1 else ">"
    if elf_class == 2:
        header = struct.unpack_from(e + "16sHHIQQQIHHHHHH", data, 0)
    else:
        header = struct.unpack_from(e + "16sHHIIIIIHHHHHH", data, 0)
    (_, e_type, e_machine, _e_version, _e_entry, e_phoff, e_shoff, e_flags,
     _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = header

    sections = []
    if e_shoff and e_shnum:
        for index in range(e_shnum):
            offset = e_shoff + index * e_shentsize
            try:
                if elf_class == 2:
                    (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                     sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(e + "IIQQQQIIQQ", data, offset)
                else:
                    (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                     sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(e + "IIIIIIIIII", data, offset)
            except struct.error:
                break
            sections.append({
                "name_off": sh_name, "type": sh_type, "flags": sh_flags, "addr": sh_addr,
                "offset": sh_offset, "size": sh_size, "link": sh_link, "info": sh_info,
                "align": sh_addralign, "entsize": sh_entsize,
            })
    shstr = b""
    if 0 <= e_shstrndx < len(sections):
        sec = sections[e_shstrndx]
        shstr = data[sec["offset"]:sec["offset"] + sec["size"]]
    for sec in sections:
        sec["name"] = _cstr(shstr, sec["name_off"])
    by_name = {sec["name"]: sec for sec in sections}

    phdrs = []
    if e_phoff and e_phnum:
        for index in range(e_phnum):
            offset = e_phoff + index * e_phentsize
            try:
                if elf_class == 2:
                    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                        e + "IIQQQQQQ", data, offset)
                else:
                    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                        e + "IIIIIIII", data, offset)
            except struct.error:
                break
            phdrs.append({"type": p_type, "flags": p_flags, "offset": p_offset,
                          "filesz": p_filesz, "memsz": p_memsz})

    dynstr = b""
    if ".dynstr" in by_name:
        sec = by_name[".dynstr"]
        dynstr = data[sec["offset"]:sec["offset"] + sec["size"]]
    elif ".strtab" in by_name:
        sec = by_name[".strtab"]
        dynstr = data[sec["offset"]:sec["offset"] + sec["size"]]

    all_symbols: list[str] = []
    exported: list[str] = []
    if ".dynsym" in by_name:
        sec = by_name[".dynsym"]
        entsize = sec["entsize"] or (24 if elf_class == 2 else 16)
        count = sec["size"] // entsize if entsize else 0
        for index in range(count):
            offset = sec["offset"] + index * entsize
            try:
                if elf_class == 2:
                    st_name, st_info, st_other, st_shndx, _value, _size = struct.unpack_from(e + "IBBHQQ", data, offset)
                else:
                    st_name, _value, _size, st_info, st_other, st_shndx = struct.unpack_from(e + "IIIBBH", data, offset)
            except struct.error:
                break
            name = _cstr(dynstr, st_name)
            if not name:
                continue
            all_symbols.append(name)
            bind = st_info >> 4
            visibility = st_other & 0x3
            if st_shndx != SHN_UNDEF and bind in (1, 2) and visibility in (0, 3):
                exported.append(name)

    dynamic: list[tuple[int, int]] = []
    if ".dynamic" in by_name:
        sec = by_name[".dynamic"]
        entsize = sec["entsize"] or (16 if elf_class == 2 else 8)
        count = sec["size"] // entsize if entsize else 0
        for index in range(count):
            offset = sec["offset"] + index * entsize
            try:
                tag, value = struct.unpack_from(e + ("QQ" if elf_class == 2 else "II"), data, offset)
            except struct.error:
                break
            if tag == 0:
                break
            dynamic.append((tag, value))

    def dyn_values(tag: int) -> list[str]:
        return [_cstr(dynstr, value) for t, value in dynamic if t == tag and value]

    flags = next((value for tag, value in dynamic if tag == DT_FLAGS), 0)
    flags_1 = next((value for tag, value in dynamic if tag == DT_FLAGS_1), 0)
    bind_now = any(tag == DT_BIND_NOW for tag, _ in dynamic) or bool(flags & DF_BIND_NOW) or bool(flags_1 & DF_1_NOW)

    has_interp = any(p["type"] == PT_INTERP for p in phdrs)
    gnu_stack = next((p for p in phdrs if p["type"] == PT_GNU_STACK), None)
    nx = None if gnu_stack is None else not bool(gnu_stack["flags"] & 1)
    relro = any(p["type"] == PT_GNU_RELRO for p in phdrs)

    build_id = None
    note = by_name.get(".note.gnu.build-id")
    if note:
        blob = data[note["offset"]:note["offset"] + note["size"]]
        try:
            namesz, descsz, ntype = struct.unpack_from(e + "III", blob, 0)
            name = blob[12:12 + namesz].rstrip(b"\x00")
            desc = blob[12 + ((namesz + 3) & ~3):][:descsz]
            if name == b"GNU" and ntype == 3 and desc:
                build_id = desc.hex()
        except struct.error:
            pass

    soname = (dyn_values(DT_SONAME) or [""])[0]
    needed = [v for v in dyn_values(DT_NEEDED) if v]
    rpath = dyn_values(DT_RPATH)
    runpath_only = dyn_values(DT_RUNPATH)
    runpath = rpath + runpath_only

    strings = _strings(data)
    joined = "\n".join(strings[:MAX_STRINGS])
    canary = "__stack_chk_fail" in all_symbols or "__stack_chk_fail" in joined
    fortify = sorted({s for s in all_symbols if s.startswith("__") and s.endswith("_chk")})
    jni = sorted({s for s in all_symbols if s.startswith("Java_") or s in {"JNI_OnLoad", "JNI_OnUnload"}})

    return {
        "class": "ELF64" if elf_class == 2 else "ELF32",
        "endian": "little" if endian == 1 else "big",
        "machine": EM_NAMES.get(e_machine, f"EM_{e_machine}"),
        "type": ET_NAMES.get(e_type, f"ET_{e_type}"),
        "pie": (e_type == 3 and has_interp) if e_type in (2, 3) else None,
        "nx": nx,
        "relro": relro,
        "bind_now": bind_now,
        "canary": canary,
        "fortify": bool(fortify),
        "fortify_symbols": fortify[:8],
        "stripped": ".symtab" not in by_name,
        "build_id": build_id,
        "soname": soname,
        "needed": sorted(set(needed)),
        "rpath": sorted(set(rpath)),
        "runpath": sorted(set(runpath_only)),
        "runpath_all": sorted(set(runpath)),
        "exported_symbols": len(exported),
        "exported_sample": exported[:30],
        "jni_entrypoints": jni[:20],
        "has_jni_onload": "JNI_OnLoad" in all_symbols,
        "has_sections": bool(sections),
        "e_flags": e_flags,
        "_all_symbols": all_symbols,
        "_strings": strings,
    }


def _strings(data: bytes) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for match in PRINTABLE.finditer(data[:MAX_STRING_SCAN_BYTES]):
        value = match.group().decode("latin-1")
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
        if len(out) >= MAX_STRINGS:
            break
    return out


def classify_strings(strings: list[str]) -> dict:
    joined = "\n".join(strings)
    build_paths = sorted({m.group(0) for m in BUILD_PATH.finditer(joined)})[:8]
    urls = sorted({m.group(0) for m in URL.finditer(joined)})[:12]
    domains = sorted({m.group(1).lower() for m in DOMAIN.finditer(joined)})[:15]
    versions = sorted({m.group(0).strip() for m in VERSION.finditer(joined)})[:8]
    compilers = sorted({m.group(0).strip() for m in COMPILER.finditer(joined)})[:6]
    licenses = sorted({s.strip()[:SNIPPET_MAX] for s in strings if LICENSE.search(s)})[:5]
    return {
        "build_paths": build_paths,
        "urls": urls,
        "domains": domains,
        "versions": versions,
        "toolchain": compilers,
        "licenses": licenses,
    }


# --------------------------------------------------------------------------- #
# fingerprints
# --------------------------------------------------------------------------- #

def match_fingerprints(elf: dict, paths: list[str], rules: dict) -> list[dict]:
    symbols = set(elf["_all_symbols"])
    soname = elf["soname"]
    strings = elf["_strings"]
    haystack = "\n".join([soname, *paths, *elf["_all_symbols"][:2000], *strings[:20000]]).lower()
    found: list[dict] = []
    for rule in rules.get("fingerprints", []):
        evidence: list[dict] = []
        kinds: set[str] = set()
        for token in rule["tokens"]:
            low = token.lower()
            if not low:
                continue
            hit_kind = None
            if low in soname.lower() or any(low in Path(p).name.lower() for p in paths):
                hit_kind = "soname" if low in soname.lower() else "path"
            elif token in symbols or any(token in s for s in symbols):
                hit_kind = "symbol"
            elif low in haystack:
                hit_kind = "string"
            if hit_kind and hit_kind not in {e["kind"] for e in evidence}:
                evidence.append({"kind": hit_kind, "value": token[:SNIPPET_MAX]})
                kinds.add(hit_kind)
            if len(evidence) >= 4:
                break
        if not evidence:
            continue
        confidence = rule.get("confidence", "low")
        if confidence == "high" and len(kinds) == 1 and next(iter(kinds)) == "string":
            confidence = "medium"
        found.append({
            "id": rule["id"],
            "name": rule["name"],
            "vendor": rule.get("vendor"),
            "stack": rule.get("stack"),
            "confidence": confidence,
            "evidence": evidence,
            "hint": rule.get("hint", ""),
        })
    order = {"high": 2, "medium": 1, "low": 0}
    found.sort(key=lambda f: order.get(f["confidence"], 0), reverse=True)
    return found


def match_risk_signals(data: bytes, elf: dict, rules: dict) -> list[dict]:
    symbols = set(elf["_all_symbols"])
    joined = "\n".join(elf["_strings"][:20000])
    found: list[dict] = []
    for rule in rules.get("risk_signals", []):
        evidence: list[str] = []
        if rule.get("hex"):
            try:
                needle = bytes.fromhex(rule["hex"])
            except ValueError:
                needle = b""
            offset = data.find(needle) if needle else -1
            if offset >= 0:
                evidence.append(f"bytes@0x{offset:x}")
        if rule.get("text"):
            if rule["text"].lower() in joined.lower():
                evidence.append(f"string:{rule['text'][:SNIPPET_MAX]}")
        if rule.get("tokens"):
            symbol_only = rule["id"] in {"process-exec", "dynamic-load"}
            for token in rule["tokens"]:
                if token in symbols:
                    evidence.append(f"symbol:{token}")
                elif not symbol_only and token.lower() in joined.lower():
                    evidence.append(f"string:{token}")
                if len(evidence) >= 3:
                    break
        if not evidence:
            continue
        found.append({
            "id": rule["id"],
            "label": rule["label"],
            "tag": rule.get("tag", "risk"),
            "confidence": rule.get("confidence", "low"),
            "evidence": evidence,
            "hint": rule.get("hint", ""),
        })
    return found


# --------------------------------------------------------------------------- #
# inventory
# --------------------------------------------------------------------------- #

def _abi_of(path: str) -> str:
    match = re.search(r"(?:^|/)lib/([^/]+)/[^/]+\.so$", path)
    if match:
        return match.group(1)
    return "unknown"


def iter_libraries(target: Path) -> tuple[list[tuple[str, bytes]], str, list[str]]:
    """Return [(entry path, bytes)], input mode and warnings."""
    warnings: list[str] = []
    target = target.resolve()
    if target.is_file() and target.suffix.lower() not in {".apk", ".aab", ".ipa", ".zip"}:
        if target.stat().st_size > MAX_LIBRARY_BYTES:
            return [], "single-library", [f"library exceeds {MAX_LIBRARY_BYTES} bytes: {target.name}"]
        return [(target.name, target.read_bytes())], "single-library", warnings
    if target.is_dir():
        libs: list[tuple[str, bytes]] = []
        for path in sorted(target.rglob("*.so")):
            rel = path.relative_to(target).as_posix()
            try:
                if path.stat().st_size > MAX_LIBRARY_BYTES:
                    warnings.append(f"skipped oversized library: {rel}")
                    continue
                libs.append((rel, path.read_bytes()))
            except OSError as exc:
                warnings.append(f"cannot read {rel}: {exc}")
        return libs, "decompiled-tree", warnings
    if target.suffix.lower() in {".apk", ".aab", ".ipa", ".zip"}:
        libs = []
        try:
            with zipfile.ZipFile(target) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    name = info.filename
                    if not name.lower().endswith(".so"):
                        if name.endswith((".dylib", ".a")) or "Frameworks/" in name:
                            warnings.append(f"non-ELF native artifact (Mach-O/static lib) skipped (out of MVP scope): {name}")
                        continue
                    if info.file_size > MAX_LIBRARY_BYTES:
                        warnings.append(f"skipped oversized library: {name}")
                        continue
                    libs.append((name, zf.read(info)))
        except (zipfile.BadZipFile, OSError) as exc:
            raise SystemExit(f"error: cannot open archive {target}: {exc}") from exc
        return libs, "raw-archive", warnings
    raise SystemExit(f"error: unsupported target (want .so/.apk/.aab/.ipa or a directory): {target}")


SYSTEM_LIBS = {
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libandroid.so", "libstdc++.so",
    "libc++_shared.so", "libc++.so", "libz.so", "libEGL.so", "libGLESv2.so",
    "libGLESv3.so", "libOpenSLES.so", "libmediandk.so", "libjnigraphics.so",
    "libsqlite.so", "libnativewindow.so", "libvulkan.so", "libaaudio.so",
    "libcamera2ndk.so", "libneuralnetworks.so", "libsync.so", "libbsd.so",
    "libutils.so", "libcutils.so", "libhardware.so", "libhidlbase.so",
    "libbinder.so", "libui.so", "libgui.so", "libinput.so", "libcrypto.so",
    "libssl.so", "libharfbuzz_ng.so", "libpng.so", "libjpeg.so", "libexpat.so",
}
WRITABLE_PREFIXES = ("/data/local", "/data/tmp", "/sdcard", "/storage", "/mnt",
                     "/tmp", "/var/tmp", "/data/data")


def load_order_signals(elf: dict, known_libs: set[str] | None = None) -> list[dict]:
    """Structured load-order / dynamic-linker risk candidates (issue #75)."""
    known_libs = known_libs or set()
    signals: list[dict] = []

    def add(signal_id: str, dt_tag: str, value: str, confidence: str, hint: str) -> None:
        signals.append({
            "id": signal_id,
            "tag": "load-order",
            "confidence": confidence,
            "dt_tag": dt_tag,
            "value": value,
            "evidence": [{"dt_tag": dt_tag, "value": value}],
            "hint": hint,
        })

    for dt_tag, values in (("DT_RPATH", elf.get("rpath", [])),
                           ("DT_RUNPATH", elf.get("runpath", []))):
        for value in values:
            relative = not str(value).startswith("/")
            writable = any(str(value).startswith(prefix) for prefix in WRITABLE_PREFIXES)
            if relative:
                add("relative-runpath", dt_tag, value, "medium",
                    "Relative RPATH/RUNPATH can resolve libraries from a writable cwd; "
                    "verify the loader namespace and load order on device (ELF-04).")
            if writable:
                add("writable-runpath", dt_tag, value, "medium",
                    "RPATH/RUNPATH points at a writable/user-controlled location; "
                    "attempt library planting only on an authorized test build (ELF-04).")
    if not elf.get("relro"):
        add("missing-relro", "PT_GNU_RELRO", "absent", "low",
            "No PT_GNU_RELRO segment; pair with a memory-corruption path before reporting (ELF-02).")
    if not elf.get("bind_now"):
        add("missing-bind-now", "DT_FLAGS/DF_BIND_NOW", "absent", "low",
            "Lazy binding (no BIND_NOW); hardening candidate only unless a GOT overwrite path exists (ELF-02).")
    for needed in elf.get("needed", []):
        if "/" in needed or (needed not in SYSTEM_LIBS and needed not in known_libs):
            add("unexpected-needed", "DT_NEEDED", needed, "low",
                "Dependency outside the platform/app lib directories or absent from the inventory; "
                "verify it ships in the artifact and its loader namespace (ELF-04/15/19).")
    return signals


def inventory(target: Path, rules: dict) -> dict:
    libs, input_mode, warnings = iter_libraries(target)
    parsed: list[dict] = []
    skipped: list[str] = []
    for rel, data in libs:
        try:
            elf = parse_elf(data)
        except ElfError as exc:
            skipped.append(f"{rel}: {exc}")
            continue
        abi = _abi_of(rel)
        paths = [rel]
        entry = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "abis": [abi],
            "paths": paths,
            "elf": {k: v for k, v in elf.items() if not k.startswith("_")},
            "strings": classify_strings(elf["_strings"]),
            "fingerprints": match_fingerprints(elf, paths, rules),
            "risk_tags": match_risk_signals(data, elf, rules),
            "_elf": elf,
        }
        parsed.append(entry)
    if skipped:
        warnings.extend(skipped[:10])

    # Dedupe by sha256 across ABIs; one inventory record per unique library.
    unique: dict[str, dict] = {}
    for entry in parsed:
        key = entry["sha256"]
        if key in unique:
            existing = unique[key]
            existing["abis"] = sorted(set(existing["abis"]) | set(entry["abis"]))
            existing["paths"] = sorted(set(existing["paths"]) | set(entry["paths"]))
            continue
        entry["_elf"] = entry["_elf"]
        unique[key] = entry

    records: list[dict] = []
    for index, entry in enumerate(sorted(unique.values(), key=lambda e: (e["elf"]["soname"] or "", e["paths"][0])), 1):
        elf = entry.pop("_elf")
        entry["library_id"] = f"LIB-{index:04d}"
        entry["soname"] = elf["soname"] or Path(entry["paths"][0]).name
        entry["jni_entrypoints"] = elf["jni_entrypoints"]
        entry["has_jni_onload"] = elf["has_jni_onload"]
        entry["exported_symbols"] = elf["exported_symbols"]
        known_libs = {r.get("soname") for r in records if r.get("soname")}
        known_libs |= {Path(p).name for r in records for p in r.get("paths", [])}
        # Include the current record in the known set.
        known_libs.add(entry["soname"])
        known_libs |= {Path(p).name for p in entry.get("paths", [])}
        entry["load_order"] = {
            "rpath": elf.get("rpath", []),
            "runpath": elf.get("runpath", []),
            "needed": elf.get("needed", []),
            "namespace_isolation": "unknown",
            "signals": load_order_signals(elf, known_libs),
        }
        entry["warnings"] = []
        if entry["load_order"]["signals"]:
            entry["warnings"].append(
                "load-order/hardening candidates present (see load_order.signals); "
                "namespace isolation is not statically detectable from ELF alone")
        if not elf["has_sections"]:
            entry["warnings"].append("no section headers: hardening/symbols partially degraded")
        if not elf["soname"]:
            entry["warnings"].append("no DT_SONAME: name taken from the file path")
        records.append(entry)

    by_abi: Counter = Counter()
    for record in records:
        for abi in record["abis"]:
            by_abi[abi] += 1
    return {
        "target": str(target.resolve()),
        "input_mode": input_mode,
        "libraries_found": len(libs),
        "libraries_unique": len(records),
        "skipped": skipped,
        "warnings": warnings,
        "by_abi": dict(sorted(by_abi.items())),
        "records": records,
    }


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #

def _fmt_bool(value: object) -> str:
    return "yes" if value is True else ("no" if value is False else "?")


def write_outputs(engagement: Path, result: dict, min_confidence: str) -> tuple[list[dict], Path, Path, Path]:
    findings = engagement / "findings"
    findings.mkdir(parents=True, exist_ok=True)
    floor = CONF_ORDER[min_confidence]
    records = []
    for record in result["records"]:
        record = dict(record)
        record["fingerprints"] = [f for f in record["fingerprints"] if CONF_ORDER[f["confidence"]] >= floor]
        record["risk_tags"] = [r for r in record["risk_tags"] if CONF_ORDER[r["confidence"]] >= floor]
        records.append(record)

    jsonl = findings / "native-libs.jsonl"
    with open(jsonl, "w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    md = findings / "native-libs.md"
    lines = [
        "# Native library inventory",
        "",
        f"- Input: `{result['target']}`",
        f"- Input mode: **{result['input_mode']}**",
        f"- Native libraries found: {result['libraries_found']} (unique: {len(records)})",
        f"- ABIs: {', '.join(f'{k} ({v})' for k, v in result['by_abi'].items()) or 'none'}",
        f"- Min confidence: {min_confidence}",
        "",
        "Fingerprints and risk tags are **candidates with evidence**, not findings. ",
        "Vendor/stack attribution is not a vulnerability; a key or weak-crypto claim ",
        "needs the live code path (see `references/finding-guide.md`).",
        "",
    ]
    if result["warnings"] or result["skipped"]:
        lines.append("## Coverage warnings")
        lines.append("")
        for warning in result["warnings"]:
            lines.append(f"- {warning}")
        lines.append("")
    if any((r.get("load_order") or {}).get("signals") for r in records):
        lines.append("## Load-order coverage notes")
        lines.append("")
        lines.append("- Load-order/hardening signals are candidates with DT evidence, not findings; "
                     "namespace isolation is not detectable from ELF alone and needs device/loader verification.")
        lines.append("")
    if not records:
        lines.append("No ELF libraries were found or parsed. This does not prove the app has no native code.")
        lines.append("")
    else:
        lines.append("| id | soname | ABIs | size | NX | RELRO | BIND_NOW | canary | FORTIFY | stack/vendor | risks |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
        for record in records:
            elf = record["elf"]
            stacks = ", ".join(f"{f['name']} ({f['confidence']})" for f in record["fingerprints"][:3]) or "unknown"
            load_order_ids = [s["id"] for s in (record.get("load_order") or {}).get("signals", [])]
            risks = ", ".join(([r["id"] for r in record["risk_tags"]] + load_order_ids)[:4]) or "—"
            lines.append(
                f"| {record['library_id']} | `{record['soname']}` | {', '.join(record['abis'])} | "
                f"{record['size']} | {_fmt_bool(elf['nx'])} | {elf['relro']} | "
                f"{_fmt_bool(elf['bind_now'])} | {_fmt_bool(elf['canary'])} | "
                f"{_fmt_bool(elf['fortify'])} | {stacks} | {risks} |"
            )
        lines.append("")
        for record in records:
            elf = record["elf"]
            lines.append(f"## {record['library_id']} — `{record['soname']}`")
            lines.append("")
            lines.append(f"- Paths: {', '.join(f'`{p}`' for p in record['paths'])}")
            lines.append(f"- SHA-256: `{record['sha256']}`")
            lines.append(f"- ELF: {elf['class']} {elf['machine']} {elf['type']}, "
                         f"PIE={_fmt_bool(elf['pie'])}, stripped={_fmt_bool(elf['stripped'])}, "
                         f"build-id={elf['build_id'] or '—'}")
            lines.append(f"- NEEDED: {', '.join(elf['needed']) or '—'}")
            lines.append(f"- RUNPATH: {', '.join(elf['runpath']) or '—'}")
            lines.append(f"- Exported symbols: {record['exported_symbols']}; JNI_OnLoad: {_fmt_bool(record['has_jni_onload'])}")
            if record["jni_entrypoints"]:
                lines.append(f"- JNI entrypoints: {', '.join(f'`{s}`' for s in record['jni_entrypoints'])}")
            if record["fingerprints"]:
                lines.append("- Fingerprints:")
                for fp in record["fingerprints"]:
                    evidence = ", ".join(f"{e['kind']}={e['value']}" for e in fp["evidence"])
                    lines.append(f"  - **{fp['name']}** ({fp['vendor'] or 'unknown vendor'}, "
                                 f"{fp['confidence']}): {evidence}. {fp['hint']}")
            if record["risk_tags"] or (record.get("load_order") or {}).get("signals"):
                lines.append("- Risk tags:")
                for risk in record["risk_tags"]:
                    lines.append(f"  - **{risk['label']}** ({risk['confidence']}): "
                                 f"{', '.join(risk['evidence'])}. {risk['hint']}")
                for signal in (record.get("load_order") or {}).get("signals", []):
                    lines.append(f"  - **{signal['id']}** ({signal['confidence']}, "
                                 f"{signal['dt_tag']}={signal['value']}): {signal['hint']}")
            strings = record["strings"]
            if any(strings.values()):
                lines.append("- Prioritised strings:")
                for key in ("build_paths", "toolchain", "versions", "urls", "domains", "licenses"):
                    if strings[key]:
                        lines.append(f"  - {key}: {', '.join(strings[key][:6])}")
            for warning in record["warnings"]:
                lines.append(f"- Warning: {warning}")
            lines.append("")
    md.write_text("\n".join(lines), encoding="utf-8")

    meta = findings / "native-libs.meta.json"
    meta.write_text(json.dumps({
        "target": result["target"],
        "input_mode": result["input_mode"],
        "libraries_found": result["libraries_found"],
        "libraries_unique": len(records),
        "by_abi": result["by_abi"],
        "min_confidence": min_confidence,
        "warnings": result["warnings"],
        "skipped": result["skipped"],
        "load_order_signal_count": sum(
            len((r.get("load_order") or {}).get("signals", [])) for r in records),
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return records, jsonl, md, meta


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

def _build_elf64(runpath: str = "/home/builder/ndk/toolchains/llvm",
                 tiny_runpath: str | None = None,
                 bind_now: bool = True, relro: bool = True,
                 needed_name: str = "libc.so") -> bytes:
    """Build a small but structurally valid ELF64 shared object for the self-test."""
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehsize, phentsize, shentsize = 64, 56, 64
    phnum = 2

    dynstr = bytearray(b"\x00")

    def add_name(value: str) -> int:
        offset = len(dynstr)
        dynstr.extend(value.encode() + b"\x00")
        return offset

    soname_off = add_name("libdemo.so")
    needed_off = add_name(needed_name)
    jni_off = add_name("JNI_OnLoad")
    java_off = add_name("Java_com_example_Native_do")
    canary_off = add_name("__stack_chk_fail")
    fortify_off = add_name("__memcpy_chk")
    runpath_off = add_name(runpath)
    tiny_runpath_off = add_name(tiny_runpath) if tiny_runpath else None
    ssl_off = add_name("SSL_CTX_set_verify")

    def sym(name_off: int, shndx: int) -> bytes:
        return struct.pack("<IBBHQQ", name_off, 0x12, 0x00, shndx, 0x1000, 0x10)

    dynsym = (
        b"\x00" * 24
        + sym(jni_off, 4) + sym(java_off, 4) + sym(canary_off, 4)
        + sym(fortify_off, 4) + sym(ssl_off, 0)
    )
    dynamic_tags = [(DT_NEEDED, needed_off), (DT_SONAME, soname_off),
                    (DT_FLAGS, DF_BIND_NOW if bind_now else 0)]
    if tiny_runpath_off is not None:
        dynamic_tags.append((DT_RPATH, tiny_runpath_off))
    dynamic_tags.append((DT_RUNPATH, runpath_off))
    dynamic_tags.append((0, 0))
    dynamic = b"".join(struct.pack("<QQ", tag, value) for tag, value in dynamic_tags)
    rodata = (
        b"/home/builder/ndk/toolchains/llvm/clang\0"
        b"Android (12400000, +pgo) clang version 17.0.2\0"
        b"OpenSSL 1.1.1w\0"
        b"https://api.vendor.example/v1/ping\0"
        b"Copyright (c) Example Vendor\0"
        b"libflutter.so\0libjiagu.so\0"
        b"ptrace\0/proc/self/maps\0SSL_VERIFY_NONE\0dlopen\0"
        b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76\0"
    )
    shstr = bytearray(b"\x00")
    sh_offsets = {}

    def add_sh_name(value: str) -> int:
        offset = len(shstr)
        shstr.extend(value.encode() + b"\x00")
        sh_offsets[value] = offset
        return offset

    add_sh_name(".dynstr")
    add_sh_name(".dynsym")
    add_sh_name(".dynamic")
    add_sh_name(".rodata")
    add_sh_name(".shstrtab")

    cursor = ehsize + phnum * phentsize

    def place(blob: bytes, align: int = 8) -> int:
        nonlocal cursor
        pad = (-cursor) % align
        cursor += pad
        offset = cursor
        nonlocal_parts.append((offset, blob))
        cursor += len(blob)
        return offset

    nonlocal_parts: list[tuple[int, bytes]] = []
    dynstr_off = place(bytes(dynstr))
    dynsym_off = place(dynsym)
    dynamic_off = place(dynamic)
    rodata_off = place(rodata, 1)
    shstr_off = place(bytes(shstr), 1)
    shoff = (cursor + 7) & ~7

    phdrs = b"".join([
        struct.pack("<IIQQQQQQ", PT_GNU_STACK, 6, 0, 0, 0, 0, 0, 0x10),
        struct.pack("<IIQQQQQQ", PT_GNU_RELRO if relro else 0, 4, rodata_off, rodata_off,
                    rodata_off, len(rodata), len(rodata), 1),
    ])

    def sh(name: str, sh_type: int, flags: int, addr: int, offset: int, size: int,
           link: int, info: int, align: int, entsize: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", sh_offsets[name], sh_type, flags, addr, offset,
                           size, link, info, align, entsize)

    sections = b"".join([
        b"\x00" * shentsize,
        sh(".dynstr", SHT_STRTAB, 0, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        sh(".dynsym", SHT_DYNSYM, 2, dynsym_off, dynsym_off, len(dynsym), 1, 1, 8, 24),
        sh(".dynamic", SHT_DYNAMIC, 3, dynamic_off, dynamic_off, len(dynamic), 1, 0, 8, 16),
        sh(".rodata", 1, 2, rodata_off, rodata_off, len(rodata), 0, 0, 1, 0),
        sh(".shstrtab", SHT_STRTAB, 0, shstr_off, shstr_off, len(shstr), 0, 0, 1, 0),
    ])

    size = shoff + len(sections)
    blob = bytearray(size)
    struct.pack_into("<16sHHIQQQIHHHHHH", blob, 0, ident, 3, 183, 1, 0, ehsize,
                     shoff, 0, ehsize, phentsize, phnum, shentsize, 6, 5)
    blob[ehsize:ehsize + len(phdrs)] = phdrs
    for offset, part in nonlocal_parts:
        blob[offset:offset + len(part)] = part
    blob[shoff:shoff + len(sections)] = sections
    return bytes(blob)


def run_self_test() -> int:
    failures = 0

    def check(label: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        print(f"self-test [{'ok' if condition else 'FAIL'}] {label}{(': ' + detail) if detail and not condition else ''}")
        if not condition:
            failures += 1

    rules = load_rules()
    check("rules load with fingerprints and risk signals",
          bool(rules.get("fingerprints")) and bool(rules.get("risk_signals")))
    check("fingerprints declare confidence and tokens",
          all(r.get("confidence") in CONF_ORDER and r.get("tokens") for r in rules["fingerprints"]))

    raw = _build_elf64()
    elf = parse_elf(raw)
    check("ELF header parses (class/machine/type)",
          elf["class"] == "ELF64" and elf["machine"] == "AArch64" and elf["type"] == "ET_DYN",
          f"{elf['class']} {elf['machine']} {elf['type']}")
    check("hardening flags parse (NX/RELRO/BIND_NOW)",
          elf["nx"] is True and elf["relro"] is True and elf["bind_now"] is True,
          f"nx={elf['nx']} relro={elf['relro']} now={elf['bind_now']}")
    check("SONAME/NEEDED/RUNPATH parse",
          elf["soname"] == "libdemo.so" and "libc.so" in elf["needed"]
          and any("/home/builder" in p for p in elf["runpath"]),
          f"{elf['soname']} {elf['needed']} {elf['runpath']}")
    check("JNI exports and canary/FORTIFY parse",
          elf["has_jni_onload"] and "Java_com_example_Native_do" in elf["jni_entrypoints"]
          and elf["canary"] and elf["fortify"],
          f"jni={elf['jni_entrypoints']} canary={elf['canary']} fortify={elf['fortify']}")

    strings = classify_strings(elf["_strings"])
    check("prioritised strings classify build paths, versions and URLs",
          any("/home/builder" in p for p in strings["build_paths"])
          and any("OpenSSL" in v for v in strings["versions"])
          and any("api.vendor.example" in u for u in strings["urls"]),
          str(strings))

    fingerprints = match_fingerprints(elf, ["lib/arm64-v8a/libdemo.so"], rules)
    fp_ids = {f["id"] for f in fingerprints}
    check("fingerprints detect Flutter and a packer from strings",
          "flutter" in fp_ids and "packer-jiagu" in fp_ids, str(sorted(fp_ids)))
    risks = match_risk_signals(raw, elf, rules)
    risk_ids = {r["id"] for r in risks}
    check("risk tags detect AES constants, ptrace and the TLS verify symbol",
          {"crypto-aes-sbox", "anti-debug-ptrace", "ssl-verify-callback"} <= risk_ids,
          str(sorted(risk_ids)))

    with tempfile.TemporaryDirectory() as tmp:
        apk = Path(tmp) / "demo.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/arm64-v8a/libdemo.so", raw)
            zf.writestr("lib/x86_64/libdemo.so", raw)
            zf.writestr("lib/arm64-v8a/libbroken.so", b"not an elf")
            zf.writestr("Payload/App.app/Frameworks/libx.dylib", b"\xcf\xfa\xed\xfe")
        result = inventory(apk, rules)
        check("dedupe across ABIs yields one library with both ABIs",
              result["libraries_found"] == 3 and result["libraries_unique"] == 1
              and result["records"][0]["abis"] == ["arm64-v8a", "x86_64"],
              f"{result['libraries_found']} / {result['libraries_unique']} / {result['records'][0]['abis'] if result['records'] else None}")
        check("non-ELF .so and Mach-O are warned, not silently dropped",
              any("not an ELF" in s for s in result["skipped"])
              and any("Mach-O" in w for w in result["warnings"]),
              str(result["warnings"]))

        engagement = Path(tmp) / "engagement-native"
        records, jsonl, md, meta = write_outputs(engagement, result, "low")
        check("write_outputs creates JSONL, markdown and metadata",
              jsonl.is_file() and md.is_file() and meta.is_file() and records)
        payload = json.loads(jsonl.read_text(encoding="utf-8").splitlines()[0])
        check("inventory record names the library and its evidence",
              payload["soname"] == "libdemo.so" and payload["fingerprints"]
              and payload["risk_tags"] and payload["sha256"]
              and "signals" in payload.get("load_order", {}))

        risky_raw = _build_elf64(runpath="../lib", tiny_runpath="../rpath",
                                 bind_now=False, relro=False, needed_name="libvendor.so")
        risky_elf = parse_elf(risky_raw)
        order_signals = load_order_signals(risky_elf, {"libdemo.so"})
        order_ids = {s["id"] for s in order_signals}
        check("relative RPATH/RUNPATH and missing hardening produce load_order signals with DT evidence",
              {"relative-runpath", "missing-bind-now", "missing-relro", "unexpected-needed"} <= order_ids
              and all(s.get("dt_tag") and s.get("value") and s.get("evidence") for s in order_signals),
              str(sorted(order_ids)))

    print(f"\n{len(rules['fingerprints'])} fingerprint(s), {len(rules['risk_signals'])} risk signal(s); "
          f"{'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 1 if failures else 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("target", nargs="?", type=Path, help="APK/AAB/IPA, decompiled tree, or a single .so")
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory that receives findings/")
    parser.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low",
                        help="drop fingerprints/risk tags below this confidence (default: low)")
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
    result = inventory(args.target, rules)
    records, jsonl, md, meta = write_outputs(engagement, result, args.min_confidence)
    try:
        shown = jsonl.relative_to(engagement.parent)
    except ValueError:  # pragma: no cover
        shown = jsonl
    print(f"wrote {len(records)} native library record(s) to {shown}")
    print(f"wrote {md}")
    print(f"input mode: {result['input_mode']}  found: {result['libraries_found']}  unique: {result['libraries_unique']}")
    for warning in result["warnings"][:10]:
        print(f"  warning: {warning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
