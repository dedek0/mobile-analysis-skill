# Stack Playbooks — Where the Logic Actually Lives

Native library analysis is mostly a **triage** problem. In most apps a `.so` is a
third-party SDK (ads, analytics, anti-fraud, payments, media, engine), not the
app's own business logic. This file is the decision tree the `native-lib-recon`
bundle uses before spending reverse-engineering effort.

## Decision tree

```
Is the library packed/protected (ELF-18)?
├─ yes → stop static RE. Record the protector family and the blocked coverage.
│        No unpacking by default; only with separate destructive authorization
│        and a clear scope (and usually not worth it for an app-owner audit).
└─ no
   ├─ Does the fingerprint say Flutter? → libapp.so is Dart; use blutter (if
   │  not --obfuscate). Strings survive regardless. The framework playbook
   │  (ADV-104) owns the Dart/channel analysis.
   ├─ Unity IL2CPP? → libil2cpp.so + global-metadata.dat: Il2CppDumper gives a
   │  C# tree. Without metadata, IL2CPP is expensive; strings/symbols only.
   ├─ React Native? → the JS is in assets/*.bundle (Hermes); the `.so` is the
   │  runtime. Use hbc-decompiler, not the native library.
   ├─ Xamarin/MAUI? → libmonosgen is the runtime; the logic is assemblies/*.dll
   │  (ILSpy). Do not treat the runtime as business logic.
   ├─ App-owned C/C++/Rust (crypto, licensing, DRM, EMV, device binding)? →
   │  worth selected-function RE: Ghidra/rizin + Frida. Export only the JNI/
   │  exported entrypoints, never the whole library.
   └─ Commercial SDK? → the logic is the vendor's. The useful output is
      provenance, hardening, endpoints, data accessors and a behaviour/risk
      assessment, plus responsible disclosure. Do not crack the SDK.
```

## What each objective is worth

| Objective | Feasible? | Reality |
|---|---|---|
| Identify vendor/company/stack/version | **High** | Deterministic from soname, strings, symbols, build paths, licence banners |
| SBOM + CVEs | **Partial** | Only when the vendor embeds a version; many strip it. No version → no CVE claim |
| Reverse business logic | **Stack-dependent** | Unity IL2CPP, Xamarin DLLs and unobfuscated Flutter: yes. Stripped C++/OLLVM: expensive. Packed: blocked |
| Find vulnerabilities inside the lib | **Specific classes** | Embedded keys, weak crypto, trust-all TLS, JNI authZ gaps, missing hardening, fail-open anti-debug |
| Prove exploitability | **Rarely static** | Needs a reachable path and usually a dynamic PoC; the panel decides |

## Tool matrix

| Need | Tool | Required? | Degraded mode when absent |
|---|---|---|---|
| ELF headers/sections/symbols | `readelf` / `objdump` / `llvm-readelf` | Optional (preflight records it) | `elf_fingerprint.py`'s stdlib parser still gives headers, hardening, dynsym, strings |
| Demangled symbols | `nm` / `llvm-nm` + `c++filt` | Optional | Raw `_Z...` names; count/prefix matching still works |
| Rich binary inspection | `rabin2 -zz`, `rizin` | Optional | `elf_fingerprint.py` strings + sections |
| Decompilation of selected functions | Ghidra `analyzeHeadless` | Optional (opt-in) | `ghidra_export.py` writes the script/command and records *degraded*, never "no findings" |
| ELF parsing from Python | `pyelftools` | Optional | Not needed: the bundle parser is stdlib-only |
| Runtime hooks | Frida | Optional (Phase 3) | Static-only finding with `reproduction_dynamic` plan |

Preflight adds these as **optional** native tools: availability is recorded, but
none is REQUIRED and the 13-key specialist routing does not change. A missing
optional tool is a coverage note in the report's Appendix C.

## Expected outputs by stack

| Stack | What to read | What you get | What you do not get |
|---|---|---|---|
| App-owned C++ | JNI entrypoints, exported crypto/licensing symbols | Real logic and vulnerabilities with selected RE | Server-side state; obfuscated control flow |
| Unity IL2CPP | `libil2cpp.so` + `global-metadata.dat` | C# method names/tree; game/entitlement logic | Native C++ runtime internals |
| Flutter | `libapp.so` + snapshot strings | Dart symbols (if not obfuscated), literals, channel names | Obfuscated symbol names; platform channels need Dart-side review |
| RN/Hermes | `assets/index.android.bundle` | JS source (hbc-decompiler), bridge surface | Native runtime internals unless the SDK is app-owned |
| Xamarin/MAUI | `assemblies/*.dll` | IL/C# logic and secrets | Native runtime internals |
| Commercial SDK | strings, exports, endpoints, JNI getters | Provenance, hardening, data-flow surface, CVE candidates | Vendor source/business logic |
| Packed/protected | stub + protector signature | Family, blocked coverage | Anything past the stub without destructive unpacking |

## Legal / scope boundary

Step 0 authorizes the user's app, not necessarily the SDK vendor's IP. Prefer
behaviour analysis and responsible disclosure over key extraction, DRM
circumvention or repacking. Never modify or redistribute a third-party library.
A packer is a blocker, not an invitation to dump memory.


## Mach-O / iOS coverage boundaries (issue #76)

`elf_fingerprint.py` accepts IPA/Frameworks/dylib/Mach-O inputs and records thin/fat architectures, `LC_LOAD_DYLIB`/`LC_ID_DYLIB`, `LC_RPATH`, `LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO(_64)`, and PIE/NX/canary/ARC presence. Coverage boundaries:

- Symbols/exports, Swift demangling, ObjC metadata and bitcode/LLVM sections need external tools (`nm`, `otool`, `analyzeHeadless`/Ghidra); the stdlib pre-pass reports these as **degraded** notes, never as "no issues".
- Encrypted App Store slices (`cryptid != 0`) cannot be analysed statically from the IPA; record the blocked coverage.
- Thin/fat headers are parsed; malformed/truncated Mach-O entries are skipped with a Mach-O warning, not silently dropped.
