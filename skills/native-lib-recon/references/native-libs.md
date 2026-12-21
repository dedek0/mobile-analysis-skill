# Native Library Checklist (ELF)

Per-library checks for the `native-lib-recon` bundle. The base
`advanced-attacks.md` §E only asks whether a `.so` is of "unclear origin";
`storage-crypto.md` CRY-20/27 says to look at native crypto with `strings`/`rabin2`.
This file turns the artifact class into an inventory with evidence and a
decision about where reverse engineering is actually worth it.

Read it with `stack-playbooks.md` (Flutter/Unity/Xamarin/RN/packed/app-owned C++)
and the base `advanced-attacks.md` §E. Rules for every row:

- A fingerprint or risk tag from `elf_fingerprint.py` is a **candidate with
  evidence**, not a finding. Verify the live code path/purpose first.
- **One finding per library per problem class**, not one per string. Three weak
  hardening flags in one library are one hardening finding with three evidence
  rows.
- Attribution confidence is part of the finding. A low-confidence vendor guess
  cannot carry a CVE claim.
- A third-party SDK is the vendor's code: the honest target is provenance,
  behaviour and risk to the app owner, plus responsible disclosure. No repack,
  no DRM circumvention, no key extraction as an end in itself. Step 0 covers the
  user's app, not the vendor's IP.
- A packed library is reported as **blocked** with the protector family; no
  automatic unpacking.

## Checks

### Inventory and hardening

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| ELF-01 | Library inventory and provenance | soname, sha256, ABI, path, `META-INF`/build artifacts of unclear origin | Every `.so` attributable to an owner/vendor/SDK, with a hash and the ABIs it ships for | None needed; the inventory is the artifact | The library is app-owned and built from the app's own sources (record the evidence) |
| ELF-02 | Missing exploit mitigations | `NX=no`, no `PT_GNU_RELRO`, `BIND_NOW=no` | NX, full RELRO, immediate binding | A memory-corruption PoC is required to show impact; mitigation absence alone is defense-in-depth | All three present, or the library is never exposed to untrusted input (still note it) |
| ELF-03 | No stack canary / no FORTIFY | `__stack_chk_fail` absent, no `__*_chk` imports | Canary + FORTIFY on parsing/crypto code | Crash under a crafted input (fuzzing) shows the difference; not a standalone finding | Present, or the compiler/runtime provides an equivalent control |
| ELF-04 | Unsafe search path | `DT_RPATH`/`DT_RUNPATH` pointing to writable/user paths | No RUNPATH to world-writable locations; libraries loaded from the APK only | Replace/plant a library in the search path and observe `dlopen` (needs a writable path) | Paths are read-only/app-private and verified by the loader |
| ELF-05 | Unstripped/symbol leak | `.symtab` present, rich symbol names | Release libraries stripped; no internal key/function names | None; symbols are static evidence | Symbols are the vendor's public API and reveal nothing sensitive |
| ELF-06 | Unusual segments/flags | `e_flags` anomalies, executable writable segments, non-standard loader | Standard ELF, no W+X segment | Runtime mapping inspection (`/proc/self/maps`) | Explained by the toolchain and not W+X |

### Symbols and JNI surface

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| ELF-07 | JNI entrypoint surface | `Java_*`, `JNI_OnLoad`, `RegisterNatives` | Every exported native method validates arguments and authorization like its Java counterpart | Hook the native method and call it with attacker-controlled arguments | The method is unreachable (no registration) or strictly validates input |
| ELF-08 | Native authorization gap | Exported native method performing a sensitive action (unlock, sign, decrypt) without a Java-side gate | Server-side or Keystore-bound authorization; native code is not the trust boundary | Call the symbol directly (Frida `Interceptor.attach`/`NativeFunction`) and observe the action | The native function requires a key/token it cannot obtain or the action is re-authorized server-side |
| ELF-09 | Native parser on untrusted input | Exports parsing media/PDF/QR/network data, `memcpy`, integer-length arithmetic | Bounds checks, safe integer handling, fuzzing evidence | Fuzz the exported parser (`AFL`/`libFuzzer`, if authorized) | The parser only sees trusted, local, validated input |
| ELF-10 | Over-broad exported symbols | Many exported internal functions beyond the intended API | Only the JNI/Java-callable surface exported; `-fvisibility=hidden` | Call an internal symbol and observe behaviour | Stripped/hidden symbols or the exports are required by the platform |

### Native crypto

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| ELF-11 | Embedded key/IV/constants | AES S-box, SHA-256 K, ChaCha constants plus nearby key-like data; CRY-20 | Keys generated/stored in Keystore/Secure Enclave, never in `.rodata` | Hook the crypto call and dump the key/IV actually used (CRY-28) | The constants are a generic library and the key is passed in from a secure source |
| ELF-12 | Crypto library version/CVEs | OpenSSL/BoringSSL/mbedTLS/libsodium version strings and symbols | A maintained version with a known-SBOM mapping | None; version identification is the evidence | The version string is stale/misleading (verify the code, not the banner) |
| ELF-13 | Weak crypto implementation | ECB/DES/RC4 constants, non-constant-time MAC compare, custom XOR | AEAD, constant-time comparison, standard KDF | Hook the primitive and observe mode/key size/nonce | The weak path is dead code or only used for non-sensitive data |
| ELF-14 | Key lifetime in native memory | Key buffers not wiped, `memset` optimized away, plaintext residue | `explicit_bzero`/`memset_s`/platform wipe; minimal lifetime | Dump process memory after logout and look for the key (CRY-24) | The key is hardware-bound and not present in process memory |

### Provenance, SBOM and supply chain

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| ELF-15 | Vendor/stack attribution | Fingerprint: Flutter, Unity IL2CPP, RN/Hermes, Xamarin, ad/analytics/payment SDK | Every library mapped to a vendor/stack with confidence and the evidence that produced it | Usually none; behaviour is `sdk-audit`'s job | The library is first-party or attribution is a single weak string (downgrade, don't file) |
| ELF-16 | Bundled dependency CVE/SBOM | Version + known advisories (`osv-scanner`/manual) | A maintained dependency with a reproducible version | Exploitability needs a reachable vulnerable path; version alone is not proof | The code path is unreachable or the vendor backported the fix |
| ELF-17 | Licence/NOTICE mismatch | Apache/MIT/BSD banners vs the app's NOTICE/attribution | Declared licences match the shipped binaries | None (document review) | The app owner has a commercial licence that covers it |
| ELF-18 | Packed/protected library | Jiagu/Bangcle/Legu/NetEase/SecurityGuard signatures, tiny stub `.so` with `dlopen` | Packing is a blocker; report family and what could not be analysed | Runtime dumps are out of scope by default; only with separate destructive authorization | The library is not packed, or the app owner supplies an unprotected build |
| ELF-19 | Dynamic code loading | `dlopen`/`android_dlopen_ext`/`dlsym` of downloaded or extracted code | No executable code from unlocked storage; signature/integrity verified before load | Hook `dlopen` and record the path/source during the flow | The path is APK-internal and verified by the platform loader |

### Anti-analysis and network

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| ELF-20 | Anti-debug/anti-hook fail-open | `ptrace`, `/proc/self/maps`, Frida strings, TracerPid checks | The verdict gates the action and fails closed; server-side enforcement for high-value actions | Delay/attach after the check or hook the verdict (ADV-60..63) | The check is only diagnostic, or the protected action is re-authorized server-side |
| ELF-21 | Trust-all TLS in native code | `SSL_CTX_set_verify` with `SSL_VERIFY_NONE`/callback returning 1, custom `X509_verify_cert` | Verification enabled with a real trust store/pinning callback | MITM the connection and observe whether the native client accepts the proxy CA | The callback actually chains to the platform trust store and is not user-overridable |
| ELF-22 | Native SDK data collection | SDK strings + endpoints + JNI data accessors | Data collection matches the declared purpose/consent | Hook the JNI getter/network call and attribute the data to the SDK (use `sdk-audit`) | The endpoint is unused or the data is not personal/sensitive |

## What static ELF analysis cannot see

- The **server**: enforcement of authorization, pinning or entitlement is not in
  the library.
- **Runtime-decrypted code** in packed/protected libraries, and code loaded after
  startup.
- Whether an exported function is actually **reachable** from Java/JS/Dart/IL2CPP
  or only exported by accident.
- The **key source** behind a crypto constant, and the real mode/nonce at the call
  site (Phase 3 hooks it).
- **Vendor intent**: an ad SDK's collection may be expected for its purpose; the
  finding needs the declared/privacy comparison, which is `sdk-audit`'s job.

## Where the base references still apply

- `storage-crypto.md` CRY-20..28 (native crypto, JNI key crossing, memory
  handling) stay the crypto checklist; use ELF-11..14 as the inventory/hardening
  frame instead of duplicating the crypto analysis.
- `advanced-attacks.md` ADV-101 (over-permissioned/unclear-origin SDK), ADV-104
  (Flutter), ADV-105 (RN), ADV-106 (Xamarin), ADV-107 (Unity) stay the framework
  checks.
- `rasp-bypass-scan` owns the control-level bypass feasibility (ADV-60..72);
  ELF-20/21 are the native-implementation angle only.


## Correlating native exports with call sites and JNI registration (issue #79)

Pass `--code-dir <decompiled-dir>` (jadx/apktool output or decompiled JS) to `elf_fingerprint.py`. Each library record then carries:

- `call_sites[]`: `{kind, file, line, snippet, method?, module?}` for `loadLibrary`/`load`/`dlopen`, `dlsym`, `native` declarations, `RegisterNatives`/`JNI_OnLoad` and JS/JSI bindings (`TurboModuleRegistry.get`, `jsi::*`).
- `jni_registration`: `{mode: static|dynamic|dynamic+static|none|unknown, static_exports, static_export_count, dynamic_register_natives, jni_onload, evidence[]}`.

How to confirm reachability before filing: (1) read the cited call-site and show the Java/Kotlin/JS action that reaches it; (2) for a static export (ELF-07), check the `native` declaration and exported symbol name; (3) for dynamic registration, hook `JNI_OnLoad`/`RegisterNatives` with Frida or trace the registration array to recover method names, then invoke the protected action on a test build; (4) if no call site exists, report the export only as an inventory candidate, not a reachable finding. Keep the finding to the library/problem class and cite the call site + symbol as evidence.
