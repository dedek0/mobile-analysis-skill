---
name: native-lib-recon
description: Native library reconnaissance layered on the mobile-analysis-skill pipeline. Inventories ELF .so files (ABI, sha256, dedupe), records hardening (NX/RELRO/BIND_NOW/canary/FORTIFY), JNI and exported symbols, prioritised strings and vendor/stack fingerprints (Flutter, Unity IL2CPP, RN/Hermes, Xamarin, crypto/media SDKs, packers), and decides where targeted RE is worth it. Use for "what SDKs are in these .so files", "native library inventory", "ELF hardening", "JNI surface", "packer detection", "which native library is worth reversing", or "is this .so out of date". Reuses Step 0, the finding schema, the Phase 4 panel and the report templates; fingerprints and risk tags are candidates, never findings.
compatibility: Requires the mobile-analysis-skill bundle installed alongside it (reads ../mobile-analysis-skill/SKILL.md and its references/scripts). Runs on Claude Code and opencode. Static inventory is stdlib-only; Ghidra export is opt-in, bounded to selected functions, and missing tooling is reported as degraded.
---

# Native Library Recon

A **complementary bundle** for `mobile-analysis-skill`. It covers the artifact
class the base toolkit only mentions in passing: the native library. It answers
*what is in here, who wrote it, what surface does it add, and where is reverse
engineering actually worth the effort?*

Read the base skill first:

- resolve `BASE_SKILL_DIR` = the `mobile-analysis-skill` bundle next to this one
  (`SKILL_DIR/../mobile-analysis-skill/`). If `BASE_SKILL_DIR/SKILL.md` is
  missing, stop with a clear error: *"native-lib-recon requires the
  mobile-analysis-skill bundle next to it; install with
  `python3 scripts/install.py --target <harness> --skill mobile-analysis-skill
  --skill native-lib-recon`."* Never improvise a replacement pipeline.
- follow **Step 0** and **Step 0b** unchanged; a scan without the user's own-app
  / documented-engagement / CTF basis does not run.
- resolve `TOOLKIT_DIR` exactly as the base skill's "Locating the toolkit
  scripts" section says. This bundle's scripts are at `SKILL_DIR/scripts/`.

## What this skill is and is not

It **is** a focused `targeted-check`: inventory and provenance first, then
targeted RE and the specific vulnerability classes in `references/native-libs.md`
(hardening, JNI authZ, native crypto, packers, fail-open anti-debug, trust-all
TLS). It runs `elf_fingerprint.py`, then `supply-chain-framework-auditor` with
`advanced-attacks.md` §E **plus** this bundle's `native-libs.md`,
`stack-playbooks.md` and `finding-guide.md`; secondary specialists own crypto
(`storage-crypto-auditor`), resilience (`resilience-anti-tamper-auditor`) and
JNI flows (`taint-flow-analyst`).

It **is not** an unpacker or a binary-diffing framework. It adds no agent to the
18-agent roster or routing, no status values, and no finding-ID prefix outside
`<PLATFORM>-<DOMAIN>-<NNN>`. Fingerprints and risk tags are candidates; the Phase
4 panel decides.

## Default scope

| Decision | Default | How to change |
|---|---|---|
| Coverage | `targeted-check` with the concern `"native library provenance and analysis: inventory, vendor/stack fingerprint, hardening, native crypto, packers, targeted RE"` | The user explicitly asks for a full audit → `full-audit` per the base skill |
| Dynamic testing | Inherit the Step 0 answer (`none` is binding) | The user opts in at Step 0 |
| Ghidra export | Dry-run plan only, selected functions | `--run` with `--ghidra-home`; whole-library export stays out of scope |
| Finding families | One per library per problem class | Never one per string or per ABI copy |
| Packed libraries | Reported as **blocked** | Only a separate destructive authorization revisits unpacking |

## Workflow

1. **Step 0 + dynamic decision.** Use the base gate and record
   `engagement-<slug>/scope.md` with `Coverage: targeted-check` and the concern
   above. The authorization covers the user's app, not the SDK vendor's IP:
   behaviour analysis and responsible disclosure, no repack, no DRM
   circumvention.
2. **Phase 1b preflight.** Run the base `preflight.py` unchanged. It now records
   the optional native tools (`readelf`/`objdump`, `nm`, `rabin2`,
   `analyzeHeadless`) without making any of them REQUIRED and without changing
   the specialist routing.
3. **Deterministic inventory.**
   ```bash
   python3 "$SKILL_DIR/scripts/elf_fingerprint.py" <apk|aab|ipa|decompiled-dir|lib.so> \
       --engagement engagement-<slug>/ --min-confidence low
   ```
   It writes `findings/native-libs.{jsonl,md,meta.json}`. Add `--code-dir <decompiled-dir>` (issue #79) to correlate each library with `System.loadLibrary`/`load`/`dlopen`/`dlsym`, `native` declarations, `RegisterNatives`/`JNI_OnLoad` and JS/JSI bindings (`call_sites` + `jni_registration.mode` static vs dynamic). Record the pre-pass with `orchestrate.py phase engagement-<slug>/ prepass:native-lib-recon --by scripts/elf_fingerprint.py --meta findings/native-libs.meta.json` (issue #68); degraded-input warnings surface in the attestation/Appendix C. Read `input_mode`,
   `by_abi`, `warnings` and `skipped`: a raw archive is not degraded for ELF
   (libraries are complete ZIP entries). Mach-O/universal binaries (`.dylib`, app executables, frameworks) are parsed with the stdlib thin/fat parser for arch, dylibs, RPATH, code signature, encryption info and PIE/NX/canary/ARC flags; symbol/Ghidra/Swift/ObjC metadata is marked **degraded** rather than skipped (issue #76).
   Dedupe is by sha256 across ABIs; one record per unique library.
4. **Claim IDs, then spawn.** Claim one `NLB` block:
   ```bash
   python3 "$TOOLKIT_DIR/scripts/orchestrate.py" claim engagement-<slug>/ AND-NLB --count N --for supply-chain-framework-auditor
   # or IOS-NLB / BOTH-NLB; N = number of libraries/problem classes you expect
   ```
   Spawn `supply-chain-framework-auditor` with the target, the inventory, §E,
   `native-libs.md`, `stack-playbooks.md`, `finding-guide.md` and the framework
   playbook section when preflight detected Flutter/RN/Unity/Xamarin. Use the
   prompt template below.
5. **Secondary specialists only when the evidence demands it.**
   - `storage-crypto-auditor` — ELF-11..14: locate the key/mode at the call site,
     not just the constant.
   - `taint-flow-analyst` — ELF-07..10: trace a JNI argument from a Java/JS source
     to a native sink.
   - `resilience-anti-tamper-auditor` — ELF-20/21: verify the verdict is consumed
     and fails closed (cross-reference `ADV-60..72`; RASP bundle owns the
     control-level bypass).
   - `dynamic-runtime-verifier` — Phase 3 native hooks (`JNI_OnLoad`,
     `RegisterNatives`, `dlopen`/`dlsym`, `pthread_create`,
     `SSL_CTX_set_verify`) and memory inspection for keys already flagged.

   Record every spawned specialist in the coverage ledger.
6. **Optional selected-function RE.**
   ```bash
   python3 "$SKILL_DIR/scripts/ghidra_export.py" --binary <lib.so> --out findings/ghidra \
       --functions Java_com_example_Native_do,Java_com_example_Native_init
   ```
   Dry-run by default; it writes a Ghidra post-script bounded to those functions
   and the exact `analyzeHeadless` command. `--run` is opt-in; missing Ghidra is
   recorded as **degraded**, never as "no findings". Do not export the whole
   library by default.
7. **Phase 4 + 5, unchanged.** Dedup, prosecutor/skeptic panel, `decide`,
   `consolidate`, `decision_summary.py`, `validate --coverage`, report synthesis,
   parity. The bundle never writes `confirmed`.

## Specialist prompt template

Render the prompt with `python3 "$TOOLKIT_DIR/scripts/prompt_builder.py" supply-chain-framework-auditor \
  --artifact <abs> --engagement engagement-<slug>/ --ids <ids> \
  --bundle native-lib-recon --reference native-libs.md --reference stack-playbooks.md \
  --reference finding-guide.md --candidate findings/native-libs.jsonl \
  --title-language <en|pt-BR>`.


> Target: `<path>`. Engagement: `<dir>`. Coverage: targeted-check — native
> library provenance/analysis. Platform: `<android|ios>`.
>
> You own `advanced-attacks.md` §E for this engagement, working from the
> inventory at `<path/native-libs.jsonl>`, `<abs>/native-libs.md` and
> `<abs>/stack-playbooks.md`. Treat fingerprints/risk tags as candidates with
> evidence, not findings.
>
> For each **unique library** (dedupe by sha256, not ABI), decide its purpose and
> whether it is app-owned or a vendor SDK. Produce **at most one finding per
> library per problem class**, with `ref_ids` ELF-*, sha256/ABI/soname, the
> exact symbol/string/disassembly that supports it, the reachable path and the
> missing control. State attribution confidence; a low-confidence vendor guess
> cannot carry a CVE. A packed library is a blocked-coverage finding with the
> protector family, not a vulnerability. Put the dynamic hook/selected-function
> plan in `reproduction_dynamic` and say whether it ran.
>
> Cross-reference CRY-20..28 (crypto) and ADV-60..72/ADV-104..107 instead of
> duplicating them. Do not repack or circumvent the vendor's IP.

## What a good output looks like

One finding per library problem, e.g. `AND-NLB-002`: *"Bundled `libcrypto_vendor.so`
is OpenSSL 1.0.2o and exports a trust-all verify callback"*, with sha256/ABI,
the version constant and `SSL_VERIFY_NONE` evidence, the reachable TLS path, the
Frida plan/result, and `notes` stating attribution confidence and what was
invisible. A packer gets `AND-NLB-003`: *"libprotect.so is 360 Jiagu; code beyond
the stub could not be analysed"* — blocked, not "no issues found".

A scan that only lists `readelf` output is incomplete: it must name the library,
the vendor/stack, the surface, and what would refute each claim.

## Guardrails

- **Candidates, not verdicts.** Hardening/fingerprint/risk tags need the live
  path or the vendor's version; only the panel writes `confirmed`.
- **One finding per library per problem class**; dedupe across ABIs.
- **Packer = blocked.** Report the family; no automatic unpacking, no memory
  dumping.
- **Third-party scope.** Behaviour/risk + responsible disclosure; no repack, no
  DRM circumvention, no key extraction as an end in itself.
- **Selected functions only.** `ghidra_export.py` is opt-in and bounded; missing
  tooling is degraded coverage, not a negative result.
- **No new roster/routing/status.** `NLB` findings follow the normal schema,
  panel and report.

## Quick reference

| Need | File |
|---|---|
| Per-library checks by area → signal → robust expectation → refutation | `references/native-libs.md` |
| Flutter / Unity / Xamarin / RN / C++ / packed decision tree and tool matrix | `references/stack-playbooks.md` |
| Schema mapping, IDs, evidence, what not to claim | `references/finding-guide.md` |
| Deterministic ELF inventory/fingerprint | `scripts/elf_fingerprint.py` + `scripts/elf_rules.json` |
| Opt-in selected-function Ghidra export | `scripts/ghidra_export.py` |
| Base pipeline, Step 0, schema, panel, report | `../mobile-analysis-skill/` |
