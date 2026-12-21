# Finding Guide — Native Library Recon

How to turn a verified library inventory fact into a finding the pipeline
(schema, dedup, Phase 4 panel, report) can process. The schema is
`../mobile-analysis-skill/references/finding-schema.md`; the checklist is
`native-libs.md`. This file adds the native-specific choices only.

## One finding per library per problem class

- One **hardening** finding for a library with NX/RELRO/canary gaps: one record,
  several evidence rows.
- One **provenance** finding per vendor/SDK issue, not per ABI copy. Deduplicate
  across ABIs by sha256 (the inventory already does).
- A fingerprint ("this is Flutter") is **not** a finding by itself; it is context
  for the framework checks (`ADV-104..109`) or for a provenance/SBOM issue.
- A packer is one **blocked-coverage** finding, not one per stub library.

## Required fields

| Field | Native value |
|---|---|
| `finding_id` | `<PLATFORM>-NLB-NNN` (`AND-NLB`, `IOS-NLB`, `BOTH-NLB`), claimed once with `orchestrate.py claim`. |
| `agent` | `supply-chain-framework-auditor` for provenance/SBOM/packers (ELF-01, 15-19); `storage-crypto-auditor` for native crypto (ELF-11..14); `resilience-anti-tamper-auditor` for ELF-20/21; `taint-flow-analyst` for a proven JNI source→sink (ELF-07..10). Never the orchestrator. |
| `platform` | `android` for `.so`; `both` only when the same issue exists on the iOS side (usually not: Mach-O is out of this bundle's MVP). |
| `category` | `supply-chain` (provenance/SBOM/packer), `crypto` (ELF-11..14), `resilience` (ELF-20/21), `taint` (JNI flow). |
| `masvs` | `MASVS-CODE-4`/`MASVS-RESILIENCE-*` as applicable; leave `[]` rather than forcing. |
| `cwe` | `CWE-1104` (unmaintained component), `CWE-798` (hardcoded credentials), `CWE-327` (broken crypto), `CWE-693` (protection mechanism failure), `CWE-119` (memory bounds) for parser issues. Pick the root cause. |
| `attacker_model` | `remote` for a network-reachable native parser/TLS flaw; `other-app` only if a same-device app can reach the JNI/native surface; `local-root`/`physical` for memory/key extraction. |
| `severity_initial` | Provenance alone is Info/Low. A hardcoded key or trust-all TLS is Medium–High depending on what it protects. Missing hardening is Low unless paired with a reachable memory-corruption path. |
| `confidence_initial` | `static-only` unless Phase 3 actually hooked/ran the path; `theoretical` when only a string/version is known. |
| `status` | `candidate`; only the panel writes anything else. |

## Evidence

| Field | Content |
|---|---|
| `source` | The artifact fact: library path/soname/symbol/string/version. |
| `sink` | Where the defect lands: the crypto call, the exported JNI method, the parser, the verify callback. |
| `sanitizer_present` / `sanitizer_notes` | Modern compiler hardening, server-side enforcement, pinned trust store, signature check. Say what you checked. |
| `evidence` | `static` rows with `library_id`/soname, sha256, file:line or symbol, and the snippet. Dynamic hooks (`type: "dynamic"`) only from a real run. |
| `reproduction_static` | inventory → attribution → symbol/disassembly → reachability. Name the exact `readelf`/`nm`/Ghidra step. |
| `reproduction_dynamic` | The Frida hook or `ghidra_export.py` function list. If not run, say so and mark static-only. |
| `notes` | Attribution confidence, ABI, packer/blocked coverage, degraded tooling, and what was not visible. |

Copy the inventory record (`native-libs.jsonl`) or the Ghidra excerpt into
`findings/evidence/<finding_id>/` and cite it; artifacts must be engagement-relative
and start with that prefix.

## Anchor finding object

```json
{
  "finding_id": "AND-NLB-001",
  "title": "Bundled native crypto library is unmaintained and ships a known-vulnerable OpenSSL branch",
  "agent": "supply-chain-framework-auditor",
  "platform": "android",
  "ref_ids": ["ELF-12", "ELF-16"],
  "masvs": ["MASVS-CRYPTO-1"],
  "cwe": "CWE-1104",
  "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "category": "supply-chain",
  "component": "lib/arm64-v8a/libcrypto_vendor.so",
  "attacker_model": "remote",
  "source": "OpenSSL 1.0.2 banner and OPENSSL_VERSION_NUMBER constant in libcrypto_vendor.so",
  "sink": "TLS handshake in the vendor networking stack",
  "sanitizer_present": false,
  "sanitizer_notes": "Version identifier is embedded; the app does not update the library. Reachability of the vulnerable code path is not proven.",
  "evidence": [
    {
      "type": "static",
      "detail": "native-libs.jsonl LIB-0003: OpenSSL 1.0.2o banner, sha256 ..., exported SSL_CTX_set_verify; no version update in the APK",
      "artifact": "findings/evidence/AND-NLB-001/native-libs.jsonl"
    }
  ],
  "reproduction_static": "1. Run elf_fingerprint.py on the APK. 2. Confirm the OpenSSL version string and symbols. 3. Map the library to the vendor/stack. 4. Check whether the vulnerable protocol/cipher is reachable in the app's configuration.",
  "reproduction_dynamic": "Hook SSL_CTX_set_verify and the negotiated cipher during a connection to determine whether a vulnerable path is reachable. Not run (Dynamic testing: none).",
  "severity_initial": "medium",
  "confidence_initial": "theoretical",
  "status": "candidate",
  "final_severity": null,
  "final_rating_reason": null,
  "notes": "Attribution confidence high (version string + symbol). CVE mapping is version-based; no PoC. Coverage: Mach-O out of scope."
}
```

Use `cvss31.py` for the score. A version match is not a PoC: if no vulnerable
path is reachable, the panel should keep it `potential`/`informational`.

## What not to claim

- **A vendor from one string.** `libcrypto.so` alone is not "OpenSSL 1.0.2 with
  CVE-X"; confirm the version constant and the dependency.
- **A hardcoded key from an AES S-box.** The S-box is the algorithm table. The key
  is separate; hook the crypto call (CRY-20/28).
- **Trust-all TLS from `SSL_CTX_set_verify` presence.** Many correct clients call
  it. The finding is `SSL_VERIFY_NONE`/a callback that returns 1.
- **"Packed = vulnerable."** Packing is a coverage blocker. Report family and the
  inability to analyse, not a vulnerability.
- **"Reverse engineered the SDK"** from strings. Behaviour/provenance only; no key
  extraction or repack.
- **A CVE when the version is indeterminate.** No version → no CVE claim.

## Panel expectations

- exact library, sha256, ABI, and the artifact that produced the attribution;
- the code path/symbol, not just a banner;
- what was reachable and what was blocked (packer, stripped, no device);
- the version-to-advisory mapping with confidence;
- a dynamic plan for the claim you cannot prove statically.

A finding that survives the panel names the library, the defect, the reachable
path and the missing control. Otherwise it belongs in Appendix C as coverage.


## Load-order / dynamic-linker signals (issue #75)

`elf_fingerprint.py` emits a structured `load_order` object per record with `rpath`, `runpath`, `needed`, `namespace_isolation` (`unknown` — not statically detectable from ELF alone) and `signals[]` carrying `{id, dt_tag, value, confidence, evidence, hint}`. These are **candidates**, not findings; confirm reachability/namespace on device before filing:

| signal id | Meaning | ELF ref | Confirmation path |
|---|---|---|---|
| `relative-runpath` | `DT_RPATH`/`DT_RUNPATH` is relative (`../lib`, `$ORIGIN/..`) | ELF-04 | Check loader namespace/load order and whether a writable cwd is reachable |
| `writable-runpath` | RPATH/RUNPATH points to a writable/user path (`/data/local`, `/sdcard`, `/tmp`, ...) | ELF-04 | On an authorized test build, attempt library planting and observe `dlopen` |
| `missing-relro` | No `PT_GNU_RELRO` segment | ELF-02 | Pair with a memory-corruption primitive; hardening candidate only |
| `missing-bind-now` | Lazy binding (`BIND_NOW` absent) | ELF-02 | Pair with a GOT overwrite / corruption path |
| `unexpected-needed` | `DT_NEEDED` with path separator or absent from platform/system allowlist and inventory | ELF-04/15/19 | Verify the library ships in the artifact and its loader namespace |

`namespace_isolation` stays `unknown` unless a device/loader check proves otherwise; do not claim namespace isolation from static ELF fields.
