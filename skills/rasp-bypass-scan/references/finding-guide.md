# Finding Guide — RASP Bypass Scan

How to turn a verified bypass hypothesis into a finding that the existing
pipeline (schema, dedup, Phase 4 panel, report) can process without changes.

The schema is `../mobile-analysis-skill/references/finding-schema.md`. This file
adds the RASP-specific choices; it never overrides the schema.

## One finding per control family

Write **at most one** finding for each family:

| Family | Typical `ref_ids` | Example title |
|---|---|---|
| Root / jailbreak | `ADV-60` | "Root detection is a single Java-layer boolean that can be hooked" |
| Debugger | `ADV-61` | "Debugger detection runs once at startup and is patchable" |
| Frida / hooking / instrumentation | `ADV-62`, `ADV-72` | "Frida detection only probes the default port and thread names" |
| Emulator | `ADV-63` | "Emulator detection trusts one Build field" |
| Repack / integrity | `ADV-64` | "APK signature is compared in-process with no server verdict" |
| Anti-tamper of critical logic | `ADV-66` | "Premium entitlement is decided by a local boolean" |
| Obfuscation / hardening | `ADV-65` | "Release build is readable and exposes the expected hash" |
| SSL/TLS pinning | `ADV-67`, `ADV-68` | "Pinning covers one OkHttp client; a second client is unpinned" |
| Time tampering | `ADV-69` | "License expiry uses the device clock only" |
| App-lock / biometrics | `ADV-70` | "App lock trusts a BiometricPrompt callback without a CryptoObject" |
| Memory inspection | `ADV-71` | "Session token remains readable in memory after logout" |
| Proxy / VPN | `ADV-90` | "VPN detection is a local flag, not a traffic control" |
| Framework surface | `ADV-104`/`ADV-105`/`ADV-107`/`ADV-108` | "RN bundle implements the only root check and is not covered by the Java scan" |

Do not write one finding per candidate site. If `RootCheck.isRooted()` is called
from four places, that is one finding with four evidence entries; the hook target
is the verdict method, not each call site. If two families share a root cause
(e.g. a single integrity gate feeding both repack and entitlement checks), keep
the two findings only when each has a distinct hook target and impact.

## Required fields

| Field | RASP value |
|---|---|
| `finding_id` | `<PLATFORM>-RASP-NNN` (`AND-RASP`, `IOS-RASP`, `BOTH-RASP`), claimed with `orchestrate.py claim` before spawning. The domain `RASP` is 4 letters and within the schema's open domain list. |
| `agent` | The specialist that verified it (`resilience-anti-tamper-auditor`, or the secondary specialist that owned the live path). Never the orchestrator, so `validate`'s orchestrator-authored warning does not trigger. |
| `platform` | `android`, `ios`, or `both` as the finding actually applies. |
| `category` | `"resilience"` for controls. Use `"network"` for a pure pinning/proxy enforcement gap if the resilience specialist hands it to `network-backend-auditor`; keep one category per finding. |
| `masvs` | `["MASVS-RESILIENCE-1"]` for RASP controls; add `MASVS-NETWORK-1` for pinning, `MASVS-AUTH-1` for app-lock/session bypass. |
| `cwe` | Most specific: `CWE-693` (protection mechanism failure), `CWE-295` (improper certificate validation), `CWE-345` (insufficient verification of data authenticity), `CWE-489` (active debug code), `CWE-919` (weaknesses in mobile application). Use `CWE-1000` + justification only if nothing fits. |
| `attacker_model` | `local-root` for root/Frida/memory/repack, `physical` for device-time/app-lock/screenshot, `other-app` for same-device IPC-triggered bypass, `remote` only when the bypass is reachable from the network. |
| `severity_initial` | Start from the base `advanced-attacks.md` §C posture: **Low/Info** for a missing resilience control on an app without a high-value asset. **Medium–High** when the missing/bypassable control protects a genuinely high-value asset (banking, payments, DRM, health, admin) or when pinning is missing on sensitive traffic (the explicit exception in §C). |
| `confidence_initial` | `static-only` (verified code path, no dynamic evidence) or `theoretical` (plausible but the consumer/native/server layer is not fully visible). Never `dynamic-confirmed` unless Phase 3 actually ran. |
| `status` | `candidate` when the specialist writes it. Only the Phase 4 panel writes anything else. |

## Where the bypass plan lives

| Field | Content |
|---|---|
| `source` | The attacker-controlled or app-controlled input that reaches the verdict (e.g. "device is rooted", "certificate chain", "biometric result"). |
| `sink` | The decision the verdict gates (e.g. `if (!isRooted) proceedToApp()`, `CertificatePinner.check`, `onAuthenticationSucceeded`). |
| `sanitizer_present` / `sanitizer_notes` | The counterpart that would refute the hypothesis: native check, server-side Play Integrity/App Attest, periodic re-check, second client, crypto-bound result. Say what was checked and what was not. |
| `evidence` | `type: "static"` entries with file:line and a decompiled snippet. Add `type: "dynamic"` only with a real session/check/artifact. Never delete evidence; annotate corrections. |
| `reproduction_static` | Numbered steps: decompile, locate the implementation, confirm the consumer, confirm the absence of a native/server counterpart. This is the reproducible **analysis** path. |
| `reproduction_dynamic` | The exact hook/patch target and the observation that would confirm or refute it. If no device is available, keep it as the plan and say so in `notes`; do not invent an output. |
| `notes` | Bypass feasibility is static; dynamic status (`none`/`pending`/`confirmed`/`refuted`), the static-only limit (native/obfuscation/framework/server), degraded-input warning, and the severity rationale. |

The report template already renders `reproduction_dynamic` as "the exact command
or hook, and the observed output". A RASP finding therefore has a native home in
the report with no template change: when there is no dynamic evidence, the
report's "not tested" handling applies.

## Anchor finding object

Use this as the shape. `agent` stays the specialist; `status`/`final_severity`
stay for the panel.

```json
{
  "finding_id": "AND-RASP-001",
  "title": "Root detection is a single Java-layer boolean that can be hooked",
  "agent": "resilience-anti-tamper-auditor",
  "platform": "android",
  "ref_ids": ["ADV-60"],
  "masvs": ["MASVS-RESILIENCE-1"],
  "cwe": "CWE-693",
  "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N",
  "category": "resilience",
  "component": "com.example.app.RootCheck",
  "attacker_model": "local-root",
  "source": "RootCheck.isRooted() consumed by the startup gate",
  "sink": "if (!isRooted) proceedToApp()",
  "sanitizer_present": false,
  "sanitizer_notes": "No native check and no server-side Play Integrity verdict; the boolean is the only signal in the analyzed artifact.",
  "evidence": [
    {
      "type": "static",
      "detail": "smali/com/example/app/RootCheck.smali:42 single boolean from file-existence checks",
      "artifact": "evidence/AND-RASP-001/rootcheck.smali"
    }
  ],
  "reproduction_static": "1. Decompile with apktool/jadx. 2. Locate RootCheck. 3. Confirm the only consumer is the startup gate. 4. Confirm no native/server counterpart.",
  "reproduction_dynamic": "Frida hook on RootCheck.isRooted() forcing false; observe whether the startup gate proceeds. Not run (Dynamic testing: none).",
  "severity_initial": "medium",
  "confidence_initial": "static-only",
  "status": "candidate",
  "final_severity": null,
  "final_rating_reason": null,
  "notes": "Bypass feasibility is static; dynamic confirmation pending. Severity follows the asset-value rule in advanced-attacks.md §C. Degraded input: raw APK, binary manifest/DEX invisible."
}
```

Use `cvss31.py` to compute the score from the vector; never store a score. The
vector describes the attack, not the panel's rating.

## CVSS vectors for common RASP attackers

Choose the vector that matches the finding, not a template. Starting points:

| Scenario | Vector | Notes |
|---|---|---|
| Rooted-device bypass of a local gate protecting app data | `CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N` | `PR:H` because root is required; adjust C/I/A to the asset. |
| Hookable pinning on sensitive traffic | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N` | MITM requires positioning; the user may need to install a CA unless a bypass script is used. |
| Debugger detection bypass on a local device | `CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N` | Often Low/Info unless the debugger exposes secrets. |
| Repackaging enabling entitlement bypass | `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` | Integrity impact; value depends on what the entitlement protects. |
| App-lock bypass via forced biometric callback | `CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | Physical attacker with the unlocked device + tooling; adjust. |
| Client-clock tampering extending a license | `CVSS:3.1/AV:P/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | Usually Low/Info unless it unlocks a paid asset. |

When the app protects no high-value asset, do not inflate the vector to justify a
critical headline. The base skill's §C posture is Low/Info for resilience gaps;
the panel can still rate a genuine high-value bypass Medium–High.

## What not to claim

- **"No root detection"** from Java-only absence. There may be native, Flutter,
  Hermes, IL2CPP or server-side checks. Say "no signal in the analyzed layer" and
  name what was not visible.
- **"No pinning"** in a Flutter app without checking BoringSSL/`SecurityContext`.
  Flutter does not use the platform trust store.
- **"The bypass works"** without dynamic evidence. A static hypothesis is
  `static-only` and `candidate`; only the panel can reach `confirmed`, and only
  with evidence that supports the claimed attacker model.
- **"Play Integrity is enforced"** because the client calls
  `requestIntegrityToken`. Enforcement is server-side: the token/nonce must be
  validated and the verdict must gate the action.
- **"The check is absent"** because the pre-pass emitted no candidate. The
  pre-pass is a signal generator with regex limits; report it as a coverage
  limitation, not as a negative result.
- **"This one grep is a vulnerability."** Verify the live path, the consumer, and
  the attacker model first. Deduplicate by family.

## Panel expectations

The Phase 4 prosecutor will build the strongest case for the finding; the
skeptics will look for a missed sanitizer, an overstated attacker model, or a
platform mitigation. Give them something to work with:

- a concrete hook/patch target, not "the check can be bypassed";
- the exact consumer, not just the check;
- the native/server/framework counterpart you checked, and how;
- the dynamic status, honestly (`none`, `pending`, `confirmed`, `refuted`);
- the static-only limit in `notes`, so a skeptic does not have to guess what the
  scan could not see.

A finding that survives that panel is worth reporting. A finding that says
"root detection exists but is weak" without a target does not.
