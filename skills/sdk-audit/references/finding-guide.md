# Finding Guide — SDK Audit

How to turn an SDK inventory/behaviour fact into a finding the pipeline can
process. Schema: `../mobile-analysis-skill/references/finding-schema.md`.
Checklist: `sdk-audit.md`. This file adds the SDK-specific choices.

## One finding per SDK per problem class

- One **attribution/provenance** finding per SDK (version/CVE/licence) — not one
  per package prefix or per ABI.
- One **behaviour** finding per SDK per data class (identifiers, location,
  contacts, app list) — not one per endpoint.
- One **consent-order** finding per SDK that fires early — the timestamped stack
  is the evidence.
- An attribution with `confidence: low` is a **coverage note**, not a finding: do
  not file it unless another specialist can raise the confidence.

## Required fields

| Field | SDK value |
|---|---|
| `finding_id` | `<PLATFORM>-SDK-NNN` (`AND-SDK`, `IOS-SDK`, `BOTH-SDK`), claimed once with `orchestrate.py claim`. |
| `agent` | `supply-chain-framework-auditor` for provenance/CVE (SDK-01..05, 12..15); `network-backend-auditor` when the endpoint is the evidence; `dynamic-runtime-verifier` when the stack trace is; `business-logic-auditor` only if abuse of a flow is the actual issue. |
| `platform` | `android`, `ios`, or `both` when the same SDK is in both builds and the behaviour is shared. |
| `category` | `supply-chain` for provenance/CVE; `privacy` for collection/consent; `network` only when the endpoint itself is the flaw. |
| `masvs` | `MASVS-PRIVACY-1/2` for collection/consent, `MASVS-NETWORK-1` for unexpected endpoints, `MASVS-CODE-4` for an unmaintained dependency. Leave `[]` rather than forcing. |
| `cwe` | `CWE-359` (private information exposure), `CWE-201` (sensitive info in sent data), `CWE-1104` (unmaintained component), `CWE-693` (control failure) for a consent gate that does not gate. Pick the root cause. |
| `attacker_model` | `remote` for data sent to a third party; `other-app` only if a same-device app exploits the SDK surface; `none` for a declaration-only mismatch with no data flow. |
| `severity_initial` | Data collection before consent of a sensitive identifier: Medium–High. Unexpected endpoint carrying PII: Medium–High. Outdated SDK with no reachable path: Low/Info. Attribution low confidence: cap at Medium and no CVE. |
| `confidence_initial` | `dynamic-confirmed` only with a hook/stack/traffic artifact; `static-only` for inventory+code; `theoretical` for version-only CVEs. |
| `status` | `candidate`; only the panel writes anything else. |

## Evidence

| Field | Content |
|---|---|
| `source` | The SDK/component/identifier/data source. |
| `sink` | The network call, the local store, the consent decision, the manifest permission. |
| `sanitizer_present` / `sanitizer_notes` | Consent gate, ATT, AD_ID opt-out, data minimization, server-side filtering. Say what you checked. |
| `evidence` | `static` inventory rows (sdk id, evidence kind, path/line, version) and `dynamic` hook output with stack frame + timestamp. |
| `reproduction_static` | inventory → attribution → component/endpoint → declared policy. |
| `reproduction_dynamic` | the exact hook + stack frame + observed request/identifier, with timestamps. |
| `notes` | attribution confidence, version (or indeterminate), manifest mode/degraded input, what was not visible. |

Copy `sdk-inventory.jsonl` (or the relevant record) and the hook output into
`findings/evidence/<finding_id>/`; artifacts must be engagement-relative and
start with that prefix.

## Anchor finding object

```json
{
  "finding_id": "AND-SDK-001",
  "title": "Attribution SDK reads AAID and initializes before the consent callback records a choice",
  "agent": "dynamic-runtime-verifier",
  "platform": "android",
  "ref_ids": ["SDK-06", "SDK-10"],
  "masvs": ["MASVS-PRIVACY-1"],
  "cwe": "CWE-359",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "category": "privacy",
  "component": "com.appsflyer.AppsFlyerLib",
  "attacker_model": "remote",
  "source": "SDK auto-init from ContentProvider/Application",
  "sink": "POST https://api2.appsflyer.com/... carrying AAID before consent",
  "sanitizer_present": false,
  "sanitizer_notes": "No consent gate before init; the CMP callback fires later. ATT/AD_ID permission is declared but not consulted at init.",
  "evidence": [
    {
      "type": "static",
      "detail": "sdk-inventory.jsonl SDK appsflyer: package com.appsflyer (high), provider authority, endpoint api2.appsflyer.com",
      "artifact": "findings/evidence/AND-SDK-001/sdk-inventory.jsonl"
    },
    {
      "type": "dynamic",
      "detail": "hook AdvertisingIdClient.getAdvertisingIdInfo at T0=...; stack shows com.appsflyer.internal...; consent callback T1=T0+1.8s; network POST at T0+0.2s",
      "artifact": "findings/evidence/AND-SDK-001/aaid-order.txt"
    }
  ],
  "reproduction_static": "1. Run sdk_inventory.py. 2. Confirm the SDK package/authority and endpoint. 3. Locate auto-init and the consent callback. 4. Compare order in code.",
  "reproduction_dynamic": "Hook AdvertisingIdClient + the consent callback + the SDK init; launch cold; record timestamps/stacks. Confirmed when the identifier read and network call precede a positive consent.",
  "severity_initial": "medium",
  "confidence_initial": "dynamic-confirmed",
  "status": "candidate",
  "final_severity": null,
  "final_rating_reason": null,
  "notes": "Attribution high (package + authority + endpoint). Version 6.x from META-INF. Tested build/region recorded. Vendor server-side processing out of scope; this is not a legal determination."
}
```

## CVE / version discipline

- No version → **no CVE claim**. Record `version_indeterminate` and stop.
- Version → advisory mapping is a candidate; reachability needs a path. Keep
  `confidence_initial: theoretical` until the path is shown.
- Low attribution confidence → no CVE, severity capped at Medium.

## What not to claim

- **"Malicious SDK"** from strings. A finding needs the code path or runtime
  evidence; most SDK collection is expected for its purpose.
- **A vendor from one domain.** `googleapis.com` appears in many apps; require a
  strong artifact (package, authority, soname, version) for high confidence.
- **"SDK is over-permissioned"** because a permission exists. Attribute the
  requirement and compare with the SDK's documented purpose.
- **"Consent violation"** from the banner's existence. The technical finding is
  the order of init/data access vs a positive consent.
- **A legal conclusion.** Report the observed mismatch; counsel decides.
- **"Data collection stopped"** because a hook did not fire once. Say what was
  exercised and what remained invisible.

## Panel expectations

- SDK, version/indeterminate, attribution confidence and the exact artifact;
- the hook/stack/timestamp for a behaviour finding;
- the declared policy text and where it came from;
- what the hook could not see (stripped native, pinning, server-side);
- a scoped, factual claim that survives a legal-language skeptic.


## CycloneDX SBOM and optional OSV hook (issue #77)

- `sdk_inventory.py --sbom <path>` writes CycloneDX 1.5 JSON with `components[]` (`bom-ref` = SDK id, name, version only when determined, supplier/vendor, `evidence.occurrences`, and `sdk-audit:*` properties for confidence/evidence/version_indeterminate).
- `--osv --osv-mode offline|remote` is opt-in: only SDKs with a confirmed version and confidence >= medium are sent to `osv-scanner` (filtered SBOM). No-version and low-confidence SDKs are recorded as coverage notes in `findings/sdk-osv.json`; a missing/failing tool is `degraded`, not a failure or a CVE claim. Remote mode must be explicit; offline is the default.
