# API surface finding guide

This bundle adds no agent, status value or finding-ID domain. `network-backend-auditor` owns the findings, grounded in `references/api-surface.md` (`API-01..20`) plus the base `advanced-attacks.md` §D (`ADV-80..90`). Every candidate from `findings/api-surface.jsonl` is a lead; never report an inventory row as a finding by itself.

## ID and schema mapping

- Finding IDs: `<PLATFORM>-API-NNN` (`AND-API`, `IOS-API`, `BOTH-API`), allocated with `orchestrate.py claim`. The `API` domain is accepted by `validate_findings.py` and `prompt_builder.py`; no schema change is needed.
- `ref_ids`: cite the matching `API-xx` and the overlapping base `ADV-xx` together (e.g. `["API-07", "ADV-81"]`, `["API-13", "ADV-84"]`, `["API-17", "ADV-85"]`). One finding per **root cause**, not per endpoint/string/regex hit; if `network-backend-auditor` already has a finding for the same weakness, add the evidence instead of duplicating it.
- `category`: `api-surface` (or a more specific existing category such as `network`).
- `attacker_model`: usually `remote` for a server-side missing authZ/validation candidate; `other-app`/`physical` only when the reachable path is local (deep-link/device trust). Owning the APK does **not** authorize the backend: any live check requires the host on `scope.md`'s `- In scope:` line or structured `In scope hosts:` allow-list (same matching rules as `race_probe.py`). In v1 the bundle sends zero requests.
- `status`: leave `candidate` (specialist) for the Phase 4 panel; if a candidate has no authorized live evidence, the honest finding is `potential` with `reproduction_dynamic` / confirmation plan naming the minimal in-scope check and `sanitizer_notes` naming the server-side control that would refute it. Only authorized in-scope verification plus the panel yields `confirmed`.
- `confidence_initial`: `static-only` for pre-pass leads; `theoretical` for low-confidence attribution/guess chains.
- `evidence`: cite `findings/api-surface.jsonl` plus the original `source_refs[]` (`decompiled/...:line`, `assets/...`, plist/manifest) or materialize an excerpt with `scripts/make_evidence.py` under `findings/evidence/<finding_id>/`. Secrets are masked in JSONL/MD (prefix + SHA-256 digest); the raw value belongs only in an engagement-ignored evidence artifact for the finding.
- `masvs`: start from the data's primary category (`MASVS-NETWORK`, `MASVS-AUTH`, `MASVS-CODE`, `MASVS-STORAGE`); add secondary `MASVS-PRIVACY-1/-2/-3/-4` per base `finding-schema.md` when identifiers/PII/consent/user-control apply.

## API class -> CWE / severity starting points

| API classes | Starting CWE | Typical severity / attacker model |
|---|---|---|
| API-07 (object id/BOLA), API-08 (mass assignment), API-09 (client-side authZ), API-10 (client-supplied amount/status) | CWE-639, CWE-915, CWE-602, CWE-472 | high/medium, `remote`; severity depends on asset impact and server-side authZ actually enforced |
| API-13 (high-blast credentials), API-14 (open datastore), API-16 (shipped secret/config) | CWE-798, CWE-284, CWE-538 | high/critical only when the credential/bucket actually grants access; never "key in app = high" |
| API-15 (restricted-use API key) | CWE-798 | low/info hardening unless restriction missing and grant proven |
| API-02 (non-prod host), API-17 (hidden/admin/debug path), API-03 (WS/MQTT/gRPC/SSE) | CWE-489, CWE-284, CWE-306 | medium/high depending on auth boundary and data |
| API-11 (session/JWT), API-12 (signing/replay), API-18 (deep-link server surface), API-19 (client-trusted flow) | CWE-287, CWE-345, CWE-601, CWE-602 | medium/high; defer OAuth verdicts to `oauth-oidc-auditor` and race verdicts to `business-logic-auditor`/`race-condition-scan` |
| API-01/API-04/API-05/API-06/API-20 (inventory/contract/attribution/error contract) | CWE-200, CWE-1059, CWE-209 | inventory/coverage notes unless paired with an exposure class above |

Request-signing findings (API-12 / ADV-82) should set `control_family: "request_signing"` so `network-backend-auditor` and `storage-crypto-auditor` can group overlapping client-signing call sites and explicitly merge them into one canonical root-cause finding before the panel. Also pass `findings/request-signing.jsonl` as a `--candidate` lead file: it is emitted by the core `scripts/request_signing_scan.py` pre-pass (never a verdict).

## Candidate -> finding conversion

1. Read `findings/api-surface.jsonl` and `.meta.json`; treat `warnings` as real coverage limits (degraded archive, invisible Flutter AOT/IL2CPP, runtime-assembled strings) and `attribution_notes` as low-confidence attribution notes.
2. Verify each lead in the actual decoded source/config; drop false positives (placeholder keys, SDK requests, dead hosts) and record negative results in `notes`/coverage notes.
3. For each root cause, write at most one finding to `findings/by-agent/network-backend-auditor.jsonl` with exact `source_refs`, both `API-*` and `ADV-*`, a minimal in-scope `confirmation_plan`/`reproduction_dynamic`, and the refutation condition in `sanitizer_notes`.
4. Use secondary specialists only when evidence demands them: `dynamic-runtime-verifier` (in-scope traffic/replay), `oauth-oidc-auditor` (API-11/18), `business-logic-auditor` (API-09/19), `storage-crypto-auditor`/`taint-flow-analyst` (API-16), `deeplink-clipboard-auditor` (API-18), `supply-chain-framework-auditor`/`sdk-audit` (API-06 attribution). Leave SDK-level findings to `sdk-audit`.
5. Phase 4/5 unchanged: panel gate, decision rule, deterministic report. Any live test must be authorized in `scope.md` and host-allow-listed; no mass scanning, no third-party targets.
