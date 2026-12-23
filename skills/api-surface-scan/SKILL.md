---
name: api-surface-scan
description: Client-derived backend/API surface bundle layered on the mobile-analysis-skill pipeline. Statically inventories hosts, endpoints, API versions, protocols, cloud identifiers, secrets (masked with blast radius), object-ID/trust parameters and hidden/legacy surfaces from an APK/AAB/IPA or decompiled tree, then produces server-side candidates for network-backend-auditor. Use for "what backend API surface can you recover from this app", "find endpoints/IDOR/BOLA candidates", or "map server-side attack surface from the client". Static-only v1; adds no agent, status or ID domain.
compatibility: Requires the mobile-analysis-skill bundle installed alongside it (reads ../mobile-analysis-skill/SKILL.md and its references/scripts). Runs on Claude Code and opencode. Stdlib-only pre-pass; sends zero network requests. Composes with sdk-audit for attribution and race-condition-scan/oauth-oidc-auditor for verdicts.
---

# API Surface Scan

A **complementary bundle** for `mobile-analysis-skill`. The client artifact is an oracle for the backend's surface: it reveals endpoints, contracts, object identifiers, trust flags, cloud project ids and shipped credentials. This bundle turns that into a structured, evidence-backed candidate inventory — **never a verdict** — for `network-backend-auditor` to verify and turn into findings.

Read the base skill first:

- resolve `BASE_SKILL_DIR` = the `mobile-analysis-skill` bundle next to this one (`SKILL_DIR/../mobile-analysis-skill/`). If missing, stop with a clear error: *"api-surface-scan requires the mobile-analysis-skill bundle next to it; install with `python3 scripts/install.py --target <harness> --skill mobile-analysis-skill --skill api-surface-scan`."*
- follow **Step 0** and **Step 0b** unchanged. Owning the APK does **not** authorize its backend; any live confirmation must have the host on `scope.md`'s in-scope allow-list.
- resolve `TOOLKIT_DIR` as the base skill says; this bundle's script is at `SKILL_DIR/scripts/surface_scan.py`.

## What this skill is and is not

- **It is** a focused `targeted-check` (default concern: `"client-derived backend/API attack surface and server-side candidate discovery"`): deterministic static pre-pass, then `network-backend-auditor` owns the findings citing `API-01..20` + matching `ADV-80..90` refs, then the normal Phase 4 panel and Phase 5 report.
- **It is not** an active scanner or probe: v1 sends **zero requests** (`surface_scan.py` is static only). No per-SDK findings (`sdk-audit` owns them), no OAuth verdicts (`oauth-oidc-auditor`), no race verdicts (`race-condition-scan`), no code-level taint flows (`taint-flow-analyst`), no schema/status/agent-roster/report-template change.

## Default scope

| Decision | Default | How to change |
|---|---|---|
| Coverage | `targeted-check` with the concern `"client-derived backend/API attack surface and server-side candidate discovery"` | User explicitly asks for a full audit -> `full-audit` per base skill |
| Network actions | Static only, zero requests | Live checks stay with `dynamic-runtime-verifier`/user under `scope.md` host allow-list |
| `warning`s in meta | Real coverage limitations only (degraded archive, invisible Flutter AOT/IL2CPP, runtime strings) | Never put routine notices there (it marks the prepass degraded in the report) |
| Finding unit | One per root cause (not per endpoint/string/regex hit) | Cross-reference overlapping `ADV-*` instead of duplicating |
| First-party attribution | Rule-based + `--first-party` allow-list; low confidence is a coverage note | Pass `--first-party example.com`; optional `--sdk-inventory` raises SDK confidence |

## Workflow

1. **Step 0 + scope.** Use the base gate and record `engagement-<slug>/scope.md` with `Coverage: targeted-check` and the concern above. If live confirmation is ever desired, record the authorized backend hosts separately; the pre-pass itself remains static.
2. **Phase 1b preflight.** Run base `preflight.py` unchanged; no new required tools.
3. **Deterministic pre-pass.**
   ```bash
   python3 "$SKILL_DIR/scripts/surface_scan.py" <decompiled-dir|apk|aab|ipa> \
       --engagement engagement-<slug>/ --platform auto --min-confidence low \
       [--js-target <decompiled-js-dir>] [--sdk-inventory findings/sdk-inventory.jsonl] \
       [--first-party example.com]
   ```
   It writes `findings/api-surface.{jsonl,md,meta.json}` with `API-01..20` inventory/candidate rows, exact `source_refs`, attribution/environment/protocol classification, masked secrets with blast-radius classes and confirmation/refutation plans. `--js-target` is repeatable and obvious companion dirs (`decompiled-js/`, `hermes-out/`, `js/`, `assets/www/`) are auto-detected; raw archives are **degraded input** (binary manifest/DEX/Info.plist not decompiled) and record that warning. Read `input_mode`, `layers_visible`, `warnings`, `attribution_notes` and `sdk_inventory_used`.
   Record the pre-pass in the coverage ledger:
   ```bash
   python3 "$TOOLKIT_DIR/scripts/orchestrate.py" phase engagement-<slug>/ \
       prepass:api-surface-scan --done --by scripts/surface_scan.py \
       --meta findings/api-surface.meta.json
   ```
   `validate --coverage` requires this row (and a fresh meta hash) when `api-surface-scan` is declared in `scope.md`; the report attestation/Appendix C shows it from the shared registry (`scripts/bundles.py`).
4. **Claim IDs, then spawn `network-backend-auditor`.**
   ```bash
   python3 "$TOOLKIT_DIR/scripts/orchestrate.py" claim engagement-<slug>/ AND-API --count N --for network-backend-auditor
   # or IOS-API / BOTH-API; N = number of root causes you expect to report
   ```
   Render the prompt with:
   ```bash
   python3 "$TOOLKIT_DIR/scripts/prompt_builder.py" network-backend-auditor \
     --artifact <abs> --engagement engagement-<slug>/ --ids <ids> \
     --bundle api-surface-scan --reference api-surface.md --reference finding-guide.md \
     --candidate findings/api-surface.jsonl --title-language <en|pt-BR>
   ```
   `network-backend-auditor` works from `api-surface.jsonl` as leads, verifies each in the decoded source/config, cites both `API-*` and matching `ADV-*`, and files at most one finding per root cause. Keep `advanced-attacks.md` §D as the verdict checklist.
5. **Secondary specialists only when evidence demands it.** `dynamic-runtime-verifier` (in-scope traffic/replay evidence), `oauth-oidc-auditor` (API-11/18), `business-logic-auditor` (API-09/19), `storage-crypto-auditor`/`taint-flow-analyst` (API-16), `deeplink-clipboard-auditor` (API-18), `supply-chain-framework-auditor`/`sdk-audit` (API-06 attribution).
6. **Phase 4 + 5 unchanged.** Dedup, panel, `decide`, `consolidate`, `decision_summary.py`, `validate --coverage`, `build_report_model.py`, `render_report.py`, parity/verify. A targeted run produces at most one finding per root cause, with honest status (`potential` unless panel + authorized in-scope evidence), exact confirmation plan and refutation note. This bundle never writes `confirmed`.

## Specialist prompt template

> Target: `<path>`. Engagement: `<dir>`. Coverage: targeted-check — client-derived backend/API surface.
>
> Work from `findings/api-surface.jsonl` (leads only; see its `.md`/`.meta.json` for warnings and attribution notes) and `references/api-surface.md` (API-01..20) plus `references/finding-guide.md`. Keep base `advanced-attacks.md` §D (`ADV-80..90`) as the verdict checklist.
>
> Verify each candidate in the decoded source/config; drop false positives (placeholder keys, SDK/tracker traffic, dead hosts). File at most **one finding per root cause**, citing `API-*` and the matching `ADV-*` together; do not duplicate an existing finding for the same weakness. State the confirmation plan and what would refute it (the server-side control that would close the path). Never treat key presence alone as a finding; classify what a credential/config grants. Owning the APK does not authorize the backend: no requests in v1, and any live check requires the host on `scope.md`'s in-scope allow-list.

## Guardrails

- Static candidates are not confirmations; only the Phase 4 panel + authorized in-scope evidence yields `confirmed`.
- Never send a network request from this bundle; no mass scanning, no third-party targets.
- Secrets: masked digest in JSONL/MD; raw excerpt only under `findings/evidence/<finding_id>/`.
- Do not turn SDK/tracker domains into first-party candidates; low-confidence attribution is a coverage note.
- `target-profile.md` stays unchanged in v1; hand `api-surface.jsonl` to the specialist via the prompt.
- Report coverage honestly: degraded archives, invisible Flutter AOT/IL2CPP layers, obfuscated/runtime-assembled strings belong in `warnings`/notes and Appendix C.

## Quick reference

| Piece | Path |
|---|---|
| Pre-pass script | `scripts/surface_scan.py` |
| Rule DB (patterns/classifiers/caps) | `scripts/surface_rules.json` |
| Checklist (`API-01..20`) | `references/api-surface.md` |
| Schema/ownership/conversion guide | `references/finding-guide.md` |
| Outputs | `findings/api-surface.{jsonl,md,meta.json}` |
| Ledger record | `orchestrate.py phase engagement-<slug>/ prepass:api-surface-scan --by scripts/surface_scan.py --meta findings/api-surface.meta.json` |
