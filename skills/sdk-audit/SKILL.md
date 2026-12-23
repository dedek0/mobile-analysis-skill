---
name: sdk-audit
description: SDK-centric audit layered on the mobile-analysis-skill pipeline. Inventories third-party SDKs (package/DEX, merged-manifest components, permissions, assets, native libs, META-INF versions, endpoint domains) with composite attribution, confidence and evidence, then assesses what each SDK actually collects and ships across integration, runtime behaviour, supply chain and privacy/compliance. Use for "which SDKs are in this app", "what does this SDK collect", "is any SDK out of date or over-permissioned", "does the SDK init before consent", "Play Data Safety vs observed", or "third-party SDK audit". Reuses Step 0, the finding schema, the Phase 4 panel and the report templates; attribution is never a bare vendor guess and compliance output is a technical gap report, not legal advice.
compatibility: Requires the mobile-analysis-skill bundle installed alongside it (reads ../mobile-analysis-skill/SKILL.md and its references/scripts). Runs on Claude Code and opencode. Static inventory is stdlib-only; runtime attribution uses dynamic-runtime-verifier when a device is authorized. Composes with native-lib-recon for the binary layer.
---

# SDK Audit

A **complementary bundle** for `mobile-analysis-skill`. The base toolkit audits
apps; this bundle audits the **third-party SDKs inside them**. It answers, per
SDK: *which one, at what version, with what confidence; what surface did it add;
what does it actually collect and send; is it out of date; and does the observed
behaviour match what the app declares?*

Read the base skill first:

- resolve `BASE_SKILL_DIR` = the `mobile-analysis-skill` bundle next to this one
  (`SKILL_DIR/../mobile-analysis-skill/`). If missing, stop with a clear error:
  *"sdk-audit requires the mobile-analysis-skill bundle next to it; install with
  `python3 scripts/install.py --target <harness> --skill mobile-analysis-skill
  --skill sdk-audit`."*
- follow **Step 0** and **Step 0b** unchanged.
- resolve `TOOLKIT_DIR` as the base skill says; this bundle's script is at
  `SKILL_DIR/scripts/sdk_inventory.py`.

## What this skill is and is not

It **is** a focused `targeted-check`: inventory and attribution first, then the
five layers in `references/sdk-audit.md` (integration, runtime behaviour, supply
chain, privacy/compliance, attribution). It runs `sdk_inventory.py`, then
`supply-chain-framework-auditor` with `advanced-attacks.md` §E **plus** this
bundle's `sdk-audit.md`, `behaviour-playbook.md`, `compliance-playbook.md` and
`finding-guide.md`. Runtime attribution is owned by `dynamic-runtime-verifier`
(the bundle supplies the playbook); endpoints/authZ stay with
`network-backend-auditor`.

It **is not** a vendor reputation service or a legal opinion. No "malicious SDK"
from strings; no CVE without a version and a reachable path; no legal conclusion
about consent or data protection. It adds no agent to the roster, no status
values, no finding-ID prefix outside `<PLATFORM>-<DOMAIN>-<NNN>`.

## Default scope

| Decision | Default | How to change |
|---|---|---|
| Coverage | `targeted-check` with the concern `"third-party SDK inventory, attribution, behaviour, supply chain and privacy"` | The user explicitly asks for a full audit → `full-audit` per the base skill |
| Dynamic attribution | Inherit the Step 0 answer (`none` is binding) | The user opts in at Step 0 |
| Attribution floor | Report every match, but low confidence is a coverage note | `--min-confidence medium` when noise is a problem |
| Finding unit | One per SDK per problem class | Never one per package/endpoint |
| Compliance | Technical gap report | Never legal advice; counsel decides |

## Workflow

1. **Step 0 + dynamic decision.** Record `scope.md` with `Coverage:
   targeted-check` and the concern above. If the user wants runtime attribution,
   Phase 3 must be authorized (device + destructive gate where needed).
2. **Phase 1b preflight.** Run the base `preflight.py` unchanged; no new required
   tools. When the app has native libs, `native-lib-recon` is the binary layer
   and its inventory should be run too (compose, do not duplicate).
3. **Deterministic inventory.**
   ```bash
   python3 "$SKILL_DIR/scripts/sdk_inventory.py" <apk|aab|ipa|decompiled-dir> \
       --engagement engagement-<slug>/ --min-confidence low
   ```
   It writes `findings/sdk-inventory.{jsonl,md,meta.json}`. Apple `PrivacyInfo.xcprivacy` manifests are parsed into `privacy_manifests` (accessed APIs/reasons, collected data, tracking domains); manifest permissions map to compliance coverage notes (`compliance_notes`); shared-infrastructure domains (`googleapis.com`, ...) are marked in `sdk_rules.json` and capped below high unless a package/soname/asset second artifact supports them (issue #78). Optional `--sbom out.cdx.json` emits CycloneDX 1.5 (name/version/supplier/confidence/evidence; indeterminate versions omit `version`); `--osv --osv-mode offline|remote` runs `osv-scanner` only on confirmed-version, non-low-confidence SDKs, records missing-tool/failure as degraded in `findings/sdk-osv.json`, and never claims a CVE from a guessed version (issue #77). Each SDK record carries `init_surface` (startup initializers, providers/receivers/services, application classes, META-INF/services, `runs_at_app_start` + confidence) as SDK-10 static candidates (issue #74). Record the pre-pass with `orchestrate.py phase engagement-<slug>/ prepass:sdk-audit --by scripts/sdk_inventory.py --meta findings/sdk-inventory.meta.json` (issue #68); degraded manifest/warning counts surface in the attestation/Appendix C. Read `manifest_mode`
   and `warnings`: a binary manifest in a raw archive means components/
   permissions are not attributed (degraded), while DEX/assets/libs/META-INF
   still work. Re-run on the apktool/jadx tree before concluding anything about
   components.
4. **Claim IDs, then spawn.** Claim one `SDK` block:
   ```bash
   python3 "$TOOLKIT_DIR/scripts/orchestrate.py" claim engagement-<slug>/ AND-SDK --count N --for supply-chain-framework-auditor
   # or IOS-SDK / BOTH-SDK; N = SDKs × problem classes you expect
   ```
   Spawn `supply-chain-framework-auditor` with the inventory, §E, `sdk-audit.md`,
   `behaviour-playbook.md`, `compliance-playbook.md`, `finding-guide.md` and,
   when present, `native-lib-recon`'s `native-libs.jsonl`. Use the prompt
   template below.
5. **Secondary specialists only when the evidence demands it.**
   - `dynamic-runtime-verifier` — SDK-06..11: network/data-source/init-order hooks
     with stack traces (the bundle's `behaviour-playbook.md` is the method).
   - `network-backend-auditor` — SDK-08 when the endpoint itself is the issue
     (authZ, tokens, cleartext); SDK attribution is not a second network audit.
   - `business-logic-auditor` — only when SDK behaviour enables abuse of a flow.
   - `native-lib-recon` inventory — the binary layer (SDK-04/21).

   Record every spawned specialist in the coverage ledger.
6. **Runtime attribution (if authorized).** Hook the network stack, identifier/
   data sources, SDK init and the consent/ATT callback; record timestamps and
   stack frames. A pre-consent identifier read or network call is SDK-10, with
   the stack and timestamp as evidence. Never treat one non-firing hook as
   absence: say what was exercised.
7. **Phase 4 + 5, unchanged.** Dedup, panel, `decide`, `consolidate`,
   `decision_summary.py`, `validate --coverage`, report synthesis, parity. The
   bundle never writes `confirmed`.

## Specialist prompt template

Render the prompt with `python3 "$TOOLKIT_DIR/scripts/prompt_builder.py" supply-chain-framework-auditor \
  --artifact <abs> --engagement engagement-<slug>/ --ids <ids> \
  --bundle sdk-audit --reference sdk-audit.md --reference behaviour-playbook.md \
  --reference compliance-playbook.md --reference finding-guide.md \
  --candidate findings/sdk-inventory.jsonl --title-language <en|pt-BR>`.


> Target: `<path>`. Engagement: `<dir>`. Coverage: targeted-check — third-party
> SDK audit. Platform: `<android|ios|both>`.
>
> Work from `<inventory path>` and `<abs>/sdk-audit.md`; use
> `<abs>/behaviour-playbook.md` for runtime attribution,
> `<abs>/compliance-playbook.md` for declarations and
> `<abs>/finding-guide.md` for the schema mapping.
>
> For each SDK, decide which layers apply and produce **at most one finding per
> SDK per problem class**. Every finding carries the attribution evidence
> (package/authority/soname/asset/version/domain) and the confidence. Low
> confidence is a coverage note, not a finding; no version means no CVE claim.
> For behaviour/consent findings, require the hook + stack frame + timestamp;
> "has the permission" is not "read the data". For compliance, report the
> technical mismatch with the declared policy and explicitly state it is not a
> legal conclusion. Cross-reference `network-backend-auditor` for endpoint
> authZ and `native-lib-recon`/`storage-crypto-auditor` instead of duplicating
> their analysis.

## What a good output looks like

One finding per SDK/class, e.g. `AND-SDK-001`: *"Attribution SDK reads AAID and
initializes before the consent callback"*, with high attribution confidence, the
inventory record, the timestamped hook stacks, the endpoint, the declared policy
and a scoped impact. A version-only CVE candidate is `AND-SDK-002` with
`confidence_initial: theoretical` and a reachable-path plan, or it is not filed
at all when the version is indeterminate.

A scan that lists package names and stops is an inventory, not an audit: it must
connect each SDK to its surface, behaviour, supply-chain state and declaration.

## Guardrails

- **Attribution confidence is mandatory**; low confidence caps severity and can
  never carry a CVE.
- **No "malicious SDK"** from strings; a finding needs the code path or runtime
  evidence.
- **One finding per SDK per problem class**; dedupe across ABIs/build variants.
- **Consent findings are technical**: order of init/data access vs a positive
  consent, with timestamps.
- **Compliance is not legal advice**; report the observed gap and leave the legal
  determination to counsel.
- **Third-party scope**: behaviour/risk + responsible disclosure; no repack, no
  DRM circumvention, no vendor-secret extraction.
- **No new roster/routing/status.** `SDK` findings follow the normal schema,
  panel and report.

## Quick reference

| Need | File |
|---|---|
| Per-layer checks: integration, behaviour, supply chain, privacy, attribution | `references/sdk-audit.md` |
| Runtime attribution hooks, stack traces, consent ordering | `references/behaviour-playbook.md` |
| Play Data Safety / Apple privacy / TCF / ATT / LGPD-GDPR-COPPA gaps | `references/compliance-playbook.md` |
| Schema mapping, IDs, evidence, what not to claim | `references/finding-guide.md` |
| Deterministic SDK inventory/attribution | `scripts/sdk_inventory.py` + `scripts/sdk_rules.json` |
| Binary layer (ELF inventory/hardening/packers) | `../native-lib-recon/` |
| Base pipeline, Step 0, schema, panel, report | `../mobile-analysis-skill/` |
