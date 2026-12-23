# Final Report Template

This file is the structural and token reference consumed by `scripts/render_report.py`, which renders the report deterministically twice (once per language) from `findings/report-model.json` into `report/final-report.en.md` and `report/final-report.pt-BR.md`. It is **not** a manual-write task for an agent. Labels come from `report-i18n.md`: every `{{L_*}}`/`{{S_*}}`/`{{H_*}}` token is a key in that file, and every enum value (severity, status, attacker model, coverage) goes through its enum table. Finding IDs, CWE/MASVS/ref IDs, CVSS vectors, paths and code identifiers are never translated.

The HTML version uses the companion `report-template.html`. It is the primary deliverable: every finding is anchored and cross-linked, Confirmed/Potential cards are open, and the panel's exploit steps render explicitly. Both files must agree on every fact.

Every section is rendered (empty sections use `{{NONE_IDENTIFIED}}` rather than being deleted); the renderer owns all tokens and repeatable blocks.

```markdown
# {{H_TITLE}}: {{APP_NAME}} {{APP_VERSION_OR_BUILD}}

> {{CLASSIFICATION_VALUE}}

| | |
|---|---|
| **{{L_PLATFORMS}}** | {{PLATFORMS}} |
| **{{L_FRAMEWORK}}** | {{FRAMEWORK}} |
| **{{L_ARTIFACT_SHA256}}** | `{{ARTIFACT_SHA256}}` |
| **{{L_WINDOW}}** | {{ASSESSMENT_DATES}} |
| **{{L_AUTHORIZATION}}** | {{AUTHORIZATION_ONE_LINE}} (see `scope.md`) |
| **{{L_TOOLS}}** | {{TOOLS_WITH_VERSIONS}} |

## {{S_EXEC}}
2-4 sentences, plain language, for a non-technical reader. Lead with the worst Confirmed finding if one exists, otherwise state the overall posture honestly ("no Confirmed findings; N Potential findings need follow-up"). Then give the count by severity and status, the top three risks by ID — ranked by `final_severity` **and** the panel outcome, never by `severity_initial` alone, never a false-positive/informational, never a finding the panel downgraded or refuted on a sub-claim — and the headline recommendation.

Counts: {{COUNT_BY_SEVERITY_AND_STATUS}}
<!-- Two separate series: severity (critical/high/medium/low/info; info is never folded into low) and status (confirmed/potential/informational/false-positive). Use the localized enum labels from report-i18n.md. False positives are excluded from the severity series entirely (issue #84); their final_severity is only the hypothetical severity_if_real shown in Appendix A. The status series still counts them under false-positive. -->

**Top risks:** {{TOP_3_RISKS}}
<!-- Rank by final_severity and the panel outcome, never severity_initial alone; exclude false-positive/informational and any finding whose final_rating_reason records a refuted sub-claim/downgrade. Same three IDs in both languages. -->

## {{S_SCOPE}}
{{SCOPE_IN_OUT_SUMMARY}}
- **{{L_ATTRIBUTION_SCOPE}}:** {{ATTRIBUTION_SCOPE_DECISION}}

## {{S_METHOD}}
- **Static analysis** (Phase 2): {{STATIC_SPECIALISTS_RAN}}
- **Dynamic analysis** (Phase 3): {{DYNAMIC_STATUS}}
- **Adversarial panel** (Phase 4): prosecutor and 2 to 3 skeptics per finding. Only the panel can produce Confirmed (see `severity-rating.md`).
- **Severity:** impact rating (`critical` to `low`), set from attacker model, asset sensitivity and blast radius.
- **CVSS 3.1:** every finding carries a base vector. The score is computed from it by `scripts/cvss31.py`. Where the CVSS band and the panel's severity differ by one band or more, the finding shows a **{{L_SEVERITY_NOTE}}**.

## {{S_ATTESTATION}}
{{ATTESTATION_NOTE}} Sourced mechanically from `findings/phases.jsonl`, `preflight.json` and `findings/coverage-summary.json` — never from prose. Phase keys and states are never translated.

| {{H_PHASE}} | {{H_STATE}} | {{H_RUN_BY}} |
|---|---|---|
{{ATTESTATION_ROWS}}
<!-- Each row: | `recon-triage` | done | `mobile-recon-triage` | — one row per pipeline phase (recon-triage, preflight, taint-prepass, specialists, dynamic, panel, report), then one row per REQUIRED specialist from preflight.json routing, keyed by the agent id (e.g. `android-manifest-auditor`). States: done | missing | skipped-declined | degraded. A `missing` row on a full audit is a disclosed coverage gap, not a note. -->

## {{S_COVERAGE}}
| {{H_COVERAGE_AREA}} | {{H_COVERAGE_STATUS}} | {{H_COVERAGE_FINDINGS}} |
|---|---|---|
{{MASVS_COVERAGE_ROWS}}

Each MASVS control is listed once: {{COVERAGE_STATUS_ENUM}}. A control marked "Not tested" with a reason in Appendix C is not a clean bill of health.

## {{S_SUMMARY}}
| {{H_NUM}} | {{H_FINDING}} | {{H_SEVERITY}} | {{H_STATUS}} | {{H_ATTACKER}} | {{H_CVSS}} | {{H_ATTRIBUTION}} | {{H_REFS}} |
|---|---|---|---|---|---|---|---|
{{SUMMARY_ROWS}}
<!-- Each row: | {{N}} | {{TITLE}} | {{SEVERITY}} | {{STATUS}} | {{ATTACKER}} | {{CVSS_SCORE}} `{{CVSS_VECTOR}}` | {{ATTRIBUTION_LABEL}} | {{REF_IDS}} | ; the fact checker reads `{{finding_id}}` from the finding block heading below, so keep it there. Attribution (issue #67): label first-party findings "First-party" and embedded-module findings "Embedded: <owner> / <module> (<package> <version>)" from the row's `attribution`; group separate-reporting embedded findings in a clearly labeled group. State the user's scope decision in Scope and Appendix C. -->

The parity checker reads each finding's `### {{finding_id}}:` heading and its `- **{{L_CWE}}:**` / `- **{{L_CVSS}}:**` lines, so their order must stay as in the block shape below.

Order: Confirmed first, then Potential, then Informational. Inside each status, sort by severity (critical to low), then by CVSS base score, descending. False positives are not in this table; they go in Appendix A.

## {{S_CONFIRMED}}
{{CONFIRMED_BLOCKS}}

Each finding block has this shape:

### {{finding_id}}: {{TITLE}}
- **{{L_SEVERITY}}:** {{SEVERITY}} · **{{L_STATUS}}:** {{STATUS}} · **{{L_ATTACKER}}:** {{ATTACKER}}
- **{{L_ATTRIBUTION}}:** {{ATTRIBUTION_LABEL}}
- **{{L_CWE}}:** {{CWE}} · **{{L_CVSS}}:** `{{CVSS_VECTOR}}` = {{CVSS_SCORE}} · **{{L_MASVS}}:** {{MASVS}}
- **{{L_SEVERITY_NOTE}}:** {{SEVERITY_NOTE_OR_OMIT}}
- **{{L_DESCRIPTION}}:** what the issue is, in the target's own component and class names.
- **{{L_PRECONDITIONS}}:** who can exploit it, with what access, under which precondition. Take the precise statement from the prosecutor's `## Attacker model` section; do not reduce it to the enum label.
- **{{L_ATTACK_PATH}}:** source -> propagation -> sink, with file:line at each hop.
- **{{L_EXPLOIT_STEPS}}:** the prosecutor's numbered attack-path steps, verbatim, each with the evidence citation it already carries. Do not re-author or compress them.
- **{{L_REPRO_STATIC}}:** numbered steps a reviewer can repeat.
- **{{L_REPRO_DYNAMIC}}:** the exact command or hook, and the observed output, in fenced blocks. Or `{{NOT_APPLICABLE}}` with the reason.

  ```
  <the exact command or hook>
  ```
  ```
  <the observed output>
  ```

- **{{L_EVIDENCE}}:** each artifact by path, with its SHA-256 where available.
- **{{L_PANEL}}:** 2 to 3 sentences on the specific refutation that failed, pointing at `exploitation/{{finding_id}}.md`.
- **{{L_REMEDIATION}}:** the specific fix, from the reference doc's fix column. For a resilience finding, add the server-side pairing.
- **{{L_ACCEPTANCE}}:** the observable check that proves the fix works on retest.
- **{{L_REFS}}:** {{REF_IDS}}

## {{S_POTENTIAL}}
Same block shape as Confirmed, plus:
- **{{L_WHY_NOT_CONFIRMED}}:** the specific evidence that would upgrade it. Take it from the prosecutor's "Gaps in current evidence" section. Name the device, build, or code needed.

## {{S_INFO}}
One line per item: `{{finding_id}}` · {{TITLE}} · {{REF_IDS}} · {{RATIONALE}} · {{REMEDIATION_SHORT}}

## {{S_PLAN}}
Ordered by priority, then by CVSS base score, descending.

| {{H_PRIORITY}} | {{H_FINDING}} | {{H_ACTION}} | {{H_VERIFY}} |
|---|---|---|---|
{{PLAN_ROWS}}

Priority is decided by the first rule that matches. Each finding gets exactly one priority:
1. **P1**: Confirmed and rated high or critical, at any impact.
2. **P1**: any finding rated high or critical whose impact is credentials, tokens, account data, a payment or transfer action, or a sandbox that holds them. This applies to Potential and Candidate findings too.
3. **P2**: any other Confirmed finding.
4. **P2**: any Potential finding rated high or critical that rule 2 did not catch.
5. **P2**: any medium-severity finding that exposes credentials or tokens.
6. **P3**: everything else, including informational items and candidates below high.

Rule 2 outranks rule 4, so a Potential High that exposes an account or sandbox is P1. The row states which rule applied, in one short phrase, so a reader can check it. Priority is a judgment about exposure, not a panel verdict.

## {{S_APPX_A}}
| {{H_FINDING}} | {{H_SUSPECTED}} | {{H_REFUTATION}} |
|---|---|---|
{{FALSE_POSITIVE_ROWS}}

Quote the skeptic's defeating fact verbatim where one exists. False positives are listed only here: they are excluded from the findings summary, severity counts, severity distribution, top-risk ranking and remediation plan. Show the hypothetical severity (`severity_if_real`, from the `false-positive` record's `final_severity`) optionally in the Suspected cell with the `{{L_SEVERITY_IF_REAL}}` label; never count it as a finding severity (issue #84).

## {{S_APPX_B}}
From `target-profile.md`: exported components, URL schemes and App/Universal Links, WebViews, network endpoints, permissions or entitlements, and third-party SDKs. Anything not determinable is written as "unknown", not "none".

{{ATTACK_SURFACE}}

## {{S_APPX_C}}
- **Specialists run:** {{SPECIALISTS_RAN}}, with the reference sections each covered.
- **Specialists skipped:** {{SPECIALISTS_SKIPPED_WITH_REASON}}.
- **Dynamic coverage:** {{DYNAMIC_COVERAGE}}. If no device was available, say so: STO/CRY runtime checks and ADV-60..72 need one.
- **Tools and versions:** {{TOOLS_WITH_VERSIONS}}.
- **Out of scope per `scope.md`:** {{OUT_OF_SCOPE}}.
- **Recon corrections:** {{RECON_CORRECTIONS}}.
- **Inconsistencies found during assembly:** {{INCONSISTENCIES_OR_NONE}}.

## {{S_APPX_D}}
| {{H_GLOSSARY_TERM}} | {{H_GLOSSARY_MEANING}} |
|---|---|
{{GLOSSARY_ROWS}}

## {{S_APPX_E}}
{{PREVIOUS_AUDIT_COMPARISON_OR_NOT_APPLICABLE}}
```

## Dedup rule before writing the summary table
Most duplicates are already merged in Phase 4 by fingerprint (see `SKILL.md`). This rule catches what the fingerprint missed. Multiple specialists can legitimately flag the same root cause from different angles (e.g. `taint-flow-analyst` flags a deep-link-to-WebView path that `webview-security-auditor` also flagged as a bridge-exposure issue). Merge into one finding entry, union the `ref_ids`, keep the higher of the two `severity_initial` values as a starting point for the panel, and note the merge in that finding's `notes`. Never report the same underlying bug twice under different IDs. A reader counting findings should get a true count of distinct issues.


## Decision-making dashboard / attribution / divergences (issue #63)

The HTML template and `render_report.py` consume `report-model.json` for: dashboard scope badges + separate status/severity count cards + legend; filterable findings table (ID/title/status/severity/CVSS/CWE/attribution; small inline JS only filters, table works without JS); first-party vs embedded-module attribution split with scope decision; divergences/procedure section; finding cards with `locations[]`, panel votes per skeptic, verbatim attack path, gaps, fix/retest criterion and transcript link; coverage gaps (undecompiled methods, pre-pass zeros, dynamic declined, bundle warnings); print-safe open cards. Every section has a template block consumed by the renderer; the HTML remains standalone/offline with no external CSS/fonts/scripts.

## Tabbed navigation (issue #148)

The HTML report adds a `Home` summary tab plus one tab per severity (`critical`, `high`, `medium`, `low`, `info`), labeled from the severity enum table and grouped by `final_severity` falling back to `severity_initial` (never `cvss_band`, so a CVSS `0.0` informational finding stays in `info`). Every section and finding is rendered once in static HTML: Home keeps the dashboard, executive summary, scope, methodology, attestation, coverage, findings summary table (with the existing filter bar), attribution split, divergences, remediation plan and appendices, while each severity panel holds its confirmed/potential cards (with the same unique `id="f-<finding_id>"` anchors) and informational/candidate items. False positives remain only in Appendix A and never get severity-tab cards or summary anchors. Without JavaScript all tabs and panels stay visible and usable; a small inline progressive script adds `js-tabs`, switches panels, handles hash deep links into hidden tabs (opening the target card `<details>`), and print/PDF styles plus `beforeprint` reveal all panels and open every detail. New labels (`S_HOME`, `L_TABS`) live in `report-i18n.md` in EN and PT-BR.
