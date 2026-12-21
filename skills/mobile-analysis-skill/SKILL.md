---
name: mobile-analysis-skill
description: Authorization gate: Step 0 (own app, documented engagement, or CTF/training target) must pass before any target is touched. Complete security assessment of an APK/AAB/IPA or its source: manifest/plist/entitlements misconfiguration, insecure storage and weak crypto, source-to-sink taint analysis, WebView/OAuth/OIDC/deep-link flaws, Android IPC and iOS platform attacks, anti-tamper/root-jailbreak/pinning resilience, network/backend API weaknesses (BOLA, JWT, secrets), supply-chain and framework issues (Flutter, React Native, Xamarin, Unity, Cordova, KMP), business-logic abuse. No finding is Confirmed until an adversarial prosecutor/skeptic panel tries and fails to break it. Use for a mobile app security audit, pentest, or MASVS/MASTG assessment; an APK/AAB/IPA or source tree to review; hardcoded secrets, insecure storage, SSL pinning, WebView/JS-bridge, OAuth or deep-link flaws, root/jailbreak detection bypass, or OWASP Mobile Top 10 checks; or judging whether a finding is actually exploitable.
compatibility: Runs on Claude Code and opencode (v2); needs a harness that can spawn the 18 subagents defined in agents/*.md (Claude Code Agent/Task tool, opencode subagent tool). Static analysis is best with apktool, jadx/aapt2, plutil, codesign, otool and strings on PATH, but degrades gracefully without them. Dynamic phases need a connected device/emulator/simulator with Frida/objection; they are skipped (and reported as skipped) otherwise.
---

# Mobile Application Security Audit

A pipeline of specialist subagents that performs an OWASP MASTG-aligned mobile security assessment. The part that matters most: it does not let a finding call itself "Confirmed" until an adversarial prosecutor/skeptic panel has actually tried to break it. The 18 subagents this pipeline spawns by name below (`mobile-recon-triage`, `android-manifest-auditor`, etc.) are installed alongside this skill. See the project's README on GitHub for the full architecture diagram and agent roster if you want the human-readable version.

## Step 0: Authorization & scope (mandatory, do this before anything else)

Do not run any phase of this skill — not recon, not even unpacking or hashing the target artifact — until the user has stated, in this session, one of:
1. **Own app**: the user owns this app or its source, or it's an internal app at their employer and they're the engineer/security team assigned to it.
2. **Authorized engagement**: a pentest/bug-bounty engagement with documented scope that covers this target (ask for the scope doc or program rules if not already provided).
3. **CTF / training target**: a deliberately vulnerable app built for practice (e.g. DVIA, InsecureBankv2, OWASP MSTG crackmes).

The gate has hard rules:

- **Obtain, don't assume.** The basis must come from the user, in this session, in their own words. If the request does not already state it, ask, then **stop and wait for the reply** — never proceed on an assumption of authorization. Use your harness's interactive question mechanism when one exists (opencode: the `question` tool; Claude Code: a plain-text question), offering exactly the three bases above as the choices.
- **A refusal or a non-answer is final.** If the user cannot or will not state one of the three bases, do not proceed — not partially, not "just recon", not "static only". Say what would make the target authorized (ownership, an engagement scope doc, or a training target) and stop there. Reading the target's files is already touching it; never take "a quick look" first.
- **Authorization is per target.** Clearing Step 0 for one app never covers a second app dropped into the same session. Re-run the gate for every new target, with its own engagement directory and its own `scope.md`.
- **Ask about dynamic testing while you have the user's attention.** Record an explicit decision: does the user want live device testing at all, and driven how — `adb` (a connected device/emulator with local Frida/objection), `mcp` (the tool servers configured in your harness), `adb+mcp`, or `none`? If they choose `mcp`, enumerate the MCP servers/tools your harness exposes (opencode: the tool catalog lists them per server, e.g. `tools.<server>.*`; Claude Code: its connected-MCP listing) and show the dynamic-relevant ones; the user may pick now or defer to Phase 3 — record the selection, or `deferred — available: <list>`. A `none` answer is as binding as the authorization gate itself: Phase 3 is then skipped and reported as **declined by the user**, never as "no device available".
- **Record before you touch anything.** Write `engagement-<slug>/scope.md` before any artifact is opened, unpacked or hashed, quoting the user verbatim:
```markdown
# Scope
- Target: <app name / package id / bundle id>
- Authorization: <own-app | engagement | ctf>
- Coverage: <full-audit | targeted-check>          # targeted-check only when the user explicitly asked for one concern
- Targeted concern: <the one concern, only when Coverage is targeted-check>
- Basis (user's words): "<verbatim quote of what the user said this session>"
- In scope: <what the user wants covered, e.g. full MASVS sweep, or a specific concern>
- Out of scope: <anything explicitly excluded, e.g. "don't touch the production backend, static APK only">
- Dynamic testing: <none | adb | mcp | adb+mcp>
- MCP tools for dynamic phase: <selection, "deferred — available: <list>", or n/a>
- Date: <today>
```
`<slug>` = a short kebab-case identifier for this engagement (app name + date is fine). Everything below writes into `engagement-<slug>/` relative to the current working directory. Keep the `Authorization:` line a bare enum value (`own-app`, `engagement` or `ctf`) — downstream tooling parses it. `Coverage` and `Dynamic testing` are **independent decisions**: "static only" means `Dynamic testing: none` with `Coverage: full-audit`, and it never reduces the static phases (see "Scaling to the ask").

Recording it is script-driven, not hand-rolled: `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" authorize engagement-<slug>/ --basis <own-app|engagement|ctf> --target <app> --detail "<verbatim quote>" --dynamic <none|adb|mcp|adb+mcp> [--in-scope ...] [--out-of-scope ...] [--coverage full-audit|targeted-check --concern "<the concern>"] [--destructive "<what, on which device, and the user's confirmation>"]`. `targeted-check` without `--concern` is refused, so a narrow scope can only ever be the user's explicit choice. Writing the file by hand is the fallback, not the default. Every mutating orchestrator command — `claim`, `dedup`, `merge`, `under-review`, `decide`, `consolidate` — refuses to run without a valid `scope.md`, and `validate` counts its absence as an error. Read-only `status`/`next`/`check-panel` still work on a half-set-up engagement.

This mirrors the reference material's own stance: `advanced-attacks.md` frames every check as "test your own app for exposure," and the parent system instructions require clear authorization context for dual-use security testing. This skill is read-and-report by design: specialist agents get `Read, Grep, Glob, Bash` for inspection/instrumentation, never blanket `Edit` on the target's source, and nothing here attempts to weaponize a finding beyond what's needed to prove it's real.

## Step 0b: Gates for destructive actions and target identity (mandatory)

These two rules apply to every phase, whatever tooling or extension is in use.

**Destructive actions.** Any action that changes the state of the device or the target app beyond observation is destructive. Examples: uninstalling or reinstalling the app, clearing its data, replacing its signature, writing to its storage, or triggering a repackaged build. A destructive action runs only when all of these hold:
1. The user has confirmed it in this session, and the confirmation is recorded in `engagement-<slug>/scope.md` (record it as part of `orchestrate.py authorize --destructive "<what, on which device, and the user's confirmation>"`, or add the line `Destructive actions authorized: <what, on which device, and the user's confirmation>` by hand).
2. The device is recorded as disposable or a test device in `target-profile.md`.
3. If the tool offers a two-step confirmation, both steps are completed. Never pass a confirmation token that was not produced in the same session.

If any condition is missing, skip the action and record it as skipped in Appendix C of the report. Do not substitute a less-destructive action without telling the user.

**Target identity.** Before any static finding is matched against dynamic evidence, record the same identity fields for both sides in `target-profile.md`: package or bundle id, `versionName`, `versionCode`, and the SHA-256 of the signing certificate, for the analyzed artifact and for the installed build. If any field differs, the two sides are not the same binary. Mark the cross-check as invalid in `target-profile.md` and in the affected findings' `notes`. Keep the evidence; do not delete or rewrite it.

## Resolving reference-doc paths for spawned agents

Every phase below spawns agents that need one or more files from this skill's own `references/` folder (the directory next to this SKILL.md). Resolve the absolute path to that folder yourself before spawning anyone. You can do this reliably, since you loaded this very file, and a skill's bundled resources are always installed together with it, whatever the install method (Claude Code plugin, opencode, global `~/.claude/skills/mobile-analysis-skill/` or `~/.config/opencode/skills/mobile-analysis-skill/`, or project-scoped `.claude/skills/mobile-analysis-skill/` or `.opencode/skills/mobile-analysis-skill/`). Then give each spawned agent either that reference file's full content inline in its prompt, or the resolved absolute path to it, whichever is more convenient at the point you're spawning it.

Don't assume a spawned agent can find its own reference doc by a bare relative path. The 18 agent definitions in `agents/` are commonly installed in a *different* location than this skill bundle (for example, a global `~/.claude/agents/` in Claude Code or `~/.config/opencode/agents/` in opencode, sitting alongside a skill installed at `~/.claude/skills/mobile-analysis-skill/` or `~/.config/opencode/skills/mobile-analysis-skill/`), so a relative path inside an agent's own prompt has nothing reliable to resolve against unless you hand it one explicitly. Each agent file's own instructions note this and fall back to a Glob search if you forget, but passing the path (or content) directly is one Read call for you and saves every agent a guess.

## Locating the toolkit scripts (do this before Phase 1)

The helper scripts (`orchestrate.py`, `taint_engine.py`, `validate_findings.py`, `cvss31.py`, `decision_summary.py`, `check_report_parity.py`) and the `rules/` tree ship **next to this SKILL.md**. The installer copies them into `<skill dir>/scripts/` and `<skill dir>/rules/`, so resolve the toolkit root once, at the start, and use the absolute path for every script command below:

1. `SKILL_DIR` = the absolute directory containing this `SKILL.md`.
2. If `SKILL_DIR/scripts/orchestrate.py` exists, `TOOLKIT_DIR = SKILL_DIR` (normal installed bundle, global or project-scoped).
3. Otherwise, if you were given this file from a repository or Claude Code plugin checkout, `TOOLKIT_DIR` = the checkout root (two levels above `skills/mobile-analysis-skill/`), where `scripts/` and `rules/` sit.
4. Otherwise, Glob for `**/scripts/orchestrate.py` and use its parent's parent as `TOOLKIT_DIR` (this also covers the case where the harness gave you this file's content without a path).
5. If none of that finds `scripts/orchestrate.py`, the install is broken. Tell the user the bundle is missing its helper scripts and that they should re-run `python3 scripts/install.py --target <harness> [--scope project --project <dir>]` from a full checkout. Do **not** silently continue with a hand-rolled pipeline and call the result complete.

Verify it once: `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" --self-test` and `python3 "$TOOLKIT_DIR/scripts/preflight.py" --self-test` must both end with `[ok]`. Throughout this document, `scripts/...` means `$TOOLKIT_DIR/scripts/...`, and `rules/...` means `$TOOLKIT_DIR/rules/...`; the same convention applies to every `references/*.md` file that mentions a script or rule path. When you spawn an agent that needs to run a helper (e.g. `taint-flow-analyst`), include the resolved `TOOLKIT_DIR` in its prompt.

## Spawning subagents (harness notes)

The pipeline is identical in both harnesses; only the spawn call differs. Use whichever one your harness gives you:

| Harness | Spawn one specialist | Spawn several at once |
|---|---|---|
| Claude Code | Agent/Task tool, `subagent_type: mobile-recon-triage` | several Agent tool calls in one message |
| opencode | `subagent` tool, `agent: mobile-recon-triage` (the ID is the agent's file name) | several `subagent` calls in one message, or `background: true` for a detached run |

In opencode, run the two independent skeptic instances of Phase 4 as two `subagent` calls issued together in the same message, not one call after the other: a serialized pair can see the other's verdict and stops being blind. Each skeptic writes its own `<finding_id>.skeptic-<label>.md` file, so parallel instances cannot clobber each other's output.

## Complementary skill bundles

Other skill bundles may sit next to this one to specialize it for a particular target or tool. This skill does not list them and does not depend on them. A complementary bundle may:
- add reference documents for the existing specialists, which are passed to those specialists in addition to their normal references;
- add evidence entries (`type: "static"` or `type: "dynamic"`) to findings that already exist;
- provide an additional tool that a phase can call, as long as that tool follows Step 0b.

A complementary bundle may not:
- create new status values, finding-ID prefixes outside the `<PLATFORM>-<DOMAIN>-<NNN>` convention, or report templates;
- change the rule that only the Phase 4 panel can produce `confirmed`;
- skip Step 0 or Step 0b.

When a bundle adds a reference document, it is passed to the specialist it was written for, with the same absolute-path rule as the core references.

## Pipeline

```
Step 0   Authorization & scope                         (you, above)
Phase 1  Recon & triage                                  mobile-recon-triage
Phase 1b Stack & tooling preflight (deterministic)        scripts/preflight.py
Phase 2  Static specialists (parallel, routed by Phase 1b) the applicable subset of the 13
Phase 3  Dynamic confirmation (if device/emulator connected)  dynamic-runtime-verifier
Phase 4  Adversarial exploitation panel (per candidate finding)
Phase 5  Report synthesis                                 report-synthesizer
```

### Phase 1: Recon & triage
Spawn `mobile-recon-triage` (Claude Code: Agent tool with `subagent_type: mobile-recon-triage`; opencode: `subagent` tool with `agent: mobile-recon-triage`) with the target path/artifact. It identifies platform (Android/iOS/both), framework (native, Flutter, React Native, Xamarin/MAUI, Cordova/Ionic, Unity, Kotlin Multiplatform), extracts the manifest/plist/entitlements, and writes `engagement-<slug>/target-profile.md` with an attack-surface inventory (exported components, URL schemes/App Links/Universal Links, WebViews found, network endpoints seen in strings, permissions/entitlements, embedded SDKs, whether a device/emulator is available for Phase 3). Read this before deciding which Phase 2 specialists to run. Don't run `ios-platform-attack-auditor` on an Android-only APK, don't run the Flutter/RN-specific parts of `supply-chain-framework-auditor` on a pure-native app, etc. Scope to what's actually relevant; it's fine to skip an agent entirely and say so in the report's Appendix C.

The recon agent must be **spawned, not replaced by the orchestrating session**: `target-profile.md` is an input to Phase 2 and the report, and an orchestrator-authored profile is a coverage gap that Appendix C must call out (see "Scaling to the ask").

### Phase 1b: Stack & tooling preflight (mandatory, deterministic)
Run the preflight script **before spawning any Phase 2 specialist** — for a cross-platform bundle (React Native, Flutter, Cordova, Unity, Expo), run it right after Step 0 so the recon agent also gets the fingerprint:

```
python3 "$TOOLKIT_DIR/scripts/preflight.py <artifact> --engagement engagement-<slug>/ --dynamic <none|adb|mcp|adb+mcp>
```

It is deterministic and stdlib-only (no LLM, no decompilation needed to fingerprint). It:

1. **Fingerprints the stack** from the artifact's own entries — Hermes bytecode/RN `.so`s, `libflutter.so`/`libapp.so`, `assets/www`, Unity libs, iOS `Frameworks/` — and writes `engagement-<slug>/preflight.json` plus a "Stack & tooling preflight (Phase 1b)" section in `target-profile.md`.
2. **Verifies the toolchain per stack** (hermes-dec for Hermes, blutter for Flutter, plutil/codesign/otool for iOS, adb/frida/objection when dynamic testing is enabled, plus the common apktool/jadx/aapt2/apksigner/semgrep). It **fails fast with the exact install command** when a REQUIRED tool is missing; `--allow-missing` downgrades that to a warning and the run is recorded as degraded. Never silently improvise a substitute tool: either install what it names, or pass `--allow-missing` and let the report say so.
3. **Emits the Phase 2 routing table**: which of the 13 static specialists are REQUIRED for this stack, which are RECOMMENDED (run them when the recon notes make them applicable — e.g. an embedded WebView or a login flow), and which are N/A with the reason.

The routing table is the orchestrator's whole discretion in Phase 2: spawn every REQUIRED agent, spawn RECOMMENDED ones whose recon trigger applies, and never run an N/A one. Skipping a REQUIRED agent is a scope reduction that must be an explicit user decision recorded in `scope.md`, never an orchestrator judgment call.

### Phase 2: Static specialists (parallel)
Spawn the preflight's REQUIRED specialists (plus the applicable RECOMMENDED ones) as concurrent subagent calls (they're independent, no reason to serialize them). Each is grounded in its own reference-doc section and writes findings per `references/finding-schema.md` into `engagement-<slug>/findings/findings.jsonl`:

| Agent | Primary reference | Covers |
|---|---|---|
| `android-manifest-auditor` | `manifest-plist.md` §A | MAN-01..21 |
| `ios-plist-entitlements-auditor` | `manifest-plist.md` §B | PLS-01..18 |
| `storage-crypto-auditor` | `storage-crypto.md` | STO-*, CRY-* (both platforms + native + cross-platform) |
| `taint-flow-analyst` | `taint-analysis.md` | Full source->sink->sanitizer methodology, TNT-01..20 |
| `webview-security-auditor` | `clipboard-webview-oauth.md` §B | WEB-01..44 |
| `oauth-oidc-auditor` | `clipboard-webview-oauth.md` §C | OAU-01..26 |
| `deeplink-clipboard-auditor` | `clipboard-webview-oauth.md` §A, §D | CLP-01..14, DLK-01..08 |
| `android-ipc-ui-auditor` | `advanced-attacks.md` §A | ADV-01..25 |
| `ios-platform-attack-auditor` | `advanced-attacks.md` §B | ADV-40..54 |
| `resilience-anti-tamper-auditor` | `advanced-attacks.md` §C | ADV-60..72 |
| `network-backend-auditor` | `advanced-attacks.md` §D | ADV-80..90 |
| `supply-chain-framework-auditor` | `advanced-attacks.md` §E (+ bundle `native-libs.md` or `sdk-audit.md` when installed) | ADV-100..110, ELF-01..22, SDK-01..21 |
| `business-logic-auditor` | `advanced-attacks.md` §F (+ bundle `concurrency-race.md` when installed) | Logic/business-flow abuse, RCE-01..17 |

Each agent prompt should include: the target artifact/source path, the `target-profile.md` attack-surface summary, the path to write findings to, and its reference doc's content or resolved absolute path from the table above (see "Resolving reference-doc paths for spawned agents"). When the preflight detected a cross-platform stack (React Native/Hermes, RN-JSC, Flutter, Cordova/Ionic, Unity, or an iOS framework build), also include the matching section of `references/framework-playbooks.md` in every routed specialist's prompt — it tells each agent where the business logic actually lives (Hermes bundle, `libapp.so` snapshot, `assets/www/`, IL2CPP metadata) and which stack-specific checks apply on top of its primary reference. They work from static artifacts (decompiled code, manifest/plist, strings, binaries). No device required for this phase.

**Recon corrections have one home.** If a specialist disproves a claim in `target-profile.md` (a component that is not exported, an endpoint that is not reachable, a framework the preflight misidentified), it appends an entry to that file's `## Corrections (by specialist)` section: the original claim, the evidence that disproves it, and its agent name. The report synthesizer renders that section in Appendix C; downstream agents treat the correction as authoritative. Never leave a correction only in a finding's `notes` or the agent's return text.

Several specialists share the `ADV-*` domain, so pre-allocate **per specialist range**, not one block per domain: run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" claim engagement-<slug>/ <PLATFORM>-<DOMAIN> --count N --for <specialist>` once per specialist before spawning them, and include the assigned IDs in each agent's prompt. `--for` records the owner of that range; `--agent` records who ran the claim when it is a different process/person. See `finding-schema.md` for the allocation rule.

As each REQUIRED specialist returns, record it in the coverage ledger: `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" phase engagement-<slug>/ specialists --by <agent-id>`. `validate --coverage` fails the engagement while any REQUIRED specialist from the preflight routing has no entry, and the report's attestation table shows the gap as `missing`.

Run the taint pre-pass before spawning `taint-flow-analyst` — mandatory whenever the artifact has decompilable Java/Kotlin (jadx output) or a JS/Hermes bundle, both of which the preflight already verified the engines for: `python3 "$TOOLKIT_DIR/scripts/taint_engine.py" scan <decompiled-src-dir> engagement-<slug>/ --engines semgrep` writes `findings/taint.jsonl` with reproducible Semgrep taint traces (see `references/taint-analysis.md` §10). When the app has a JS layer, add `--js-target <decompiled-or-disassembled-js-dir>` so the javascript/typescript rules actually receive a target. Pass that file to `taint-flow-analyst` so it verifies candidates instead of hunting flows from scratch. Only an engagement whose `scope.md` says `Coverage: targeted-check` may skip it, and the report's Appendix C must say so.

**A Java-only zero is not coverage of a JS app.** If the Java tree is mostly third-party libraries and the business logic lives in a JS bundle, the JS/TS rules had no target: run with `--js-target` (decompiled `hbc-decompiler` output or a `hbc-disassembler`/raw JS tree), and read the per-language lines the report prints. The engine also prints a warning when a run writes 0 traces over a large corpus. If no JS source can be produced, record the pre-pass as **not applicable to the app layer** in the coverage attestation, state the manual JS tracing requirement in Appendix C, and never report the zero as "no flows".

### Phase 3: Dynamic confirmation
Read the `Dynamic testing:` line in `scope.md` first; it is an explicit user decision, not a device-availability inference. `none` → skip this phase entirely, whatever is plugged in, and record it in Appendix C as **declined by the user at Step 0** — never as "no device available". `mcp` (or `adb+mcp`) → drive the recorded MCP tools from the orchestrating session, since subagents may not hold MCP grants: pass their outputs to `dynamic-runtime-verifier`, or run those checks in the orchestrating session directly. If the selection was deferred at Step 0, confirm the choice against the `available:` list recorded in `scope.md` before use, and write the final selection back into `scope.md`.

If the scope allows `adb` and `target-profile.md` says a device/emulator/simulator is connected, spawn `dynamic-runtime-verifier` with the full `findings.jsonl` so far, plus the content or resolved path of the reference docs it needs (`advanced-attacks.md`, `taint-analysis.md`, `storage-crypto.md`; see "Resolving reference-doc paths for spawned agents" above). It follows `advanced-attacks.md` §G (baseline, exercise flows, hook sinks, fuzz exported components/deep links, MITM with/without pinning bypass, background/logout/reinstall residue) and the taint doc's dynamic-confirmation step (marker strings through sources, grep at sinks with stack traces). It appends `type: "dynamic"` evidence to existing findings rather than creating new ones where possible, and may add new findings runtime-only static analysis would miss (e.g. ADV-60..72 resilience checks are inherently dynamic).

If no device is available, skip this phase and say so explicitly in the report (Appendix C). Don't silently under-cover STO/CRY runtime verification and the ADV-60..72 resilience block, which the reference docs call out as needing a connected device.

### Phase 4: Adversarial exploitation panel
This is the centerpiece: no finding becomes **Confirmed** without surviving it. The decision rule lives in `references/severity-rating.md`, and it is *encoded*, not just described, by `scripts/orchestrate.py`. Read `severity-rating.md` yourself once, then drive the phase with the script: the script owns the mechanical steps (dedup, the `candidate`->`under-review` transition, applying the rule to the structured verdicts, writing `status`/`final_severity`), so the only part left to your judgment is the part that genuinely needs it — spawning the prosecutor and skeptics, and passing each one `severity-rating.md` (content or resolved absolute path; see "Resolving reference-doc paths for spawned agents" above). Don't assume they can find it on their own.

**Dedup before the panel.** Run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" dedup engagement-<slug>/`. It groups `candidate` findings by fingerprint (normalized `component` — or `category` if `component` is empty — plus normalized `sink` plus the set of `ref_ids`), merges each group into the record with the lower `finding_id` (unioning `ref_ids` and `evidence`, keeping the higher `severity_initial`, noting the merge in `notes`), and marks the others `status: "informational"` with `merged_into: "<canonical-id>"` and `final_rating_reason: "merged into <id>"`. Merging on fingerprint is a first pass only: different specialists can describe the same root cause with different `component`/`sink` wording and different `ref_ids`, so the fingerprint never collides. Before spawning the panel, resolve those near-duplicates explicitly with `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" merge engagement-<slug>/ <canonical-id> <dup-id>... --reason "<why these are the same root cause>"`. It marks each dup `status: "informational"` with `merged_into: "<canonical>"` and `final_rating_reason: "merged into <canonical> (<reason>)"`, unions its `ref_ids`/`evidence` into the canonical record, keeps the higher `severity_initial`, and notes the merge on both records — so the issue gets one prosecutor and one panel, not several. The Phase 5 synthesizer still checks for anything the fingerprint and these explicit merges missed. If you forget dedup, `under-review` runs it for you and records it in the phase ledger — the panel can never start on non-deduplicated findings.

**Record the phases as you go (the coverage ledger).** After each phase actually completes, record it: `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" phase engagement-<slug>/ <phase> --by <who>` — e.g. `phase recon-triage --by mobile-recon-triage` after the recon agent returns, `phase preflight --by scripts/preflight.py`, `phase taint-prepass --by scripts/taint_engine.py`, `phase specialists --by <agent-id>` once **each** REQUIRED specialist returns, `phase dynamic --by dynamic-runtime-verifier` after Phase 3. `decide`/`shortcut` record `phase panel --by orchestrator` automatically **only once** every finding is terminal and every `potential`/`confirmed`/`false-positive` record has a valid panel (or a recorded low/info shortcut; merged records are exempt) and `orchestrate.py next` has nothing pending. `orchestrate.py phase ... panel --done` refuses while any candidate/under-review finding or invalid panel remains; use `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" panel-status engagement-<slug>/ [--json]` to inspect each finding's `pending`/`valid`/`invalid`/`shortcut`/`merged` state and the pending counts. The ledger (`findings/phases.jsonl`) is what `validate --coverage` checks and what the report renders as the coverage attestation; recording phases you did not run is lying in writing, and a missing entry shows up as `missing` in the report. For a `full-audit`, `validate --coverage` also fails while any candidate is pending or any terminal panel is invalid.

For every finding with `status: "candidate"` (run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" next engagement-<slug>/` for the deterministic order):
0. Run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" under-review engagement-<slug>/ <finding_id>` the moment you hand it to the prosecutor. This is the only `findings.jsonl` write in this phase that happens before a verdict exists, so the file always reflects what's actively in flight.
1. Spawn `exploit-verifier-prosecutor` on that finding (and any related findings merged into it). It writes its honest case to `exploitation/<finding_id>.md` **and** a machine-readable `exploitation/<finding_id>.prosecutor.json` (`proposed_severity`, `attacker_model`, `static_unambiguous`). It does **not** write to `findings.jsonl`. Neither it nor the skeptics do, by design (see their "Discipline" sections); that keeps their tool grant read-mostly and keeps one single place (the script) responsible for the central file.
2. Spawn 2 independent `exploitability-skeptic` instances in parallel on the prosecutor's case (3 if it is `critical`/`high`). Each is blind to the others' verdicts, each tries to refute, and each returns its verdict in its final response using the exact per-verdict JSON schema in `agents/exploitability-skeptic.md` (`stands`: omit `well_evidenced`, `closes_path: null`, non-empty `checked`; `refuted`: boolean `well_evidenced`, `closes_path` boolean|null per the rating rule). Skeptics do not write final files directly: for each returned verdict, run the single validated writer `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" skeptic-write engagement-<slug>/ <finding_id> --label <unique-label> --verdict <stands|refuted> --reason "<...>" --checked "<...>" [--checked "<...>"] [--well-evidenced] [--closes-path true|false]`. It validates the combination, writes `exploitation/<finding_id>.skeptic-<label>.md` and `.json` atomically, and holds an exclusive lock on the label. A reused label fails unless `--force` is passed (which keeps the previous files as `*.bak`), so use a fresh label for every retry (`skeptic-a2`, `skeptic-b2`, ...) and give parallel instances different labels.
3. After every skeptic for this finding has finished, run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" check-panel engagement-<slug>/ <finding_id>` **before** `decide`. It validates that the prosecutor JSON exists and parses, that every skeptic JSON parses with a matching `finding_id`, a unique label matching its filename, and a `stands`/`refuted` verdict, and that the combo is consistent (`well_evidenced` and `closes_path` are only meaningful on a `refuted` verdict). Trivial schema slips are normalized in memory with a warning instead of invalidating the whole pass (for example `stands` with legacy `well_evidenced: true` or `closes_path: false` -> normalized to null); genuinely contradictory verdicts (for example `stands` with `closes_path: true`) are still rejected. It then prints the valid panel size against `required_skeptics(proposed)` and exits non-zero on any gap. If a pass is missing or failed, re-run it under a **fresh** label (`skeptic-a2`, `skeptic-b2`, ...); never reuse a label, or the retry and the original can overwrite each other and the panel history lies. Pass the returned verdict through `skeptic-write`, which refuses an existing label unless `--force` is given. Then run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" decide engagement-<slug>/ <finding_id>`. It shares the exact `check-panel` validation gate (issue #58): `decide` refuses, with a non-zero exit and no write, if the panel is incomplete or any verdict is malformed. It reads the `.prosecutor.json` and every `.skeptic-*.json`, applies the evidence-primacy decision rule from `severity-rating.md` (any single *well-evidenced* `refuted` wins regardless of how many skeptics said `stands`; otherwise `stands` + the evidence bar -> `confirmed`; unresolved -> `potential`), and writes `status`, `final_severity` (never `severity_initial`), and `final_rating_reason` into `findings.jsonl`. If you believe the panel's severity should differ from the prosecutor's call, pass `--severity <value>`; the confirmation status is computed from the structured verdicts, never hand-assigned. Then run `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" consolidate engagement-<slug>/ <finding_id>` to merge the prosecutor's case, every skeptic verdict in full, and the decision into the single canonical `exploitation/<finding_id>.md`. `decide` records a `panel_fingerprint` of the prosecutor/skeptic JSON files in the finding; if a verdict file changes afterwards (for example a late skeptic arrives), `validate` fails with "panel files changed after the decision" until you run `orchestrate.py reopen engagement-<slug>/ <finding_id> --reason "<why>"` and re-run `decide`. To adjust a terminal finding's severity/reason without re-running the panel, use `orchestrate.py revise engagement-<slug>/ <finding_id> [--severity X] --reason "<why>"`. Every decision, reopen, revise and shortcut transition is appended to `findings/history.jsonl`; `severity_initial` is never modified.

This is naturally a **pipeline**: each finding moves through prosecutor -> skeptic-panel independently of the others, so don't serialize across findings. Run as many finding-pipelines concurrently as your harness allows. In opencode, issue the per-finding `subagent` calls together in one message (or in background mode) so the pipelines actually overlap; in Claude Code, issue several Agent tool calls in one message. If you have the Workflow tool available *and the user has explicitly opted into multi-agent orchestration* (an "ultracode" session, or they asked for it directly), this phase maps cleanly onto `pipeline()` with a `parallel()` skeptic stage per item. See this repo's `agents/exploit-verifier-prosecutor.md` and `agents/exploitability-skeptic.md` for prompts to drop straight into `agent()` calls. Otherwise, drive the same logic with sequential subagent calls per finding; correctness matters far more than parallelism here.

Low-severity/purely-informational findings (resilience gaps on apps with no high-value asset, cosmetic best-practice deviations) can skip the full panel and go straight to `informational`. Make that transition with `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" shortcut engagement-<slug>/ <finding-id>... --reason "<why>"`: it writes `status: informational`, `final_severity` from `severity_initial`, and the standard `final_rating_reason`, and it refuses any finding above `low` so the panel gate cannot be bypassed by accident. Shortcut does not run the panel; a `full-audit` coverage ledger still needs a `panel` row when the panel runs for other findings. Don't spend a 3-skeptic panel on "no `FLAG_SECURE` on a non-sensitive screen." Use judgment; the panel exists to protect against over- and under-claiming on findings that actually matter.

### Phase 5: Report synthesis
Spawn `report-synthesizer` with the complete `findings.jsonl`, all `exploitation/*.md` transcripts, `target-profile.md`, `preflight.json`, `findings/phases.jsonl`, and the content or resolved path of `references/report-template.md`, `references/report-template.html` and `references/report-i18n.md`. It dedupes, builds one fact sheet, and writes four files into `engagement-<slug>/report/`: `final-report.en.html`, `final-report.pt-BR.html` (the primary deliverables) and `final-report.en.md`, `final-report.pt-BR.md`. Each HTML file is a well-formed, self-contained, color-coded report, not a markdown-to-HTML conversion. The top-three risks are ranked by `final_severity` and the panel outcome, never by `severity_initial` alone; a finding the panel downgraded or refuted on a sub-claim must not be promoted into that list.

Before the synthesizer runs, write the decision summary yourself: `python3 "$TOOLKIT_DIR/scripts/decision_summary.py" engagement-<slug>/`. It writes `findings/decision-summary.json`, an object holding the decision fields of every finding (`findings`), the structural merge/distinct summary (`records_total`, `merged_count`, `distinct_count`, `distinct_counts`, `canonicals` from `merged_into`, with prose fallback for older engagements), **and** `findings/coverage-summary.json`, the coverage-ledger rendering (scope coverage, preflight result, per-phase states, REQUIRED-specialist states, orchestrator-authored findings). The synthesizer reads those files, not the JSONL, because a long record can be cut off when read and hide `status` or `final_severity`. It renders the `{{S_ATTESTATION}}` coverage-attestation table from `coverage-summary.json` — mechanically, never from prose.

Also before the synthesizer runs, gate the coverage: `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" validate engagement-<slug>/ --coverage`. For a `full-audit` scope it fails loudly when Phase 1 recon, the Phase 1b preflight or the taint pre-pass were never recorded, when a REQUIRED specialist from the routing table has no `specialists` ledger entry, or when the Phase 4 `panel` row is missing; it also fails when report files exist without a Phase 5 `report` row. Before the synthesizer has produced those files, a missing `report` row is a warning, not an error. It warns on orchestrator-authored findings, `--allow-missing` preflights and unrecorded dynamic phases. Fix the gap (run the phase for real, or get the user to narrow `scope.md` to `targeted-check`) rather than silencing the check; whatever remains is disclosed by the attestation table.

After the synthesizer returns, run the parity check yourself (the synthesizer has no `Bash`): `python3 "$TOOLKIT_DIR/scripts/check_report_parity.py" engagement-<slug>/report/`. It must print `OK`. Any `MISMATCH` line means the English and Portuguese renderings disagree on a fact — including the coverage attestation rows —; fix the wrong rendering and re-run before handing back. Then record Phase 5 in the ledger: `python3 "$TOOLKIT_DIR/scripts/orchestrate.py" phase engagement-<slug>/ report --done --by orchestrator`, and re-run `validate --coverage`; with the report files present, a missing `report` row is now an error.

Every finding in the report carries a CWE and a CVSS 3.1 base vector from `finding-schema.md`. The score is computed from the vector by `$TOOLKIT_DIR/scripts/cvss31.py`. The panel's `final_severity` stays the authoritative rating; CVSS is shown alongside it and never overrides `status`.

Lead with the HTML reports when you hand this back to the user, English and Portuguese side by side. If they're working in an environment with the Artifact tool, offer to publish them there too, since a MASVS report is exactly the kind of deliverable meant to be shared, not left in a terminal.

## Scaling to the ask — coverage is a recorded decision, never an inference
There are exactly two coverage modes, and the user's words decide which one — not the orchestrator's judgment about cost, time or how "narrow" a request sounds. `orchestrate.py authorize` records it in `scope.md` as `Coverage: full-audit | targeted-check`:

- **`full-audit` (the default)** — "audit this app", "analyze this APK", "MASVS assessment", "pentest this app", "security review before launch". Run the whole static pipeline: Phase 1 (recon agent), Phase 1b (preflight), Phase 2 (every REQUIRED specialist in the routing table, plus applicable RECOMMENDED ones), the taint pre-pass, Phase 4 on all candidates, Phase 5.
- **`targeted-check` (explicit only)** — the user names one concern: "does this app pin certs?", "is this OAuth flow interceptable?". Then run only the relevant specialist (likely `resilience-anti-tamper-auditor` or `network-backend-auditor`) plus a focused prosecutor/skeptic pass on anything it finds. `authorize` refuses `targeted-check` without `--concern`, so the narrow mode can never be silently chosen for the user.
- "Is this specific finding actually exploitable?" (user already has a candidate issue): skip straight to Phase 4 on that one finding; still write it into `findings.jsonl` first so it's in the schema the panel expects.

**Two rules that have burned real engagements (issue #13) and are therefore non-negotiable:**

1. **"Static only" is not "less pipeline".** `Dynamic testing: none` disables Phase 3 and nothing else. A user who declines live testing is choosing *how* you verify, not *how much* you analyze: Phases 1, 1b, 2 and 4 run exactly as in a full audit. A static-only request classified as narrower than a full audit is a coverage defect, and the report must record it as one.
2. **Framework does not shrink coverage either.** "It's React Native, the Java specialists won't find anything" is false — manifest, storage, network, business-logic, resilience and supply-chain checks all still apply, and the preflight says exactly which agents are REQUIRED for that stack. The only agents you may skip are the ones the preflight marked N/A, and Appendix C lists each with its reason.

## What this skill will not do
It will not attempt to weaponize a confirmed finding beyond what's needed to prove exploitability (no building a working malware sample, no mass-exploitation tooling, no bypassing anti-abuse controls on a system the user doesn't own/control). It will not run against a target without a satisfied Step 0. It will not report a finding as Confirmed on vibes. That's the entire point of Phase 4.
