---
name: rasp-bypass-scan
description: Static RASP-bypass feasibility scan layered on the mobile-analysis-skill pipeline. Enumerates an Android or iOS app's root/jailbreak, debugger, Frida/hooking, emulator, tamper/integrity, SSL-pinning, proxy/VPN, app-lock, time and memory controls, then produces at most one bypass-feasibility finding per control family with the observed implementation, the exact hook/patch target and what would refute it. Use for "RASP bypass scan", "static RASP bypass", "burlar root detection", "burlar detecção de Frida", "contornar anti-tampering", "SSL pinning bypass", "anti-emulator bypass", or "which RASP check should I hook/patch". It reuses the base skill's Step 0 gate, finding schema, Phase 4 prosecutor/skeptic panel and report templates; a static bypass is never called confirmed without the panel (and dynamic evidence when a device is available).
compatibility: Requires the mobile-analysis-skill bundle installed alongside it (reads ../mobile-analysis-skill/SKILL.md and its references/scripts). Runs on Claude Code and opencode (v2) with their subagent tooling. Static only by default; dynamic confirmation uses dynamic-runtime-verifier or a RASPilot-style MCP when the user opted in at Step 0.
---

# RASP Bypass Scan

A **complementary bundle** for `mobile-analysis-skill`. It does not create a
second pipeline: it specializes the existing one for one question — *given this
implementation, where exactly would an attacker hook or patch, and how
feasible is that bypass?*

Read the base skill first. This file assumes its rules and never restates them
as optional:

- resolve `BASE_SKILL_DIR` = the `mobile-analysis-skill` bundle next to this one
  (`SKILL_DIR/../mobile-analysis-skill/`). If `BASE_SKILL_DIR/SKILL.md` is
  missing, stop with a clear error: *"rasp-bypass-scan requires the
  mobile-analysis-skill bundle next to it; install with
  `python3 scripts/install.py --target <harness> --skill mobile-analysis-skill
  --skill rasp-bypass-scan`."* Never improvise a replacement pipeline.
- read `BASE_SKILL_DIR/SKILL.md` and follow **Step 0 (authorization)** and
  **Step 0b (destructive actions / target identity)** unchanged. A scan without
  the user's own-app / documented-engagement / CTF basis does not run, not even
  the pre-pass.
- resolve `TOOLKIT_DIR` exactly as the base skill's "Locating the toolkit
  scripts" section says. This bundle's own script is at
  `SKILL_DIR/scripts/rasp_scan.py`; the pipeline helpers are in
  `$TOOLKIT_DIR/scripts/`.

## What this skill is and is not

It **is** a focused `targeted-check`: the user names the concern ("RASP bypass
feasibility"), so the base skill's narrow coverage mode is legitimate. It runs
the deterministic candidate pre-pass, then `resilience-anti-tamper-auditor` with
the base `advanced-attacks.md` §C **plus** this bundle's playbook, and adds
`taint-flow-analyst`, `network-backend-auditor` and
`supply-chain-framework-auditor` only where the control's result gates a flow or
lives in a framework/server. Findings go through the normal schema, dedup,
Phase 4 panel and Phase 5 report.

It **is not** an exploitation framework. It does not ship weaponized Frida/patch
scripts, does not execute a bypass automatically, does not add an agent to the
18-agent roster, does not add status values or finding-ID prefixes outside
`<PLATFORM>-<DOMAIN>-<NNN>`, and never labels a static hypothesis `confirmed` on
its own.

## Default scope

| Decision | Default | How to change |
|---|---|---|
| Coverage | `targeted-check` with the concern `"RASP bypass feasibility: root, debugger, Frida/hooking, emulator, tamper/integrity, pinning, proxy/VPN, app-lock"` | The user explicitly asks for a full audit → run `full-audit` per the base skill |
| Dynamic testing | Inherit the Step 0 answer (`none` is binding) | The user opts in at Step 0 |
| Finding families | At most one per control family (see `references/finding-guide.md`) | Never one finding per grep hit |
| Platform | Android + iOS; framework-specific surfaces are deferred to the framework playbooks | — |

## Workflow

1. **Step 0 + dynamic decision.** Use the base skill's gate and record
   `engagement-<slug>/scope.md` with
   `Coverage: targeted-check` and the concern above. If the user asked for a
   full audit, use `full-audit` instead and let the normal routing apply.
2. **Phase 1b preflight.** Run
   `python3 "$TOOLKIT_DIR/scripts/preflight.py" <artifact> --engagement
   engagement-<slug>/ --dynamic <none|adb|mcp|adb+mcp>`. Resilience is REQUIRED
   on every stack; do not change the routing.
3. **Deterministic pre-pass.** Run:
   ```bash
   python3 "$SKILL_DIR/scripts/rasp_scan.py" <decompiled-dir|apk|ipa> \
       --engagement engagement-<slug>/ --platform auto --min-confidence low
   ```
   It writes `findings/rasp-candidates.{jsonl,md}` and
   `findings/rasp-candidates.meta.json`. Record the pre-pass with `orchestrate.py phase engagement-<slug>/ prepass:rasp-bypass-scan --by scripts/rasp_scan.py --meta findings/rasp-candidates.meta.json` (issue #68); it is required when `rasp-bypass-scan` is declared in `scope.md`. Read the metadata's `input_mode` and
   `warnings`; a raw archive is **degraded input** (binary manifest/DEX/plist
   invisible) and that limitation must reach Appendix C and each affected
   finding's `notes`. Prefer the decompiled tree Phase 1b already verifies.
4. **Claim IDs, then spawn.** Claim a RASP block once:
   ```bash
   python3 "$TOOLKIT_DIR/scripts/orchestrate.py" claim engagement-<slug>/ AND-RASP --count N --agent resilience-anti-tamper-auditor
   # or IOS-RASP / BOTH-RASP; N = number of control families you expect to report
   ```
   Spawn `resilience-anti-tamper-auditor` with: the target, the
   `target-profile.md` summary, `advanced-attacks.md` §C, **both** files
   `references/rasp-bypass-playbook.md` and `references/finding-guide.md`, and
   the candidate list (or its path). Use the prompt template below.
5. **Secondary specialists only when the evidence demands it.** Spawn:
   - `taint-flow-analyst` when a control verdict gates a sensitive flow (e.g.
     `if (!isRooted) proceed()`), to verify the result is actually consumed;
   - `network-backend-auditor` when Play Integrity / App Attest / pinning may
     be enforced server-side;
   - `supply-chain-framework-auditor` for Flutter/Hermes/IL2CPP/Cordova where
     the playbook marks the static view degraded.

   Record **every** spawned specialist in the coverage ledger
   (`orchestrate.py phase engagement-<slug>/ specialists --by <agent-id>`).
6. **Optional Phase 3.** If the user allowed dynamic testing, map each finding
   to `references/raspilot-mapping.md` and append `type: "dynamic"` evidence
   with the session/check/mode/device/artifact. `SKIP`/`ERROR` never proves
   absence. Without a device, the finding stays `static-only`/`potential`.
7. **Phase 4 + 5, unchanged.** Dedup, prosecutor/skeptic panel, `decide`,
   `consolidate`, `decision_summary.py`, `validate --coverage`, the report
   synthesizer, and the parity check — exactly as the base skill specifies.

## Specialist prompt template

Render the prompt with `python3 "$TOOLKIT_DIR/scripts/prompt_builder.py" resilience-anti-tamper-auditor \
  --artifact <abs> --engagement engagement-<slug>/ --ids <ids> \
  --bundle rasp-bypass-scan --reference rasp-bypass-playbook.md \
  --reference finding-guide.md --candidate findings/rasp-candidates.jsonl \
  --title-language <en|pt-BR>`.


> Target: `<path>`. Engagement: `<dir>`. Coverage: targeted-check — RASP bypass
> feasibility. Platform: `<android|ios|both>`.
>
> You own ADV-60..72 from `advanced-attacks.md` §C. For each control family
> (root/jailbreak, debugger, Frida/hooking, emulator, tamper/integrity,
> pinning, proxy/VPN, app-lock, time, memory, escape hatches), read the
> implementation in the target and produce **at most one** finding for that
> family using the candidate pre-pass (`<path>`) as leads, not as verdicts.
>
> Each finding must carry: the observed implementation (class/method/file:line),
> why it is bypassable, the exact hook/patch target in `reproduction_dynamic`,
> the precondition/attacker model, what evidence would **refute** the
> hypothesis, and the static-only limit. Use `references/finding-guide.md` for
> `ref_ids`, CWE/CVSS, severity posture and the exact schema mapping. Do not
> claim a bypass works without dynamic evidence; do not claim "no root detection"
> from Java-only absence; check native, server-side and framework layers before
> concluding anything is missing.

Pass the absolute paths to the reference docs (or their content) as the base
skill's "Resolving reference-doc paths" section requires. The agent must not
guess paths.

## What a good output looks like

One finding per family, e.g. `AND-RASP-001`: *"Root detection is a single
Java-layer boolean that can be hooked"*, with `reproduction_dynamic` containing
the exact `RootCheck.isRooted()` hook and the consumer branch, `notes` saying
the bypass is static-only and dynamic confirmation is pending, and
`ref_ids: ["ADV-60"]`. The full anchor object is in
`references/finding-guide.md`.

A scan that only says "no Frida detection found" is incomplete: it must state
what was checked (Java, native, framework, server), what was **not** visible
(degraded archive, obfuscation, Hermes/Dart/IL2CPP), and why the absence is a
hypothesis rather than a conclusion.

## Guardrails

- Static hypothesis ≠ confirmed. Only the base skill's Phase 4 panel can produce
  `confirmed`; dynamic evidence is appended as `type: "dynamic"` when available.
- Step 0 and Step 0b apply to every action, including repackaging, uninstall,
  data clearing and any destructive dynamic check.
- Read-and-report: do not build bypass payloads beyond the minimum needed to
  prove a finding; do not run against a target the user has not authorized.
- The pre-pass emits **candidates**. Verify the live code path before writing a
  finding; one noisy regex is not a vulnerability.
- `SKIP`/`ERROR` from a dynamic tool is not evidence of absence.
- A missing signal is not a missing control. Java-only absence does not prove
  there is no native/server/framework check.

## Quick reference

| Need | File |
|---|---|
| Per-control signals → weak patterns → bypass hypothesis → hook target → static limits | `references/rasp-bypass-playbook.md` |
| Schema mapping, ADV/CWE/CVSS, severity posture, what not to claim | `references/finding-guide.md` |
| Control family → dynamic check → how to append dynamic evidence | `references/raspilot-mapping.md` |
| Deterministic candidate pre-pass | `scripts/rasp_scan.py` + `scripts/rasp_scan_rules.json` |
| Base pipeline, Step 0, schema, panel, report | `../mobile-analysis-skill/` |
