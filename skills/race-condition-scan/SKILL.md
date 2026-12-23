---
name: race-condition-scan
description: Concurrency and race-condition feasibility scan layered on the mobile-analysis-skill pipeline. Turns duplicate submission, missing idempotency, multi-redeem, OTP replay, TOCTOU, token-refresh storms, offline-sync conflicts and asynchronous security gates (fail-open root/integrity, biometric ordering) into deterministic candidates, then one finding per flow with a concrete replay or device reproduction. Use for "race condition scan", "condição de corrida", "double-spend", "replay concorrente", "idempotência", "TOCTOU", "duplicate submission", "coupon multi-redeem", "token refresh storm" or "which request can I replay concurrently". It reuses the base skill's Step 0 gate, finding schema, Phase 4 prosecutor/skeptic panel and report templates; a tier-1 race without a bounded replay stays a potential finding, never a confirmed one.
compatibility: Requires the mobile-analysis-skill bundle installed alongside it (reads ../mobile-analysis-skill/SKILL.md and its references/scripts). Runs on Claude Code and opencode. Static pre-pass by default; the concurrent replay probe is opt-in, dry-run first, and requires the backend host on the engagement's `- In scope:` line.
---

# Race Condition Scan

A **complementary bundle** for `mobile-analysis-skill`. It does not create a
second pipeline: it specializes the existing one for one question — *which flow
can be raced, how wide is the window, and what evidence proves it?*

Read the base skill first. This file assumes its rules and never restates them
as optional:

- resolve `BASE_SKILL_DIR` = the `mobile-analysis-skill` bundle next to this one
  (`SKILL_DIR/../mobile-analysis-skill/`). If `BASE_SKILL_DIR/SKILL.md` is
  missing, stop with a clear error: *"race-condition-scan requires the
  mobile-analysis-skill bundle next to it; install with
  `python3 scripts/install.py --target <harness> --skill mobile-analysis-skill
  --skill race-condition-scan`."* Never improvise a replacement pipeline.
- read `BASE_SKILL_DIR/SKILL.md` and follow **Step 0 (authorization)** and
  **Step 0b (destructive actions / target identity)** unchanged. A scan without
  the user's own-app / documented-engagement / CTF basis does not run, not even
  the pre-pass.
- resolve `TOOLKIT_DIR` exactly as the base skill's "Locating the toolkit
  scripts" section says. This bundle's scripts are at `SKILL_DIR/scripts/`.

## What this skill is and is not

It **is** a focused `targeted-check`: the user names the concern
("concurrency/race feasibility"), so the base skill's narrow coverage mode is
legitimate. It runs a deterministic candidate pre-pass, then
`business-logic-auditor` with the base `advanced-attacks.md` §F **plus** this
bundle's `references/concurrency-race.md`, and adds `network-backend-auditor`
(tier 1), `dynamic-runtime-verifier` (tiers 2–3) and
`resilience-anti-tamper-auditor` (tier 3) only where the flow demands it.
Findings go through the normal schema, dedup, Phase 4 panel and Phase 5 report.

It **is not** an exploitation framework or a load tester. It ships bounded,
dry-run-first replay, not automation that self-confirms a race; it adds no agent
to the 18-agent roster, no status values and no finding-ID prefix outside
`<PLATFORM>-<DOMAIN>-<NNN>`.

## The three tiers

| Tier | Ref IDs | Where the defect lives | What can honestly be claimed |
|---|---|---|---|
| Server-authoritative | `RCE-01..05` | Server state machine (double-spend, multi-redeem, OTP replay, duplicate withdrawal, overspend) | The missing client guard is surface, not proof. With the backend authorized and replayed: duplicate-side-effect evidence. Without it: a precise `potential`. |
| Client-local | `RCE-06..13` | The app (double tap, non-atomic prefs/DB, refresh storm, offline sync, TOCTOU) | A device reproduction confirmed in Phase 3. |
| Security gate | `RCE-14..17` | Timing between a control and the action (fail-open async gate, biometric callback, startup-only check, deep-link action) | A bypass attempt, cross-referenced with `ADV-22`/`ADV-60..72` and the RASP bundle. |

## Default scope

| Decision | Default | How to change |
|---|---|---|
| Coverage | `targeted-check` with the concern `"concurrency/race feasibility: duplicate submission, idempotency, TOCTOU, token-refresh, offline sync, async security gates"` | The user explicitly asks for a full audit → run `full-audit` per the base skill |
| Dynamic testing | Inherit the Step 0 answer (`none` is binding) | The user opts in at Step 0 |
| Concurrent replay | Dry-run plan only; never fires | `--confirm`, and only when the backend host is on the `- In scope:` line |
| Finding families | One per flow (see `references/finding-guide.md`) | Never one finding per grep hit |
| Severity | Timing-dependent (`AC:H` by default); `potential` unless reproduced | The panel decides; the asset value, not the technique, sets the band |

## Workflow

1. **Step 0 + dynamic/backend decisions.** Use the base gate and record
   `engagement-<slug>/scope.md` with `Coverage: targeted-check` and the concern
   above. If the user wants tier-1 replay, the API host and the authorized data
   must be recorded separately, e.g.
   `orchestrate.py authorize ... --in-scope "staging API api.staging.example.com,
   own test account"`. Owning the APK does **not** authorize backend traffic.
   If the backend is not in scope, say so and plan tier 1 as a `potential`.
2. **Phase 1b preflight.** Run the base `preflight.py` unchanged
   (`--dynamic <none|adb|mcp|adb+mcp>`). Do not invent a `concurrency` routing
   key; this bundle is bundle-only until the pre-pass has a track record.
3. **Deterministic pre-pass.**
   ```bash
   python3 "$SKILL_DIR/scripts/race_scan.py" <decompiled-dir|apk|ipa> \
       --engagement engagement-<slug>/ --platform auto --min-confidence low
   ```
   When the app is React Native/Hermes, decompile the bundle with hbc-decompiler (as base preflight requires) and pass the resulting JS/TS directory with `--js-target <decompiled-js-dir>` (repeatable; obvious companion dirs `decompiled-js/`, `hermes-out/`, `js/` are auto-detected). `race-candidates.meta.json` records `layers` (`native`, `react-native-hermes`, `flutter`, `il2cpp` visible/invisible) and `--js-target` scans add JS/TS rules RCE-18..21 (duplicate submit, async gate, token-refresh storm, non-atomic storage). Flutter `libapp.so` snapshots and IL2CPP `Assembly-CSharp.dll` code remain invisible to the static scanner (warnings say so); decompile with blutter/Il2CppDumper and review manually — never treat the candidate list as full coverage.
   It writes `findings/race-candidates.{jsonl,md,meta.json}`. Record the pre-pass in the coverage ledger with `orchestrate.py phase engagement-<slug>/ prepass:race-condition-scan --by scripts/race_scan.py --meta findings/race-candidates.meta.json` (issue #68); `validate --coverage` requires it when `race-condition-scan` is declared in `scope.md`. Read `input_mode`
   and `warnings`; a raw archive is **degraded input** (binary manifest/DEX
   invisible) and that limitation belongs in Appendix C and in the affected
   findings' `notes`. Prefer the decompiled tree preflight already verifies.
4. **Claim IDs, then spawn.** Claim one `RACE` block, matching the platform:
   ```bash
   python3 "$TOOLKIT_DIR/scripts/orchestrate.py" claim engagement-<slug>/ BOTH-RACE --count N --for business-logic-auditor
   # or AND-RACE / IOS-RACE; N = number of flows you expect to report
   ```
   Spawn `business-logic-auditor` with: the target, `target-profile.md` summary,
   `advanced-attacks.md` §F, **both** `references/concurrency-race.md` and
   `references/finding-guide.md`, and the candidate list (or its path). Use the
   prompt template below.
5. **Secondary specialists only when the evidence demands it.**
   - `network-backend-auditor` — tier 1: confirm idempotency/rate-limit/
     duplicate-handling expectations (ADV-81..83) and own the replay evidence.
   - `dynamic-runtime-verifier` — tier 2/3: two taps, two writers, Frida hooks,
     gate delay/attach.
   - `resilience-anti-tamper-auditor` — tier 3 where the control itself is in
     scope; cross-reference `ADV-22`/`ADV-60..72` rather than duplicating them.

   Record every spawned specialist in the coverage ledger
   (`orchestrate.py phase engagement-<slug>/ specialists --by <agent-id>`).
6. **Optional bounded replay.** Start with a dry run:
   ```bash
   python3 "$SKILL_DIR/scripts/race_probe.py" --engagement engagement-<slug>/ \
       --request findings/captured/promo.curl --concurrency 5
   ```
   It refuses to fire unless the target host matches the engagement's normalized host allow-list; `--confirm` fires at
   most 64 requests, never retries, and hard-stops on 429/403/503. Use the
   user's own test account and data. For a local race, `--frida-template out.js
   --hook 'com.example.Promo#submit'` writes a logging template for
   `dynamic-runtime-verifier`; the probe never executes it.

### Accepted `scope.md` host syntax (issue #70)

Prefer a structured allow-list line in `scope.md`:

```markdown
- In scope hosts: api.example.com, *.example.com
- Out of scope: admin.example.com, *.internal.example
```

Entries are hosts or `*.suffix` wildcards (wildcards match subdomains only, never the apex and never suffix spoofing like `api.example.com.evil.test`). Hostnames are lowercased, trailing dots stripped and IDN/punycode normalized before matching; ports/paths in URLs are ignored for host matching. `- Out of scope:` always wins over an allow-list entry. If no structured `In scope hosts:` / `Allowed hosts:` / `Host allow-list:` line exists, the probe parses hosts and URLs from the free-text `- In scope:` line as a fallback; mentions on any other line or a host-less/non-http(s) target are rejected.
   A plan is not evidence. A fired batch is `dynamic` evidence only after the
   **side effect** is checked (duplicate credit, extra order, double debit).
7. **Phase 4 + 5, unchanged.** Dedup, prosecutor/skeptic panel, `decide`,
   `consolidate`, `decision_summary.py`, `validate --coverage`, the report
   synthesizer and the parity check — exactly as the base skill specifies. The
   bundle never sets `confirmed`; the panel does.

## Specialist prompt template

Render the prompt with `python3 "$TOOLKIT_DIR/scripts/prompt_builder.py" business-logic-auditor \
  --artifact <abs> --engagement engagement-<slug>/ --ids <ids> \
  --bundle race-condition-scan --reference concurrency-race.md \
  --reference finding-guide.md --candidate findings/race-candidates.jsonl \
  --title-language <en|pt-BR>`.


> Target: `<path>`. Engagement: `<dir>`. Coverage: targeted-check —
> concurrency/race feasibility. Platform: `<android|ios|both>`.
>
> You own race conditions from `advanced-attacks.md` §F, using
> `<abs>/concurrency-race.md` (RCE-01..21) and `<abs>/finding-guide.md`. Work
> from the candidate pre-pass at `<path>` as leads, not verdicts.
>
> For each candidate, identify the **flow** (entry point → request/state write →
> side effect) and decide its tier. Produce **at most one finding per flow**,
> with `ref_ids` RCE-*, the ordered steps as static evidence, the missing guard,
> the attacker model and the timing window. Put the exact replay (N, endpoint,
> success criterion and side-effect check) or the device steps in
> `reproduction_dynamic`, and say whether it was actually run. If the backend is
> out of scope, keep the finding `potential` and do not imply the server is
> vulnerable. Do not duplicate a control-level finding that
> `resilience-anti-tamper-auditor` already owns; cross-reference ADV-22/ADV-60..72
> for tier 3.
>
> State what you checked for a server-side counterpart (idempotency store,
> unique index, lock, transaction) and what was invisible from the client.

## What a good output looks like

One finding per flow, e.g. `BOTH-RACE-001`: *"Promo-code redemption accepts
concurrent submissions and credits the reward twice"*, with `ref_ids:
["RCE-01","RCE-02"]`, static evidence for the Retrofit call and the unguarded
tap handler, dynamic evidence from a 5-request replay **plus** the duplicated
credit in the statement, `AC:H`, and `notes` stating the backend host and test
account recorded in `scope.md`. If the replay was not authorized, the same
finding is `potential`, `static-only`, with the exact plan and the boundary
stated.

A scan that only lists "missing idempotency key" from the grep is incomplete: it
must name the flow, the side effect that would repeat, the window, and what
refutes it.

## Guardrails

- **Backend authorization is separate from app ownership.** No replay without
  the host on `scope.md`'s `- In scope:` line, a user confirmation, and the
  user's own data/account. Never target other users or production at scale.
- **Bounded, non-destructive replay.** Dry-run first, ≤32 concurrent, ≤5
  attempts, ≤64 requests, no retry, hard stop on 429/403/503. This is not a load
  test or a DoS tool.
- **Plain HTTP(S) only.** Replaying gRPC, WebSocket, multipart streams or
  certificate-pinned channels is a manual Phase 3 step; record it as not tested
  instead of implying the probe covered it.
- **No weaponized automation.** Frida output is a template that logs arguments;
  it does not patch checks or auto-confirm a bypass.
- **Status discipline.** Tier 1 without a replay stays `potential`; a 2xx
  without the side effect is not a double-spend. Only the panel writes
  `confirmed`.
- **Timing discipline.** A narrow-window race is `AC:H`; do not inflate the
  vector to justify a headline severity.
- **Coverage honesty.** A clean pre-pass is not proof of race-freedom; list what
  was invisible (native/Flutter/RN/IL2CPP, server internals, degraded archive).

## Quick reference

| Need | File |
|---|---|
| Per-tier checks: signal → robust expectation → dynamic confirmation → refutation | `references/concurrency-race.md` |
| Schema mapping, severity posture, evidence and what not to claim | `references/finding-guide.md` |
| Deterministic candidate pre-pass | `scripts/race_scan.py` + `scripts/race_scan_rules.json` |
| Bounded opt-in replay + Frida template | `scripts/race_probe.py` |
| Base pipeline, Step 0, schema, panel, report | `../mobile-analysis-skill/` |
