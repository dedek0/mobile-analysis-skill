# Finding Guide — Race Condition Scan

How to turn a verified concurrency hypothesis into a finding the existing
pipeline (schema, dedup, Phase 4 panel, report) can process without changes.

The schema is `../mobile-analysis-skill/references/finding-schema.md`; the
checklist is `concurrency-race.md`. This file adds the race-specific choices and
never overrides the schema.

## One finding per flow

Write **one finding per user-visible flow**, not per candidate site and not per
rule:

- `PromoRedeemActivity.onSubmit` hit by `T1-MUTATING-ENDPOINT`,
  `T1-REDEEM-MULTI` and `T2-SUBMIT-NO-GUARD` is **one** finding, with the
  ordered chain as evidence.
- Two independent flows (promo redeem and withdrawal) are two findings even if
  the same helper lacks a guard.
- A finding whose only impact is a crash, a duplicate UI toast or a retry should
  be folded into the same flow finding as `notes`, not reported separately.

## Required fields

| Field | Race value |
|---|---|
| `finding_id` | `<PLATFORM>-RACE-NNN` (`AND-RACE`, `IOS-RACE`, `BOTH-RACE`), claimed once with `orchestrate.py claim`. Inside a full audit you may instead keep `business-logic-auditor`'s existing `BOTH-LOGIC` range; never mix the two in one engagement. |
| `agent` | `business-logic-auditor` for tiers 1–2. `resilience-anti-tamper-auditor` for tier 3, or `network-backend-auditor` when the replay evidence is theirs. Never the orchestrator. |
| `platform` | `android`, `ios`, or `both` as the flow actually applies. |
| `category` | `logic` for tiers 1–2; `resilience` for a security-gate race. One category per finding. |
| `masvs` | `MASVS-AUTH-1` (session/token), `MASVS-NETWORK-1` (backend flow), `MASVS-RESILIENCE-1` only when the finding is the control's fail-open behaviour. Leave `[]` rather than forcing a mapping. |
| `cwe` | `CWE-362` for a race, `CWE-367` for TOCTOU, `CWE-841` for the workflow shape, `CWE-693` for a fail-open control. Pick the root cause, not the symptom. |
| `attacker_model` | `remote` for a server-side double-spend from an ordinary account (the attacker sends the requests); `other-app` for a same-device local race; `local-root`/`physical` only when the race requires those conditions. |
| `severity_initial` | Use the posture table in `concurrency-race.md`. Do not inflate a timing-dependent bug: `AC:H` and the asset value decide. |
| `confidence_initial` | `static-only` when the flow is verified but no replay ran; `dynamic-confirmed` only after an actual concurrent replay or device reproduction, with the artifact attached. |
| `status` | `candidate` when the specialist writes it. Only the Phase 4 panel writes anything else. |

## Where the proof lives

| Field | Content |
|---|---|
| `source` | The user-controlled trigger (tap, deep link, offline queue, token expiry, startup) and the request it produces. |
| `sink` | The state change: `POST /promo/redeem`, the local balance write, the gate branch, the protected action. |
| `sanitizer_present` / `sanitizer_notes` | The counterpart that would refute it: server idempotency key, unique constraint, single-flight refresh, transaction, awaited verdict. Say what you checked and what you could not. |
| `evidence` | `static` entries with file:line and snippet for each step of the flow. `dynamic` entries only with a real run: the `race-probe` result or a device reproduction. |
| `reproduction_static` | Numbered path: decompile → locate the entry point → locate the request/state write → confirm the missing guard → confirm the consumer. |
| `reproduction_dynamic` | Exact plan or exact run: `race_probe.py` with N, endpoint and success criterion; or the two-tap/Frida steps for a local race. State explicitly whether it was run. |
| `notes` | Tiers, timing dependence, degraded input, what the backend boundary allowed, and why the severity is what it is. |

`race_probe.py` writes `findings/race-probe.{jsonl,md,meta.json}`. Evidence
artifacts must be engagement-relative and start with
`findings/evidence/<finding_id>/`, so copy the relevant cut (or the whole
summary) into that directory and cite the path. Run
`validate_findings.py engagement-<slug>/` before the panel; it warns when a
cited `file:line` is not in the artifact and when a `confirmed` record has no
dynamic evidence.

## Anchor finding object

Use this as the shape. `agent` stays the specialist; `status`/`final_severity`
are the panel's to write.

```json
{
  "finding_id": "BOTH-RACE-001",
  "title": "Promo-code redemption accepts concurrent submissions and credits the reward twice",
  "agent": "business-logic-auditor",
  "platform": "both",
  "ref_ids": ["RCE-01", "RCE-02"],
  "masvs": ["MASVS-NETWORK-1"],
  "cwe": "CWE-841",
  "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
  "category": "logic",
  "component": "com.example.app.PromoRedeemActivity",
  "attacker_model": "remote",
  "source": "Authenticated user tapping redeem (request can be replayed directly)",
  "sink": "POST /api/v1/promo/redeem credits the promo value; no idempotency key in the captured request",
  "sanitizer_present": false,
  "sanitizer_notes": "No idempotency key, client request id or unique reference was present in the captured request or in the Retrofit definition. The server's internal constraint is not visible from the client; the replay below is the evidence that it does not exist.",
  "evidence": [
    {
      "type": "static",
      "detail": "Retrofit @POST(\"promo/redeem\") at PromoApi.kt:31; PromoRedeemActivity.kt:88 calls it from the tap handler with no in-flight guard",
      "artifact": "findings/evidence/BOTH-RACE-001/promo_redeem_flow.txt"
    },
    {
      "type": "dynamic",
      "detail": "race_probe.py fired 5 concurrent replays of the same captured request (own test account): 5/5 returned 200 and the statement showed the reward credited 5 times",
      "artifact": "findings/evidence/BOTH-RACE-001/race-probe.jsonl"
    }
  ],
  "reproduction_static": "1. Decompile with jadx/apktool. 2. Locate the redeem call. 3. Confirm no idempotency/unique reference in the request or interceptor. 4. Confirm the client UI does not gate the action beyond the button state.",
  "reproduction_dynamic": "Capture the redeem request from the test account, then run race_probe.py --engagement engagement-<slug>/ --request promo.curl --concurrency 5 --confirm (host listed in scope.md). Success criterion: more than one 2xx AND a duplicate credit in the account statement.",
  "severity_initial": "high",
  "confidence_initial": "dynamic-confirmed",
  "status": "candidate",
  "final_severity": null,
  "final_rating_reason": null,
  "notes": "Tier 1 (server-authoritative). Timing-dependent (AC:H). Replay was run against the staging backend with the user's own account; backend host recorded in scope.md. Probe output is evidence, not a verdict."
}
```

Compute the CVSS score with `cvss31.py`; never store a score. The vector
describes the attack, not the panel's rating.

## CVSS starting points

| Scenario | Vector | Notes |
|---|---|---|
| Server double-spend/redeem, narrow window | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N` | Integrity of money/entitlement; `AC:H` because it needs concurrency. |
| Server double-spend trivially reachable from the UI | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` | Only when the client itself makes the race trivial (double tap). |
| Client-local duplicate order | `CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N` | Local attacker, low integrity impact unless it moves money. |
| Token-refresh storm (logout/DoS) | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L` | Availability; usually low. |
| Provider/file TOCTOU exposing another app's data | `CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | `AV:L`/`PR:N` for a same-device app; adjust with the real impact. |
| Fail-open async gate on a high-value asset | `CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:N` | Cross-reference the §C posture; timing-dependent. |

When the flow protects no high-value asset, do not inflate the vector. A race in
a cosmetic local counter is Low or Informational.

## What not to claim

- **"The server is vulnerable"** from a missing client-side key alone. The
  client shows the surface; only a replay or the server owner shows the
  constraint. Without it the finding is `potential`.
- **"Double-spend confirmed"** from two 2xx responses. Confirm the side effect
  (duplicate credit, duplicate row, extra order) before writing
  `dynamic-confirmed`.
- **"The race is exploitable"** when the window requires root, a second malicious
  app or physical access you did not use. Name the real attacker model.
- **"No idempotency"** because the pre-pass found no `Idempotency-Key` in one
  file. Check the client-wide interceptor, signing layer and API definition.
- **"The gate is safe"** because the check exists. Verify that its result is
  awaited and actually gates the action; an async call whose result is ignored
  is the vulnerability.
- **"The dry run proves it."** A `race-probe.md` from a dry run is a plan, not
  dynamic evidence. Only a fired, bounded replay is evidence, and it still needs
  the side effect checked.

## Panel expectations

The prosecutor will build the strongest case; the skeptics will look for a missed
constraint, a misleading attacker model, or a platform mitigation. Give them
something concrete:

- the exact request/flow and the guard that is missing;
- the replay parameters and the observed result, or an honest statement that
  the backend was out of scope;
- the side-effect check, not just HTTP statuses;
- the timing window and why the chosen severity/AC reflects it;
- what you checked for a server-side counterpart and what remained invisible.

A finding that survives the panel is worth reporting. A finding that says
"there might be a race here" without a flow, a window and a refutation path is
not.
