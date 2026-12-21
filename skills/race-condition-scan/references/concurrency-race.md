# Concurrency & Race Conditions

Per-class catalog for the `race-condition-scan` bundle. The base
`advanced-attacks.md` §F names race conditions in one line and
`business-logic-auditor` is told to report them as a design-level `potential`.
This file operationalises the class: for each shape it gives the static signal,
the behaviour a correct implementation has, the dynamic confirmation path, and
what would refute the hypothesis.

Read it with the base `advanced-attacks.md` §F, `finding-schema.md` and
`severity-rating.md`. The rules apply to every row:

- A row is a **hypothesis**, not a verdict. Verify the live flow (is the request
  actually reachable? does the side effect repeat?) before writing a finding.
- **One finding per flow**, not per grep hit. `PromoRedeemActivity.onSubmit`
  hit by four rules is one flow.
- Tier 1 (server-authoritative) cannot be proven from inside the APK. The honest
  claim is about the observable client surface and the replay result. Never
  assert server-internal state you did not observe.
- Tier 2 (client-local) is provable on device, and tier 3 (race against a security
  control) is mobile-only; hand both to Phase 3.
- Timing dependence is a severity input: `AC:H` is the default for a race that
  needs a narrow window, and the finding stays `potential` unless the window was
  actually reproduced.

## The three tiers

| Tier | Where the defect lives | What the toolkit can show today |
|---|---|---|
| **Server-authoritative** (`RCE-01..05`) | Server state machine (double-spend, multi-redeem, OTP replay, duplicate withdrawal, overspend) | The testable surface: the client request shape, missing idempotency, and the result of replaying the user's own traffic with `race_probe.py` |
| **Client-local** (`RCE-06..13`) | The authenticated client (double tap, non-atomic prefs/DB, token-refresh storm, offline sync, TOCTOU) | A live device reproduction: two taps, two activities/processes, a Frida hook, a racy writer |
| **Security gate** (`RCE-14..17`) | The order/timing of a control versus the action it protects (fail-open async gate, biometric callback, startup-only check, deep-link action) | A bypass attempt: delay/fail the gate, attach after startup, invoke the callback |

## Checks

The table is deliberately grouped by tier. "Detection signal" is what the
pre-pass or the specialist reads; "Dynamic confirmation" is what goes into
`reproduction_dynamic`; "What refutes it" is the property a skeptic should check
first.

### Tier 1 — server-authoritative surface

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| RCE-01 | Missing idempotency on a mutating endpoint | `POST/PUT/PATCH/DELETE` to redeem/checkout/withdraw/transfer with no idempotency key or client request id in the call site | Every state-changing request carries a client-generated unique key the server stores and echoes for duplicates | Capture the request and replay it with `race_probe.py --concurrency 5` (own account); compare successes with the side effect | Server returns `409`/`422`/`already-redeemed` for the duplicate, or a client interceptor/signing layer adds the key |
| RCE-02 | Coupon/promo multi-redeem | Redeem flow with a local "used" flag and no authoritative check; `alreadyRedeemed` absent | Single-use is enforced where the reward is credited, not in the UI | Replay the same redeem request N times; inspect the wallet/coupon state after | Every duplicate is rejected and the reward is credited once |
| RCE-03 | OTP/MFA verification replay | Verify-code request with no attempt/expiry/single-use markers | Code is burned on first success, attempts are rate-limited and expired server-side | Replay the same valid OTP concurrently and again after success | Second attempt fails and the session state does not change twice |
| RCE-04 | Duplicate withdrawal/transfer | Money-moving request without a unique transfer reference | Server binds the debit to a client reference and rejects repeats | Replay the user's own transfer with low N; check the statement for duplicate debits | Unique reference enforced, or duplicate returns a known error and the ledger is unchanged |
| RCE-05 | Check-then-act on balance/eligibility | Balance/eligibility read followed later by debit/deduct in a separate call or statement | Atomic conditional update/lock; overspend impossible at the data layer | N concurrent debits totalling more than the balance; check for a negative balance or over-spend | The server debits atomically and rejects the second request |

### Tier 2 — client-local

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| RCE-06 | Double submission from the UI | Tap/submit handler with no in-flight flag, disabled state or debounce | One action per user intent, guarded for the whole request lifetime | Tap twice inside the request window (or hook the handler) and count outbound requests | Handler disables the control or a shared single-flight guard covers every path |
| RCE-07 | Non-atomic prefs/UserDefaults update | `edit()…apply()/commit()` or `UserDefaults.set` on a value updated elsewhere | Serialized writer for critical keys, or a transaction/atomic primitive | Race two writers (two activities/processes, Frida) and compare the final value with the expected one | Single serialized writer or no security/money-bearing value |
| RCE-08 | DB read-modify-write without a transaction | `query/select` then `update/insert` with no transaction/lock | One transaction (or one statement) per logical update | Race two writers against the same row and look for lost updates/duplicates | Transaction, single-statement update, or row lock |
| RCE-09 | Mutable shared singleton | Mutable static/`companion object`/`object` field written from callbacks or threads without synchronization | Immutable state or serialized/atomic access | Concurrent writes through the singleton and check its invariant | Field immutable, thread-confined, or all access serialized |
| RCE-10 | Token-refresh storm | Refresh path with no single-flight/mutex/actor | One refresh in flight; waiting calls reuse the new token | Expire the access token, drive 5+ parallel calls, count refreshes and failures | Refresh serialized and waiters reuse the new token (rotation does not invalidate it) |
| RCE-11 | Offline sync vs local state | Offline queue/outbox/last-writer-wins with no version or etag | Versioned merge or server-side conflict rejection | Edit offline, flush while a second client edits the same record; compare survivors | Server rejects stale versions or the queue carries a validated revision |
| RCE-12 | File/provider TOCTOU | `exists()` then open/write; `openFile()`; provider descriptor open | Atomic create/open (`O_EXCL`, `createNewFile`, safe descriptor), canonical-path validation after open | Swap the path between check and open (Frida on `exists()`, racing writer) | Atomic primitive or post-open canonical check |
| RCE-13 | Non-atomic local ledger/cache | Local balance/credits/points update outside a transaction | Idempotent/versioned update inside one serialized write | Apply a sync and a foreground action to the same record; compare with one application | Idempotent or transactional update |

### Tier 3 — race against a security control

Cross-reference `advanced-attacks.md` §C and §A instead of duplicating them:
`ADV-22` (biometric prompt without `CryptoObject`), `ADV-60..72` (resilience
controls) and the `rasp-bypass-scan` bundle own the control-level analysis. The
rows below are the *timing* angle only.

| ID | Check | Detection signal | Robust expectation | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| RCE-14 | Async gate fail-open | Root/integrity/pinning verdict fetched asynchronously on the action path; no await/abort | Sensitive action awaits the verdict and aborts on failure/timeout; sensitive operations are also enforced server-side | Block/delay the verdict (Frida, endpoint) and attempt the action; success means fail-open | Action awaits and aborts, and the server enforces the same control |
| RCE-15 | Biometric gate ordering | `onAuthenticationSucceeded`/LAContext success releases the action without `CryptoObject`/access-control binding | The action needs a cryptographic result bound to the biometric, so a forged callback cannot produce it | Invoke the success callback without authenticating and try the protected action/key use | A `Cipher`/`MAC` bound to the biometric is required and fails |
| RCE-16 | Check once at startup | Security verdict computed in `onCreate`/launch and never re-evaluated | Re-check on resume and before sensitive actions | Start clean, then attach Frida/root/proxy and exercise the flow | Gate is re-evaluated before each action or enforced server-side |
| RCE-17 | Deep-link/push action race | Link or push payload triggers redeem/pay/transfer without confirmation or a one-time token | Authenticated confirmation step with a one-time, bound token | Fire the same link twice concurrently and while the action is in flight | Confirmation + one-time token, or idempotent server-side action |
| RCE-18 | JS/RN duplicate submit handler | `onPress`/`onSubmit` async handler fires fetch/axios without disabled/submitting/single-flight guard | Disabled control or shared in-flight ref covers the whole request | Tap twice in the request window and count requests/side effects | Guard present or server rejects duplicates |
| RCE-19 | JS asynchronous security gate | `verify/check/attest()` called without `await` (or in `.then()`) before a sensitive action | Action awaits the gate and aborts on failure/timeout | Delay/reject the gate promise and attempt the action | Action waits/aborts and server enforces the control |
| RCE-20 | JS token-refresh storm | 401 interceptor calls refresh without shared in-flight promise/mutex | One refresh in flight; waiters reuse the new token | Expire the token and fire parallel requests; count refreshes | Single-flight refresh with reuse |
| RCE-21 | JS non-atomic local storage | local/session/AsyncStorage read-modify-write of balance/credit/token without atomic/versioned update | Transactional/versioned server-authoritative update | Run two concurrent writers against the key and compare | Serialized/versioned writer or server-authoritative value |

## The backend boundary

Owning the APK does **not** authorize hammering the backend. `race_probe.py`
enforces a separate gate:

1. the host must be named on `scope.md`'s `- In scope:` line (written by
   `orchestrate.py authorize --in-scope ...`), and must not appear on
   `- Out of scope:`;
2. it is dry-run by default; `--confirm` is an explicit second decision;
3. it is bounded (≤32 concurrent, ≤5 attempts, ≤64 requests), does not retry,
   and hard-stops on 429/403/503;
4. prefer a staging/test account and the user's own data; never other users'
   identifiers.

If the backend is not in scope, the tier-1 finding remains `potential`, with the
exact plan (N, endpoint, what counts as success) in `reproduction_dynamic`.

## Severity posture

| Situation | Starting point |
|---|---|
| Server-side double-spend/redeem with a reproduced duplicate effect | High/Critical, `AC:H` (narrow window) or `AC:L` if the client makes it trivial; asset = money/entitlement |
| Tier-1 surface without a replay (no backend authorization) | `potential`, medium–high impact, `AC:H`, confidence `static-only`/`theoretical` |
| Client-local duplicate order from a double tap | Low–Medium, `AC:L`, attacker model `local-root`/`physical` unless no privileges are needed |
| Token-refresh storm that logs the user out (DoS) | Low–Medium, availability only, `AC:H` |
| File/provider TOCTOU leading to reading another app's file | Medium–High depending on what is exposed; attacker model `other-app` |
| Async security gate fail-open on a high-value asset | Medium–High, `AC:H` (timing), cross-reference the §C posture |
| Async gate on an app with no high-value asset | Informational/Low — defense-in-depth, not a vulnerability by itself |

CWE starting points: `CWE-362` (race condition), `CWE-367` (TOCTOU),
`CWE-841` (behavioral workflow), `CWE-20` (improper input validation) only when
the input is genuinely the root cause, `CWE-693` for a fail-open control.

## What the pre-pass cannot see

- Whether the server has a constraint the client does not show (unique index,
  optimistic lock, idempotency store) — only the replay or the server owner can
  tell you.
- A global interceptor that adds `Idempotency-Key`/request ids: the per-file
  `unless_patterns` only suppress same-file occurrences.
- Native/Flutter/RN/IL2CPP code that performs the flow, and code loaded after
  startup.
- The real timing window. Static analysis finds the shape, not the width.
- React Native/Hermes bundle logic unless the decompiled JS directory is passed with `--js-target`; Flutter `libapp.so` snapshot logic and IL2CPP `Assembly-CSharp.dll` code are invisible to the static scanner even when detected — decompile with `hbc-decompiler`/`blutter`/`Il2CppDumper` and review manually. `race-candidates.meta.json` records `layers` (visible/invisible) and warnings for binary-only modern layers.
