# Static → Dynamic Mapping

How a static RASP hypothesis becomes dynamic evidence. This is a **reference**,
not a dependency: `rasp-bypass-scan` works with static analysis alone. When a
RASPilot-style MCP (Android-only) or `dynamic-runtime-verifier` is available and
the user opted in at Step 0, use this mapping to confirm or refute each finding.
No hard dependency on any MCP server, tool name, or version.

## Control family → dynamic check

| Control family | Dynamic check | Modes | ADV | What a positive result proves | What it does not prove |
|---|---|---|---|---|---|
| Root / jailbreak | `anti_root` | `detect`, `bypass` | ADV-60 | The app can detect a rooted device / the check can be turned off and the gate proceeds | That every root signal is bypassed; native/server counterparts may remain |
| Debugger | `anti_hooking` (debugger sub-check) or `dynamic-runtime-verifier` attach | `detect`, `bypass` | ADV-61 | The app reacts to a debugger / the reaction can be suppressed | That the debugger path is the only control |
| Frida / instrumentation | `anti_frida` | `detect`, `bypass` | ADV-62 | The app detects a default Frida session / the detection can be suppressed | That a custom gadget or early instrumentation is detected |
| Hooking frameworks (Xposed/LSPosed/Zygisk) | `anti_hooking` | `detect`, `bypass` | ADV-72 | The app reacts to the framework artifacts / the reaction can be suppressed | That Frida instrumentation is covered by the same check |
| Emulator | `anti_emulator` | `detect`, `bypass` | ADV-63 | The app reacts on an emulator / the reaction can be suppressed | That a physical device or cloud farm is covered |
| Tamper / integrity | `anti_tampering` | `detect`, `bypass` | ADV-64 | A modified build is detected / the detection can be suppressed | That the server rejects the modified client |
| SSL/TLS pinning | `ssl_pinning` | `detect`, `bypass` | ADV-67/68 | Pinning is active / the interception succeeds after a bypass | That every client or native/Flutter pin is covered |
| Proxy / VPN | `anti_proxy` | `detect`, `bypass` | ADV-90 | The app reacts to a proxy/VPN / the reaction can be suppressed | That non-HTTP traffic is covered |
| Repackaging | `repack` | `detect`, `bypass` | ADV-64 | A repacked build is detected / the repack can be made to run | That the repack preserves every signature/integrity check |
| App-lock / biometrics | `anti_hooking` (callback hook) or a dedicated lock check | `detect`, `bypass` | ADV-70 | The lock can be opened without a real biometric / the app rejects a forced callback | That the server session is also bound |
| Time tampering | Device clock change + `dynamic-runtime-verifier` | `detect`, `bypass` | ADV-69 | A client-only expiry/license check can be shifted | That the server does not correct the time |

The exact check names are the ones used by the RASPilot-style dynamic bundle. If
the installed MCP uses different names, map by **control family**, not by string.
Do not invent a check name: enumerate the tools the harness exposes and record
the mapping in the engagement.

## How to record dynamic evidence

The finding record already accepts `type: "dynamic"` evidence
(`finding-schema.md`). Append, never replace:

```json
{
  "type": "dynamic",
  "detail": "anti_root/bypass: hooking the RootCheck.isRooted() consumer let the app proceed on the rooted emulator; session 2026-12-08T14:02Z, check anti_root, mode bypass, device sdk_gphone64_x86_64 (Android 14), artifact evidence/AND-RASP-001/anti_root-bypass.log",
  "artifact": "evidence/AND-RASP-001/anti_root-bypass.log"
}
```

Minimum content for every dynamic entry:

- **check** and **mode** (`detect`/`bypass`);
- **session id** or timestamp;
- **device/build** (for target-identity cross-check, see Step 0b);
- **artifact path** (log, screenshot, pcap, hook output);
- **observation**: what the app did, not just "bypass worked";
- **scope**: which finding/control it confirms or refutes.

If the dynamic tool returns a structured verdict, keep the raw output and quote
the decisive line. If it returns a screenshot/video, store it under the
finding's evidence directory and reference it. Do not paste secrets from the
device into the finding.

## `SKIP` and `ERROR` are not absence

| Dynamic result | What it means | How to record it |
|---|---|---|
| `PASS` / control detected | The control reacted under the tested conditions | `type: "dynamic"`, `detail` says detected; do not automatically raise severity |
| `BYPASSED` / control silent | The control did not react under the tested conditions | `type: "dynamic"`, `detail` says bypassed; note device/build/mode |
| `SKIP` | The check did not run (unsupported device, missing tool, user declined, prerequisite failed) | Record as **not tested**, never as "control absent"; leave `confidence_initial` as-is |
| `ERROR` | The check failed to execute (tool crash, timeout, permission) | Record the error and artifact; do not infer a verdict |
| no result | The session ended before the check | `pending` in `notes`; do not claim confirmation |

A `SKIP`/`ERROR` must reach the report's Appendix C as a coverage limitation, not
as evidence for or against the finding.

## iOS

RASPilot-style checks are **Android-only**. For iOS:

- use `dynamic-runtime-verifier` with Frida/objection against a jailbroken device
  or simulator, following the base skill's Phase 3 and `advanced-attacks.md` §B/§G;
- map the same families (jailbreak, debugger, dylib/hooking, pinning, app-lock,
  repack) and record `type: "dynamic"` evidence with device/iOS version,
  session id, command and observed output;
- a simulator result does not prove behavior on a physical device; state the
  device class in the evidence;
- App Attest/DeviceCheck server enforcement is verified by the
  `network-backend-auditor`, not by a local hook.

## Target identity

Before matching static findings to dynamic evidence, record the same package or
bundle id, `versionName`, `versionCode` and signing-certificate SHA-256 for the
analyzed artifact and the installed build in `target-profile.md` (Step 0b). If
any field differs, the cross-check is invalid: mark it in `target-profile.md` and
in the affected findings' `notes`, keep the evidence, and do not re-label the
finding as dynamically confirmed.

## No MCP available

That is a supported state, not a gap to hide:

- keep each finding `static-only`/`candidate` and let the Phase 4 panel decide;
- write the intended check in `reproduction_dynamic` (the exact hook/patch and
  the observation that would confirm/refute it);
- record in Appendix C that dynamic confirmation was declined or unavailable,
  with the reason from `scope.md` (`none` is binding; do not call it "no device
  available").
