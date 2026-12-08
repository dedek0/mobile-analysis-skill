# RASP Bypass Playbook

Per-control catalog for the `rasp-bypass-scan` bundle. It answers the question
`advanced-attacks.md` §C does not: **given this implementation, where is the
weak point, what would an attacker hook or patch, and what would make the
control actually robust?**

Read it together with the base skill's `advanced-attacks.md` §C. ADV IDs stay
the single vocabulary; this file only adds the implementation-level layer. The
same rules apply to every row:

- A row describes a **hypothesis**, not a verdict. The specialist verifies the
  live code path (is the result consumed? is there a native/server counterpart?)
  before writing a finding.
- One finding per control family, not one per grep hit.
- The hook/patch target is what goes into `reproduction_dynamic`. If the target
  cannot be named concretely, the finding is not ready.
- A control that exists is not the same as a control that gates anything. Trace
  the verdict to the decision it protects.
- Static analysis cannot see native code, obfuscated strings, a JS/Dart/IL2CPP
  snapshot, or the server. Every section ends with what is invisible and when to
  hand the hypothesis to Phase 3.

## How to read a row

| Column | Meaning |
|---|---|
| Static signals | What to grep/read for. The pre-pass (`scripts/rasp_scan.py`) emits these as candidates. |
| Weak implementation patterns | The shapes that make the check bypassable or merely cosmetic. |
| Bypass hypothesis | The honest claim, phrased as "if X, then Y". |
| Hook/patch target | The exact class/method/symbol to name in `reproduction_dynamic`. |
| What makes it robust | The property that would refute the hypothesis. |
| Static limit | What this analysis cannot see; hand it to Phase 3 when it matters. |

## 1. Root / jailbreak detection (ADV-60)

### Android

| Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|
| `RootBeer`, `isRooted()`, `su` paths (`/system/xbin/su`, `/system/bin/su`), `test-keys`, `ro.debuggable`, `Runtime.exec("su")`, Magisk/KernelSU package or path probes | One boolean, computed at startup, consumed by a single `if`; no native check; no server verdict; fixed path/package list; probe result logged but not enforced | Hooking the boolean getter (or the consumer) or patching the branch makes the app treat a rooted device as clean; DenyList/Shamiko also hides the artifacts | `RootBeer.isRooted()` / `isRootedWithBusyBox()`, the aggregating method, or the startup branch that consumes it | Multiple independent layers (Java + native + server-side Play Integrity with a validated nonce), verdict not trusted locally for sensitive actions, check re-run on resume/periodically | A missing Java check does not mean there is no native or server check. RootBeer may be a transitive dependency that is never called. |

### iOS

| Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|
| `cydia://`, `/Applications/Cydia.app`, `/bin/bash`, `/usr/sbin/sshd`, `fork()`, `stat`, jailbreak file lists, `LSApplicationQueriesSchemes` | Single boolean from fixed paths; `canOpenURL` without the scheme declared (silent false negative); no rootless-jailbreak paths; no server signal | Swizzling the check method or forcing the boolean bypasses the gate; a rootless jailbreak (Dopamine/palera1n) may already evade fixed paths | `UIApplication.canOpenURL(_:)`, `FileManager.fileExists(atPath:)`, the jailbreak verdict method, or the branch it guards | App Attest assertion validated server-side, layered native checks, no local-only decision for high-value actions, re-check after resume | A missing `cydia` string proves nothing: the check may live in a framework binary, a Swift extension, or server-side. `LSApplicationQueriesSchemes` itself is a declaration, not a check. |

**What static analysis cannot see here.** Native checks in a static library,
server-side attestation enforcement, runtime hiding (DenyList, renamed Magisk),
and code that is loaded after startup. **Hand to Phase 3** when the control is
claimed to be "absent" or when a high-value action depends on it.

## 2. Debugger detection (ADV-61)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | `Debug.isDebuggerConnected()`, `Debug.waitingForDebugger()`, `/proc/self/status` `TracerPid` | One Java call at startup; result stored in a boolean; no periodic re-check | Hook the call to return `false`, or attach after the check; patch the branch | `android.os.Debug.isDebuggerConnected()` / `waitingForDebugger()`, the aggregator, or the gated branch | Native `ptrace`/`TracerPid` check plus server risk signal and periodic re-checks | Attaching after startup and runtime patching are invisible statically. Some runtimes create tracer threads that make `TracerPid` noisy. |
| iOS | `ptrace(PT_DENY_ATTACH)`, `sysctl` with `P_TRACED`, `getppid()`, `isatty()` | One call in `main`/constructor; no re-check; debugger detection mixed with crash reporting | Patch/patch-out the `ptrace` call in the binary, or hook `sysctl`/`getppid`/`isatty`; attach after launch | `ptrace`, `sysctl`, `getppid`, `isatty` symbols, or the anti-debug verdict method | Multiple native signals plus a server-side signal; delayed checks; integrity of the checking code | A `ptrace` string in a third-party SDK may be unused. A static binary patch is not observable without a dynamic run. |

**What static analysis cannot see here.** Whether the check runs at all, whether
it runs once or continuously, and whether a native library enforces the same
signal. **Hand to Phase 3** whenever the finding says "single point".

## 3. Frida / hooking / instrumentation detection (ADV-62, ADV-72)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | Ports `27042`/`27043`, `frida-agent`, `frida-gadget`, `gum-js-loop`, `gmain`, `/proc/self/maps`, `Xposed`, `LSPosed`, `Zygisk`, `de.robv.android.xposed` | Default-port scan only; default thread/library names only; maps read once at startup; Xposed package check only | A non-default port, a renamed gadget/agent, an embedded gadget, or early instrumentation evades the scan; hooking the scanner/verdict disables the check | The maps/thread scanner (`return` empty list), the port probe, the Xposed package probe, or the verdict method | Native maps/thread scan with obfuscated names, periodic checks, server-side risk scoring, integrity of the scanner | A scan for default Frida names does not detect a custom gadget or direct patching. Presence of a scanner does not prove it runs. |
| iOS | `_dyld_image_count`, `_dyld_get_image_name`, `dlopen`/`dlsym` scans, `Substrate`/`MobileSubstrate`/`Substitute`/`libhooker`/`ElleKit`, Frida gadget path | Enumerating images once; matching known dylib names; no in-process code-page integrity check | A renamed/embedded dylib or in-process patch evades the name list; hooking `_dyld_image_count` hides the image | `_dyld_image_count` / `_dyld_get_image_name`, the image-name filter, or the verdict branch | Multiple signals, code-signing/integrity verification, server-side attestation, checks not implemented as one boolean | A missing dylib name is not absence of hooking. Jailbreak hooking frameworks and Frida gadget injection are different surfaces. |

**What static analysis cannot see here.** Which library is actually mapped at
runtime, whether the scan runs before or after instrumentation, and whether a
server-side control exists. **Hand to Phase 3** for any "detects Frida" claim.

## 4. Emulator detection (ADV-63)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | `Build.FINGERPRINT`, `Build.MODEL`, `Build.HARDWARE`, `goldfish`, `ranchu`, `ro.kernel.qemu`, `/dev/qemu_pipe` | One Build field or one file check; result only logged; no server signal | Hook the Build field or the verdict; a physical-looking emulator fingerprint, a cloud device farm, or a patched ROM defeats the heuristic | `android.os.Build$*` fields, the `/dev/qemu_pipe` probe, or the emulator verdict method | Combined hardware/telemetry signals plus server-side attestation; no local-only gate for sensitive actions | A heuristic that is absent in Java may live in native code or be intentionally disabled for debug builds. |
| iOS | `TARGET_OS_SIMULATOR`, `targetEnvironment(simulator)`, simulator device-name probes | Compile-time check only; no jailbreak/emulator distinction | Patch the branch or run on a physical jailbroken device; the check does not address a compromised physical device | The simulator verdict method or its branch | Server-side device risk plus layered runtime checks | A simulator check is not a jailbreak check. Static analysis cannot tell which build configuration ships. |

**What static analysis cannot see here.** The runtime device properties and
whether the check is compiled into the release variant. **Hand to Phase 3**
when emulator detection is the only control.

## 5. Anti-tampering / integrity / repackaging (ADV-64, ADV-66)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | `GET_SIGNATURES` / `GET_SIGNING_CERTIFICATES`, `signatures[0]`, `signingInfo`, certificate hash comparison, `PlayIntegrity` / `SafetyNet`, `verifyInstaller` | Expected hash or signature embedded in the app; comparison in Java; startup-only; installer check treated as repack detection; Play Integrity token never validated server-side | Patch the expected hash, hook the comparison, or hook the integrity verdict; a repackaged APK with the original signature check removed runs normally | The signature/hash comparison, the verdict method, or the server response branch that should reject the token | Server validates the Play Integrity token/nonce and gates the action; native checksum; multiple checks over the session | The presence of a Play Integrity client does not prove server enforcement. The expected hash may be in native code or split across checks. |
| iOS | `SecCodeCheckValidity`, `csops`, `CC_SHA256` over the binary, App Attest (`DCAppAttestService`), `embedded.mobileprovision` checks | Client-only hash/attestation gate; no server assertion validation; startup-only; re-signing the IPA with a new cert | Patch the comparison or swizzle the attestation result; a re-signed binary passes if only the client checks | The digest comparison / App Attest result handler, or the server assertion-validation branch | Server validates App Attest assertions/counters and ties them to the account; code-signing checks in native code | A `SecCodeCheckValidity` call may be a library internal or a debug-only path. App Attest without server validation is decorative. |

**What static analysis cannot see here.** The server's verdict, the nonce/nonce
binding, and whether the check covers the code that matters. **Hand to Phase 3
and the network-backend-auditor** whenever server attestation is plausible.

## 6. SSL/TLS pinning and bypass resilience (ADV-67, ADV-68)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | `network_security_config` `<pin-set>`, OkHttp `CertificatePinner`, `X509TrustManager`, `SSLContext`, `HostnameVerifier`, `onReceivedSslError` → `proceed()`, `ALLOW_ALL_HOSTNAME_VERIFIER` | Pin only on one OkHttp client; no backup pin; pin expiration ignored; custom TrustManager never validates; hostname verifier returns true; WebView proceeds on SSL error | Frida/objection pinning bypass hooks `CertificatePinner.check`/the TrustManager; a permissive HostnameVerifier makes interception trivial independently of pinning | `okhttp3.CertificatePinner.check(String, List)`, the custom `TrustManager.checkServerTrusted`, `HostnameVerifier.verify`, `WebViewClient.onReceivedSslError` | Pinning in native code or the platform NS config *and* server-side enforcement; backup pins; every client covered; no permissive verifier | A pinning class in a bundled library may be unused. A missing Java pin does not rule out NS-config, native, or Flutter pinning. |
| iOS | ATS `NSPinnedDomains`, TrustKit (`TSKPin`), `URLSessionDelegate` challenge handling, `SecurityContext`/`badCertificateCallback` in Flutter | Pinning only in one session; no backup pin; ATS exception (`NSAllowsArbitraryLoads`) alongside pinning; pinning disabled in a debug branch | A Frida SSL unpinning script hooks the challenge handler or TrustKit validator; a second, unpinned session still leaks traffic | `URLSession:didReceiveChallenge:`, TrustKit's pin validator, or the unpinned `URLSessionConfiguration` | ATS + TrustKit/native pinning, both pins (leaf + backup), server-side enforcement, no ATS exception on pinned hosts | A `NSPinnedDomains` key may be in a different plist than the one analyzed. Flutter pins outside the platform trust store, so Java/ObjC checks can miss it. |

**What static analysis cannot see here.** Whether the pinned client is the one
that carries sensitive traffic, whether a second client exists, and whether the
server rejects unpinned clients. **Hand to Phase 3** with a MITM attempt for any
pinning finding.

## 7. Proxy / VPN detection (ADV-90)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | `TRANSPORT_VPN`, `NetworkCapabilities`, `http.proxyHost`, `ConnectivityManager.getDefaultProxy`, `tun0` | Local flag only; detection only at startup; blocks on a proxy flag but not on a transparent MITM | A transparent proxy, a non-HTTP protocol (QUIC/gRPC), or hooking the detection evades the gate | The detection method or the branch that blocks traffic | Network-layer controls plus server-side risk signals; do not rely on a client proxy flag | A client can be proxy-aware without enforcing anything. The presence of `ProxySelector` in OkHttp is not VPN detection. |
| iOS | `CFNetworkCopySystemProxySettings`, `NEVPNManager`, `tun0`, proxy settings | Local check only; no enforcement on non-HTTP traffic | Transparent MITM or hooking the check evades it | The detection method or its gating branch | Server-side risk plus pinned, proxied traffic testing | A proxy settings read can be diagnostic code, not a control. |

**What static analysis cannot see here.** The actual network path and whether the
check gates any request. **Hand to Phase 3** with traffic interception.

## 8. App-lock / biometrics (ADV-70)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Android | `BiometricPrompt`, `BiometricManager`, `onAuthenticationSucceeded`, `CryptoObject`, `setUserAuthenticationRequired` | Prompt without a `CryptoObject`; unlock decision is a callback boolean; no server session re-check | Frida forces `onAuthenticationSucceeded` and the app opens the locked screen | `BiometricPrompt.AuthenticationCallback.onAuthenticationSucceeded`, or the unlock branch | `CryptoObject`-bound key protecting data or a server challenge; server session state; re-auth on resume | A prompt in a library may be unused. A `CryptoObject` that is collected but not used for decryption is not a real binding. |
| iOS | `LAContext`, `evaluatePolicy`, `LAPolicy`, Keychain ACL | Boolean from `evaluatePolicy`; no keychain ACL binding; no server challenge | Swizzle the callback or force success; the boolean is the only gate | `LAContext.evaluatePolicy` callback, or the unlock branch | Keychain item with biometric ACL, server challenge, re-auth on resume | A LocalAuthentication call may guard a cosmetic screen only. |

**What static analysis cannot see here.** Whether the unlocked state is bound to
a key or merely to a boolean, and whether the server re-checks. **Hand to
Phase 3** with the biometric-bypass check.

## 9. Time / clock tampering (ADV-69)

| Platform | Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|---|
| Both | `System.currentTimeMillis()`, `Date()`, `NSDate`, expiry/license/OTP comparisons | Client clock is the only source; no server timestamp or nonce; grace period too wide | Set the device clock forward/back to extend a license, reuse an OTP, or bypass an expiry | The clock source or the expiry comparison | Server-issued timestamp/nonce, monotonic elapsed time tied to a server round-trip | A clock call near a security decision may be logging or telemetry. Only the comparison matters. |

**What static analysis cannot see here.** Whether the server independently
enforces expiry. **Hand to Phase 3** (change the clock) when the client check is
the only gate.

## 10. Memory inspection (ADV-71)

| Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|
| Static/global `String` tokens/secrets, long-lived session objects, `SharedPreferences`-backed secrets, native buffers | Secrets cached for the whole session; no zeroization; tokens re-readable after logout; keys in `String` (immutable) | `fridump`/objection memory search after login recovers tokens/keys; a heap dump after logout still contains them | The field/object lifetime (zeroize/clear on logout) and the memory-dump check itself | Short-lived values, mutable buffers zeroized, keys in Keystore/Keychain, server-side token revocation | A static field may be a constant or a non-secret. Memory residency is a runtime property; static analysis only suggests where to look. |

**What static analysis cannot see here.** Whether the value is actually present
in memory at the time of the dump. **Hand to Phase 3** for any memory finding.

## 11. Obfuscation / native hardening (ADV-65)

| Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|
| Readable class/method names, plaintext strings, `isMinifyEnabled false`, no native checks, single `lib/` check library | Release build ships readable code; checks live in Java; strings reveal endpoints and expected hashes | Patching is trivial when names and branches are readable; string extraction exposes the expected values | The readable check method/branch (this is a hardening gap, not a hook target) | R8 full mode, string encryption, native checks, integrity of the checking code | The analyzed artifact may be a debug/staging build. Readability does not by itself mean a bypass works. |

**What static analysis cannot see here.** The release variant's actual R8
configuration and whether the checks are duplicated natively. **Hand to Phase 3**
only if the user needs a runtime confirmation.

## 12. Escape hatches in the app's own code

| Static signals | Weak implementation patterns | Bypass hypothesis | Hook/patch target | What makes it robust | Static limit |
|---|---|---|---|---|---|
| `BuildConfig.DEBUG`, `DEBUG = true`, `isTesting`, `testMode`, `skip*Check`, `bypass*`, `disable*Check`, staging endpoints, remote-config flags | Debug/test flag reachable in release; a deep link/extra/remote flag can set it; staging endpoint uses weaker controls | If a user-controllable input sets the flag, the control is off by design; if only a remote flag can, the server becomes the bypass surface | The flag getter/branch, or the remote-config value | No user-controllable path to the flag; release build hard-codes false; staging not reachable from production | A test flag in a library may be unused. Reachability is the finding, not the string. |

**What static analysis cannot see here.** Whether the release build actually
takes the branch, and whether a remote flag is server-controlled. **Hand to
Phase 3** (or the network-backend-auditor) for reachability.

## 13. Cross-platform frameworks

Framework logic often sits outside the Java/ObjC layer. A missing signal in
`smali/` or Swift does **not** mean the control is absent.

| Framework | Where the control lives | What to check | Static limit | Hand-off |
|---|---|---|---|---|
| Flutter | Dart snapshot `libapp.so`, BoringSSL in `libflutter.so`, `SecurityContext`/`badCertificateCallback` | Pinning/root checks in Dart; native pin verification; `--obfuscate` snapshot; platform channels | Java/ObjC-only scanning is blind here; the pre-pass emits a `framework` candidate, not a control verdict | `supply-chain-framework-auditor` + Flutter playbook + blutter; Phase 3 with Flutter unpinning tooling |
| React Native / Hermes | Hermes bundle `assets/index.android.bundle` or `main.jsbundle`, `NativeModules` bridge, JS security decisions | Pin/root checks in JS; debug menu in release; bridge methods that return a verdict | A Java-only absence proves nothing; Hermes bytecode needs `hbc-decompiler` | `supply-chain-framework-auditor` + Hermes playbook; Phase 3 |
| Unity / IL2CPP | `global-metadata.dat`, `libil2cpp.so`, IL2CPP methods | Integrity/root checks in C#; IAP/entitlement logic; metadata readability | IL2CPP methods are not visible to Java/ObjC scans | `supply-chain-framework-auditor` + Unity playbook + Il2CppDumper |
| Cordova/Ionic | `assets/www/`, `cordova.exec` bridge, plugin allow-list | Checks in JS; bridge exposure; staging endpoints | Native-layer checks may not cover the JS path | `supply-chain-framework-auditor` + Cordova playbook |
| Xamarin/MAUI, KMP | Managed assemblies/shared modules | Verdict logic in managed code; AOT/trimming | Decompiled Java/ObjC view is incomplete | `supply-chain-framework-auditor` |

## 14. What a static bypass scan must say explicitly

For every family reported (or not reported), state:

1. **Observed implementation** — class/method/file:line, and whether the verdict
   is consumed by a sensitive action.
2. **Bypass feasibility** — the hypothesis, its preconditions, and the exact
   hook/patch target.
3. **What would refute it** — a native counterpart, server-side attestation,
   periodic re-check, a second client, or a crypto-bound result.
4. **Static-only limit** — what this scan could not see: native, obfuscation,
   framework snapshot, server, runtime behavior, degraded archive.
5. **Dynamic status** — `none` (declined), `pending`, `confirmed`/`refuted` with
   the evidence entry. `SKIP`/`ERROR` is not absence.

This is the difference between "no root detection found" (a claim the scanner
cannot make) and "the only root signal in the visible Java layer is a single
boolean at `RootCheck.isRooted()`, with no native or server counterpart in the
analyzed artifact; a bypass is feasible but unconfirmed" (a finding the panel
can evaluate).
