# Advanced / Complex Attack Types and Detections

For each: what the attack is, how to TEST your own app for exposure, how to DETECT it in code/runtime, and the fix. IDs: MST-<platform>-ADV-NN.

## A. Android IPC and UI-layer attacks
| ID | Attack | Test (own app) | Detection signal | Fix |
|---|---|---|---|---|
| ADV-01 | Intent redirection (nested intent, `Intent` in extras launched by exported component) | Send crafted extra intent to exported component targeting private component | `startActivity((Intent) getIntent().getParcelableExtra(...))` | Don't launch intents from input; verify target; `FLAG_IMMUTABLE` |
| ADV-02 | Confused-deputy via mutable/implicit `PendingIntent` | grep `PendingIntent.get*`; flags | Missing `FLAG_IMMUTABLE`, empty base intent | Immutable, explicit |
| ADV-03 | Tapjacking / overlay / clickjacking (`SYSTEM_ALERT_WINDOW`, toast overlays) | Overlay test app over sensitive buttons | Missing `filterTouchesWhenObscured`, `setHideOverlayWindows` (API 31) | Set filter flag, confirm dialogs, `FLAG_SECURE` |
| ADV-04 | Task hijacking / StrandHogg / StrandHogg 2 | Attacker app with matching `taskAffinity`, `allowTaskReparenting` | Manifest affinity config, launchMode | `taskAffinity=""`, `singleInstance`, target >= 30 |
| ADV-05 | Accessibility service abuse (overlay credential theft, auto-click) | Enable test a11y service, read nodes | Sensitive views lack `importantForAccessibility=no`, `setAccessibilityDataSensitive` (API 34) | Mark sensitive, `isAccessibilityTool` checks, detect enabled a11y services |
| ADV-06 | Fragment injection (`PreferenceActivity` with `:android:show_fragment`) | Exported PreferenceActivity | Extends PreferenceActivity w/o `isValidFragment` | Validate |
| ADV-07 | Content provider SQLi / path traversal / `openFile` abuse | `content query --uri ... --where "1=1"`, `../` in segments | See TNT-03 | Parameterize, canonicalize, perms |
| ADV-08 | Broadcast spoof/sniff/ordered hijack, sticky broadcasts | `am broadcast` | Unprotected receivers | Permission, explicit |
| ADV-09 | Bound service/AIDL caller impersonation | Bind from other app | No `getCallingUid` check | Signature perms |
| ADV-10 | Bundle mismatch / Parcel mismatch (LaunchAnywhere-class) | Review custom Parcelable `writeToParcel/createFromParcel` symmetry | Asymmetric read/write | Symmetry, fixed SDK |
| ADV-11 | Deserialization gadgets (Java `Serializable`, Gson polymorphism, Jackson default typing, Parcelable) | Inspect classpath/libs | `ObjectInputStream` on external data | Avoid, allow-list |
| ADV-12 | Dynamic code loading from external/world-writable path or network (`DexClassLoader`, `PackageManager` install, Play Core split install, WebView JS bundles OTA) | Trace loader paths | Loads from SD card/HTTP, no signature check | Signed, app-private, verify |
| ADV-13 | APK/DEX signature bypass classes (Janus <7, Master Key legacy) | `apksigner verify`; minSdk <24 with v1 only | v1-only | v2+ |
| ADV-14 | Zip Slip / path traversal on extract | Malicious archive in own test | See TNT-05 | Canonical check |
| ADV-15 | Native memory corruption (parsers, JNI) | Fuzz with libFuzzer/AFL++, HWASAN/ASAN builds | Crashes | Fix, safe langs, MTE (Pixel 8+) |
| ADV-16 | Screen recording/capture/MediaProjection, Presentation API on secondary display, cast mirroring | Test sensitive screens | FLAG_SECURE missing | Set |
| ADV-17 | Device/ID tracking, fingerprinting, `ANDROID_ID`, `Build.SERIAL` misuse | Review | Persistent identifiers | Scoped IDs |
| ADV-18 | Notification/lock-screen leak, `setVisibility(VISIBILITY_PUBLIC)` | Check lock screen | Sensitive text | Private |
| ADV-19 | Autofill phishing / `autofill` service spoof, Credential Manager misuse | Review | | Domain verification |
| ADV-20 | Instant app / App Clips equivalents, Slices, App Widgets, QS tiles exported providers | Manifest | Exposed | Restrict |
| ADV-21 | Work profile/ multi-user / secondary user data bleed; `Direct Boot` storage | Test | | Use CE storage |
| ADV-22 | Biometric prompt misuse: `BiometricPrompt` w/o `CryptoObject` (bypass via Frida to call success callback) | Hook `onAuthenticationSucceeded` | No crypto-bound result | CryptoObject + server check |
| ADV-23 | Install-time/permission attacks: permission squatting, `sharedUserId` privilege inheritance | | | Signature |
| ADV-24 | Misuse of `ContentResolver.takePersistableUriPermission`, SAF URIs | | Overbroad grants | Scope |
| ADV-25 | Intent scheme and Chrome Custom Tabs-to-app handoffs | | | Validate |
| ADV-26 | HCE `HostApduService`: APDU parsing/validation, manifest registration/permissions, Android 11+ `onNewIntent`/`processCommandApdu` handling | Send crafted APDUs/select AIDs to own HCE service; inspect manifest permission/exported | No APDU length/CLA/INS validation, unauthenticated payment/data APDUs, over-broad provider | Strict APDU allow-list/state machine, authz before sensitive APDUs, least-privilege manifest |
| ADV-27 | NFC tag intents / NDEF parsing, URI/file-descriptor and MIME trust | Write crafted NDEF/tag records, launch with own app; inspect `NdefMessage` reduction | Trusting tag payload/URI/MIME or intent extras; unvalidated file-descriptor/MIME open | Treat NDEF as untrusted; validate URI/scheme/host and data length; explicit allow-lists |
| ADV-28 | BLE GATT services/characteristics authorization and pairing/bonding assumptions | Connect from another device/app, enumerate characteristics; test unauthenticated write/read | Sensitive GATT characteristic without encryption/authz; trusting "bonded" as app auth | Require authenticated/encrypted characteristics, per-operation authz, re-validate peer identity |
| ADV-29 | Bluetooth intents/companion pairing and advertisement data leakage | Sniff advertisements, spoof companion/device intents | Identity/token in advertisement; unvalidated Bluetooth state/pairing intents | Minimize advertisement data, validate peer identity, protocol-level auth |
| ADV-30 | USB host/accessory permission and data trust (`UsbManager`, `UsbDeviceConnection`, accessory intents) | Plug malicious USB/accessory; inspect permission broadcasts and descriptor handling | Implicit/over-broad USB permission, trusting device descriptors/bytes, unprotected accessory intent | Explicit user permission per device/interface, validate descriptors and payloads, no auto-grant |
| ADV-31 | NFC/BLE/USB permission and runtime receiver/intent exposure (cross-ref MAN-04/MAN-11/ADV-08) | Review manifest permissions, exported receivers/services and dynamic registration flags | Over-permissioned or exported NFC/BLE/USB handlers reachable by any app | Least privilege, explicit components/permissions, `RECEIVER_NOT_EXPORTED`, validate caller |

## B. iOS-specific attack classes
| ID | Attack | Test | Detection | Fix |
|---|---|---|---|---|
| ADV-40 | URL scheme hijack / universal link downgrade | Another app registers scheme | Custom scheme for auth | Universal links |
| ADV-41 | Pasteboard sniffing/universal clipboard | See CLP | | |
| ADV-42 | XPC/extension/Handoff/Spotlight/Siri donations leaking data | Inspect `NSUserActivity` `userInfo`, `CSSearchableItem` | Sensitive in index | `isEligibleForSearch=false` |
| ADV-43 | Keychain extraction on jailbroken/backups (`ThisDeviceOnly` absent) | Own device | Accessible classes | See STO-02 |
| ADV-44 | Method swizzling/ObjC runtime tampering of security checks (pinning, jailbreak, LocalAuth) | Frida/Cycript hooks | Checks implemented as single boolean | Layered, server-side verification |
| ADV-45 | Insecure deserialization (`NSKeyedUnarchiver` w/o secure coding, plist, `NSCoding`) | Review | `unarchiveObject(with:)` | `requiringSecureCoding` |
| ADV-46 | Format-string / memory bugs in ObjC/C | Fuzz | | Fix |
| ADV-47 | Binary patching/repack (re-sign with own cert) | Re-sign IPA, check integrity | No integrity check/attestation | App Attest + server checks |
| ADV-48 | dylib injection (`DYLD_INSERT_LIBRARIES` on jailbreak, `LC_LOAD_DYLIB` patch), hooking frameworks (Substrate/Substitute/Frida gadget) | Inspect loaded images `_dyld_image_count` | Unknown dylibs | Detect, treat as untrusted client |
| ADV-49 | Screenshot/screen recording capture detection (`UIScreen.isCaptured`, `userDidTakeScreenshotNotification`) | Test | | Obscure content |
| ADV-50 | Sandbox/App Group data sharing with extensions (keyboard, share) | Review | | Minimize |
| ADV-51 | Local network/Bonjour/Multipeer exposure | | Unauth services | Auth/ATS |
| ADV-52 | Background snapshot, Today widget/Live Activities/Lock screen data exposure | Review | | Redact |
| ADV-53 | Jailbreak/instrumentation detection quality (file checks, `fork`, `dyld`, syscalls) bypass resilience | Try objection bypass | Trivially bypassed | Risk signals + server attestation |
| ADV-54 | Enterprise/TestFlight/dev-signed builds in wild | `embedded.mobileprovision` | Non-App Store | |
| ADV-55 | CoreNFC NDEF/tag input trust and session lifecycle (`NFCNDEFReaderSession` callbacks, payload validation, invalidation/authorization) | Scan crafted NDEF tags/URIs with own app; review payload parsing and session invalidation | Trusting NDEF URI/text/payload, missing tag-type/length validation, leaked/stale session | Treat NDEF as untrusted input, validate URI/scheme/host and lengths, invalidate sessions promptly |
| ADV-56 | NearbyInteraction / BLE payload trust and authorization (CoreBluetooth characteristics, companion pairing); local-network/Bonjour stays ADV-51/PLS-17 | Connect/spoof BLE peripheral or Nearby peer; inspect characteristic/peer payload handling | Unauthenticated characteristic writes/reads, trusting peer discovery/pairing as app auth, missing usage authorization | Authenticate/encrypt peers, validate payloads, least-privilege CoreBluetooth/NearbyInteraction usage |
| ADV-57 | CoreNFC/Wallet authorization and pass/tag data disclosure boundaries | Review Wallet pass/NFC entitlements, background tag reading and accessibility of received data | Sensitive tag/pass data exposed to non-owner components/extensions or logged | Minimize data scope, restrict entitlements/extensions, avoid persisting/logging sensitive NFC/Wallet data |

## C. Runtime tampering, anti-reverse (MASVS-RESILIENCE), BOTH
Resilience is defense-in-depth, not a replacement for server-side controls. Report absence as Low/Info unless the app protects high-value assets (banking, DRM, payments).
| ID | Check | Test | Detection | Fix |
|---|---|---|---|---|
| ADV-60 | Root/jailbreak detection | Run on rooted/JB device, Magisk DenyList/Shamiko, objection bypass | Single-point checks | Play Integrity (`MEETS_STRONG_INTEGRITY`) / App Attest, server verdict |
| ADV-61 | Debugger detection | Attach jdb/lldb | `isDebuggerConnected`, `ptrace`, `sysctl P_TRACED` | Multiple signals |
| ADV-62 | Frida/hooking detection | Run frida-server/gadget; port 27042, `frida-agent` maps, named threads, `/proc/self/maps` | Absent | Native checks, obfuscation |
| ADV-63 | Emulator detection | Run on emulator | `Build.*` heuristics | Attestation |
| ADV-64 | Repackaging/integrity | Re-sign APK/IPA, patch smali, change strings | App runs normally | Signature check via server-verified attestation, native checksum |
| ADV-65 | Obfuscation/hardening | Read decompiled output | Unobfuscated, class/method names, string constants | R8 full mode, string encryption, native hardening |
| ADV-66 | Anti-tamper of critical logic | Patch license/premium checks | Local-only entitlement | Server entitlements |
| ADV-67 | SSL pinning present and robust | Burp + Frida pinning bypass; `network_security_config` pin-set; OkHttp `CertificatePinner`; iOS `NSPinnedDomains`/TrustKit; check backup pins/expiry | No pinning or trivially bypassed | Pin SPKI, rotation plan |
| ADV-68 | Pinning bypass resilience incl. native/Flutter (BoringSSL in libflutter), `TrustManager` custom, `HostnameVerifier` always-true | grep `X509TrustManager`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `setHostnameVerifier` | Accepts all | Proper validation |
| ADV-69 | Time/clock tampering for licenses/OTP/expiry | Change device time | Client-only time | Server time |
| ADV-70 | Secure screen lock / app lock bypass (task kill, link into screen, biometric result patch) | Test | | Server session + keys bound |
| ADV-71 | Memory inspection (dump process memory for secrets: tokens, keys, PINs) | `fridump`/objection memory search after login | Secrets linger | Zero buffers, short life |
| ADV-72 | Instrumentation via `LD_PRELOAD`/Xposed/LSPosed/Zygisk | Hook detection | | Detect/attest |

## D. Network and backend interface
| ID | Check |
|---|---|
| ADV-80 | TLS: cleartext, weak versions/ciphers, TrustManager overrides, user-CA trust, HSTS, cert validity; test MITM with Burp |
| ADV-81 | API authN/authZ: BOLA/IDOR, mass assignment, JWT flaws (alg none, weak secret, no expiry), missing server-side checks for premium/role flags |
| ADV-82 | Replay/tampering: request signing, nonce, timestamp; HMAC key in app |
| ADV-83 | Rate limiting, OTP brute-force, account enumeration, password reset flow |
| ADV-84 | Hardcoded secrets: API keys, Firebase DB URLs (`/.json` open), Firestore/Storage rules, AWS keys, Google Maps keys restrictions, Stripe secret, Twilio, Algolia admin keys; `trufflehog`/`gitleaks` over decompiled output |
| ADV-85 | GraphQL introspection/over-fetching, debug/staging endpoints in config, hidden feature flags |
| ADV-86 | Certificate/Token binding to device (DPoP/mTLS), attestation validation (Play Integrity token nonce, App Attest assertion counters) |
| ADV-87 | WebSocket/MQTT/gRPC auth; push (FCM/APNs) token leakage and silent push abuse |
| ADV-88 | Third-party SDK network calls (analytics, ads) transmitting PII; SDK versions with CVEs |
| ADV-89 | SMS/OTP auto-read (SMS Retriever vs `READ_SMS`), SIM swap resilience, OTP in notifications |
| ADV-90 | Proxy-unaware traffic (non-HTTP, QUIC/HTTP3, Flutter ignoring proxy) interception methods |

**ADV-82 request-signing / anti-tamper crypto coverage (issue #149).** This row is the checklist ID for the full client-signing path; use `control_family: "request_signing"` on findings so sibling discoveries by `network-backend-auditor` (`ADV-82`) and `storage-crypto-auditor` (`CRY-02`) can be grouped and explicitly merged into one root-cause finding (never auto-merged by that field alone):

- **Call sites**: locate Java/Kotlin `javax.crypto` request-signing paths — `Mac.getInstance(...)`, `Mac.init/update/doFinal`, `Cipher.getInstance(...)`/`init/doFinal`, and `Signature.getInstance`/`verify` — with the deterministic `scripts/request_signing_scan.py` pre-pass (`findings/request-signing.jsonl`, kinds `hmac_call_site`, `key_derivation`, `cipher_call_site`, `signature_verify_site`). Treat its output as leads only; verify every candidate plus sibling call sites in decoded source.
- **Key derivation / provenance**: trace `SecretKeySpec`, `PBEKeySpec`, `KeyGenerator`, `MessageDigest`, `HKDF`/`PBKDF2` and constant/device-derived key material back to source (`CRY-02`: hardcoded/derived key; `ADV-84`: hardcoded secrets). A client-recoverable key is treated as attacker-known; record the exact derivation chain and whether the key is per-install, wrapped or server-issued.
- **Replay/tamper controls**: verify nonce/timestamp freshness, signing input canonicalization, constant-time comparison and server-side enforcement. Check fail-open verification/exception paths (`CRY-10`) and confirm that obfuscation/R8 is not counted as a control (`CRY-13`).
- **Dynamic confirmation**: hook `Mac.init/doFinal`, `Cipher.init/doFinal`, `SecretKeySpec` and `MessageDigest` on an authorized device to capture algorithm/key length/IV and test replay/tamper mutation in scope; pair with server-side nonce/key rotation or device binding checks (`ADV-86`).
- **Fix / retest**: move signing keys to server-issued short-lived material, bind requests to device/attestation where required (`ADV-86`), fail closed on verification errors, and group all sibling call sites of one mechanism as evidence of the single canonical finding instead of filing duplicate per-call-site findings.

## E. Supply chain and platform frameworks
| ID | Check |
|---|---|
| ADV-100 | Dependency CVEs (OSV-scanner, Dependency-Check, `gradle dependencies`, SPM/CocoaPods lockfiles); abandoned libs |
| ADV-101 | Malicious/over-permissioned SDKs; SDK data collection; obfuscated native libs of unknown origin |
| ADV-102 | Build pipeline: debug flags, test endpoints, unsigned artifacts, secrets in CI logs, source maps shipped (RN), `BuildConfig` leakage |
| ADV-103 | OTA code updates (CodePush/Expo Updates/Shorebird): signature verification, rollback |
| ADV-104 | Flutter: `libapp.so` analysis, platform channels exposure, `--obfuscate --split-debug-info`, pinning via `SecurityContext` |
| ADV-105 | React Native: Hermes bytecode decompile, `NativeModules` exposure, `Linking` handlers, debug menu in release, AsyncStorage |
| ADV-106 | Xamarin/MAUI: DLL decompile, `Mono` runtime flags, embedded secrets |
| ADV-107 | Unity/IL2CPP: global-metadata.dat, cheat/tamper resistance, IAP receipt validation server side |
| ADV-108 | Cordova/Ionic: plugin whitelist, `config.xml`, CSP `<meta>`, `cordova.exec` bridge |
| ADV-109 | Kotlin Multiplatform/Compose: shared-module secrets, expect/actual platform differences |
| ADV-110 | Privacy and compliance: data inventory vs declared (Play Data Safety, Apple Privacy Labels/PrivacyInfo.xcprivacy), consent before SDK init, ATT, children's data |

When the `native-lib-recon` bundle is installed, ELF-01..22 in its `native-libs.md` operationalise the `.so` provenance/hardening line (inventory, hardening, JNI, native crypto, packers, fail-open anti-debug, trust-all TLS); `sdk-audit` owns per-SDK behaviour if installed.

## F. Logic and business-flow attacks
Client-side trust (price, role, feature flags), race conditions (double-spend/redeem), deep-link-triggered actions, in-app purchase receipt forgery/replay, jailbreak-store bypass (Lucky Patcher-style), license checks, promo abuse, session fixation, concurrent sessions, offline-mode data tampering and sync conflicts, QR/NFC payload trust, biometrics enrollment changes (new fingerprint invalidating keys), device-binding/migration flows, account recovery.

When the `race-condition-scan` bundle is installed, RCE-01..21 in its `concurrency-race.md` operationalise the race-condition line above (tier-1 server surface, tier-2 client-local, tier-3 security-gate timing, plus JS/TS rows RCE-18..21); `business-logic-auditor` still writes one finding per flow and never self-confirms.

## G. Dynamic checklist per device-connected session
1. Baseline: install, record `adb shell pm list/dumpsys`, file tree snapshot (before/after).
2. Exercise flows, snapshot storage again (diff).
3. Hook crypto, storage, network, WebView, clipboard, IPC sinks; log with stack traces.
4. Fuzz exported components/deep links.
5. MITM traffic with and without pinning bypass.
6. Test background/foreground, logout, uninstall/reinstall residue.
7. Re-test fixes; keep evidence.

## H. Detection engineering (for defenders)
Server-side: attestation verdicts, velocity/anomaly rules, token reuse detection, device-binding mismatch, geo/ASN changes. Client-side signals (send, do not rely on local decision): root/JB indicators, hooking frameworks, overlay/a11y active, debugger, repackaged signature hash, emulator, VPN/proxy, clipboard-change patterns near payment screens. Log security events without sensitive data.
