# Framework Playbooks (per-stack addenda for the static specialists)

`scripts/preflight.py` (Phase 1b) fingerprints the stack and routes the specialist subset. This file is the *how* behind that routing: for each cross-platform stack it says where the app's business logic actually lives, which tool to read it with, and which extra checks apply — mapped to the same ref IDs the specialists already use. The orchestrating session hands the matching section to every routed specialist alongside its primary reference (same rule as every other `references/*.md`).

Two rules that hold for **every** stack, per `SKILL.md`'s "Scaling to the ask":

1. The manifest/plist, IPC, exported-component, network-configuration, resilience and supply-chain checks do **not** shrink because the app is cross-platform. The stack changes *where the business logic is read from*, not how much of the audit applies.
2. Reading only the Java/Kotlin (or Swift/ObjC) shell of a cross-platform app is a **coverage gap**: the secrets, the auth flows, the storage calls and the business rules are usually all in the bundle/snapshot. Findings whose real evidence lives in JS/Dart must cite that file and line, not a smali/Java approximation of it.

---

## React Native + Hermes (with or without Expo)

**Preflight markers**: `lib/*/libhermes*.so`, `assets/index.android.bundle` starting with the Hermes magic `c6 1f bc 03`; Expo overlay: `assets/app.config`, `lib/*/libexpo-modules-core.so`. iOS: `main.jsbundle` + `Hermes.framework`.

**Where the logic lives**: the Hermes bytecode bundle, not the DEX. The native side is RN/Expo boilerplate plus whatever the app overrides in `MainApplication`/`MainActivity`.

**Read it like this (in order)**:
1. `hbc-disassembler assets/index.android.bundle bundle.hasm` — instruction listing, greppable: every literal appears as `# String: '...'` on the instruction that loads it. This is the workhorse.
2. `hbc-decompiler assets/index.android.bundle bundle.js` — pseudo-JS when you need to read control flow, not just strings.
3. `strings -n 6 index.android.bundle` for a fast first pass — the string table is not encrypted unless the app adds a packer on top (check for one before trusting absence).
4. `grep` the disassembly for config-shaped objects first: `API_URL`, `*_SECRET`, `*_KEY`, `USER_NAME`/`USER_PASSWORD`, `SENTRY_DSN`, `projectId`, `scheme`. RN apps embed a runtime env object built at bundle time; a `NewObjectWithBufferLong` with many string keys is exactly that object.
5. Run the taint engine on **both** halves: `taint_engine.py scan <jadx-src-dir> <engagement>/ --engines semgrep` for the Java shell, and note that string-table analysis of `bundle.hasm` is the JS-side equivalent: build the flow from the `LoadConstString` that supplies the token to the `Call` that builds the URL/`fetch`/`axios` args.

> **Recent Hermes bytecode is not a dead end.** `hbc-decompiler` can refuse a newer bytecode version ("not formally supported") instead of emitting JS. That is a tool limitation, not a negative result: fall back to `hbc-disassembler` plus raw string-table greps over the `.hasm`/bundle (the sanctioned path above), record the version/tool limitation in `target-profile.md`'s **Tooling gaps**, and do not report "no JS flows". `preflight.py` records the detected tool version next to its presence so the report can show which build was used.

**Stack-specific checklist** (on top of the standard one):
- **ADV-84 / secrets**: hardcoded env objects; EAS/Expo `projectId` + updates URL; Sentry DSN with `sendDefaultPii`; OAuth client ids. Compare against what the platform already exposes (`res/values/strings.xml` keys like `google_api_key`) so you don't double-report.
- **STO-01..03 / STO-06**: `AsyncStorage` is plaintext SQLite (`RKStorage`) — grep the bundle for `AsyncStorage`, `redux-persist`, `persist:root`, `setItem`. `expo-secure-store` / `react-native-keychain` are the secure alternatives; their *absence* on an app that persists a session is a finding. `redux-persist` whitelists are readable in the bundle: check whether an `auth`/`session` slice is persisted.
- **TNT-08**: session tokens in query strings (`'?token='`, `'&device_id='`), in `console.log`, or handed to Sentry breadcrumbs/replay (`sendDefaultPii`, `beforeBreadcrumb`, `beforeSend` — their absence means no scrubbing).
- **ADV-12 / supply-chain**: `expo-updates` — `CHECK_ON_LAUNCH`, update URL, request headers (channel name), and the presence/absence of `UPDATES_CONFIGURATION_CODE_SIGNING_*`. Unsigned OTA is a hardening finding, not a confirmed RCE.
- **ADV-67**: RN has no pinning by default; `axios`/`fetch` trust the platform CA store. Only report "no pinning" as the informational/hardening item it is.
- **WEB-***: react-native-webview only if the bundle references it; check `injectedJavaScript`, `onMessage`, `source.uri`, `mixedContentMode`, `allowFileAccess`.
- **OAU-***: social/OAuth flows are JS: look for redirect URIs, `expo-auth-session`/`react-native-app-auth` config, PKCE parameters.

**What changes vs. native**: deep-link/intent handling lands in JS route configs (expo-router/linking paths like `/(login)/...`) — `deeplink-clipboard-auditor` should read the route table from the bundle, not only the manifest.

---

## React Native (JSC)

Same shape as above minus the Hermes tooling: `assets/index.android.bundle` is plain JavaScript (often still minified). Read it directly; a source map (`index.android.bundle.map`) in the APK is a bonus. Everything in the Hermes checklist except the disassembler applies. Confirm the engine from `lib/*/libreactnative.so` with no `libhermes*`.

## Flutter

**Preflight markers**: `lib/*/libflutter.so` + `lib/*/libapp.so` (AOT snapshot). iOS: `Frameworks/Flutter.framework` + `flutter_assets`.

**Where the logic lives**: the Dart AOT snapshot inside `libapp.so` — machine code, but the string pool keeps identifiers, URLs, keys and most literals.

**Read it like this**:
1. `strings -n 8 libapp.so | sort -u` — first pass for URLs, keys, tokens; Dart string literals survive.
2. `blutter` (worawit) — recovers class/function names and often the original object structure when the app was **not** built with `--obfuscate`.
3. If it *was* obfuscated (`--obfuscate --split-debug-info`), say so: class names become `dX`/`aB`, but strings still leak. Obfuscation is not a control (CRY-13 rule).
4. `--dart-define=KEY=value` values are compiled into the snapshot: grep for the key names you expect (API URLs, feature flags).
5. The Android shell still matters: `AndroidManifest.xml`, `MainActivity` (usually `FlutterActivity`), plugins' Android implementations under `smali*` (path_provider, webview_flutter, etc.).

**Stack-specific checklist**:
- **STO-***: `shared_preferences` is plaintext XML; `flutter_secure_storage` wraps Keystore — verify it is actually used for tokens; sqflite databases are plaintext (`databases/*.db`).
- **WEB-***: `webview_flutter` / `flutter_inappwebview` JS bridges (`addJavaScriptHandler`, `evaluateJavascript`), `allowUniversalAccessFromFileURLs`.
- **ADV-67**: pinning via `dio` `CertificatePinner`/`badCertificateCallback` — an always-true callback is ADV-68.
- **TNT-***: method-channel data crossing the Dart/native boundary is a source/sink both sides can reach; check that native handlers validate what Dart sends.

## Cordova / Ionic (Capacitor included)

**Preflight markers**: `assets/www/` with `cordova.js`/`index.html` (Capacitor: `public/` or `assets/www` + `capacitor.config.json`).

**Where the logic lives**: plain JS/TS under `assets/www/`, plus `config.xml` (Cordova) / `capacitor.config.json`.

**Read it like this**: it's plain web code — read it directly, run `taint_engine.py --engines semgrep` over it, and audit the Java plugin layer (`smali*/org/apache/cordova`, `plugins/`) for the native half of every exposed bridge.

**Stack-specific checklist**: `<allow-navigation>`/`<allow-intent>` whitelist breadth (WEB/TNT-01); `InAppBrowser` usage; `cordova-plugin-whitelist` absence; JS bridges reachable from any loaded origin (WEB-02/TNT-06); secrets in `www/js`.

## Unity / IL2CPP

**Preflight markers**: `lib/*/libunity.so`, `lib/*/libil2cpp.so`, `assets/bin/Data/` (+ `global-metadata.dat`). iOS: `Frameworks/UnityFramework.framework`, `Data/Managed/`.

**Where the logic lives**: IL2CPP-compiled native code + `global-metadata.dat`; the DEX/APK side is a thin launcher.

**Read it like this**: `Il2CppDumper` (or `Il2CppInspector`) on `libil2cpp.so` + `global-metadata.dat` produces a C# stub tree and an IDA/Ghidra script; then treat it as native code (strings, constants, embedded keys). `assets/StreamingAssets` is often plaintext config (ADV-84/CRY-02).

**Stack-specific checklist**: debug builds shipping with `Development` signing or unchecked `socket` ports; secret keys in `global-metadata.dat` strings; WebView overlays (UnityWebRequest + `uniwebview`) for WEB-*; storage via `PlayerPrefs` (plaintext XML, STO-01).

## iOS (any stack)

**Preflight markers**: `Payload/*.app/…`. Frameworks tell you the stack exactly like the Android `.so` set does (Hermes/Flutter/Unity above).

**Read it like this**: `Info.plist` + entitlements (`codesign -d --entitlements`) are always first; then the stack-specific artifact (`main.jsbundle`, `flutter_assets`, `Data/Managed`). On Linux without `codesign`/`plutil`, the preflight fails loudly — either run Phase 1 on a mac or accept `--allow-missing` and let the report record the gap.

**Stack-specific checklist**: ATS exceptions (`NSAllowsArbitraryLoads`), embedded `embedded.mobileprovision` (TestFlight/dev build in the wild — ADV-54), non-App-Store distribution (ADV-54), URL schemes in `Info.plist` mirroring the Android deep-link work.

## Jetpack Compose / SwiftUI (UI toolkits, not a separate stack)

Apps built with Jetpack Compose or SwiftUI still route as **Android** / **iOS** — do not skip the manifest/plist, IPC, WebView, resilience or storage specialists just because the view layer is declarative. The checks move from XML view attributes to code/modifiers: `FLAG_SECURE` / `WindowCompat` equivalents map to **ADV-16** / **STO-08**; overlay/tapjacking (`filterTouchesWhenObscured` equivalents and `setHideOverlayWindows`) maps to **ADV-03**; Compose semantics/accessibility or SwiftUI accessibility modifiers vs `importantForAccessibility` map to **ADV-05**; navigation/deep-link handlers (`NavHost`, `onNewIntent`, `scene(_:openURLContexts:)`, `.onOpenURL`) map to **DLK-*** / **TNT-01**; state restoration and backup behavior map to **STO-06** / **MAN-02**. Grep/read the activity/window and navigation code, not only `res/layout` or storyboards, when assessing those rows.

## Kotlin Multiplatform / pure native

No bundle to chase: the DEX *is* the app. The only KMP-specific care is that shared business logic may sit in a `*.klib`-derived part of the DEX with expect/actual indirection — trace it like any Kotlin. Everything else is the standard Android flow.

---

## Coverage note for the report

When a specialist cites stack-specific evidence, the finding's `evidence[].detail` should name the artifact (`bundle.hasm:105954`, `libapp.so strings`, `assets/www/js/app.js:412`) so a reader can reproduce it in one step. `target-profile.md`'s preflight section already records the stack and tool availability; the report's Appendix C lists which stack-specific checks could not run and why (missing tool, obfuscated snapshot, degraded preflight).
