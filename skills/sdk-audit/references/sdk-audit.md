# SDK Audit Checklist

Per-SDK checks for the `sdk-audit` bundle. The base `advanced-attacks.md` §E and
`supply-chain-framework-auditor` cover the app's dependency/framework posture;
they do not answer *"what does this SDK actually do?"* This file does, in five
layers: integration, runtime behaviour, supply chain, privacy/compliance and
attribution.

Read it with `behaviour-playbook.md`, `compliance-playbook.md` and
`../native-lib-recon/references/native-libs.md` (the binary layer). Rules:

- A row is a **hypothesis with evidence**, not a verdict.
- **Attribution confidence is mandatory.** A low-confidence vendor guess caps the
  severity and cannot carry a CVE claim.
- **One finding per SDK per problem class**, not one per grep hit.
- No "malicious SDK" from strings alone: a finding needs the code path or
  runtime evidence.
- Compliance output is a technical gap report, not legal advice.
- Third-party scope: behaviour/risk + responsible disclosure; no repack, no DRM
  circumvention, no extraction of vendor secrets.

## Layer 1 — Integration

| ID | Check | Detection signal | Expected | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| SDK-01 | Package/DEX presence and version | Package roots in smali/DEX descriptors; `META-INF/*.version`; AAR metadata | Every SDK identified with a version, or "indeterminate" recorded honestly | None; the artifact is the evidence | The package belongs to the app (first-party namespace) |
| SDK-02 | Merged-manifest surface | Provider/Service/Receiver/Activity names and authority; init `ContentProvider` | Components attributable to the SDK, with provider authorities and exported state | `dumpsys package` / manifest dump confirms the merged entry | The component is app-owned or dead |
| SDK-03 | Permissions contributed/required | SDK-specific permissions (`AD_ID`, `BILLING`), over-broad permissions relative to purpose | Least privilege; the app's permission set matches the SDK's documented need | Runtime permission use / data-source hooks | The permission is app-required, not SDK-required |
| SDK-04 | Assets and native libraries | `assets/<sdk>/`, `lib/<abi>/lib<sdk>.so`, models/config | Inventory per SDK; native libs cross-referenced with `native-lib-recon` | None (inventory); behaviour comes from SDK-06..10 | The asset/lib is app-owned or shared by another SDK |
| SDK-05 | Initialization path | `ContentProvider.onCreate` auto-init, `Application.onCreate`, `Initializer` | Init is explicit and observable; no hidden auto-init that bypasses consent | Hook the init/constructor and record the stack and timestamp | Init happens only after consent, with no auto-init path |

## Layer 2 — Runtime behaviour

| ID | Check | Detection signal | Expected | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| SDK-06 | Device identifiers | AAID/OAID/IDFA, IMEI/MEID, Android ID, serial, MAC, install ID generation | Only the identifiers the app declares; no IMEI/serial; AAID/IDFA gated by consent | Hook `AdvertisingIdClient`, `Settings.Secure`, `TelephonyManager.getImei`, `identifierForVendor` and attribute the caller | The SDK reads only an app-scoped ID it needs, after consent |
| SDK-07 | Sensitive data sources | Location, contacts, installed-app list, clipboard, sensors, photos | Purpose-limited and gated; no contacts/installed apps for an ad SDK | Hook `LocationManager`/`CLLocationManager`, `ContentResolver` contacts, `PackageManager.getInstalledPackages`, `ClipboardManager`, `SensorManager` and capture the stack | The SDK never calls the source, or the app's own UI initiated it |
| SDK-08 | Network destinations | Endpoint domains in strings/DEX/assets and captured traffic | Endpoints match the vendor's documented domains; no unexpected third parties | MITM/proxy capture, or OkHttp interceptor/URLSession hook with stack trace | The endpoint is unreachable/dead or belongs to the app |
| SDK-09 | Background execution | Jobs/WorkManager/AlarmManager/services, wake locks, BGTaskScheduler | Bounded and declared; no permanent background collection | `dumpsys jobscheduler`/`alarms`, hook scheduling, observe over time | The SDK only acts in the foreground |
| SDK-10 | Consent/init ordering | SDK init before consent callback/ATT prompt; pre-checked boxes; TCF string missing | No collection before a valid consent (or legitimate interest) for the region | Hook SDK init **and** the consent callback; compare timestamps and stack; ATT status | Init is strictly after a positive consent and no data leaves before it |
| SDK-11 | Tracking gate (iOS ATT / Android AD_ID) | `ATTrackingManager` prompt, `NSUserTrackingUsageDescription`, AD_ID permission | Tracking only after authorization; no fingerprinting fallback | Toggle ATT/AD_ID and observe identifier access and network calls | The SDK uses no tracking identifiers, or the gate is enforced |

## Layer 3 — Supply chain

| ID | Check | Detection signal | Expected | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| SDK-12 | Provenance and version | Composite fingerprint, version files, vendor domains/licences | A named vendor and a reproducible version, or "indeterminate" | None | The artifact is first-party or an in-house fork |
| SDK-13 | Version → CVE | Version + known advisories (`osv-scanner`, vendor advisories) | Maintained version; a mapping with the advisory IDs | A reachable vulnerable path (usually dynamic) | The version is indeterminate, backported, or the path is unreachable |
| SDK-14 | Licence/NOTICE | License banners, `NOTICE`, `META-INF` licenses | Declared licences match shipped SDKs | None (document review) | A commercial licence covers it |
| SDK-15 | Update channel / dynamic code | Self-updater, `dlopen` of downloaded code, remote config that loads code | No executable code from unlocked storage; signature/integrity verified | Hook `dlopen`/update download; observe what loads | The channel ships only data/config, not code |

## Layer 4 — Privacy and compliance

| ID | Check | Detection signal | Expected | Dynamic confirmation | What refutes it |
|---|---|---|---|---|---|
| SDK-16 | Play Data Safety vs observed | Declared data types/collection vs SDK-06..09 findings | Every collected data type is declared and purpose-linked | Runtime capture is the ground truth | The collected data is not personal or is not transmitted |
| SDK-17 | Apple privacy manifest / required-reason APIs | `PrivacyInfo.xcprivacy`, required-reason API use, tracking domains | Declared reasons and domains match the SDK's actual API use | Runtime API use vs declaration | The SDK uses none of the required-reason APIs |
| SDK-18 | Consent framework strings/purposes | TCF `IABTCF_*`, purpose IDs, vendor list, consent SDK | Purposes/vendors match what actually fires | Hook the consent read and the SDK init that consumes it | The app does not rely on TCF in that region |
| SDK-19 | Children/minimization | COPPA/age gate, `childDirected`, data minimization | No tracking/ads for child-directed use; minimal data | Behaviour under the child-directed flag | The app is not directed at children and does not process their data |
| SDK-20 | Attribution confidence | Evidence kinds (package, authority, soname, asset, domain, version) | Confidence stated; low confidence not used for legal/CVE claims | None | A strong artifact (package/authority/soname/version) supports high |
| SDK-21 | Statically linked SDKs | Symbols/strings in the host binary, no separate package/lib | Attributed to the host binary and reported as such, not silently dropped | Symbol/stack attribution in the host | The symbols belong to the app's own code |

## What static SDK inventory cannot see

- Whether a data source is actually read at runtime, and by which SDK (Phase 3
  stack traces are the ground truth).
- The order of init vs consent when both are asynchronous and spread across
  modules.
- Vendor server-side behaviour after the request leaves the device.
- The app's store declarations and legal basis: compare, do not adjudicate.

## Composition

- Binary layer: `native-lib-recon` (ELF inventory, hardening, packers, selected
  RE). This bundle consumes its `native-libs.jsonl` rather than re-parsing ELF.
- Endpoints/authZ: `network-backend-auditor` (ADV-80..90) owns BOLA/JWT/replay;
  SDK-08 is attribution, not a second network audit.
- App-owned logic: the existing specialists; this bundle does not audit Dart/
  IL2CPP/JS/DLL business logic.
