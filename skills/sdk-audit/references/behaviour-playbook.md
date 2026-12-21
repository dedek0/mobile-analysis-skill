# Behaviour Playbook — Runtime SDK Attribution

Static inventory tells you an SDK is present. This file answers *what it does*.
The method is always the same: **hook the sink, capture the stack trace, map the
frame to the SDK package, record the timestamp.** Attribution without a stack
trace is a guess.

Run this only through `dynamic-runtime-verifier` under Step 0/0b. The hooks below
are observation hooks; they log arguments and callers, they do not patch checks
or disable controls.

## 1. Network attribution

| Platform | Hook | What to record |
|---|---|---|
| Android/OkHttp | `Interceptor.intercept` (and `OkHttpClient.newCall`), or `java.net.HttpURLConnection` | URL, method, headers names (redact values), body length/hash, **stack trace** |
| Android/other | `URL.openConnection`, Cronet `UrlRequest.Builder` | Same |
| iOS | `NSURLSession.dataTask`, `URLSession` delegate | URL, headers, body length, stack (`Thread.callStackSymbols`) |
| Flutter/RN | Dart `HttpClient` (via Flutter hooks) or the JS `fetch`/XHR | URL + caller module |

Map the first frame whose class/symbol belongs to an SDK package (from
`sdk-inventory.jsonl`) or a vendor `.so`. Record the mapping in the finding:

```
okhttp3.internal.http.RealInterceptorChain.proceed
  -> com.appsflyer.internal.AFHttpClient ...
  -> POST https://api2.appsflyer.com/...
```

If the stack is stripped (native/Cronet), attribute by the library base address
and the endpoint inventory instead, and say so.

## 2. Data-source attribution

Hook the data source and capture the caller stack. Start with the identifiers and
sensitive sources in `sdk-audit.md` SDK-06/07.

| Data | Android hook | iOS hook |
|---|---|---|
| Advertising ID | `AdvertisingIdClient.getAdvertisingIdInfo` | `ASIdentifierManager.advertisingIdentifier` |
| Android ID / IMEI / serial | `Settings.Secure.getString`, `TelephonyManager.getImei/getDeviceId` | n/a |
| Vendor ID | n/a | `UIDevice.identifierForVendor` |
| Location | `LocationManager.getLastKnownLocation`, `requestLocationUpdates` | `CLLocationManager` delegate/`requestLocation` |
| Contacts | `ContentResolver.query(ContactsContract...)` | `CNContactStore` |
| Installed apps | `PackageManager.getInstalledPackages/getInstalledApplications` | `canOpenURL` probing / `LSApplicationQueriesSchemes` |
| Clipboard | `ClipboardManager.getPrimaryClip` | `UIPasteboard.general` |
| Sensors | `SensorManager.registerListener` | `CMMotionManager` |
| Photos/media | `MediaStore` queries | `PHPhotoLibrary` |

Record which SDK read what and when. "The SDK has the permission" is not the
same as "the SDK read it"; the stack trace is what makes it a finding.

## 3. Consent / init ordering

The highest-value check, and the one most often missed.

1. Hook the SDK's init/constructor (auto-init `ContentProvider.onCreate`,
   `Application.onCreate`, `Initializer`, SDK `initialize(...)`).
2. Hook the consent callback (CMP `onConsentInfoUpdated`, ATT
   `ATTrackingManager.requestTrackingAuthorization`, the app's own
   `acceptConsent()`).
3. Record `timestamp + stack` for both. If any collection (network call,
   identifier read) happens before a positive consent, that is a finding
   (SDK-10), with the timestamp and the stack.

Also check:

- pre-checked consent boxes / "legitimate interest" defaults;
- TCF string present but purpose/vendor not included in what fires;
- ATT prompt shown after the SDK already read the IDFA (hook shows the order).

## 4. Background execution

| Platform | Signals | Hook/observe |
|---|---|---|
| Android | `JobScheduler`, `WorkManager`, `AlarmManager`, foreground services, wake locks | `dumpsys jobscheduler`, `dumpsys alarm`, hook scheduling calls, monitor over time |
| iOS | `BGTaskScheduler`, background fetch, silent push | Console logs, hook scheduling |

## 5. Putting it together

A defensible SDK behaviour finding has:

- SDK name, version/indeterminate, package/soname, attribution confidence;
- the exact hook and the **stack frame** that attributes the action;
- what data/endpoint was observed, with values redacted where sensitive;
- the timestamp relative to consent/ATT;
- what the app declares (Data Safety / privacy manifest), if available;
- what the hook could not see (stripped native, pinned traffic, server-side).

## Limits

- A hook that never fires does not prove absence: the flow may need a specific
  screen/region/experiment. Say what was exercised.
- Stripped native/Cronet stacks are weak attribution; downgrade confidence.
- Vendor server-side processing after the request is out of scope.
- Consent correctness is a legal/product question; this playbook establishes the
  technical order, not the lawful basis.

## Static init surfaces → SDK-10 confirmation (issue #74)

`sdk_inventory.py` records `init_surface` per SDK from the merged manifest: `startup_initializers` (`<meta-data android:value="androidx.startup">`), `providers` (name/authorities/process/exported/evidence), `receivers` (with intent-filter actions), `services`, `application_classes`, `META-INF/services/*`, plus `runs_at_app_start` (`true`/`false`/`unknown`) and `confidence`. Providers/startup initializers are static **SDK-10 init/consent-ordering candidates**, not proof of pre-consent collection.

Static-to-dynamic confirmation step:

1. For each SDK with `runs_at_app_start: true` (or `static_candidate: "SDK-10"`), note its init component/initializer and evidence `AndroidManifest.xml:<line>`.
2. On an authorized test build, hook the initializer/provider constructor/`onCreate` and the SDK init (Frida/objection) together with the consent callback (TCF/CMP) and ATT/AD_ID gate; record timestamps + stack.
3. Compare order: init/network call before a positive consent or before the gate is a real SDK-10 candidate; init strictly after consent (and no data leaves before it) refutes it.
4. If dynamic testing was declined, keep it `potential` and put the hook/timestamp plan in `reproduction_dynamic` (never claim pre-consent collection from the manifest alone).
