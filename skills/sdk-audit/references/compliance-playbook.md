# Compliance Playbook — Technical Gaps, Not Legal Advice

The `sdk-audit` bundle compares what an SDK **does** with what the app
**declares**. It produces a technical gap report. It does not decide whether a
processing operation is lawful, whether a consent banner is valid, or whether a
fine applies. Say that explicitly in the report.

## What to compare

| Declaration | Where it lives | Ground truth |
|---|---|---|
| Google Play Data Safety | Play Console listing (export/screenshot the app owner provides) | `sdk-inventory` + behaviour hooks (SDK-06..10) |
| Play permissions / SDK Index | Manifest + Google Play SDK Index | `sdk-inventory` permissions and components |
| Apple Privacy Labels | App Store Connect privacy answers | Runtime data access + network capture |
| Apple privacy manifest | `PrivacyInfo.xcprivacy` in the bundle | SDK-17 required-reason API use |
| ATT purpose string | `NSUserTrackingUsageDescription` | Whether tracking starts only after authorization |
| Consent framework | CMP config, TCF `IABTCF_*` strings, purpose/vendor IDs | What actually initializes and sends data |
| Children's data | `childDirected`, age gate, COPPA/GDPR-K posture | Tracking/ads behaviour under that flag |
| app-ads.txt | Domain hosting the authorized-seller file | Whether ad SDK sellers match it |

## Checks and expected evidence

### SDK-16 — Play Data Safety vs observed

- List the data types the inventory/behaviour found (identifiers, location,
  contacts, app list, clipboard, photos, diagnostics).
- Compare with the declared types, purposes and "shared with third parties".
- Evidence: SDK record + hook stack + endpoint.
- A gap is a technical mismatch ("declared no device identifiers; SDK X read
  AAID before consent"), not a legal conclusion.

### SDK-17 — Apple privacy manifest / required-reason APIs

- Locate `PrivacyInfo.xcprivacy` in the IPA/bundle and in embedded frameworks.
- Check `NSPrivacyAccessedAPITypes` (file timestamp, system boot time, disk
  space, active keyboard) and `NSPrivacyTracking`/`NSPrivacyTrackingDomains`.
- Compare with the SDK's actual API use and network domains.
- Missing/incorrect manifest entries are technical gaps.

### SDK-18 — Consent framework

- TCF: which CMP, which purposes/vendors are encoded, what the SDK reads.
- If an SDK fires before a positive consent for a purpose, or under legitimate
  interest when the app declares consent, that is the finding.
- Evidence: timestamps and stacks for consent callback vs SDK init/network.

### SDK-19 — Children / minimization

- If the app is child-directed (`childDirected`, Kids category, COPPA statement),
  tracking/ads must be off and data minimized.
- Verify by behaviour, not by the flag alone.

### Ads and app-ads.txt

- Inventory ad SDKs (AdMob, AppLovin, ironSource, Unity Ads, Vungle,
  Chartboost, Tapjoy) and their mediation.
- Compare the authorized sellers with the `app-ads.txt` the owner publishes.
- Missing/mismatched entries are a gap; do not assert fraud.

## Privacy regions (checklist, not a legal opinion)

- **GDPR (EU/EEA)**: lawful basis, consent for tracking, data minimization,
  retention, processor list, transfer mechanism. Technical check: consent order,
  purposes, SDK/vendor list.
- **LGPD (Brazil)**: legal basis, purpose limitation, transparency, data subject
  rights. Technical check: same collection inventory + declared purposes.
- **COPPA (US children)**: no tracking/ads for under-13 without parental consent.
  Technical check: child-directed flag + tracking behaviour.
- **CCPA/CPRA (California)**: notice at collection, opt-out of sale/sharing.
  Technical check: tracking SDKs and opt-out signal handling.

## Reporting language

Use factual, scoped language:

- "The SDK reads AAID before a positive consent is recorded (hook at
  `AdvertisingIdClient.getAdvertisingIdInfo`, timestamp T0, consent at T1 > T0)."
- "The app declares no device identifiers in Data Safety; the inventory and
  runtime capture show SDK X sending AAID to `api.vendor.example`."

Avoid:

- "This violates GDPR/COPPA" (legal conclusion).
- "Illegal tracking" or "fine of X".
- "The consent banner is invalid" without the technical order evidence.

## Limits

- Declarations are provided by the app owner; a screenshot is not a guarantee
  that the live listing matches.
- Regional behaviour can differ by build/config; state which build/region was
  tested.
- Vendor-side processing after the request is out of scope.
- This playbook does not replace counsel; it gives them reproducible facts.


## Structured PrivacyInfo.xcprivacy, permission mapping and shared-infra attribution (issue #78)

- `sdk_inventory.py` parses `PrivacyInfo.xcprivacy` files (app and `Frameworks/`) into `privacy_manifests[]` on each SDK record and in `sdk-inventory.meta.json`/markdown: `accessed_api_types[{type,reasons}]`, `collected_data_types[{type,linked,tracking,purposes}]`, `tracking`, `tracking_domains`, `framework`, `valid`.
- Manifest permissions map to `compliance_notes[{permission,category,note,legal_conclusion:false}]` and `permission_compliance_notes` in metadata/markdown (e.g. `AD_ID` → advertising-identifier, location, contacts, media, billing, background-start). These are **coverage notes, not legal conclusions**; verify against Play Data Safety / Apple privacy labels at runtime.
- `sdk_rules.json` declares `shared_infrastructure_domains` (`googleapis.com`, `gstatic.com`, `googleusercontent.com`, `amazonaws.com`, `cloudfront.net`, `facebook.com`, ...). A match on a shared domain is recorded (`shared_infrastructure_domains`) but attribution confidence is capped at medium/low unless a second artifact signal (package, soname or asset) supports it — domain-only attribution is never high confidence and must not carry a CVE/legal claim.
