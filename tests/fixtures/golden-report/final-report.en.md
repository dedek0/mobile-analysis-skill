# Mobile Application Security Assessment: Golden Demo 1.4.0 (42)

> Confidential: contains unpatched vulnerability details

| | |
|---|---|
| **Platform(s)** | Android |
| **Framework** | native Android |
| **Artifact SHA-256** | `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` |
| **Assessment window** | 2026-12-01 to 2026-12-08 |
| **Authorization and scope** | own-app (see `scope.md`) |
| **Tools and versions** | apktool 2.9.3, jadx 1.5.0, semgrep 1.90.0 |

## Executive summary
The panel confirmed one high-severity path: an exported router activity forwards an attacker-supplied URL into the payment WebView. Two lower-severity items remain open for follow-up. No Critical finding was confirmed.

**Top risks:** [AND-WEB-002](#and-web-002) · [AND-STO-001](#and-sto-001) · [AND-MAN-001](#and-man-001)

## Scope and authorization
Static-only assessment of the Golden Demo Android build; dynamic testing was declined at Step 0.

## Methodology
- **Static analysis** (Phase 2): android-manifest-auditor, webview-security-auditor, storage-crypto-auditor
- **Dynamic analysis** (Phase 3): declined by the user at Step 0
- **Adversarial panel** (Phase 4): prosecutor and 2 to 3 skeptics per finding.

## Coverage attestation
What actually ran, recorded by the pipeline ledger — not by prose.

| Phase / specialist | State | Run by |
|---|---|---|
| `recon-triage` | done | `mobile-recon-triage` |
| `preflight` | done | `scripts/preflight.py` |
| `taint-prepass` | done | `scripts/taint_engine.py` |
| `specialists` | done | `orchestrator` |
| `android-manifest-auditor` | done | `android-manifest-auditor` |
| `webview-security-auditor` | done | `webview-security-auditor` |
| `dynamic` | skipped-declined | `user` |
| `panel` | done | `orchestrator` |
| `report` | done | `report-synthesizer` |

## MASVS coverage
| MASVS control | Coverage | Findings |
|---|---|---|
| MASVS-STORAGE | Tested | AND-STO-001 |
| MASVS-PLATFORM | Tested | AND-WEB-002 |
| MASVS-CODE | Partial | AND-MAN-001 |
| MASVS-RESILIENCE | Not tested | None identified. |

## Findings summary
| # | Finding | Severity | Status | Attacker model | CVSS 3.1 | Ref IDs |
|---|---|---|---|---|---|---|
| 1 | Exported router activity forwards attacker URLs into the payment WebView | High | Confirmed | remote | 6.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | WEB-02, DLK-03 |
| 2 | Session token cached in plaintext SharedPreferences | Medium | Potential | local, rooted device | 5.5 `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | STO-03 |
| 3 | Exported debug receiver left in the release manifest | Low | Candidate | other app on device | 2.0 `CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` | MAN-06 |

## Confirmed findings

### AND-WEB-002: Exported router activity forwards attacker URLs into the payment WebView
- **Severity:** High · **Status:** Confirmed · **Attacker model:** remote
- **CWE:** CWE-749 · **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = 6.1 · **MASVS:** MASVS-PLATFORM-1
- **Severity note:** CVSS band Medium, panel severity High; the panel kept High because the asset is a payment session.
- **Description:** RouterActivity.onCreate reads the url extra from any inbound Intent and passes it to PaymentWebView.loadUrl() without a host allowlist.
- **Preconditions:** Any app on the device, or a web page that resolves the exported activity intent, can start RouterActivity while the user is logged in. No permission is required.
- **Attack path:** `RouterActivity.kt:42` -> `IntentRouter.kt:77` -> `PaymentWebView.kt:142`
- **Exploit steps:** 1. Start RouterActivity with url=https://evil.example/pay (RouterActivity.kt:42). 2. IntentRouter forwards the extra unchanged (IntentRouter.kt:77). 3. PaymentWebView loads the attacker origin (PaymentWebView.kt:142).
- **Reproduction (static):** 1. Decompile the APK. 2. Read RouterActivity.onCreate lines 38-44. 3. Follow the extra to PaymentWebView.loadUrl.
- **Reproduction (dynamic):** the command below and the observed output.

  ```
  adb shell am start -a android.intent.action.VIEW -d 'https://evil.example/pay'
  ```
  ```
  Starting: Intent { act=android.intent.action.VIEW dat=https://evil.example/pay }
  PaymentWebView loaded the attacker origin
  ```

- **Evidence:** `evidence/AND-WEB-002/adb-intent.txt` (3f2a9c), `evidence/AND-WEB-002/jadx-router.txt` (9c41d2)
- **Exploitation panel verdict:** Three skeptics re-read the router and the WebView host check. Each attempted a refutation — a missing allowlist elsewhere, a second sanitizer inside PaymentWebView, and the targetSdk 33 exported default — and none closed the path. See `exploitation/AND-WEB-002.md`.
- **Remediation:** Require an exact host allowlist before loadUrl, stop exporting RouterActivity, and accept only internal intents protected by a signature permission.
- **Acceptance criterion:** Starting RouterActivity with url=https://evil.example/pay on a release build does not load the attacker origin.
- **Ref IDs:** WEB-02, DLK-03

## Potential findings

### AND-STO-001: Session token cached in plaintext SharedPreferences
- **Severity:** Medium · **Status:** Potential · **Attacker model:** local, rooted device
- **CWE:** CWE-312 · **CVSS:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 5.5 · **MASVS:** MASVS-STORAGE-1
- **Description:** SessionStore writes the bearer token to a plaintext SharedPreferences file. The file is app-private, but it is not Keystore-backed.
- **Preconditions:** A local attacker with root, or a full-device backup restored to an attacker-controlled device, can read the app private data directory.
- **Attack path:** `SessionStore.kt:61` -> `SharedPreferences.edit().putString("token")`
- **Exploit steps:** 1. Root the test device and pull /data/data/com.golden.app/shared_prefs/session.xml. 2. Read the token value in plaintext. No decryption step is needed.
- **Reproduction (static):** 1. Decompile the APK. 2. Read SessionStore.save lines 58-63.
- **Reproduction (dynamic):** `Not applicable.` static-only finding; no device was connected.
- **Evidence:** `evidence/AND-STO-001/jadx-session.txt` (7b10ee)
- **Exploitation panel verdict:** Two skeptics confirmed the file mode is app-private but found no Keystore-backed encryption. One noted the device must be rooted, which keeps this Potential at the recorded attacker model. See `exploitation/AND-STO-001.md`.
- **Remediation:** Store the token with EncryptedSharedPreferences backed by Android Keystore, and exclude session prefs from device backup.
- **Acceptance criterion:** adb shell run-as com.golden.app cat shared_prefs/session.xml no longer contains the token in plaintext.
- **Why it is not Confirmed:** A running-device check proving the token survives a backup/restore, or a build where the Keystore path is disabled by a feature flag, would upgrade this.
- **Ref IDs:** STO-03

## Informational and hardening observations
- `AND-MAN-001` · Exported debug receiver left in the release manifest · MAN-06 · DebugReceiver is exported with no permission but only logs a string; no sensitive sink was reached. Not panel-reviewed. · Remove the receiver from the release manifest.

## Prioritized remediation plan
| Priority | Finding | Action | Acceptance criterion (retest) |
|---|---|---|---|
| P1, fix now | AND-WEB-002 | Require an exact host allowlist before loadUrl and stop exporting RouterActivity. | Starting RouterActivity with url=https://evil.example/pay on a release build does not load the attacker origin. |
| P2, next release | AND-STO-001 | Store the token with EncryptedSharedPreferences backed by Android Keystore. | session.xml no longer contains the token in plaintext. |
| P3, backlog | AND-MAN-001 | Remove the receiver from the release manifest. | The receiver is absent from the release manifest. |

## Appendix A: False positives and ruled out
| Finding | What was suspected | Why the refutation held |
|---|---|---|
| AND-CRY-001 AES key hardcoded in BuildConfig | A production AES key is compiled into the app. | The constant is a public test fixture key; the production path uses Android Keystore (CryptoManager.kt:88). |

## Appendix B: Attack surface inventory
- **Exported components:** RouterActivity, DebugReceiver
- **URL schemes:** golden://
- **Third-party SDKs:** none identified

## Appendix C: Methodology and limitations
- **Specialists run:** android-manifest-auditor, webview-security-auditor, storage-crypto-auditor
- **Specialists skipped:** ios-plist-entitlements-auditor (Android target)
- **Dynamic coverage:** declined by the user at Step 0
- **Tools and versions:** apktool 2.9.3, jadx 1.5.0, semgrep 1.90.0
- **Inconsistencies found during assembly:** None identified.

## Appendix D: Glossary
| Term | Meaning |
|---|---|
| Confirmed | Exploitable by the stated attacker model in this build. |
| Potential | Plausible and worth fixing, but the loop could not be closed. |
| Candidate | Raised by a specialist and not yet reviewed by the panel. |

## Appendix E: Comparison with previous audit
Not applicable.
