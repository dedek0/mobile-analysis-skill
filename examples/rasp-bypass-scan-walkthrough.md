# RASP Bypass Scan — Validation Walkthrough

A reproducible run of the complementary `rasp-bypass-scan` bundle against the
repository's deliberately vulnerable fixture, `tests/apk/vulnbank3.apk`. The
fixture is a training/CTF target, so it clears Step 0 on its own. Generated
engagement directories are gitignored; only the commands and the observed shape
are documented here.

## 1. Authorization and scope

The artifact is a named training target. In a real run the skill records:

```markdown
# Scope
- Target: vulnbank3.apk
- Authorization: ctf
- Coverage: targeted-check
- Targeted concern: RASP bypass feasibility: root, debugger, Frida/hooking, emulator, tamper/integrity, pinning, proxy/VPN, app-lock
- Dynamic testing: none
```

`Dynamic testing: none` disables Phase 3 only. It does not reduce the static
phases.

## 2. Deterministic pre-pass

With the decompiled tree (apktool/jadx) preferred over the raw archive:

```bash
apktool d -f -o /tmp/vulnbank3-apktool tests/apk/vulnbank3.apk
python3 skills/rasp-bypass-scan/scripts/rasp_scan.py /tmp/vulnbank3-apktool \
    --engagement engagement-vulnbank3/ --platform auto --min-confidence low
```

Observed on the checked-in fixture (51 rules, decompiled tree):

```text
wrote 30 candidate(s) to engagement-vulnbank3/findings/rasp-candidates.jsonl
input mode: decompiled-tree  platform: android  files: 8503
```

The candidates are signal sites, grouped by control family. A representative
slice of the run:

| Control | Where | What the candidate says | What it does **not** say |
|---|---|---|---|
| escape-hatch | `smali/com/vulnerablebankapp/Secrets.smali:7` | `DEBUG_ENDPOINT` points at a local HTTP endpoint | Not yet a finding: reachability and release-build behavior are unverified |
| framework | `assets/index.android.bundle` | React Native/Hermes application | The real RASP logic may live in the Hermes bundle; Java-only absence proves nothing |
| pinning | `smali/okhttp3/...` | OkHttp `CertificatePinner`/`X509TrustManager` classes are bundled | Library internals are not app usage; the specialist must find the client that installs them |
| app-lock | `smali/androidx/core/hardware/fingerprint/...` | AndroidX biometric compatibility classes exist | Presence of the class is not use of the control |
| tamper | `smali/androidx/core/content/pm/PackageInfoCompat.smali` | Signature/signing-info API is referenced | The app's own comparison path is what matters |

The pre-pass ranks app-owned paths above bundled libraries, caps library hits,
and emits only one framework candidate per family. It records degraded input
when handed a raw APK/IPA, because a binary `AndroidManifest.xml`, DEX bytecode
and a compiled `Info.plist` are invisible without decompilation.

## 3. Targeted specialist run

The skill then claims a `RASP` ID block and spawns
`resilience-anti-tamper-auditor` with `advanced-attacks.md` §C, the playbook, the
finding guide and the candidate list. For this fixture the honest output shape is:

- zero or more `AND-RASP-NNN` findings, each `candidate`/`static-only`;
- at most one finding per family (root, debugger, Frida/hooking, emulator,
  tamper, pinning, proxy, app-lock, time, memory, escape hatches);
- an escape-hatch finding only if the `DEBUG_ENDPOINT` is reachable in the
  release path;
- a framework note that the RN/Hermes layer was **not** statically covered and is
  handed to `supply-chain-framework-auditor` / Phase 3, rather than a "no root
  detection" claim.

## 4. Panel and report

The normal Phase 4 prosecutor/skeptic panel reviews each finding. Without dynamic
evidence, a bypass stays `potential`/`static-only`; the report shows the exact
hook/patch target under "Reproduction (dynamic)" and the static-only limit under
"Notes". The coverage attestation records the targeted-check concern and the
dynamic phase as declined by the user, not as "no device available".

## 5. Negative check

A hardened fixture (server-validated Play Integrity/App Attest, native checks,
periodic re-checks) must produce `potential`/`informational`, not `confirmed`.
The pre-pass finding a string only proves the control exists; the panel decides
whether it is bypassable and whether the bypass matters for the stated attacker
model.

## Reproduce the pre-pass test only

```bash
python3 skills/rasp-bypass-scan/scripts/rasp_scan.py --self-test
```

The self-test builds synthetic Android (smali/java/XML), iOS (Swift/plist) and
clean fixtures, plus a raw-archive degraded-mode case, and asserts the expected
signals and zero candidates for the clean fixture. It is also run in CI.
