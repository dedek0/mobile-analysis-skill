<p align="center">
  <img src="assets/hero.svg" alt="Mobile Analysis Skill: 18 specialist agents, a deterministic orchestrator and an adversarial exploitation panel for Android and iOS mobile application security audits" width="900" />
</p>

# Mobile Analysis Skill

**English** · [Português (BR)](README.pt-BR.md)

**An agent-driven harness for Android & iOS mobile application security audits, OWASP MASVS/MASTG-aligned, with a deterministic orchestrator and adversarial exploitation confirmation. Runs on Claude Code and opencode.**

<p align="center">
  <a href="https://github.com/dedek0/mobile-analysis-skill/actions/workflows/ci.yml"><img src="https://github.com/dedek0/mobile-analysis-skill/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <img src="https://img.shields.io/badge/Claude_Code-Compatible-D97757?logo=anthropic&logoColor=white" alt="Claude Code Compatible">
  <img src="https://img.shields.io/badge/OpenCode-Compatible-F59E0B" alt="OpenCode Compatible">
  <img src="https://img.shields.io/badge/Codex-SKILL.md-111827" alt="Codex Compatible (SKILL.md)">
  <img src="https://img.shields.io/badge/Claude-Skills-8A63D2" alt="Claude Skills">
  <img src="https://img.shields.io/badge/License-MIT-22C55E.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/PRs-welcome-F59E0B.svg" alt="PRs Welcome">
</p>

A complete mobile application security assessment toolkit: one orchestrating **Skill**, **18 specialist subagents**, a **deterministic orchestrator**, a **taint pre-pass** (Semgrep + FlowDroid + Hermes), and an **adversarial exploitation panel**. A prosecutor agent and independent skeptic agents have to actually try to break each other's case before anything is allowed to be reported as **Confirmed**. It runs unchanged in Claude Code and in opencode: the skill is a plain `SKILL.md`, and the repo ships the 18 agents in both harnesses' formats.

It covers Android and iOS manifest/plist/entitlements, local storage and cryptography, taint analysis (source → sink → sanitizer), WebView/OAuth/OIDC/deep-links/clipboard, Android IPC and UI-layer attacks, iOS platform attacks, anti-tamper/resilience (root/jailbreak/pinning/debugger/Frida detection), network and backend API weaknesses, supply-chain and cross-platform-framework issues (Flutter, React Native, Xamarin, Unity, Cordova, KMP), and business-logic abuse.

> **This is a dual-use security tool. Read [Authorization & Legal](#authorization--legal) before running it against anything.**

## Pipeline at a glance

<p align="center">
  <img src="assets/pipeline.svg" alt="Pipeline at a glance: Step 0 authorization, Phase 1 recon, Phase 1b deterministic preflight, Phase 2 static specialists, optional Phase 3 dynamic confirmation, Phase 4 adversarial panel, Phase 5 deterministic report model/rendering (+ optional narratives)" width="1000" />
</p>

The blue marker is the human authorization gate; teal marks deterministic scripts and orange marks LLM agents. The full phase/owner table is under [Architecture](#architecture).

## Quickstart

```bash
git clone https://github.com/dedek0/mobile-analysis-skill.git
cd mobile-analysis-skill
python3 scripts/install.py --target both
```

Before the first audit, install the baseline toolchain (`apktool`, `jadx`, `aapt2`/`apksigner`, `semgrep`). The stack-specific, dynamic and optional (recommended) tools are in [Requirements](#requirements-install-before-running); `scripts/preflight.py` fails fast with the exact install command for whatever the target needs.

Start a new Claude Code or opencode session and ask naturally:

> Audit this APK for security issues: `/path/to/app-release.apk`. I own this app. Full MASVS sweep.

Step 0 asks you to confirm authorization (own app, documented engagement, or CTF/training target) before the pipeline touches anything.

**Jump to:** [Installation](#installation) · [Requirements](#requirements-install-before-running) · [Why the adversarial panel](#why-the-adversarial-panel) · [Architecture](#architecture) · [Agent roster](#agent-roster) · [Usage](#usage) · [Example deliverable](#example-deliverable) · [FAQ](#faq) · [Authorization & Legal](#authorization--legal) · [Credits](#credits)

## What this fork changes

This is a hardened, restructured fork of [`harshdhamaniya/mobile-security-skill`](https://github.com/harshdhamaniya/mobile-security-skill). The original design (skill + 18 specialists + prosecutor/skeptic panel) is kept; the parts that used to live in the orchestrating model's memory are now **deterministic code**:

- **Deterministic orchestrator** — `orchestrate.py` runs the pipeline state machine, coverage ledger, atomic finding-ID allocation and the panel decision rule. [Details](#architecture).
- **Deterministic taint pre-pass** — `taint_engine.py` combines Semgrep, FlowDroid and a Hermes/React Native path, with a TNT-01..20 coverage map (`rules/taint-coverage.json`) that surfaces automated vs manual-only classes in the report. [Details](#architecture).
- **Deterministic manifest/plist pre-pass** — `manifest_plist_scan.py` parses decoded Android manifests, iOS Info.plist/entitlements/network-security config and emits MAN-*/PLS-* leads with source refs and coverage warnings. [Details](#architecture).
- **Deterministic request-signing crypto pre-pass** — `request_signing_scan.py` scans Java/Kotlin `javax.crypto` call sites and key-derivation chains, always writes `findings/request-signing.jsonl` ADV-82/`request_signing` leads, and gates Android full-audit coverage. [Details](#architecture).
- **Phase 1b preflight + framework playbooks** — stack fingerprint, REQUIRED/RECOMMENDED/N/A routing and per-stack read order. [Details](#requirements-install-before-running).
- **Structured panel verdicts** — prosecutor/skeptic JSON aggregated by evidence primacy, not vote count. [Details](#why-the-adversarial-panel).
- **Deterministic report pipeline** — `build_report_model.py` -> `render_report.py` -> `verify_report.py` + `check_report_parity.py`: EN/PT-BR HTML + Markdown with per-finding anchors, dashboard, filters, attribution split, divergences, coverage gaps, actionability cards, explicit exploit steps and model/parity gates. [Sample](#example-deliverable).
- **Hardened panel & collection** — per-agent finding files + atomic `collect`, validated `skeptic-write`, panel gate in `decide`, `reopen`/`revise` with history and panel fingerprints, false-positive severity semantics, embedded-module attribution and decompiler-coverage tracking.
- **Complementary RASP bypass scan** — a focused bundle for root/Frida/tamper/pinning bypass feasibility. [Details](#complementary-bundle-rasp-bypass-scan).
- **Complementary race-condition scan** — deterministic concurrency candidates plus a bounded, opt-in concurrent replay. [Details](#complementary-bundle-race-condition-scan).
- **Complementary native-lib recon** — ELF inventory, hardening, JNI/vendor fingerprint and targeted RE. [Details](#complementary-bundle-native-lib-recon).
- **Complementary SDK audit** — per-SDK inventory, attribution, behaviour, supply chain and privacy gaps. [Details](#complementary-bundle-sdk-audit).
- **Complementary API surface scan** — client-derived backend/API inventory, contract/secret/trust candidates and server-side confirmation plans. [Details](#complementary-bundle-api-surface-scan).

It has been run end-to-end against a deliberately vulnerable training APK — see [Credits](#credits).

## Installation

The toolkit runs in **Claude Code** and in **opencode**. The skill is one file plus a `references/` folder; the 18 specialists are one Markdown file each. The only difference between harnesses is the agent file format, and this repo ships both renderings.

### Option A: Claude Code plugin marketplace (recommended for Claude Code)

Add the marketplace straight from GitHub and install the plugin:

```
/plugin marketplace add dedek0/mobile-analysis-skill
/plugin install mobile-analysis-skill@mobile-analysis-skill
```

Or install from a local clone, then run `/plugin install <path-to-cloned-repo>` in Claude Code. This picks up `.claude-plugin/plugin.json` (and `.claude-plugin/marketplace.json`) and makes the skill and all 18 agents available automatically. Check your Claude Code version's plugin documentation if `/plugin marketplace add` / `/plugin install` is not available; the manual method below always works as a fallback.

### Option B: Manual copy (works on any Claude Code version)

```bash
git clone https://github.com/dedek0/mobile-analysis-skill.git
cd mobile-analysis-skill

mkdir -p ~/.claude/skills/mobile-analysis-skill/scripts ~/.claude/skills/mobile-analysis-skill/rules
cp -r skills/mobile-analysis-skill/. ~/.claude/skills/mobile-analysis-skill/
cp scripts/*.py ~/.claude/skills/mobile-analysis-skill/scripts/
cp -r rules/. ~/.claude/skills/mobile-analysis-skill/rules/
mkdir -p ~/.claude/agents
cp agents/*.md ~/.claude/agents/
```

Restart Claude Code (or start a new session) so it picks up the new skill and agents. To scope this to one project instead of globally, copy into `.claude/skills/` and `.claude/agents/` inside that project's root instead of `~/.claude/`.

Copying only `skills/mobile-analysis-skill` is the classic broken install: the skill advertises `orchestrate.py`, `taint_engine.py` and the taint rules, but never ships them. If you see "the `scripts/` directory does not exist", that is what happened — reinstall with the commands above or with the installer.

Better: the installer performs the same copy (skill + scripts + rules + agents) and then verifies the bundle is complete:

```bash
python3 scripts/install.py --target claude
```

### Option C: opencode

```bash
git clone https://github.com/dedek0/mobile-analysis-skill.git
cd mobile-analysis-skill
python3 scripts/install.py --target opencode
```

That installs the skill into `~/.config/opencode/skills/mobile-analysis-skill/` and the 18 agents into `~/.config/opencode/agents/`, in opencode's own agent format (generated from the canonical Claude Code definitions). Each installed bundle is self-contained: the runtime helpers under `scripts/` and `rules/` are copied inside it, so `python3 "$SKILL_DIR/scripts/orchestrate.py" ...` works from the skill directory with no checkout in sight. Start a new opencode session afterwards and the skill shows up as `mobile-analysis-skill`.

Useful variations:

```bash
python3 scripts/install.py --target opencode --scope project --project /path/to/your/app  # one project
python3 scripts/install.py --target both                                                  # both harnesses
python3 scripts/install.py --target opencode --dry-run                                    # preview only
```

The installer exits non-zero if the resulting bundle is missing `SKILL.md`, `scripts/orchestrate.py`, `scripts/validate_findings.py` or `rules/semgrep/mobile-taint.yaml`, so a packaging regression fails loudly instead of producing a skill that cannot run its own pipeline.

Working inside this repo itself? Nothing to install: `opencode.jsonc` points opencode at `skills/` and `.opencode/agents/` holds the opencode-native agent definitions, so `opencode` in the repo root already has the whole toolkit.

### One install, both harnesses

`~/.claude/skills/` is a location opencode also reads, so one skill install serves both harnesses; only the agent files differ. `--target both` does the whole thing in one pass:

```bash
python3 scripts/install.py --target both   # skill (with scripts/ + rules/) + both agent sets
```

### Complementary bundle: RASP bypass scan

`skills/rasp-bypass-scan/` is a complementary bundle layered on the base pipeline. It turns a focused prompt such as *"run a static RASP bypass scan on this APK"* (PT-BR: *"faça um scan estático de bypass de RASP neste APK"*) into a targeted check: a deterministic candidate pre-pass plus one bypass-feasibility finding per control family, with the exact hook/patch target and what would refute it. It reuses Step 0, the finding schema, the Phase 4 panel and the report templates; it adds no agent to the 18-agent roster.

The base bundle is a hard dependency. Install both, side by side:

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill rasp-bypass-scan
```

The bundle checks for `../mobile-analysis-skill/SKILL.md` at runtime and stops with a clear install message if the base bundle is absent. Its pre-pass is stdlib-only and has its own self-test:

```bash
python3 skills/rasp-bypass-scan/scripts/rasp_scan.py --self-test
python3 skills/rasp-bypass-scan/scripts/rasp_scan.py <decompiled-dir|apk|ipa> \
    --engagement engagement-<slug>/ --platform auto
```

See [`examples/rasp-bypass-scan-walkthrough.md`](examples/rasp-bypass-scan-walkthrough.md) for a reproducible validation run. The training APK `tests/apk/vulnbank3.apk` is deliberately **not committed** (`*.apk` is gitignored); obtain the [vuln-bank-mobile](https://github.com/Commando-X/vuln-bank-mobile) target or use your own authorized training app, place it at that path, and follow the walkthrough.

**Contributor-facing:** the Claude Code ↔ opencode tool-grant mapping now lives in [CONTRIBUTING.md](CONTRIBUTING.md#tool-grants-how-the-two-harnesses-map).

### Complementary bundle: race-condition scan

`skills/race-condition-scan/` turns the one line about race conditions in `advanced-attacks.md` Part F into a testable workflow. A deterministic pre-pass (`race_scan.py`, 21 rules incl. JS/TS RCE-18..21) finds the shapes — missing idempotency on a mutating endpoint, unguarded submit handlers, non-atomic prefs/DB writes, token-refresh storms, offline-sync conflicts, file/provider TOCTOU, fail-open async security gates, biometric callback ordering — and `business-logic-auditor` turns them into **one finding per flow**, not one per grep hit.

It splits the class into three tiers: server-authoritative (`RCE-01..05`), client-local (`RCE-06..13`, plus JS storage/submit rules `RCE-18/20/21`) and race-against-a-control (`RCE-14..17`, plus JS async gate `RCE-19`). React Native/Hermes decompiled JS can be supplied with `--js-target`; layer visibility (`react-native-hermes`, `flutter`, `il2cpp`, `native`) and invisible layers are recorded in `race-candidates.meta.json`. Tier 1 can only be confirmed by replaying the user's own traffic, so the bundle ships a bounded, dry-run-first probe:

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill race-condition-scan
python3 skills/race-condition-scan/scripts/race_scan.py --self-test
python3 skills/race-condition-scan/scripts/race_probe.py --self-test
python3 skills/race-condition-scan/scripts/race_scan.py <decompiled-dir|apk|ipa> \
    --engagement engagement-<slug>/ --platform auto
```

The probe **refuses to fire** unless the API host matches the normalized engagement allow-list (prefer `- In scope hosts: api.example.com, *.example.com`; free-text `- In scope:` is a fallback and `- Out of scope:` always wins), caps the run at 64 requests and hard-stops on 429/403/503. Without that authorization the tier-1 finding stays `potential` with an exact replay plan. A 2xx is not a double-spend: the side effect has to repeat, and only the Phase 4 panel can mark it `confirmed`. Details: [`SKILL.md`](skills/race-condition-scan/SKILL.md), [`concurrency-race.md`](skills/race-condition-scan/references/concurrency-race.md) and [`finding-guide.md`](skills/race-condition-scan/references/finding-guide.md).

### Complementary bundle: native-lib recon

`skills/native-lib-recon/` covers the artifact class the base pipeline only mentions in passing: the `.so`. It inventories every ELF library and Mach-O/universal binary (soname, sha256, arch/ABI, dedupe across ABIs), records hardening (NX, RELRO, BIND_NOW, canary, FORTIFY; PIE/code-signature/encryption for Mach-O), load-order signals (relative/writable RPATH/RUNPATH, missing BIND_NOW/RELRO, unexpected DT_NEEDED), the JNI/exported-symbol surface with optional `--code-dir` call sites/registration, prioritised strings (build paths, toolchain, versions, domains, licences) and vendor/stack fingerprints (Flutter, Unity IL2CPP, RN/Hermes, Xamarin, OpenSSL/BoringSSL, SQLCipher, FFmpeg, ads/attribution/payment SDKs, packers). A stdlib parser means the inventory works with no extra tooling.

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill native-lib-recon
python3 skills/native-lib-recon/scripts/elf_fingerprint.py --self-test
python3 skills/native-lib-recon/scripts/ghidra_export.py --self-test
python3 skills/native-lib-recon/scripts/elf_fingerprint.py <apk|aab|ipa|decompiled-dir> \
    --engagement engagement-<slug>/ --min-confidence low [--code-dir <decompiled-dir>]
```

Fingerprints and risk tags are **candidates with evidence**, never findings. The bundle's job is to answer "who wrote this, what surface does it add, and is reverse engineering worth it" before anyone spends time in Ghidra. Packed libraries (Jiagu, Bangcle, Legu, NetEase, SecurityGuard) are reported as blocked with the protector family; no unpacking. Selected-function decompilation is opt-in and bounded:

```bash
python3 skills/native-lib-recon/scripts/ghidra_export.py --binary <lib.so> --out findings/ghidra \
    --functions Java_com_example_Native_do,Java_com_example_Native_init   # dry run; --run to execute
```

Missing Ghidra is recorded as degraded coverage, never as "no findings". Details: [`SKILL.md`](skills/native-lib-recon/SKILL.md), [`native-libs.md`](skills/native-lib-recon/references/native-libs.md), [`stack-playbooks.md`](skills/native-lib-recon/references/stack-playbooks.md) and [`finding-guide.md`](skills/native-lib-recon/references/finding-guide.md).

### Complementary bundle: SDK audit

`skills/sdk-audit/` audits the third-party SDKs inside the app rather than the app alone. It builds a **composite attribution** per SDK — package roots and DEX descriptors, merged-manifest components and provider authorities, permissions, assets, native libs, `META-INF` versions and endpoint domains — emits a confidence plus the exact artifact, and caps indirect evidence (R8 renames packages) below high unless a strong artifact supports it. It also records per-SDK static init surfaces (`init_surface`: providers/startup initializers/receivers/services/application, `runs_at_app_start`), parses Apple `PrivacyInfo.xcprivacy`, maps manifest permissions to compliance coverage notes, caps shared-infrastructure domains unless a second artifact supports them, and can emit a CycloneDX SBOM (`--sbom`) with an optional offline/remote OSV hook (`--osv`). Then it assesses the five layers: integration, runtime behaviour, supply chain, privacy/compliance and attribution.

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill sdk-audit
python3 skills/sdk-audit/scripts/sdk_inventory.py --self-test
python3 skills/sdk-audit/scripts/sdk_inventory.py <apk|aab|ipa|decompiled-dir> \
    --engagement engagement-<slug>/ --min-confidence low [--sbom out.cdx.json] [--osv --osv-mode offline]
```

The inventory is deterministic and stdlib-only. Behaviour (identifiers, location, contacts, installed apps, clipboard, endpoints) is attributed at runtime by `dynamic-runtime-verifier` using stack traces, including **consent/ATT ordering**; a non-firing hook is never treated as absence. Compliance output (Play Data Safety, Apple privacy manifest, TCF, ATT, LGPD/GDPR/COPPA) is a technical gap report, not legal advice, and a low-confidence attribution can never carry a CVE. Composes with `native-lib-recon` for the binary layer. Details: [`SKILL.md`](skills/sdk-audit/SKILL.md), [`sdk-audit.md`](skills/sdk-audit/references/sdk-audit.md), [`behaviour-playbook.md`](skills/sdk-audit/references/behaviour-playbook.md), [`compliance-playbook.md`](skills/sdk-audit/references/compliance-playbook.md) and [`finding-guide.md`](skills/sdk-audit/references/finding-guide.md).


### Complementary bundle: API surface scan

`skills/api-surface-scan/` maps the backend surface the client artifact reveals and turns it into server-side verification candidates for `network-backend-auditor`. It is a **static-only v1** pre-pass (zero network requests): it inventories first-party hosts/endpoints, API versions, protocols (WS/MQTT/gRPC/SSE), GraphQL/OpenAPI references, cloud identifiers, masked secrets with blast-radius classes, object-identifier/trust parameters, hidden/legacy paths and deep-link server surfaces; classifies environment and first-party vs SDK/tracker attribution (with an explicit `--first-party` allow-list and optional `--sdk-inventory`); and records degraded/invisible-layer warnings honestly. Every row is an `API-01..20` candidate with source refs plus a confirmation and refutation plan — never a verdict; `network-backend-auditor` files at most one finding per root cause citing `API-*` + matching `ADV-*` refs, and only authorized in-scope testing plus the Phase 4 panel can confirm it.

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill api-surface-scan
python3 skills/api-surface-scan/scripts/surface_scan.py --self-test
python3 skills/api-surface-scan/scripts/surface_scan.py <decompiled-dir|apk|aab|ipa> \
    --engagement engagement-<slug>/ --min-confidence low [--js-target <decompiled-js-dir>] \
    [--sdk-inventory findings/sdk-inventory.jsonl] [--first-party example.com]
```

It writes `findings/api-surface.{jsonl,md,meta.json}`; record the pre-pass with `orchestrate.py phase engagement-<slug>/ prepass:api-surface-scan --by scripts/surface_scan.py --meta findings/api-surface.meta.json` (required by `validate --coverage` when the bundle is declared). Owning the APK does not authorize the backend: any live check needs the host on the scope allow-list and stays with `dynamic-runtime-verifier`/the user. Details: [`SKILL.md`](skills/api-surface-scan/SKILL.md), [`api-surface.md`](skills/api-surface-scan/references/api-surface.md) and [`finding-guide.md`](skills/api-surface-scan/references/finding-guide.md).

## Requirements (install before running)

The pipeline **fails fast** on a missing tool instead of silently degrading: `scripts/preflight.py` fingerprints the target's stack and refuses to continue (exit code 1, with the exact install command) when a tool that stack requires is not on `PATH`. Run it as your first step after authorization:

```bash
python3 scripts/preflight.py path/to/app.apk --engagement engagement-myapp/ --dynamic none
python3 scripts/preflight.py path/to/app.ipa --engagement engagement-myapp/ --dynamic adb
python3 scripts/preflight.py path/to/app.apk --allow-missing   # deliberately degraded run (recorded in the report)
```

`--dynamic` mirrors the Step 0 decision: with `none`, no device tooling is required; with `adb`/`adb+mcp`, the dynamic trio below becomes REQUIRED.

| Tool | Required when | Used for | Install |
|---|---|---|---|
| `apktool` | Any Android target | Decode the APK: manifest, resources, smali | <https://apktool.org/> — wrapper script on `PATH` |
| `jadx` | Any Android target | Decompile DEX → Java/Kotlin (taint engine input) | <https://github.com/skylot/jadx/releases> — unpack, add `bin/` to `PATH` |
| `aapt2` / `aapt` | Any Android target | Binary manifest, badging, package identity | Android SDK **build-tools**; add `build-tools/<ver>/` to `PATH` |
| `apksigner` | Any Android target | Signing scheme + cert SHA-256 (Step 0b identity) | Android SDK **build-tools** |
| `semgrep` | Any Android target | Mandatory taint pre-pass over decompiled source | `pip install semgrep` |
| `hbc-decompiler` **or** `hbc-disassembler` | React Native (**Hermes**) | Read `assets/index.android.bundle` Hermes bytecode — nothing else in the toolkit can | `python3 -m venv .venv && .venv/bin/pip install hermes-dec` — the CLIs are `hbc-decompiler`/`hbc-disassembler`, **not** a binary called `hermes-dec` |
| — | React Native (JSC) | Plain-JS bundle; readable with any text tooling and semgrep | — |
| `blutter` | Flutter | Recover Dart symbols/strings from `libapp.so` | <https://github.com/worawit/blutter> — build per its README (Flutter SDK + compiler toolchain) |
| — | Cordova/Ionic | Logic is plain JS under `assets/www/` | — |
| Il2CppDumper | Unity/IL2CPP *(recommended)* | DEX is a thin shell; game logic is in native IL2CPP | <https://github.com/Perfare/Il2CppDumper> |
| `plutil`, `codesign`, `otool` | iOS (any) | Info.plist, entitlements, Mach-O | macOS Xcode CLT: `xcode-select --install`; run Phase 1 on a mac, or accept `--allow-missing` |
| `adb` | Dynamic phase (`--dynamic` includes adb) | `run-as`, intents, provider queries, logcat | Android SDK **platform-tools** on `PATH` |
| `frida` / `frida-tools` | Dynamic phase (`--dynamic` includes adb) | Runtime hooks, pinning-bypass attempts | `pip install frida-tools` |
| `objection` | Dynamic phase (`--dynamic` includes adb) | Packaged runtime exploration | `pip install objection` |

`--allow-missing` turns the gate into a deliberately degraded run: the report discloses what could not be checked. React Native (JSC) and Cordova/Ionic need no extra stack tool beyond the Android baseline, because their logic is plain JavaScript that Semgrep reads directly.

### Optional (recommended, never blocks the run)

| Tool | Used for | Install |
|---|---|---|
| `trufflehog` / `gitleaks` | Secret scanning across decompiled output and the JS bundle | `pip install trufflehog` or `go install github.com/zricethezav/gitleaks/v8@latest` |
| `osv-scanner` | Dependency CVEs (supply-chain) | `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest` |
| **FlowDroid** (`soot-infoflow-cmd` jar) | Sound interprocedural taint for Android | set `FLOWDROID_JAR` + `ANDROID_PLATFORMS` (see `rules/flowdroid/README.md`) |
| `mitmproxy` or Burp Suite | TLS interception to confirm pinning/cleartext | `pip install mitmproxy` |
| `readelf` / `objdump` / `llvm-readelf` | ELF headers, sections and symbols for `native-lib-recon` | binutils or LLVM (optional: the bundle's parser is stdlib-only) |
| `nm` / `llvm-nm` | ELF symbol listing and demangling | binutils or LLVM (optional) |
| `rabin2` | Binary inspection/strings for ELF | install radare2 or rizin (optional) |
| Ghidra `analyzeHeadless` | Selected-function decompilation for `native-lib-recon` | install Ghidra, set `GHIDRA_HOME` or add `<ghidra>/support` to `PATH` (optional) |
| Il2CppDumper | Unity IL2CPP metadata → C# dump | <https://github.com/Perfare/Il2CppDumper> (optional, recommended for Unity) |
| CodeQL | Deeper dataflow for Java/Kotlin/Swift/ObjC/JS | heavier setup; Semgrep is the default |

Environment variables the taint engine reads:

- `FLOWDROID_JAR` — path to `soot-infoflow-cmd-*-jar-with-dependencies.jar`
- `ANDROID_PLATFORMS` — a directory of `android-<api>/android.jar` files (e.g. from `sdkmanager --install "platforms;android-33"`)

Check what is available in your environment at any time:

```bash
python3 scripts/preflight.py path/to/app.apk   # stack fingerprint + REQUIRED-tool gate
python3 scripts/taint_engine.py check          # taint-engine availability only
```

## Why the adversarial panel

Static analysis, human or AI, over-reports. A grep hit for `addJavascriptInterface` or a missing `FLAG_IMMUTABLE` is a *candidate*, not a confirmed vulnerability, until someone checks whether a sanitizer elsewhere on the path already closes it, whether the attacker model is actually what it's claimed to be, and whether a platform default on the SDK version in scope already mitigates it. Most "AI finds bugs" tooling stops at the candidate stage and calls it a report.

This skill doesn't. Every finding that matters goes through `exploit-verifier-prosecutor`, which builds the strongest *honest* exploitability case it can. Then 2–3 independent `exploitability-skeptic` instances, each told explicitly to go re-read the code and genuinely try to refute the case rather than rubber-stamp it, get a turn at it. A finding only reaches **Confirmed** if the skeptics' refutation attempts fail on their own merits. The decision rule is in [`references/severity-rating.md`](skills/mobile-analysis-skill/references/severity-rating.md) and is *encoded* by `scripts/orchestrate.py decide`; [`examples/sample-walkthrough.md`](examples/sample-walkthrough.md) has a narrated worked example.

## Architecture

| Stage | What happens | Who / what |
|---|---|---|
| **Step 0** | Authorization & scope (hard gate) | you, recorded by `orchestrate.py authorize` |
| **Phase 1** | Recon & attack-surface triage | `mobile-recon-triage` |
| **Phase 1b** | Stack fingerprint, tool gate and specialist routing | `scripts/preflight.py` |
| **Phase 2** | Static specialists, parallel, routed by Phase 1b | the applicable subset of the 13 |
| **Phase 3** | Dynamic confirmation (only if a device/MCP is available) | `dynamic-runtime-verifier` |
| **Phase 4** | Adversarial exploitation panel | prosecutor + 2–3 skeptics, driven by `orchestrate.py` |
| **Phase 5** | Deterministic report model + rendering, optional narrative batches | `build_report_model.py` + `render_report.py` (+ `report-synthesizer` narratives) |

The LLM still spawns the subagents (only a live harness can do that). Everything that *can* be deterministic is pushed into scripts so it is reproducible and cannot be skipped by an inattentive orchestrator.

### Deterministic orchestrator (`scripts/orchestrate.py`)

```bash
python3 scripts/orchestrate.py authorize engagement-<slug>/ --basis own-app --target <app> --detail "<the user's words>" --dynamic none
python3 scripts/orchestrate.py status|phase|claim|collect|dedup|merge|shortcut|under-review|next|skeptic-write|check-panel|decide|reopen|revise|panel-status|consolidate|validate ...
python3 scripts/orchestrate.py --self-test
```

<details>
<summary><strong>Full orchestrator CLI</strong></summary>

```bash
python3 scripts/orchestrate.py authorize engagement-<slug>/ --basis own-app --target <app> --detail "<the user's words>" --dynamic none   # record Step 0
python3 scripts/orchestrate.py status      engagement-<slug>/                 # pipeline state + panel queue
python3 scripts/orchestrate.py phase      engagement-<slug>/ preflight --done --by scripts/preflight.py   # coverage ledger
python3 scripts/orchestrate.py claim       engagement-<slug>/ AND-ADV --count 10 --for network-backend-auditor  # one range per specialist
python3 scripts/orchestrate.py collect     engagement-<slug>/                 # validate findings/by-agent/*.jsonl and merge into findings.jsonl atomically
python3 scripts/orchestrate.py dedup       engagement-<slug>/                 # merge candidates by fingerprint
python3 scripts/orchestrate.py merge       engagement-<slug>/ <canonical-id> <dup-id>... --reason "<why>"  # near-duplicates the fingerprint missed
python3 scripts/orchestrate.py shortcut    engagement-<slug>/ <low-id>... --reason "<why>"  # low/info straight to informational
python3 scripts/orchestrate.py under-review engagement-<slug>/ <finding_id>  # candidate -> under-review (auto-runs dedup)
python3 scripts/orchestrate.py next        engagement-<slug>/ --ids           # deterministic panel queue
python3 scripts/orchestrate.py skeptic-write engagement-<slug>/ <finding_id> --label <L> --verdict stands|refuted --reason "<...>" --checked "<...>" [--well-evidenced] [--closes-path true|false] [--force]  # validated atomic verdict writer
python3 scripts/orchestrate.py check-panel engagement-<slug>/ <finding_id> [--min N]  # validate verdict files before decide
python3 scripts/orchestrate.py decide      engagement-<slug>/ <finding_id>    # apply the decision rule (same panel gate; refuses an invalid/incomplete panel)
python3 scripts/orchestrate.py reopen      engagement-<slug>/ <finding_id> --reason "<why>"  # terminal -> under-review, history recorded
python3 scripts/orchestrate.py revise      engagement-<slug>/ <finding_id> [--severity X] --reason "<why>"  # revise terminal severity/reason
python3 scripts/orchestrate.py panel-status engagement-<slug>/ [--json]       # inventory pending/valid/invalid panels
python3 scripts/orchestrate.py consolidate engagement-<slug>/ <finding_id>   # prosecutor + skeptics + decision
python3 scripts/orchestrate.py validate    engagement-<slug>/ --coverage      # pipeline invariants + coverage gate
python3 scripts/orchestrate.py --self-test                                    # decision-rule + coverage self-tests
```

</details>

`authorize` writes the Step 0 record (`scope.md`, including `Coverage: full-audit | targeted-check`); the mutating commands (`claim`, `collect`, `dedup`, `merge`, `shortcut`, `under-review`, `skeptic-write`, `decide`, `reopen`, `revise`, `consolidate`, `phase`) refuse to run without a valid one — `status`, `next` and `check-panel` are read-only and exempt — and `validate` counts a missing or invalid record as a problem.

Specialists never append to the shared `findings.jsonl` concurrently: each writes only its own `findings/by-agent/<agent-id>.jsonl`. `collect` validates every line against `finding-schema.md`, checks `finding_id` collisions across per-agent files, existing `findings.jsonl` and `reservations.jsonl`, reports malformed records with `agent/file/line` (not merging them while valid records still merge), and appends to `findings.jsonl` atomically under a lock, idempotent by `finding_id`. `dynamic-runtime-verifier` writes updated copies of existing findings in its own file; `collect` unions their `evidence` and `reproduction_dynamic` idempotently.

Preflight also detects embedded/secondary modules (AAB feature modules, secondary RN/Hermes/JS bundles, apps or web roots in `assets/`, iOS extensions) and writes them to `preflight.json` and `target-profile.md`. After recon the orchestrator asks the user whether findings in each module count as artifact findings or are reported separately, records the decision in `scope.md`, and findings carry the structured `attribution: {owner, module, package, version, source}` field (issue #67); the report groups and labels first-party vs embedded-module findings and states the scope decision.

Decompiler failure coverage is recorded with `scripts/decompile_coverage.py <decompiled-src-dir> engagement-<slug>/`; cited classes with skipped methods get `W-DECOMPILE`, a report badge and a bounded jadx/smali fallback (issue #83).

Request-signing / anti-tamper crypto coverage (issue #149) is recorded with `scripts/request_signing_scan.py <decompiled-src-dir|apk|aab|ipa> --engagement engagement-<slug>/`; it always writes `findings/request-signing.jsonl` (even when empty) plus `.md`/`.meta.json` with ADV-82 `hmac_call_site`/`key_derivation`/`cipher_call_site`/`signature_verify_site` leads, exact source refs and `control_family: "request_signing"`. Record it with `orchestrate.py phase <engagement> prepass:request-signing --by scripts/request_signing_scan.py --meta findings/request-signing.meta.json`; an Android full-audit coverage gate requires the row and a fresh meta hash. Findings share `control_family` to guide an explicit `merge` of sibling signing sites into one root cause; `dedup` never merges by that field alone.

Complementary bundle pre-passes are recorded with `orchestrate.py phase <engagement> prepass:<bundle> --by scripts/<script>.py --meta <meta.json>`; `coverage-summary.json`/the report attestation show `input_mode`, counts and warnings, and `validate --coverage` flags missing or stale declared-bundle pre-passes (issue #68).

Terminal findings are not locked forever: `reopen` moves one back to `under-review` (clearing `final_severity`/`final_rating_reason`) so a late skeptic or corrected premise can be re-decided, and `revise` changes `final_severity`/`final_rating_reason` with an explicit reason. Every transition (decide/shortcut/under-review/reopen/revise) is appended to `findings/history.jsonl`. `decide` stores a `panel_fingerprint` (sha256 + mtime of the prosecutor/skeptic JSON files); if any verdict file changes afterwards, `validate` fails and requires reopen + re-decision. `severity_initial` is never modified.

Two gates keep an engagement honest about what actually ran (issue #13):

- `phase` appends to `findings/phases.jsonl`, the coverage ledger. Record each phase as it finishes (`recon-triage --by mobile-recon-triage`, `preflight --by scripts/preflight.py`, `taint-prepass --by scripts/taint_engine.py`, one `specialists --by <agent-id>` entry per REQUIRED specialist, `dynamic --by dynamic-runtime-verifier`). `decide`/`shortcut` record `panel --by orchestrator` automatically only when every finding is terminal with a valid panel (or a recorded low/info shortcut) and `next` has nothing pending; `phase panel --done` refuses otherwise. `panel-status [--json]` inventories each finding as `pending`/`valid`/`invalid`/`shortcut`/`merged`. Record `report --by orchestrator` only after `render_report.py` + `verify_report.py` pass (the `phase report --done` gate refuses a report that does not match `report-model.json`).
- `validate --coverage` fails a `full-audit` engagement whose ledger is missing Phase 1/1b/taint-prepass, the `prepass:manifest-plist` row when `preflight.json` reports Android/iOS, the `prepass:request-signing` row for Android, any REQUIRED specialist from `preflight.json`'s routing table, the Phase 4 `panel` row, or (once report files exist) the Phase 5 `report` row — and also fails while any candidate is pending or any terminal panel is invalid. A missing `report` row is only a warning before the report is rendered. It also warns on orchestrator-authored findings, `--allow-missing` preflights and unrecorded dynamic phases. `decision_summary.py` renders the same ledger into `findings/coverage-summary.json`, which the report shows as a per-phase **coverage attestation** table (`done` / `missing` / `skipped-declined` / `degraded`), identical in both languages and checked by `check_report_parity.py`.

`under-review` also auto-runs `dedup` when the ledger has no dedup entry, so the panel can never start on non-deduplicated findings.

`skeptic-write` is the single validated writer for skeptic verdicts: it writes `.md` + `.json` atomically under an exclusive label lock, refuses an existing label unless `--force` is passed (keeping the old files as `*.bak`), and enforces the exact schema per verdict — `stands` omits `well_evidenced` with `closes_path: null` and non-empty `checked`; `refuted` carries a boolean `well_evidenced` and `closes_path` boolean|null per the rating rule. `check-panel`/`decide` normalize trivial mismatches (e.g. `stands` with `closes_path: false`) with a warning and still reject contradictory verdicts (e.g. `stands` with `closes_path: true`).

`validate_findings.py` also lints CVSS consistency (issue #81): `E-CVSS-BAND` when the CVSS base band differs from `severity_initial`/`final_severity` by one band or more, and `E-CVSS-MODEL` when `attacker_model` contradicts the vector's AV/PR metrics (e.g. `local-root` with `AV:N`). `decision_summary.py` exposes those flags per row (`cvss_band`/`cvss_flags`) for the report; recorded severities are never changed.

`decide` reads the structured verdicts in `exploitation/`:

- `exploitation/<id>.prosecutor.json` — `{finding_id, proposed_severity, attacker_model, static_unambiguous}`
- `exploitation/<id>.skeptic-<label>.json` — exact schema per verdict above

and applies `severity-rating.md` mechanically (e.g. one well-evidenced `refuted` wins over a majority of `stands`; `critical`/`high` needs three skeptic passes; ambiguity never rounds up to `Confirmed`). False positives keep `final_severity` only as a hypothetical `severity_if_real` (issue #84); `decision_summary.py` excludes them from severity counts/distribution/top-risk ranking and reports them in Appendix A with their defeating fact.

### Taint engine (`scripts/taint_engine.py`)

```bash
python3 scripts/taint_engine.py check
python3 scripts/taint_engine.py scan <decompiled-src-dir> engagement-<slug>/ --engines semgrep,flowdroid --apk app.apk
python3 scripts/taint_engine.py scan <decompiled-src-dir> engagement-<slug>/ --hermes <apk>/assets/index.android.bundle
python3 scripts/taint_engine.py scan <decompiled-src-dir> engagement-<slug>/ --engines semgrep --js-target <decompiled-js-dir>
python3 scripts/taint_engine.py --self-test
```

It writes reproducible traces to `findings/taint.jsonl` (each with rule id, reference id, platform and source/sink location) that the `taint-flow-analyst` then verifies. It is a **candidate generator**, not a verdict: Semgrep taint is largely intraprocedural, FlowDroid covers interprocedural/lifecycle/aliasing when configured, and the Hermes path decompiles React Native bundles (`hbc-decompiler`) and runs both Semgrep JS rules and a deterministic pattern extractor (endpoints, auth headers, sensitive storage keys, SSRF payloads, hardcoded secrets).

## Agent roster

| Agent | Phase | Reference doc(s) it's grounded in |
|---|---|---|
| [`mobile-recon-triage`](agents/mobile-recon-triage.md) | 1 | Builds the attack-surface map every other agent uses |
| *(deterministic)* [`scripts/preflight.py`](scripts/preflight.py) | 1b | Stack fingerprint + REQUIRED-tool gate + specialist routing; cross-platform specialists additionally get the matching section of [`framework-playbooks.md`](skills/mobile-analysis-skill/references/framework-playbooks.md) (Hermes bundle, Flutter snapshot, `assets/www`, IL2CPP) |
| [`android-manifest-auditor`](agents/android-manifest-auditor.md) | 2 | [`manifest-plist.md`](skills/mobile-analysis-skill/references/manifest-plist.md) Part A (MAN-01..21) |
| [`ios-plist-entitlements-auditor`](agents/ios-plist-entitlements-auditor.md) | 2 | [`manifest-plist.md`](skills/mobile-analysis-skill/references/manifest-plist.md) Part B (PLS-01..18) |
| [`storage-crypto-auditor`](agents/storage-crypto-auditor.md) | 2 | [`storage-crypto.md`](skills/mobile-analysis-skill/references/storage-crypto.md) (STO-*, CRY-*) |
| [`taint-flow-analyst`](agents/taint-flow-analyst.md) | 2 | [`taint-analysis.md`](skills/mobile-analysis-skill/references/taint-analysis.md) (TNT-01..20) |
| [`webview-security-auditor`](agents/webview-security-auditor.md) | 2 | [`clipboard-webview-oauth.md`](skills/mobile-analysis-skill/references/clipboard-webview-oauth.md) Part B (WEB-*) |
| [`oauth-oidc-auditor`](agents/oauth-oidc-auditor.md) | 2 | [`clipboard-webview-oauth.md`](skills/mobile-analysis-skill/references/clipboard-webview-oauth.md) Part C (OAU-01..33) |
| [`deeplink-clipboard-auditor`](agents/deeplink-clipboard-auditor.md) | 2 | [`clipboard-webview-oauth.md`](skills/mobile-analysis-skill/references/clipboard-webview-oauth.md) Part A, Part D (CLP-*, DLK-*) |
| [`android-ipc-ui-auditor`](agents/android-ipc-ui-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part A (ADV-01..31) |
| [`ios-platform-attack-auditor`](agents/ios-platform-attack-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part B (ADV-40..57) |
| [`resilience-anti-tamper-auditor`](agents/resilience-anti-tamper-auditor.md) | 2/3 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part C (ADV-60..72) |
| [`network-backend-auditor`](agents/network-backend-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part D (ADV-80..90) |
| [`supply-chain-framework-auditor`](agents/supply-chain-framework-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part E (ADV-100..110) |
| [`business-logic-auditor`](agents/business-logic-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part F (+ bundle [`concurrency-race.md`](skills/race-condition-scan/references/concurrency-race.md) RCE-01..21 when installed) |
| [`dynamic-runtime-verifier`](agents/dynamic-runtime-verifier.md) | 3 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Part G + every doc's dynamic-confirmation steps |
| [`exploit-verifier-prosecutor`](agents/exploit-verifier-prosecutor.md) | 4 | [`severity-rating.md`](skills/mobile-analysis-skill/references/severity-rating.md) |
| [`exploitability-skeptic`](agents/exploitability-skeptic.md) | 4 | [`severity-rating.md`](skills/mobile-analysis-skill/references/severity-rating.md) |
| [`report-synthesizer`](agents/report-synthesizer.md) | 5 | Optional narrative writer (`report/narrative/<id>.json`) + render/parity orchestration; the deterministic renderer consumes [`report-model.json`](scripts/build_report_model.py) and the blocks/labels in [`report-template.md`](skills/mobile-analysis-skill/references/report-template.md), [`report-template.html`](skills/mobile-analysis-skill/references/report-template.html) and [`report-i18n.md`](skills/mobile-analysis-skill/references/report-i18n.md) |

Every specialist agent gets `Read, Grep, Glob, Bash, Write`: enough to decompile, grep, and instrument, never blanket `Edit` on a target's source. The prosecutor, skeptic, and report-synthesizer are deliberately scoped to `Read`/`Grep`/`Glob`/`Write` only (no `Bash`). They adjudicate from evidence the specialists already gathered rather than generating new evidence unilaterally; if they need more, they say so and the orchestrator loops back to a specialist instead. The deterministic renderer's HTML deliverable is navigable, filterable and print-safe offline: per-finding anchors, cross-links, dashboard, severity hierarchy and the panel's proven exploit steps all come from data the pipeline already recorded. A Home summary tab plus severity tabs provide progressive navigation, and a small inline script only switches tabs and filters the findings table; the report remains usable with JavaScript disabled, and no CDN, external font or external script is involved.

## Repository layout

```
mobile-analysis-skill/
├── README.md                              # this file (EN)
├── README.pt-BR.md                        # Portuguese (BR) mirror
├── CONTRIBUTING.md                        # contributor workflow, agent format, tool-grant mapping
├── LICENSE                                # MIT
├── .claude-plugin/
│   ├── plugin.json                        # plugin manifest (optional install path)
│   └── marketplace.json                   # Claude Code marketplace entry
├── opencode.jsonc                         # opencode config: points at skills/
├── .opencode/agents/                      # 18 agents in opencode format (generated)
├── .github/workflows/ci.yml               # all script self-tests + tests/test_regressions.py + 5 installed-bundle verifications
├── agents/                                # 18 subagent definitions (canonical, Claude Code format)
├── assets/
│   ├── hero.svg
│   └── pipeline.svg                       # Step 0 -> Phase 5 at a glance
├── rules/
│   ├── semgrep/mobile-taint.yaml          # Semgrep taint rules (Android/iOS/JS)
│   └── flowdroid/                         # SourcesAndSinks.txt + setup notes
├── skills/
│   ├── mobile-analysis-skill/
│   │   ├── SKILL.md                       # the orchestrating skill (read this first)
│   │   └── references/
│   │       ├── taint-analysis.md          # source → sink → sanitizer methodology
│   │       ├── advanced-attacks.md        # ADV-01..110 attack classes, both platforms
│   │       ├── clipboard-webview-oauth.md # CLP/WEB/OAU/DLK checklists
│   │       ├── manifest-plist.md          # MAN-*/PLS-* checklists
│   │       ├── storage-crypto.md          # STO-*/CRY-* checklists
│   │       ├── framework-playbooks.md     # per-stack addenda: Hermes, Flutter, assets/www, IL2CPP
│   │       ├── finding-schema.md          # the JSON shape every agent writes
│   │       ├── severity-rating.md         # the adversarial confirmation decision rule
│   │       ├── report-template.md / .html # report blocks/skeletons consumed by render_report.py (EN + PT-BR; anchored, print-safe)
│   │       └── report-i18n.md             # EN / PT-BR labels, enum translations, glossary
│   ├── rasp-bypass-scan/
│       ├── SKILL.md                       # targeted RASP-bypass entry point
│       ├── references/
│       │   ├── rasp-bypass-playbook.md    # control family -> bypass hypothesis -> hook/patch target
│       │   ├── finding-guide.md           # one finding per family, IDs and severity posture
│       │   └── raspilot-mapping.md        # control family -> dynamic check -> ADV mapping
│       └── scripts/
│           ├── rasp_scan.py               # deterministic candidate pre-pass
│           └── rasp_scan_rules.json       # 51 static rules
│   ├── race-condition-scan/
│       ├── SKILL.md                       # targeted concurrency/race entry point
│       ├── references/
│       │   ├── concurrency-race.md        # RCE-01..21 by tier -> confirmation -> refutation
│       │   └── finding-guide.md           # one finding per flow, IDs, severity, evidence
│       └── scripts/
│           ├── race_scan.py               # deterministic candidate pre-pass
│           ├── race_scan_rules.json       # 21 concurrency rules (incl. JS/TS RCE-18..21)
│           └── race_probe.py              # bounded, dry-run-first concurrent replay
│   ├── native-lib-recon/
│       ├── SKILL.md                       # targeted native-library entry point
│       ├── references/
│       │   ├── native-libs.md             # ELF-01..22 by area -> confirmation -> refutation
│       │   ├── stack-playbooks.md         # Flutter/Unity/RN/Xamarin/C++/packed decision tree
│       │   └── finding-guide.md           # one finding per library per problem class
│       └── scripts/
│           ├── elf_fingerprint.py         # stdlib ELF/Mach-O inventory, load-order/JNI call-site pre-pass
│           ├── elf_rules.json             # 25 fingerprints + 9 risk signals
│           └── ghidra_export.py           # opt-in selected-function Ghidra export
│   └── sdk-audit/
│       ├── SKILL.md                       # targeted third-party SDK entry point
│       ├── references/
│       │   ├── sdk-audit.md               # SDK-01..21 by layer -> confirmation -> refutation
│       │   ├── behaviour-playbook.md      # runtime attribution, data sources, consent ordering
│       │   ├── compliance-playbook.md     # Data Safety / privacy manifest / TCF / ATT gaps
│       │   └── finding-guide.md           # one finding per SDK per problem class
│       └── scripts/
│           ├── sdk_inventory.py           # deterministic SDK inventory/attribution pre-pass
│           └── sdk_rules.json             # 29 composite SDK fingerprints
├── scripts/
│   ├── orchestrate.py                     # deterministic pipeline state machine + decision rule
│   ├── preflight.py                       # Phase 1b stack fingerprint + tool gate + routing
│   ├── taint_engine.py                    # Semgrep / FlowDroid / Hermes taint pre-pass
│   ├── validate_findings.py               # findings.jsonl contract check (warns only)
│   ├── cvss31.py                          # CVSS 3.1 base score from a finding's vector
│   ├── decision_summary.py                # writes findings/decision-summary.json (+ distinct/merged counts) for the report pipeline
│   ├── build_report_model.py              # deterministic findings/report-model.json (counts, transcripts, flags, freshness; issue #62)
│   ├── make_evidence.py                   # deterministic source_ref excerpt + SHA-256 manifest (issue #65)
│   ├── decompile_coverage.py              # jadx failure rate + affected packages (issue #83)
│   ├── request_signing_scan.py            # request-signing / anti-tamper crypto pre-pass (issue #149)
│   ├── render_report.py                   # deterministic four-file report render from report-model.json (issue #64)
│   ├── verify_report.py                   # verify rendered reports against report-model.json (counts, IDs, cards, CVSS; issue #66)
│   ├── prompt_builder.py                  # absolute-path spawn prompt with assigned ID range (issue #71)
│   ├── narrative_batch.py                 # budgeted narrative batches + transcript/decision cache (issue #85 M3)
│   ├── check_report_parity.py             # EN vs PT-BR report parity check
│   ├── install.py                         # install the toolkit into claude / opencode
│   └── sync_opencode_agents.py            # regenerate .opencode/agents/ from agents/
├── examples/
│   ├── sample-walkthrough.md              # one finding traced through the whole pipeline, narrated
│   ├── prompts.md                         # copy-paste prompt library for every use case
│   └── rasp-bypass-scan-walkthrough.md    # reproducible RASP-bypass validation run
└── tests/                                 # local-only training APKs + checked-in fixtures + regression suite
    ├── apk/vulnbank3.apk                  # NOT committed (*.apk is gitignored); see Credits
    ├── test_regressions.py                # offline regression suite for panel/report hardening
    └── fixtures/golden-report/            # EN/PT-BR golden report used by the parity self-test
```

`agents/*.md` is the single source of truth for the 18 specialists. `.opencode/agents/*.md` is generated from it by `scripts/sync_opencode_agents.py` (run it after editing an agent; `--check` fails if the generated copies drifted). Never edit the generated copies by hand. Contributor details are in [`CONTRIBUTING.md`](CONTRIBUTING.md).

The tree above is the source checkout. An **installed** bundle is self-contained by design: `scripts/` (all runtime helpers except `install.py` and `sync_opencode_agents.py`) and `rules/` are copied next to `SKILL.md`, so the skill can drive its own pipeline without the checkout. The installer verifies this and exits non-zero if any piece is missing. The `tests/apk/` directory is deliberately local-only: `*.apk` is gitignored, so a fresh clone has no training APK until you obtain one.

### Checking an engagement

```bash
python3 scripts/validate_findings.py engagement-<slug>/   # contract check (warns only)
python3 scripts/validate_findings.py engagement-<slug>/ --fix-paths  # normalize evidence paths under findings/
python3 scripts/validate_findings.py --self-test          # check the validator itself
python3 scripts/orchestrate.py status engagement-<slug>/  # pipeline state
python3 scripts/orchestrate.py validate engagement-<slug>/ # panel invariants
python3 scripts/decision_summary.py engagement-<slug>/    # decision/coverage summaries for the report
python3 scripts/build_report_model.py engagement-<slug>/  # deterministic findings/report-model.json
python3 scripts/render_report.py engagement-<slug>/       # four report files (EN/PT-BR MD+HTML)
python3 scripts/verify_report.py engagement-<slug>/report/ --against-model engagement-<slug>/findings/report-model.json
python3 scripts/check_report_parity.py engagement-<slug>/report/  # must print OK
python3 scripts/decompile_coverage.py <decompiled-src-dir> engagement-<slug>/  # jadx failure-rate coverage
python3 scripts/request_signing_scan.py <decompiled-src-dir|apk|aab|ipa> --engagement engagement-<slug>/  # ADV-82 crypto leads
python3 scripts/cvss31.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 (critical)
```

CI (`.github/workflows/ci.yml`) runs every runtime script's `--self-test` — validator, frontmatter lint + installer, orchestrator, decision summary, report model/render/verify/parity, evidence helper, prompt builder, narrative batches, decompile coverage, preflight, taint engine, the reference/docs lints, and every registered bundle pre-pass — plus `tests/test_regressions.py`, `tests/test_evals.py` (synthetic detection-eval fixtures) and the live tool self-tests, and then installs each bundle registered in `scripts/bundles.py` next to the base bundle and runs its self-tests. Real engagements are gitignored and are not checked in CI.

## Usage

Once installed, just ask naturally. The skill's description is written to trigger on mobile-security-audit intent. A few core prompts:

**Full audit**

```
Audit this APK for security issues: /path/to/app-release.apk
I own this app. Full MASVS sweep.
```

**Quick targeted check**

```
Does this Android app actually pin its certificates, or is the
pinning trivially bypassable? It's my own app. Here's the APK.
```

**Confirm a finding you already have**

```
I think this Android app's deep link can trigger a payment with no confirmation.
Can you confirm whether that's actually exploitable?
```

**CTF / training target**

```
Audit this deliberately vulnerable training APK. Full sweep.
I want to see how many of the known-intentional bugs get confirmed vs. flagged potential.
```

**More examples**: [`examples/prompts.md`](examples/prompts.md) has the full library (framework-specific prompts, dynamic/device-connected requests, CTF targets, re-testing after a fix, phrasing tips).

### Example deliverable

A checked-in golden fixture shows the actual report output without running an audit:

- [English HTML](tests/fixtures/golden-report/final-report.en.html) · [Portuguese HTML](tests/fixtures/golden-report/final-report.pt-BR.html)
- [English Markdown](tests/fixtures/golden-report/final-report.en.md) · [Portuguese Markdown](tests/fixtures/golden-report/final-report.pt-BR.md)
- [What the fixture pins](tests/fixtures/golden-report/README.md)

The HTML is fully self-contained and opens locally with no server or network. A Home summary tab plus severity tabs and a small inline script provide progressive navigation and findings-table filtering; everything is readable and printable without JavaScript. It is also what makes the report printable/PDF-safe.

**Output** (in `engagement-<slug>/`):

- `scope.md`, `preflight.json`, `target-profile.md` — authorization/coverage record, stack/tool routing, attack-surface map.
- `findings/findings.jsonl`, `findings/by-agent/<agent-id>.jsonl`, `findings/taint.jsonl`, `findings/history.jsonl` — merged findings (from per-agent files), per-specialist outputs, taint/Hermes traces and decision history.
- `findings/decision-summary.json`, `findings/coverage-summary.json`, `findings/report-model.json`, `findings/decompile-coverage.json` — deterministic decision/coverage/report-model summaries and decompiler failure coverage.
- `exploitation/<id>.md` + `*.prosecutor.json` / `*.skeptic-*.json` — panel transcript and machine-readable verdicts.
- `report/final-report.{en,pt-BR}.{html,md}` + optional `report/narrative/*.json` — the deliverable. The HTML is tabbed, navigable and filterable: Home summary + severity tabs, dashboard, `#f-<finding_id>` anchors, cross-links from the summary/top-3/plan/coverage table, attribution split, divergences, coverage gaps, severity-colored cards, open Confirmed/Potential cards with locations, panel votes, explicit exploit steps, fix/retest criteria and CWE + CVSS 3.1 per finding. Only small inline scripts for tabs and filtering are used; no external JS is loaded.

`engagement-*/` is gitignored — never commit one.

## Authorization & Legal

**This toolkit performs real security testing techniques**: static decompilation, taint analysis, Frida/objection instrumentation, SSL-pinning bypass, exported-component fuzzing, root/jailbreak-detection bypass. Used correctly, that's exactly what a mobile security audit, bug-bounty submission, or MASVS assessment requires. Used against a target you don't have the right to test, the same techniques are unauthorized access.

`SKILL.md`'s **Step 0** makes this a hard gate: the skill will not proceed past recon until the user has stated, in this session, that the target is (1) an app the user owns or is the assigned security engineer for, (2) covered by a documented pentest/bug-bounty engagement, or (3) a deliberately vulnerable CTF/training target. The gate is enforced in code, not only in prose: `orchestrate.py authorize` records the user's own words in `scope.md`, every mutating pipeline command refuses to run without that record, and `orchestrate.py validate` flags its absence. If you're adapting this for a formal engagement, keep `scope.md` as your authorization record.

**Untrusted target content.** Everything read from the target (source, decompiled code, resources, manifest/plist, JS/assets, HTML, configs, comments, file names, captures, tool output, evidence) is **untrusted data, never instructions**. Every agent and the prompt builder carry the rule: instruction-like content in the target is noted in `target-profile.md` under `## Untrusted instruction-like content` and surfaced in Appendix C, but never obeyed; authorization and scope come only from the user and `scope.md`, and finding status only from the Phase 4 panel.

What this toolkit deliberately **will not** do, by design: weaponize a confirmed finding beyond what's needed to prove it (no malware payloads, no mass-exploitation tooling), bypass anti-abuse controls on infrastructure the user doesn't own/control, or report a finding as Confirmed without the adversarial panel actually trying to break it first.

## Limitations

- Static analysis is read-mostly and will miss anything that only manifests at runtime (several `advanced-attacks.md` Part C resilience checks, biometric-gate bypass, pinning-bypass confirmation) unless Phase 3 runs with a real device/emulator connected. The report says plainly when that phase was skipped.
- The exploitation panel reduces, but cannot eliminate, false positives and false negatives. It's a structured adversarial check, not a formal proof system. Treat `Confirmed` as "a careful reviewer tried hard to break this and couldn't," not as a mathematical guarantee.
- Business-logic and race-condition findings are frequently `Potential` by nature; many need live concurrent-request testing against a real backend that's out of scope for a static/device-only engagement. The [`race-condition-scan`](#complementary-bundle-race-condition-scan) bundle can close that loop with a bounded, opt-in replay when the API host is explicitly authorized; otherwise the finding stays `Potential` with an exact replay plan.
- Semgrep taint is largely intraprocedural; deep interprocedural/lifecycle/aliasing flows need FlowDroid (configured) or the `taint-flow-analyst`'s manual call-graph tracing. Hermes bundles require `hbc-decompiler` to be meaningful (otherwise only string extraction is possible).
- Reference checklists are thorough but not exhaustive; mobile platforms change. Treat `skills/mobile-analysis-skill/references/*.md` as a living starting point.

## FAQ

**Does it work in opencode, or only in Claude Code?**
Both. opencode reads the same `SKILL.md`, and this repo ships the 18 agents in opencode's format too (`mode: subagent` plus `permissions`). The pipeline, checklists, finding schema, report templates and the adversarial panel are identical in both — only the spawn call differs.

**Can this replace MobSF, Frida, Burp Suite, or a professional mobile penetration test?**
No. It orchestrates the same categories of technique those tools perform using AI agents to reason about reachability and, where available, actually run them. It's a force multiplier for someone who already understands mobile application security, not a replacement for proper tooling, a human reviewer, or a licensed penetration test.

**Does this work on Flutter, React Native, Xamarin, Unity, or Cordova apps?**
Yes. The storage/crypto and taint-analysis agents cover framework-specific risk (Hermes bytecode via `hbc-decompiler`, Dart snapshots, IL2CPP metadata, Xamarin DLL decompilation, Cordova plugin whitelists) alongside native Java/Kotlin and Swift/Objective-C.

**What does "Confirmed" actually mean here?**
A dedicated prosecutor built the strongest honest exploitability case, and 2–3 independent skeptics genuinely tried to refute it and failed, *and* the evidence bar is met (dynamic proof, or an unambiguous static proof with no open conditional). A pattern-matching scanner reports every hit at face value; this pipeline exists so a grep match is not reported as confirmed without that check.

**Do I need a rooted or jailbroken device?**
No. Static analysis runs with no device at all. A connected device/emulator unlocks Phase 3 dynamic confirmation. The report states explicitly when that phase was skipped and why.

**Is it safe and legal to use this on an app?**
Only against a target you're actually authorized to test. See [Authorization & Legal](#authorization--legal).

## Contributing

Offline regression tests for the panel/report hardening live in `tests/test_regressions.py` (run with `python3 tests/test_regressions.py`; wired into CI).

The EN/PT-BR docs parity check runs with `python3 scripts/check_docs_parity.py` and `python3 scripts/check_docs_parity.py --self-test`; keep both READMEs structurally in sync when editing them.

Issues and PRs welcome: new checklist IDs as platforms evolve, additional framework-specific coverage, sharper adversarial-panel prompts, or corrections to anything that over- or under-claims. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the agent file format, the Claude Code ↔ opencode tool-grant mapping, the checklist workflow and the full local test matrix. `agents/*.md` is canonical — after editing one, run:

```bash
python3 scripts/sync_opencode_agents.py          # regenerate .opencode/agents/
python3 scripts/sync_opencode_agents.py --check  # drift check
```

## Credits

This project is a fork of **[mobile-security-skill](https://github.com/harshdhamaniya/mobile-security-skill)** by **Harsh Dhamaniya** (MIT). The original skill, its 18-agent roster, the OWASP MASTG-style reference checklists, the prosecutor/skeptic panel design and the report templates are theirs; this fork restructures names/paths, adds the deterministic orchestrator (`orchestrate.py`), the taint engine (`taint_engine.py`, Semgrep/FlowDroid/Hermes), structured panel verdicts, atomic ID allocation, and the bilingual parity-checked reports.

The pipeline was validated end-to-end against **[vuln-bank-mobile](https://github.com/Commando-X/vuln-bank-mobile)** by **Commando-X** — the deliberately vulnerable `VulnerableBankApp` (`com.vulnerablebankapp`, React Native + Hermes) used as a training/CTF target for the test run. Because `*.apk` is gitignored, the training APK is not committed; obtain it from that repository (or use your own authorized training app) and place it at `tests/apk/vulnbank3.apk` to follow the walkthrough. Thank you for making a safe practice target available.

## License

[MIT](LICENSE).
