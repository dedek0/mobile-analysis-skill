# Finding Schema

Every specialist agent emits findings in this exact shape so the exploitation panel and report synthesizer can process them mechanically. Each specialist writes one JSON object per line to its **own** per-agent file `findings/by-agent/<agent-id>.jsonl` under the engagement's working directory (never directly to the shared `findings.jsonl` — parallel specialists would race on it). The orchestrator then runs `python3 scripts/orchestrate.py collect engagement-<slug>/`, which validates each record against this schema, checks ID collisions (per-agent files, existing `findings.jsonl`, `reservations.jsonl`), rejects malformed records with `agent/file/line`, and merges valid records atomically and idempotently by `finding_id`. One object per candidate issue; do not pre-merge duplicates inside a record, the orchestrator's `dedup`/`merge` handles them before the panel.

```json
{
  "finding_id": "AND-WEB-002",
  "title": "addJavascriptInterface bridge reachable from any loaded origin",
  "agent": "webview-security-auditor",
  "platform": "android",
  "ref_ids": ["WEB-02", "TNT-06"],
  "masvs": ["MASVS-PLATFORM-2"],
  "cwe": "CWE-749",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
  "category": "webview",
  "component": "com.example.app.WebActivity",
  "attacker_model": "remote",
  "source": "URL loaded into WebView without origin pinning",
  "sink": "@JavascriptInterface method `getAuthToken()` exposed to JS",
  "sanitizer_present": false,
  "sanitizer_notes": "No origin allow-list on addJavascriptInterface; shouldOverrideUrlLoading does substring match only",
  "evidence": [
    {"type": "static", "detail": "jadx decompile shows WebActivity.java:142 addJavascriptInterface(bridge, \"Android\")", "artifact": "findings/evidence/AND-WEB-002/jadx_snippet.txt"}
  ],
  "reproduction_static": "1. Decompile APK with jadx. 2. Inspect WebActivity.onCreate for addJavascriptInterface. 3. Inspect shouldOverrideUrlLoading for host validation.",
  "reproduction_dynamic": null,
  "severity_initial": "high",
  "confidence_initial": "static-only",
  "status": "candidate",
  "final_severity": null,
  "final_rating_reason": null,
  "notes": ""
}
```

## Field notes
- `finding_id`: `<PLATFORM>-<DOMAIN>-<NNN>` (e.g. `AND-STO-014`, `IOS-CRY-003`, `BOTH-OAU-007`). `PLATFORM` is `AND`, `IOS`, or `BOTH`. `DOMAIN` is 2 to 6 uppercase letters or digits, and it is an open list: the domains used by the existing agents are valid, and a new one may be introduced if no existing domain fits. `NNN` is a 3-digit sequence per prefix, allocated within the engagement (see Allocation below). Keep the ID stable once assigned: downstream agents reference it.
- Allocation: the orchestrating session assigns IDs deterministically by running `python3 scripts/orchestrate.py claim engagement-<slug>/ <PLATFORM>-<DOMAIN> --count N --for <specialist>` **once per specialist range** (not one shared block per domain) before spawning the specialists, and passes each agent its assigned IDs in its prompt. `--for` records the range owner; `--agent` records the claimant when it differs (the record then carries `claimed_by`). `claim` reserves IDs atomically (a lock file plus `findings/reservations.jsonl`) so parallel agents never collide, and it never reuses a number, even for a finding that was later merged or rejected. If an agent is not given explicit IDs, it falls back to reading `findings.jsonl` and `findings/by-agent/*.jsonl` for the next free number — in which case the orchestrating session resolves any collision by keeping the earlier record and re-numbering the later one, with a note in its `notes`. `collect` also rejects a record whose `finding_id` is reserved in `reservations.jsonl` for a different agent.
- `category`: a short lowercase string. Values used by the existing agents include `webview`, `storage`, `crypto`, `manifest`, `oauth`, `deeplink`, `clipboard`, `resilience`, `network`, `supply-chain`, and `logic`. A new value is valid if it describes the finding in one or two words.
- `evidence[].type`: exactly `static`, `dynamic`, or `poc`. Never add a new type.
- `evidence[].artifact`: a **local** artifact is engagement-relative and must start with `findings/evidence/<finding_id>/` (e.g. `findings/evidence/AND-WEB-002/jadx_snippet.txt`; an optional `:L<line>` suffix is allowed). `validate_findings.py` warns on the legacy `evidence/<finding_id>/...` shape even when the file is found under `findings/`; run `python3 scripts/validate_findings.py engagement-<slug>/ --fix-paths` to rewrite those records in place. When `detail` cites `file:line`, the artifact must contain that location (`file:line`, `line N`, or a line-number marker); `validate_findings.py` warns `E-ARTIFACT-LINE` when a text artifact does not. External URLs are not local artifacts and are left alone.
- `evidence[].source_ref` (issue #65): canonical engagement-relative source reference such as `decompiled/Foo.java:42` or `extracted/AndroidManifest.xml:12` (optional `:L<line>` suffix accepted; `decompiled/` and `extracted/` trees are typical). A finding citing a `source_ref` validates with zero warnings without duplicating the file (`validate_findings.py` checks the file exists and warns `E-SOURCE-REF` otherwise). To materialize a deterministic excerpt plus SHA-256 manifest under `findings/evidence/<finding_id>/` and rewrite the finding's reference, run `python3 scripts/make_evidence.py engagement-<slug>/ <finding_id> <path:line>`; `validate_findings.py --fix-paths` also calls the same helper for entries that have `source_ref` and no `artifact`. Existing records using only `artifact` remain valid.
- `ref_ids`: cite every matching ID from `taint-analysis.md`, `advanced-attacks.md`, `clipboard-webview-oauth.md`, `manifest-plist.md`, `storage-crypto.md`. Never invent a finding with no ref ID. If nothing in the reference set matches, say so explicitly and tag `ref_ids: ["CUSTOM"]` with justification in `notes`.
- `masvs`: best-effort mapping to OWASP MASVS v2 control IDs (MASVS-STORAGE, MASVS-CRYPTO, MASVS-AUTH, MASVS-NETWORK, MASVS-PLATFORM, MASVS-CODE, MASVS-RESILIENCE, MASVS-PRIVACY). Both category-level values (`MASVS-PRIVACY`) and control-level values (`MASVS-PRIVACY-1`, `MASVS-PLATFORM-2`) are accepted; the report coverage table rolls control-level IDs up to their category row without double counting. Leave `[]` if genuinely unmapped, don't force it.

## MASVS-PRIVACY mapping (MASVS v2.1)

Use these four privacy controls alongside the primary `masvs` category (the primary category stays authoritative; add PRIVACY as a secondary mapping when the data-minimization/identification/transparency/user-control angle applies). Reuse existing reference IDs; SDK-level consent/privacy stays with `sdk-audit` (`SDK-*`).

| Control | Meaning | Base checks / references that map here | Owner agents |
|---|---|---|---|
| `MASVS-PRIVACY-1` | Minimizes access to sensitive data and resources | `MAN-11` permissions, `PLS-05` usage strings, `ADV-17` identifiers, `ADV-88`/`TNT-09` analytics/third-party PII, `STO-12` crash/analytics payloads, `CLP-*` clipboard exposure | `storage-crypto-auditor`, `deeplink-clipboard-auditor`, `network-backend-auditor`, `android-manifest-auditor`, `ios-plist-entitlements-auditor` |
| `MASVS-PRIVACY-2` | Prevents identification of the user | `ADV-17` device/ID tracking, `ADV-88`/`TNT-09` PII to third parties, `ADV-87` push-token leakage, `STO-07` logs/backups as secondary angle | `network-backend-auditor`, `storage-crypto-auditor`, `supply-chain-framework-auditor` |
| `MASVS-PRIVACY-3` | Transparent about data collection and usage | `MAN-11` over-broad permissions, `PLS-05` usage descriptions vs actual access, `PLS-06` background modes, consent/analytics disclosure findings (cross-reference `sdk-audit` consent rows) | `android-manifest-auditor`, `ios-plist-entitlements-auditor`, `network-backend-auditor` |
| `MASVS-PRIVACY-4` | Offers user control over their data | `STO-13` uninstall/logout residue, `STO-03` cached data cleanup, `STO-07` backup exclusion (secondary), `ADV-18` notification/lockscreen exposure, account-recovery/logout controls | `storage-crypto-auditor`, `deeplink-clipboard-auditor`, `business-logic-auditor` |

Primary-vs-secondary rule: `STO-07` (logs/backups) is primarily `MASVS-STORAGE` (MASWE-0005/0006), and `STO-08` (screenshots) is primarily `MASVS-PLATFORM` (MASWE-0038); keep their primary `masvs` and add `MASVS-PRIVACY-*` only where the data-minimization/identification angle genuinely applies.
- `cwe`: the single most specific CWE for the root cause, in the form `CWE-<number>` (e.g. `CWE-312`, `CWE-927`). Required. If no CWE fits, use `CWE-1000` (the CWE view root for unclassified weaknesses) and say why in `notes`.
- `cvss_vector`: a CVSS **3.1** base vector, `CVSS:3.1/AV:../AC:../PR:../UI:../S:../C:../I:../A:..`, for the attacker model and impact the finding describes. Required. The score is not stored: `scripts/cvss31.py` computes it from this vector, so the number in the report can always be reproduced. Use the attacker model to set `AV` (`remote` -> `N`, `other-app` -> `L` for IPC on the same device, `physical` -> `P`, `local-root` -> `L` with `PR:H` or `PR:L`, `none` -> the vector that matches the stated impact). The vector describes the attack, not the panel's rating: a vector never changes `status`.
- `attacker_model`: one of `remote` (any server/network attacker), `other-app` (malicious app on same device, no root), `physical` (attacker has the unlocked/locked device briefly), `local-root` (rooted/jailbroken device or physical+root), `none` (not exploitable by any realistic attacker, informational only). This is the single most important field for the exploitation panel: it is what "Confirmed" is actually confirming reachability *by*.
- `locations` / `repro_steps` / `fix_verification` (optional, issue #85 M2): structured actionability fields for the report. `locations` is a list of `{type: code|manifest|resource|binary|config, file, line_start, line_end, symbol, flags[]}`; `repro_steps` is a list of numbered verification steps with exact commands/expected output; `fix_verification` is `{remediation, acceptance_criterion, retest}`. When absent, `build_report_model.py` derives fallbacks from `evidence[]`, `component`, the transcript attack path and `reproduction_static`; the renderer shows them from the model, never free-form LLM text.
- `attribution` (optional, issue #67): structured provenance for findings from an embedded/secondary module (AAB feature module, secondary RN/Hermes/JS bundle, SDK app in assets, embedded web root, iOS extension). Shape: `{"owner": "<first-party|partner-team|sdk-vendor|...>", "module": "<module or bundle path>", "package": "<package/bundle id or null>", "version": "<version or null>", "source": "<preflight.json / target-profile.md / manifest / user>"}`. `owner`, `module` and `source` are non-empty strings; `package`/`version` may be `null`. Findings from the first-party shell may omit `attribution` or use `owner: "first-party"`, `module: "first-party"`, `source: "..."`. Preflight writes detected embedded modules to `target-profile.md` and `preflight.json`; the orchestrator asks the user in Phase 1/2 whether findings in each module count as artifact findings or are reported separately, records the decision in `scope.md`, and the report groups/labels first-party vs embedded-module findings. Old findings without `attribution` remain schema-valid.
- `control_family` (optional, issue #149): stable lowercase grouping slug matching `^[a-z][a-z0-9_]{1,63}$` (for example `request_signing`). Specialists set it on sibling findings that describe the same signing/anti-tamper crypto mechanism even when they cite different ref IDs (`ADV-82` from `network-backend-auditor` vs `CRY-02` from `storage-crypto-auditor`). It is dedup **metadata only**: `dedup` still merges only identical `(component/category, sink, ref_ids)` fingerprints and never auto-merges by `control_family` alone (distinct mechanisms can share a family). Run `collect` + `dedup`, then use shared `control_family` and overlapping cited call sites to guide an explicit `orchestrate.py merge <canonical> <dup> --reason "<same root cause>"` before the Phase 4 panel; keep all sibling call sites in the canonical finding's evidence/notes so no site is missed. Invalid values are flagged as `E-CONTROL-FAMILY`, and `decision_summary.py` exposes the field per row.
- `sanitizer_present` / `sanitizer_notes`: record what mitigation exists even if you believe it's inadequate; the skeptic agent checks this first.
- `evidence`: append-only list. Static agents add `type: "static"` entries (file:line, decompiled snippet, grep hit). The dynamic-runtime-verifier adds `type: "dynamic"` entries (Frida hook output, logcat/idevicesyslog capture, pcap). The exploitation panel adds `type: "poc"` entries. Never delete evidence; corrections are new entries with `notes` explaining what superseded what.
- `severity_initial` / `confidence_initial`: the specialist's own best guess (`critical|high|medium|low|info`, `static-only|dynamic-confirmed|theoretical`), set once by the specialist that created the finding and **never overwritten**: it's the audit trail of what the original call was, kept even after the panel rules differently.
- `status`: `candidate` (fresh from a specialist) -> `under-review` (the orchestrating session sets this the moment it hands a finding to `exploit-verifier-prosecutor`) -> `confirmed` | `potential` | `informational` | `false-positive` (the panel's final call; see `severity-rating.md` for the gate each requires).
- `merged_into` (optional): canonical `<finding_id>` set by `orchestrate.py dedup` / `merge` on every absorbed record (alongside the prose `final_rating_reason: "merged into <canonical> ..."`). Report consumers and `decision_summary.py` use this structural pointer to exclude merged records from distinct counts and build `canonicals`; engagements created before the field existed fall back to parsing the `merged into <id>` prose once.
- **Unreadable or missing decision fields.** If a record's `status` is missing, not in the enum, or cannot be read, the record is treated as `candidate` with `final_severity: null`, and the report says so in Appendix C. Never invent a status, and never write "not recoverable" or any other value outside the enum. `scripts/validate_findings.py` flags a `candidate` or `under-review` record that has a `final_severity`, and a `confirmed`, `potential` or `false-positive` record without one.
- `final_severity` / `final_rating_reason`: **who writes these and when**: the prosecutor and skeptic agents never edit `findings.jsonl` directly (they're scoped to `Read`/`Grep`/`Glob`/`Write`-to-`exploitation/` only, by design, so they can't quietly short-circuit each other). Once every skeptic pass for a finding is in, the orchestrating session runs `python3 scripts/orchestrate.py decide engagement-<slug>/ <finding_id>` (optionally with `--severity`), which reads the prosecutor's and skeptics' structured verdict files, applies the decision rule in `severity-rating.md`, and writes `status`, `final_severity` (`critical|high|medium|low|info`, independent of `severity_initial`), and a one-line `final_rating_reason` into this record. Terminal findings can later be transitioned with `orchestrate.py reopen <id> --reason ...` (terminal -> `under-review`, clearing `final_severity`/`final_rating_reason`) and re-decided, or `orchestrate.py revise <id> [--severity X] --reason ...`; every transition is appended to `findings/history.jsonl` (timestamp, action, from/to status, from/to severity, from/to rating reason, reason, actor). `decide` also stores `panel_fingerprint` (path -> `{sha256, mtime_ns}` for the prosecutor/skeptic JSON files it read); if any of those files change afterwards, `validate` flags the finding and requires reopen + re-decision. `severity_initial` is never modified by reopen/revise/decide. `SKILL.md`'s Phase 4 says so explicitly. `report-synthesizer` reads `final_severity`/`status` as the authoritative rating; it falls back to `severity_initial` only for findings that skipped the full panel (routed straight to `informational` per `SKILL.md`'s low-severity shortcut). **False positives (issue #84, option B):** a `false-positive` record still requires `final_severity`, but that value is the *hypothetical* severity the issue would have had if real; report consumers expose it as `severity_if_real` and exclude false positives from every severity count, distribution and top-risk ranking. False positives appear only in Appendix A with their defeating fact.

## Where findings live
Use a per-engagement working directory (the skill sets this up, typically `./engagement-<slug>/`) with:
```
engagement-<slug>/
├── scope.md                 # authorization record (see SKILL.md Step 0)
├── target-profile.md        # recon-triage output
├── findings/
│   ├── findings.jsonl       # merged record, one finding object per line, append-only
│   ├── by-agent/<agent-id>.jsonl  # each specialist writes only its own file
│   ├── reservations.jsonl   # atomic finding-ID reservations
│   ├── history.jsonl        # every decision/reopen/revise transition (timestamp, from/to, reason, actor)
│   ├── decision-summary.json
│   ├── coverage-summary.json
│   └── evidence/<finding_id>/...
├── report/narrative/<finding_id>.json  # optional narrative + _cache.json; batches/ planned prompts
├── exploitation/
│   ├── <finding_id>.md                   # consolidated transcript: prosecutor case + skeptic verdicts + decision
│   ├── <finding_id>.prosecutor.json      # machine-readable prosecutor verdict (read by scripts/orchestrate.py decide)
│   └── <finding_id>.skeptic-<label>.json  # machine-readable skeptic verdicts, one per instance
└── report/
    ├── final-report.en.md
    ├── final-report.en.html
    ├── final-report.pt-BR.md
    └── final-report.pt-BR.html
```
Specialists write only their own `findings/by-agent/<agent-id>.jsonl` file, so parallel runs never touch the same file; `orchestrate.py collect` merges them into `findings.jsonl` atomically under a lock and idempotently by `finding_id`. `dynamic-runtime-verifier` writes an updated copy of an existing finding (same `finding_id`) in its own file; `collect` unions `evidence` and updates `reproduction_dynamic` without overwriting status/severity/confidence. The report-synthesizer is the only agent that reads the whole merged file to dedupe and roll up.
