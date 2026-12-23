# Synthetic detection-eval fixtures (issue #120)

These small, hand-authored fixtures measure deterministic pre-pass recall/routing without committing real APKs/IPAs, secrets or personal data. They are run offline by `tests/test_evals.py` (wired into CI) and are **not** exploitability verdicts.

## Fixtures

| Fixture | Layout | Covers |
|---|---|---|
| `android-mini/` | Decoded manifest + resources + Java source (incl. synthetic signing client) + empty `classes.dex` marker | Manifest pre-pass (`MAN-01/02/03/04/06/07/08/09/11/12/13/19/21`), request-signing pre-pass (`ADV-82`: HMAC call sites, second use site, key-derivation chain, comment/string decoys), taint `TNT-01`, API surface candidates, `native-android` preflight routing, precision guards (SDK host not first-party; no candidates for decoys) |
| `ios-mini/` | `Payload/Mini.app/Info.plist` + entitlements + `embedded.mobileprovision` + Swift source | Plist/entitlements pre-pass (`PLS-01/02/04/05/06/07/09/10/16`), API surface candidates, `native-ios` routing, precision guard |
| `rn-hermes-mini/` | Hermes magic `assets/index.android.bundle` + decompiled `js/index.js` | `react-native-hermes` routing, `--js-target` taint expectations (`TNT-01/08`, skipped explicitly when Semgrep is absent), API surface GraphQL/trust/secret candidates |

Each fixture has an `expected.json`:
- `platform`, `stack`, `routing_required_contains`: preflight pure-function expectations (`preflight.detect` / `routing_for`, no external tools);
- `deterministic`: `manifest_plist` rules, `request_signing` rules/kinds/source_refs (pure-Python core pre-pass, never skipped in CI and checked per call site), `taint` refs (optional external tool: missing Semgrep is reported as `skipped-tool`, never silent pass), and `bundle_prepasses` rules (run only when the bundle script exists; absent bundle → explicit skip);
- `must_not_find`: precision guards reported as `unexpected` warnings by default (not hard failures); supports `api-surface-scan`/`surface_scan.py` and request-signing candidate records (matching fields or `where` source refs);
- `llm_pipeline`: LLM-only specialists/families (`STO-*`, `WEB-*`, runtime attribution, etc.) reported as `skipped-llm`, never failed or silently ignored.

## Running

```bash
python3 tests/test_evals.py                    # compact per-fixture table + recall/unexpected/skipped summary
python3 tests/test_evals.py --write evals-report.json
python3 tests/test_evals.py --self-test        # includes a removed-expectation failure self-check
```

Exit 0 when all required deterministic expectations/routing pass; exit 1 on a miss, wrong routing or harness self-check failure. Optional tools (Semgrep, FlowDroid, etc.) and missing bundle scripts are explicit skips. Runtime stays bounded (<60 s) and offline for the Python stages.

## Adding or extending a fixture

When a checklist row, rule, or bundle pre-pass changes, add/extend a tiny synthetic fixture and expectation:

1. Keep files small and readable (no real artifacts, real secrets or personal data). Construct any fake credential at runtime in code/tests if it matches a secret-scanning pattern.
2. Tag expectations under `deterministic` or `llm_pipeline`; add a `must_not_find` precision guard where a false first-party/SDK classification would be tempting.
3. Re-run `python3 tests/test_evals.py --self-test` and `python3 tests/test_regressions.py`.

## Optional manual LLM end-to-end eval (not CI)

1. Create a fresh engagement with `python3 scripts/orchestrate.py authorize engagement-<slug>/ --basis own-app --target <fixture-or-training-app> --detail "<user quote>" --dynamic none`.
2. Run the real pipeline (recon → preflight → specialists → panel → report) on a fixture or an allowed public training app (e.g. OWASP MASTG crackmes, InsecureBankv2, DVIA) — never vendor real training binaries in this repo.
3. Compare produced `findings.jsonl` ref_ids/statuses/severities against the fixture's `expected.json` (`llm_pipeline.ref_ids` and deterministic sets), recording misses/overclaims/downgrades in a local notes file or an engagement artifact.
4. Keep divergences in the engagement (gitignored); if a deterministic fixture expectation should be tightened, update `expected.json` and the fixture README in a PR.
