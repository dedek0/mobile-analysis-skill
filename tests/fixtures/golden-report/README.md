# Golden report fixture

Synthetic, checked-in EN + PT-BR report pair used by
`scripts/check_report_parity.py --self-test`. It is **not** a real engagement:
the app, findings, evidence hashes and transcripts are invented so the fixture
can be committed without leaking anything.

What it pins end-to-end:

- three findings — a Confirmed High with a dynamic command, a Potential Medium,
  and a Candidate Low — plus one false positive in Appendix A;
- `id="f-<finding_id>"` anchors and working summary/plan/coverage cross-links;
- `open` Confirmed/Potential cards, with chip rows, `<h4>` subsections,
  `<ol class="steps">` exploit steps, `<pre class="cmd">`/`<samp>` commands, a
  panel `<blockquote>` with a transcript link, and the Fix & retest block;
- the same facts in both languages, including the coverage attestation rows;
- the markdown twin with Preconditions, Exploit steps, a fenced command block
  and the "Why it is not Confirmed" line.

The fixture is intentionally static. When the report template or the i18n
labels change, regenerate/update these four files and run:

```bash
python3 scripts/check_report_parity.py --self-test
```

The self-test also asserts the feature counts above, so deleting a card, an
anchor, a step list or a command block fails CI instead of silently degrading
the fixture.
