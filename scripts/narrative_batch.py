#!/usr/bin/env python3
"""Plan small, budgeted narrative batches from report-model.json (issue #85 M3).

Reads findings/report-model.json and only each pending finding's transcript
(never the whole engagement), skips narratives already cached by transcript +
decision hash, enforces a maximum prompt size, and writes batch prompt files
under report/narrative/batches/. Fails loudly with "split the batch" when a
single-finding prompt exceeds the budget.

Usage:
    python3 scripts/narrative_batch.py engagement-<slug>/ [--batch-size 6] \
        [--max-prompt-bytes 60000]
    python3 scripts/narrative_batch.py --self-test
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render_report import (  # noqa: E402
    load_narrative_cache,
    narrative_cache_key,
    validate_narrative_data,
)

DEFAULT_BATCH = 6
DEFAULT_MAX_BYTES = 60000


def build_batches(engagement: Path, batch_size: int = DEFAULT_BATCH,
                  max_prompt_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    model = json.loads((engagement / "findings" / "report-model.json").read_text(encoding="utf-8"))
    cache = load_narrative_cache(engagement)
    cache_path = engagement / "report" / "narrative" / "_cache.json"
    cached = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else cache
    pending: list[dict] = []
    skipped_cached: list[str] = []
    for entry in model.get("findings", []) or []:
        fid = str(entry.get("finding_id"))
        narrative_path = engagement / "report" / "narrative" / f"{fid}.json"
        if narrative_path.exists() and validate_narrative_data(
                json.loads(narrative_path.read_text(encoding="utf-8"))) is not None:
            cached[fid] = {"key": narrative_cache_key(engagement, entry),
                           "narrative": validate_narrative_data(
                               json.loads(narrative_path.read_text(encoding="utf-8")))}
            skipped_cached.append(fid)
            continue
        key = narrative_cache_key(engagement, entry)
        if isinstance(cached.get(fid), dict) and cached[fid].get("key") == key:
            skipped_cached.append(fid)
            continue
        transcript = engagement / "exploitation" / f"{fid}.md"
        pending.append({
            "finding_id": fid,
            "title": entry.get("title"),
            "status": entry.get("status"),
            "final_severity": entry.get("final_severity"),
            "cache_key": key,
            "transcript_path": str(transcript.resolve()),
            "transcript_bytes": transcript.stat().st_size if transcript.exists() else 0,
        })
    batches: list[dict] = []
    for start in range(0, len(pending), max(1, batch_size)):
        chunk = pending[start:start + max(1, batch_size)]
        batches.append({"findings": chunk})

    def prompt_for(batch: dict) -> str:
        lines = [
            "Write narrative JSON files for the findings below. Read ONLY the listed transcript files.",
            "Return exact shape per finding: {summary, why_it_matters, panel_verdict_sentence}.",
            "No numbers, counts, severities or finding IDs inside narrative strings (renderer rejects them).",
            "No attack steps or acceptance criteria in the narrative; those come verbatim from the model.",
            "",
        ]
        for item in batch["findings"]:
            lines.append(f"- finding_id: {item['finding_id']}")
            lines.append(f"  title: {item['title']}")
            lines.append(f"  status: {item['status']} final_severity: {item['final_severity']}")
            lines.append(f"  transcript: {item['transcript_path']}")
        return "\n".join(lines) + "\n"

    final_batches: list[dict] = []
    stack = list(batches)
    while stack:
        current = stack.pop(0)
        sub_prompt = prompt_for(current)
        sub_bytes = len(sub_prompt.encode("utf-8"))
        if sub_bytes <= max_prompt_bytes:
            final_batches.append({**current, "prompt": sub_prompt, "bytes": sub_bytes})
        elif len(current["findings"]) == 1:
            raise ValueError(
                f"split the batch: single finding {current['findings'][0]['finding_id']} prompt is "
                f"{sub_bytes} bytes > max_prompt_bytes {max_prompt_bytes}")
        else:
            mid = len(current["findings"]) // 2
            stack[0:0] = [{"findings": current["findings"][:mid]},
                          {"findings": current["findings"][mid:]}]
    out_dir = engagement / "report" / "narrative" / "batches"
    if out_dir.exists():
        for old in out_dir.glob("batch-*.md"):
            old.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)
    for index, batch in enumerate(final_batches, 1):
        batch["file"] = str((out_dir / f"batch-{index:02d}.md").resolve())
        Path(batch["file"]).write_text(batch["prompt"], encoding="utf-8")
        batch.pop("prompt", None)
    if pending:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(cached, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    return {
        "engagement": engagement.name,
        "pending_count": len(pending),
        "cached_count": len(skipped_cached),
        "batch_size": batch_size,
        "max_prompt_bytes": max_prompt_bytes,
        "batches": final_batches,
    }


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-batch"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        model = {
            "findings": [
                {"finding_id": f"AND-BAT-00{i}", "title": f"t{i}", "status": "confirmed",
                 "final_severity": "high", "severity_initial": "high", "cvss_vector": ""}
                for i in range(1, 5)
            ]
        }
        (eng / "findings" / "report-model.json").write_text(json.dumps(model), encoding="utf-8")
        for i in range(1, 5):
            (eng / "exploitation" / f"AND-BAT-00{i}.md").write_text(
                f"## Attacker model\nremote\n## Attack path\n1. step {i}\n", encoding="utf-8")
        result = build_batches(eng, batch_size=2, max_prompt_bytes=60000)
        ok = (result["pending_count"] == 4 and len(result["batches"]) == 2
              and all(Path(b["file"]).exists() for b in result["batches"])
              and all(b["bytes"] <= 60000 for b in result["batches"]))
        print(f"self-test [{'ok' if ok else 'FAIL'}] narrative batches split pending findings with prompt budget")
        if not ok:
            failures += 1

        # Cache hit after writing narratives for the first batch.
        for item in result["batches"][0]["findings"]:
            (eng / "report" / "narrative").mkdir(parents=True, exist_ok=True)
            (eng / "report" / "narrative" / f"{item['finding_id']}.json").write_text(json.dumps({
                "summary": "neutral summary", "why_it_matters": "impact",
                "panel_verdict_sentence": "panel confirmed"}), encoding="utf-8")
        result2 = build_batches(eng, batch_size=2, max_prompt_bytes=60000)
        ok = result2["cached_count"] == 2 and result2["pending_count"] == 2
        print(f"self-test [{'ok' if ok else 'FAIL'}] narrative batch skips cached unchanged findings")
        if not ok:
            failures += 1

        try:
            build_batches(eng, batch_size=1, max_prompt_bytes=50)
            refused = False
        except ValueError as exc:
            refused = "split the batch" in str(exc)
        print(f"self-test [{'ok' if refused else 'FAIL'}] narrative batch fails loudly with split-the-batch message over budget")
        if not refused:
            failures += 1
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("engagement", nargs="?", type=Path)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH)
    parser.add_argument("--max-prompt-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.engagement is None:
        parser.error("pass an engagement directory or --self-test")
    engagement = args.engagement.resolve()
    if not (engagement / "findings" / "report-model.json").exists():
        print("error: findings/report-model.json missing; run build_report_model.py first", file=sys.stderr)
        return 1
    try:
        result = build_batches(engagement, args.batch_size, args.max_prompt_bytes)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
