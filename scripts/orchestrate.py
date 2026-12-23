#!/usr/bin/env python3
"""Deterministic orchestrator for the mobile-analysis-skill pipeline.

The LLM still spawns the specialist/prosecutor/skeptic subagents (only a live
harness can do that), but this script owns everything that can be made
deterministic and is currently left to the orchestrating model's memory:

* ``authorize``     — record the Step 0 authorization gate (writes ``scope.md``);
* ``status``        — print the pipeline state of an engagement;
* ``phase``         — record a pipeline phase in ``findings/phases.jsonl``,
                      the coverage ledger ``validate --coverage`` checks;
* ``collect``       — validate per-agent ``findings/by-agent/<agent>.jsonl`` files and
                      merge new records into ``findings.jsonl`` atomically (issue #82);
* ``dedup``         — merge candidate findings that share a fingerprint;
* ``merge``         — merge explicit near-duplicate findings into a canonical one;
* ``under-review``  — flip ``candidate`` -> ``under-review`` atomically;
* ``next``          — print the deterministic queue of findings awaiting a verdict;
* ``check-panel``   — validate a finding's prosecutor/skeptic files before ``decide``;
* ``decide``        — enforce the same panel gate, apply the severity-rating.md
                      decision rule to the structured verdicts, and write the result;
* ``reopen``        — move a terminal finding back to ``under-review`` (with history);
* ``revise``        — change a terminal finding's final severity/reason (with history);
* ``panel-status``  — inventory every finding's panel state, pending counts;
* ``consolidate``   — merge prosecutor case + skeptic verdicts + decision into the
                      canonical ``exploitation/<id>.md``;
* ``shortcut``      — route low/info findings straight to ``informational``;
* ``validate``      — check pipeline invariants.

This does not replace ``severity-rating.md``; it *encodes* its decision rule so
the orchestrating model no longer has to remember it. The only judgments that
remain with the agents are the ones that are genuinely judgment calls, and each
is recorded *structurally* (see "Structured verdicts" below) so this script can
aggregate them deterministically.

Structured verdicts (the contract ``decide`` reads)
---------------------------------------------------
Prosecutor writes ``exploitation/<id>.prosecutor.json``::

    {"finding_id": "AND-MAN-001", "proposed_severity": "high",
     "attacker_model": "physical", "static_unambiguous": false}

Skeptics return one verdict per invocation; the orchestrating session writes it
with ``skeptic-write`` (validated, atomic, exclusive lock on the label) to
``exploitation/<id>.skeptic-<label>.json``. Exact schema per verdict (issue #59):

    stands:
    {"finding_id": "AND-MAN-001", "label": "1", "verdict": "stands",
     "closes_path": null,
     "checked": ["re-read PayActivity.kt ...", "checked targetSdk 33 ..."],
     "reason": "no defeating fact found"}

    refuted:
    {"finding_id": "AND-MAN-001", "label": "2", "verdict": "refuted",
     "well_evidenced": true, "closes_path": true,
     "checked": ["..."], "reason": "sanitizer is exact-match"}

``stands`` omits ``well_evidenced`` and requires a non-empty ``checked`` list;
``closes_path`` must be ``null``. ``refuted`` carries a boolean
``well_evidenced`` (a specific fact that breaks a step the prosecutor did not
address) and ``closes_path`` is a boolean only when well-evidenced (true fully
closes the path, false only raises real doubt), otherwise ``null``.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import re
import shutil
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_findings import (  # noqa: E402  (single source of truth)
    Report,
    discover_reference_dirs,
    fingerprint,
    load_known_ref_ids,
    partition_warnings,
    validate_record,
)
from bundles import BUNDLES, declared_bundles  # noqa: E402  (single source of truth, issue #121)

TERMINAL = {"confirmed", "potential", "informational", "false-positive"}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITIES = set(SEVERITY_RANK)

# Authorization bases accepted in a scope.md `Authorization:` line (SKILL.md Step 0)
AUTH_BASES = {"own-app", "engagement", "ctf"}


# --------------------------------------------------------------------------- #
# loading / saving
# --------------------------------------------------------------------------- #

def load_findings(engagement: Path) -> tuple[list[dict], list[str]]:
    """Return (records, warnings). A record is a dict from findings.jsonl."""
    source = engagement / "findings" / "findings.jsonl"
    records: list[dict] = []
    warnings: list[str] = []
    if not source.exists():
        warnings.append(f"{source} not found")
        return records, warnings
    for i, raw in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            warnings.append(f"{source.name}:{i}: invalid JSON: {exc.msg}")
            continue
        records.append(rec)
    return records, warnings


def save_findings(engagement: Path, records: list[dict]) -> None:
    """Atomically rewrite findings.jsonl (temp file + rename)."""
    source = engagement / "findings" / "findings.jsonl"
    source.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(source.parent), prefix=".findings.", suffix=".tmp")
    with open(fd, "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    Path(tmp).replace(source)


def prosecutor_json(engagement: Path, fid: str) -> Path:
    return engagement / "exploitation" / f"{fid}.prosecutor.json"


# --------------------------------------------------------------------------- #
# authorization record (SKILL.md Step 0)
# --------------------------------------------------------------------------- #

def scope_path(engagement: Path) -> Path:
    return engagement / "scope.md"


def parse_scope(engagement: Path) -> dict[str, str] | None:
    """Return the '- Key: value' fields of scope.md, or None if absent."""
    path = scope_path(engagement)
    if not path.exists():
        return None
    fields: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^-\s*([^:]+):\s*(.*)$", line)
        if match:
            fields[match.group(1).strip().lower()] = match.group(2).strip()
    return fields


def scope_basis(fields: dict[str, str] | None) -> str | None:
    """Return the authorization basis if the record is present and valid."""
    if not fields:
        return None
    basis = fields.get("authorization", "").strip().lower()
    return basis if basis in AUTH_BASES else None


def ensure_authorized(engagement: Path, action: str) -> str:
    """Refuse `action` without a valid Step 0 authorization record."""
    basis = scope_basis(parse_scope(engagement))
    if basis is None:
        raise SystemExit(
            f"error: refusing to {action}: no valid authorization record in {engagement}/scope.md\n"
            "  SKILL.md Step 0 requires the user's own words recorded before any pipeline write.\n"
            "  Fix: python3 scripts/orchestrate.py authorize <engagement-dir>/ "
            "--basis <own-app|engagement|ctf> --target <app> --detail '<verbatim quote of what the user said>' "
            "--dynamic <none|adb|mcp|adb+mcp>"
        )
    return basis


def prosecutor_md(engagement: Path, fid: str) -> Path:
    return engagement / "exploitation" / f"{fid}.md"


def history_path(engagement: Path) -> Path:
    return engagement / "findings" / "history.jsonl"


def append_history(
    engagement: Path,
    finding_id: str,
    action: str,
    *,
    from_status: object,
    to_status: object,
    from_severity: object,
    to_severity: object,
    reason: str,
    actor: str = "orchestrator",
    from_rating_reason: object = None,
    to_rating_reason: object = None,
) -> dict:
    """Append a decision transition to findings/history.jsonl (issue #61)."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "finding_id": finding_id,
        "action": action,
        "from_status": from_status,
        "to_status": to_status,
        "from_severity": from_severity,
        "to_severity": to_severity,
        "from_rating_reason": from_rating_reason,
        "to_rating_reason": to_rating_reason,
        "reason": reason,
        "actor": actor,
    }
    path = history_path(engagement)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def current_panel_fingerprint(engagement: Path, finding_id: str) -> dict[str, dict]:
    """Hash/mtime fingerprint of the prosecutor/skeptic JSON files (issue #61).

    The consolidated ``<id>.md`` is deliberately excluded because ``consolidate``
    rewrites it after the decision; only files ``decide`` reads are pinned.
    """
    files = [prosecutor_json(engagement, finding_id)]
    files.extend(skeptic_jsons(engagement, finding_id))
    fingerprint_out: dict[str, dict] = {}
    for path in sorted(p for p in files if p.exists()):
        try:
            data = path.read_bytes()
            stat = path.stat()
        except OSError:
            continue
        rel = path.relative_to(engagement).as_posix()
        fingerprint_out[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "mtime_ns": stat.st_mtime_ns,
        }
    return fingerprint_out


def panel_fingerprint_changes(engagement: Path, rec: dict) -> list[str]:
    """Return changed/removed/added panel file paths since the stored decision."""
    stored = rec.get("panel_fingerprint")
    if not isinstance(stored, dict) or not stored:
        return []
    current = current_panel_fingerprint(engagement, str(rec.get("finding_id")))
    changes: list[str] = []
    for path in sorted(set(stored) | set(current)):
        if stored.get(path) != current.get(path):
            changes.append(path)
    return changes


def skeptic_jsons(engagement: Path, fid: str) -> list[Path]:
    return sorted(engagement.glob(f"exploitation/{fid}.skeptic-*.json"))


def skeptic_mds(engagement: Path, fid: str) -> list[Path]:
    return sorted(engagement.glob(f"exploitation/{fid}.skeptic-*.md"))


# --------------------------------------------------------------------------- #
# pipeline phase ledger (issue #13: coverage is recorded, never inferred)
# --------------------------------------------------------------------------- #

PHASES = ("recon-triage", "preflight", "taint-prepass", "specialists", "dynamic", "panel", "report", "dedup")


def valid_phase(phase: str) -> bool:
    return phase in PHASES or bool(re.fullmatch(r"prepass:[a-z0-9][a-z0-9-]*", phase))


def phases_path(engagement: Path) -> Path:
    return engagement / "findings" / "phases.jsonl"


def read_phases(engagement: Path) -> list[dict]:
    source = phases_path(engagement)
    if not source.exists():
        return []
    out: list[dict] = []
    for raw in source.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            out.append(json.loads(raw))
        except json.JSONDecodeError:
            continue
    return out


def phase_states(engagement: Path) -> dict[str, dict]:
    """Last record per phase wins."""
    states: dict[str, dict] = {}
    for rec in read_phases(engagement):
        entry = {"state": rec.get("state"), "by": rec.get("by", "")}
        for key in ("meta_path", "meta_sha256"):
            if rec.get(key):
                entry[key] = rec[key]
        states[rec.get("phase", "?")] = entry
    return states


def record_phase(engagement: Path, phase: str, by: str, state: str = "done",
                 meta: dict | None = None, meta_path: str | None = None,
                 meta_sha256: str | None = None) -> None:
    if not valid_phase(phase):
        raise SystemExit(
            f"error: unknown phase '{phase}' (one of: {', '.join(PHASES)}, or prepass:<bundle>)")
    source = phases_path(engagement)
    source.parent.mkdir(parents=True, exist_ok=True)
    record = {"phase": phase, "state": state, "by": by}
    if meta is not None:
        record["meta"] = meta
    if meta_path:
        record["meta_path"] = meta_path
    if meta_sha256:
        record["meta_sha256"] = meta_sha256
    with open(source, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _ensure_phase_recorded(engagement: Path, phase: str, by: str) -> bool:
    """Record ``phase`` as done only when the ledger has no done row yet."""
    if phase_states(engagement).get(phase, {}).get("state") == "done":
        return False
    record_phase(engagement, phase, by)
    return True


def _dedup_records(records: list[dict]) -> int:
    """Merge candidate findings sharing a fingerprint; returns merge count."""
    groups: dict[tuple, list[dict]] = {}
    for r in records:
        if r.get("status") != "candidate":
            continue
        key = fingerprint(r)
        if not key[0] or not key[1] or not key[2]:
            continue
        groups.setdefault(key, []).append(r)

    merged = 0
    for group in groups.values():
        if len(group) < 2:
            continue
        group.sort(key=lambda r: r.get("finding_id", ""))
        keep = group[0]
        for other in group[1:]:
            keep["ref_ids"] = sorted(set(keep.get("ref_ids", []) + other.get("ref_ids", [])))
            keep["evidence"] = keep.get("evidence", []) + other.get("evidence", [])
            if SEVERITY_RANK.get(other.get("severity_initial"), 99) < SEVERITY_RANK.get(keep.get("severity_initial"), 99):
                keep["severity_initial"] = other.get("severity_initial")
            if not keep.get("control_family") and other.get("control_family"):
                keep["control_family"] = other.get("control_family")
            note = f"merged {other.get('finding_id')} into {keep.get('finding_id')} (same fingerprint)"
            keep["notes"] = (keep.get("notes", "") + " " + note).strip()
            other["status"] = "informational"
            other["merged_into"] = keep.get("finding_id")
            other["final_rating_reason"] = f"merged into {keep.get('finding_id')}"
            other["final_severity"] = keep.get("severity_initial")
            merged += 1
    return merged


def _union_evidence(left: list, right: list) -> list:
    """Union two evidence lists, preserving order and dropping exact repeats."""
    out: list = []
    seen: set[str] = set()
    for item in list(left) + list(right):
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _merge_near_duplicate(canonical: dict, dup: dict, reason: str) -> None:
    """Merge ``dup`` into ``canonical`` (issue #29 P0-3).

    Unlike ``dedup``, this is driven by an explicit orchestrator decision, so it
    must also handle records whose ``component``/``sink``/``ref_ids`` differ.
    """
    canonical["ref_ids"] = sorted(set(canonical.get("ref_ids", []) + dup.get("ref_ids", [])))
    canonical["evidence"] = _union_evidence(canonical.get("evidence", []), dup.get("evidence", []))
    if SEVERITY_RANK.get(dup.get("severity_initial"), 99) < SEVERITY_RANK.get(
        canonical.get("severity_initial"), 99
    ):
        canonical["severity_initial"] = dup.get("severity_initial")
    if not canonical.get("control_family") and dup.get("control_family"):
        canonical["control_family"] = dup.get("control_family")

    cid = canonical.get("finding_id")
    did = dup.get("finding_id")
    canonical["notes"] = (
        canonical.get("notes", "") + f" merged {did} into {cid} ({reason})"
    ).strip()
    dup["status"] = "informational"
    dup["merged_into"] = cid
    dup["final_rating_reason"] = f"merged into {cid} ({reason})"
    dup["final_severity"] = canonical.get("severity_initial")
    dup["notes"] = (dup.get("notes", "") + f" merged into {cid} ({reason})").strip()


def read_json(path: Path, *, strict: bool = False) -> dict | None:
    """Load a JSON object. With ``strict`` an unparseable file is a hard error.

    A missing file returns None (the caller decides whether it was required).
    A malformed skeptic verdict is never a missing pass to be silently dropped:
    the panel gate must see that the pass failed, not shrink the panel.
    """
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        if strict:
            raise SystemExit(
                f"error: {path}: invalid JSON: {exc.msg}\n"
                "  a skeptic verdict that fails to parse is a failed panel pass, not a pass to\n"
                "  drop silently; fix or remove the file, then re-run decide"
            )
        print(f"warning: {path}: invalid JSON: {exc.msg}", file=sys.stderr)
        return None
    if strict and not isinstance(data, dict):
        raise SystemExit(
            f"error: {path}: expected a JSON object, got {type(data).__name__}\n"
            "  a skeptic verdict must be an object with at least finding_id/verdict;\n"
            "  fix or remove the file, then re-run decide"
        )
    return data


def required_skeptics(severity: str | None) -> int:
    return 3 if severity in {"critical", "high"} else 2


# --------------------------------------------------------------------------- #
# panel progress
# --------------------------------------------------------------------------- #

def panel_progress(engagement: Path, rec: dict) -> dict:
    """Describe how far a finding has advanced through the panel."""
    fid = rec.get("finding_id", "?")
    sev = rec.get("severity_initial")
    return {
        "id": fid,
        "severity": sev,
        "prosecutor": prosecutor_json(engagement, fid).exists() or prosecutor_md(engagement, fid).exists(),
        "skeptics": len(skeptic_jsons(engagement, fid)),
        "required": required_skeptics(rec.get("final_severity") or sev),
    }


SHORTCUT_REASON_PREFIX = "routed straight to informational per SKILL.md low-severity shortcut"


def read_history(engagement: Path) -> list[dict]:
    source = history_path(engagement)
    if not source.exists():
        return []
    out: list[dict] = []
    for raw in source.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def recorded_shortcut(rec: dict, history: list[dict]) -> bool:
    """True when an informational record came from the documented low/info shortcut."""
    if rec.get("status") != "informational":
        return False
    if rec.get("merged_into"):
        return True
    if str(rec.get("final_rating_reason", "")).strip().startswith("merged into "):
        return True
    if str(rec.get("final_rating_reason", "")).strip().startswith(SHORTCUT_REASON_PREFIX):
        return True
    return any(item.get("finding_id") == rec.get("finding_id")
               and item.get("action") == "shortcut" for item in history)


def build_panel_status(engagement: Path, records: list[dict]) -> dict:
    """Inventory the panel state of every finding (issue #69)."""
    history = read_history(engagement)
    entries: list[dict] = []
    for rec in records:
        fid = str(rec.get("finding_id", "?"))
        status = rec.get("status")
        progress = panel_progress(engagement, rec)
        merged = bool(rec.get("merged_into")) or str(
            rec.get("final_rating_reason", "")).strip().startswith("merged into ")
        problems: list[str] = []
        if status in ("candidate", "under-review"):
            panel_state = "pending"
        elif merged:
            panel_state = "merged"
        elif status == "informational":
            panel_state = "shortcut" if recorded_shortcut(rec, history) else "invalid"
            if panel_state == "invalid":
                problems.append("informational finding has no recorded low/info shortcut or merge")
        elif status in TERMINAL:
            problems, _proposed, _valid, _required = validate_panel(engagement, fid, rec)
            changes = panel_fingerprint_changes(engagement, rec)
            if changes:
                problems = list(problems) + [
                    f"panel files changed after decision ({', '.join(changes)}); reopen and re-decide"
                ]
            panel_state = "valid" if not problems else "invalid"
        else:
            panel_state = "invalid"
            problems.append(f"status {status!r} is not in the schema enum")
        entries.append({
            "finding_id": fid,
            "status": status,
            "severity_initial": rec.get("severity_initial"),
            "final_severity": rec.get("final_severity"),
            "panel": panel_state,
            "prosecutor": progress["prosecutor"],
            "skeptics": progress["skeptics"],
            "required": progress["required"],
            "problems": problems,
        })

    pending = [entry for entry in entries if entry["panel"] == "pending"]
    invalid = [entry for entry in entries if entry["panel"] == "invalid"]
    return {
        "engagement": engagement.name,
        "records_total": len(entries),
        "pending_count": len(pending),
        "invalid_count": len(invalid),
        "ready": not pending and not invalid,
        "pending_candidates": [entry["finding_id"] for entry in pending],
        "invalid_panels": [entry["finding_id"] for entry in invalid],
        "findings": entries,
    }


def _record_panel_if_ready(engagement: Path, records: list[dict], by: str = "orchestrator") -> bool:
    """Record the Phase 4 panel row only when nothing is pending/invalid."""
    status = build_panel_status(engagement, records)
    if not status["ready"]:
        return False
    return _ensure_phase_recorded(engagement, "panel", by)


def cmd_panel_status(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    status = build_panel_status(engagement, records)
    if getattr(args, "json", False):
        print(json.dumps(status, indent=2, ensure_ascii=False))
        return 0
    print(f"engagement: {status['engagement']}")
    print(f"findings: {status['records_total']}  pending: {status['pending_count']}  "
          f"invalid: {status['invalid_count']}  ready: {'yes' if status['ready'] else 'no'}")
    print()
    print("finding          status         panel     prosecutor  skeptics  required  problems")
    print("---------------  -------------  --------  ----------  --------  --------  --------")
    for entry in status["findings"]:
        problems = "; ".join(entry["problems"])
        print(f"{entry['finding_id']:<15}  {str(entry['status']):<13}  "
              f"{entry['panel']:<8}  {'y' if entry['prosecutor'] else 'n':<10}  "
              f"{entry['skeptics']}/{entry['required']:<7}  {entry['required']:<8}  {problems}")
    if status["pending_candidates"]:
        print()
        print("pending candidates: " + ", ".join(status["pending_candidates"]))
    if status["invalid_panels"]:
        print("invalid panels: " + ", ".join(status["invalid_panels"]))
    return 0


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #

def cmd_authorize(args: argparse.Namespace) -> int:
    """Record the Step 0 authorization gate: write scope.md, never silently rewrite it."""
    engagement = args.engagement.resolve()
    path = scope_path(engagement)
    if path.exists() and not args.force:
        raise SystemExit(
            f"error: {path} already exists; an authorization record is not silently rewritten.\n"
            "  Correcting a mistake? re-run with --force."
        )
    engagement.mkdir(parents=True, exist_ok=True)
    coverage = args.coverage
    concern = getattr(args, "concern", None)
    if coverage == "targeted-check" and not concern:
        raise SystemExit(
            "error: --coverage targeted-check requires --concern '<the single concern the user asked about>'.\n"
            "  A targeted check is the user's explicit choice, never an inference from 'static only'\n"
            "  or 'just the APK': declining dynamic testing disables Phase 3 only (issue #13)."
        )
    lines = [
        "# Scope",
        f"- Target: {args.target}",
        f"- Authorization: {args.basis}",
        f"- Coverage: {coverage}",
    ]
    if coverage == "targeted-check":
        lines.append(f"- Targeted concern: {concern}")
    lines += [
        f"- Basis (user's words): \"{args.detail}\"",
        f"- In scope: {args.in_scope or '(not stated)'}",
        f"- Out of scope: {args.out_of_scope or '(not stated)'}",
        f"- Dynamic testing: {args.dynamic}",
    ]
    if args.dynamic in ("mcp", "adb+mcp"):
        if args.mcp_tools:
            mcp = f"- MCP tools for dynamic phase: {args.mcp_tools}"
        elif args.mcp_available:
            mcp = f"- MCP tools for dynamic phase: deferred — available: {args.mcp_available}"
        else:
            mcp = "- MCP tools for dynamic phase: (choice deferred; enumerate at Phase 3)"
        lines.append(mcp)
    else:
        lines.append("- MCP tools for dynamic phase: n/a")
    lines.append(f"- Date: {date.today().isoformat()}")
    if args.destructive:
        lines.append(f"- Destructive actions authorized: {args.destructive}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {path} (basis={args.basis}, target={args.target})")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    counts: dict[str, int] = {}
    for r in records:
        s = r.get("status", "candidate")
        counts[s] = counts.get(s, 0) + 1

    print(f"engagement: {engagement.name}")
    print(f"findings:   {len(records)} record(s)")
    print()
    print("status          count")
    print("-------------  -----")
    for s in ["candidate", "under-review", "confirmed", "potential", "informational", "false-positive"]:
        print(f"{s:<13}  {counts.get(s, 0)}")
    print()

    queue = [r for r in records if r.get("status") in ("candidate", "under-review")]
    queue.sort(key=lambda r: (SEVERITY_RANK.get(r.get("severity_initial"), 99), r.get("finding_id", "")))
    if queue:
        print("panel queue (deterministic order):")
        for i, r in enumerate(queue, 1):
            p = panel_progress(engagement, r)
            print(f"  {i}. {p['id']:<14} {str(p['severity']):<8} prosecutor={'y' if p['prosecutor'] else 'n'} "
                  f"skeptics={p['skeptics']}/{p['required']}")
    else:
        print("panel queue: empty")
    print()

    done = [r for r in records if r.get("status") in TERMINAL]
    if done:
        print("terminal:")
        for r in done:
            p = panel_progress(engagement, r)
            line = (f"  {p['id']:<14} {r.get('status')}/{r.get('final_severity')} "
                    f"skeptics={p['skeptics']}")
            if r.get("status") == "informational" and r.get("final_rating_reason"):
                line += f"  ({r['final_rating_reason']})"
            print(line)
    return 0


def cmd_dedup(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "merge candidate findings")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    merged = _dedup_records(records)

    if args.dry_run:
        print(f"[dry-run] would merge {merged} finding(s)")
        return 0

    save_findings(engagement, records)
    record_phase(engagement, "dedup", "orchestrate.py")
    print(f"merged {merged} finding(s)")
    return 0


MERGEABLE_STATUSES = {"candidate", "under-review"}


def cmd_merge(args: argparse.Namespace) -> int:
    """Merge explicit near-duplicate findings into the canonical record (issue #29 P0-3)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "merge near-duplicate findings")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    by_id = {r.get("finding_id"): r for r in records}
    canonical = by_id.get(args.canonical_id)
    if canonical is None:
        raise SystemExit(f"error: canonical finding {args.canonical_id} not found in findings.jsonl")

    dup_ids = list(args.dup_ids)
    if args.canonical_id in dup_ids:
        raise SystemExit(f"error: canonical {args.canonical_id} cannot also be a duplicate")
    if len(set(dup_ids)) != len(dup_ids):
        raise SystemExit("error: duplicate ids in the merge list; each id may appear once")

    if canonical.get("status") not in MERGEABLE_STATUSES:
        raise SystemExit(
            f"error: canonical {args.canonical_id} is {canonical.get('status')}; "
            "merge only candidate/under-review findings"
        )
    for did in dup_ids:
        dup = by_id.get(did)
        if dup is None:
            raise SystemExit(f"error: finding {did} not found in findings.jsonl")
        if dup.get("status") not in MERGEABLE_STATUSES:
            raise SystemExit(
                f"error: {did} is {dup.get('status')}; merge only candidate/under-review findings "
                "(a terminal finding already has a decision)"
            )

    if args.dry_run:
        for did in dup_ids:
            print(f"[dry-run] would merge {did} into {args.canonical_id} ({args.reason})")
        return 0

    for did in dup_ids:
        _merge_near_duplicate(canonical, by_id[did], args.reason)
        print(f"merged {did} into {args.canonical_id} ({args.reason})")

    save_findings(engagement, records)
    print(f"merged {len(dup_ids)} finding(s) into {args.canonical_id}")
    return 0


SHORTCUT_SEVERITIES = {"low", "info"}


def cmd_shortcut(args: argparse.Namespace) -> int:
    """Route low/info findings straight to informational (issue #29 P1-8)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "route low/info findings to informational")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    by_id = {r.get("finding_id"): r for r in records}
    ids = list(dict.fromkeys(args.ids))
    problems: list[str] = []
    for fid in ids:
        rec = by_id.get(fid)
        if rec is None:
            problems.append(f"finding {fid} not found in findings.jsonl")
            continue
        if rec.get("status") not in MERGEABLE_STATUSES:
            problems.append(f"{fid} is {rec.get('status')}; shortcut only applies to candidate/under-review")
            continue
        severity = rec.get("severity_initial")
        if severity not in SHORTCUT_SEVERITIES:
            problems.append(f"{fid} has severity_initial {severity!r}; shortcut refuses anything above low")

    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 2

    reason = f"routed straight to informational per SKILL.md low-severity shortcut: {args.reason}"
    if args.dry_run:
        for fid in ids:
            print(f"[dry-run] would route {fid} to informational/{by_id[fid].get('severity_initial')}")
        return 0

    for fid in ids:
        rec = by_id[fid]
        old_status = rec.get("status")
        old_severity = rec.get("final_severity")
        old_reason = rec.get("final_rating_reason")
        rec["status"] = "informational"
        rec["final_severity"] = rec.get("severity_initial")
        rec["final_rating_reason"] = reason
        append_history(
            engagement, fid, "shortcut",
            from_status=old_status, to_status="informational",
            from_severity=old_severity, to_severity=rec["final_severity"],
            from_rating_reason=old_reason, to_rating_reason=reason,
            reason=args.reason, actor=getattr(args, "actor", "orchestrator"),
        )
        print(f"shortcut {fid} -> informational/{rec['final_severity']}")

    save_findings(engagement, records)
    print(f"routed {len(ids)} finding(s) straight to informational")
    if _record_panel_if_ready(engagement, records, "orchestrator"):
        print("recorded phase 'panel' done (by: orchestrator; all findings terminal/shortcut)")
    else:
        print("note: shortcut skips the panel; validate --coverage still expects a 'panel' row for a full audit")
    return 0


def cmd_under_review(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "move findings to under-review")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    # issue #13 enforcement: the panel cannot start on non-deduplicated findings.
    # If the orchestrator forgot `dedup`, run it here and record it, so the
    # ledger always shows under-review happened after dedup.
    states = phase_states(engagement)
    if states.get("dedup", {}).get("state") != "done":
        merged = _dedup_records(records)
        if merged:
            save_findings(engagement, records)
        record_phase(engagement, "dedup", "auto (under-review gate)")
        print(f"dedup auto-run before under-review (issue #13): merged {merged} finding(s)")

    ids = args.ids
    if args.all:
        ids = [r.get("finding_id") for r in records if r.get("status") == "candidate"]
    if not ids:
        print("error: pass one or more finding ids, or --all", file=sys.stderr)
        return 2

    changed = 0
    for r in records:
        if r.get("finding_id") in ids:
            if r.get("status") == "candidate":
                if not args.dry_run:
                    append_history(
                        engagement, str(r.get("finding_id")), "under-review",
                        from_status="candidate", to_status="under-review",
                        from_severity=r.get("final_severity"), to_severity=r.get("final_severity"),
                        from_rating_reason=r.get("final_rating_reason"),
                        to_rating_reason=r.get("final_rating_reason"),
                        reason="handed to the exploitation panel",
                        actor=getattr(args, "actor", "orchestrator"),
                    )
                r["status"] = "under-review"
                changed += 1
            elif r.get("status") == "under-review":
                pass
            else:
                print(f"warning: {r.get('finding_id')} is {r.get('status')}, skipping", file=sys.stderr)

    if args.dry_run:
        print(f"[dry-run] would set {changed} finding(s) to under-review")
        return 0

    save_findings(engagement, records)
    print(f"set {changed} finding(s) to under-review")
    return 0


def cmd_next(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    queue = [r for r in records if r.get("status") in ("candidate", "under-review")]
    queue.sort(key=lambda r: (SEVERITY_RANK.get(r.get("severity_initial"), 99), r.get("finding_id", "")))

    if args.ids:
        for r in queue:
            print(r.get("finding_id"))
        return 0

    if not queue:
        print("(no findings awaiting a verdict)")
        return 0
    for i, r in enumerate(queue, 1):
        p = panel_progress(engagement, r)
        print(f"{i}. {p['id']}  [{p['severity']}]  prosecutor={'y' if p['prosecutor'] else 'n'}  "
              f"skeptics={p['skeptics']}/{p['required']}")
    return 0


def _skeptic_label_from_path(path: Path, finding_id: str) -> str:
    prefix = f"{finding_id}.skeptic-"
    if path.name.startswith(prefix) and path.name.endswith(".json"):
        return path.name[len(prefix):-len(".json")]
    return path.stem.rsplit("-", 1)[-1]


def normalize_skeptic_verdict(
    path: Path, finding_id: str, data: object
) -> tuple[dict | None, list[str], list[str]]:
    """Validate and normalize a parsed skeptic verdict (issue #59).

    Returns ``(normalized, problems, warnings)``. Trivial schema slips are
    normalized with a warning (for example ``closes_path: false`` on ``stands``,
    or the legacy ``well_evidenced`` key on ``stands``); genuinely contradictory
    verdicts are still rejected.
    """
    problems: list[str] = []
    warnings: list[str] = []
    if not isinstance(data, dict):
        return None, [f"{path}: expected a JSON object"], []

    out = dict(data)
    expected_label = _skeptic_label_from_path(path, finding_id)
    label = out.get("label")
    if label is None:
        warnings.append(
            f"{path}: missing label; normalized from filename to {expected_label!r}")
        out["label"] = expected_label
    elif not isinstance(label, str) or not label.strip():
        problems.append(f"{path}: label must be a non-empty string")
    elif label != expected_label:
        problems.append(
            f"{path}: label {label!r} does not match filename label {expected_label!r}")

    if out.get("finding_id") != finding_id:
        problems.append(
            f"{path}: finding_id is {out.get('finding_id')!r}, expected {finding_id!r}")

    verdict = out.get("verdict")
    if verdict not in ("stands", "refuted"):
        problems.append(f"{path}: verdict {verdict!r} is not 'stands' or 'refuted'")

    well = out.get("well_evidenced")
    closes = out.get("closes_path")
    if "well_evidenced" in out and well is not None and not isinstance(well, bool):
        problems.append(f"{path}: well_evidenced must be a boolean")
    if closes is not None and not isinstance(closes, bool):
        problems.append(f"{path}: closes_path must be true, false or null")

    if verdict == "stands":
        if "well_evidenced" in out and (well is None or isinstance(well, bool)):
            warnings.append(
                f"{path}: a 'stands' verdict must omit well_evidenced; normalized by ignoring it")
            out.pop("well_evidenced", None)
        if closes is True:
            problems.append(f"{path}: a 'stands' verdict cannot claim closes_path=true")
        elif closes is False and isinstance(closes, bool):
            warnings.append(
                f"{path}: a 'stands' verdict must leave closes_path null; normalized false -> null")
            out["closes_path"] = None
        elif closes is None:
            out.setdefault("closes_path", None)
        checked = out.get("checked")
        if not isinstance(checked, list) or not any(
            isinstance(item, str) and item.strip() for item in checked
        ):
            problems.append(f"{path}: a 'stands' verdict requires a non-empty checked list")
    elif verdict == "refuted":
        if "well_evidenced" not in out or well is None:
            warnings.append(
                f"{path}: refuted verdict missing well_evidenced; normalized to false")
            out["well_evidenced"] = False
            well = False
        if closes is True and well is not True:
            problems.append(
                f"{path}: closes_path=true is only meaningful on a well-evidenced 'refuted' verdict")
        elif closes is False and well is not True:
            warnings.append(
                f"{path}: closes_path on a non-well-evidenced 'refuted' verdict; "
                "normalized false -> null")
            out["closes_path"] = None
        elif closes is None:
            out.setdefault("closes_path", None)
        checked = out.get("checked")
        if checked is not None and not isinstance(checked, list):
            problems.append(f"{path}: checked must be a list")

    return out, problems, warnings


def validate_panel(
    engagement: Path,
    finding_id: str,
    record: dict,
    *,
    minimum: int | None = None,
    normalized_out: list[dict] | None = None,
) -> tuple[list[str], object, int, int]:
    """Validate a finding's prosecutor/skeptic files (shared by check-panel and decide).

    Returns ``(problems, proposed, valid, required)``. ``problems`` is empty
    only when the prosecutor JSON is valid, every skeptic verdict is schema-valid,
    and at least ``required`` valid skeptic passes are present. Issue #58 made
    this the single gate so ``decide`` cannot write a terminal decision from an
    incomplete or malformed panel.
    """
    problems: list[str] = []
    proposed = None
    pj = prosecutor_json(engagement, finding_id)
    if not pj.exists():
        problems.append(f"missing {pj} (the structured case decide reads)")
    else:
        try:
            prosecutor = json.loads(pj.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            problems.append(f"{pj}: invalid JSON: {exc.msg}")
        else:
            if not isinstance(prosecutor, dict):
                problems.append(f"{pj}: expected a JSON object")
            else:
                if prosecutor.get("finding_id") != finding_id:
                    problems.append(
                        f"{pj}: finding_id is {prosecutor.get('finding_id')!r}, expected {finding_id!r}"
                    )
                proposed = prosecutor.get("proposed_severity")
                if proposed not in SEVERITIES:
                    problems.append(
                        f"{pj}: proposed_severity {proposed!r} is not one of {sorted(SEVERITIES)}"
                    )

    if proposed not in SEVERITIES:
        proposed = record.get("severity_initial")
    required = required_skeptics(proposed)
    if minimum is not None:
        if minimum < 0:
            raise ValueError("--min must be >= 0")
        required = max(required, minimum)

    valid = 0
    seen_labels: set[str] = set()
    for path in skeptic_jsons(engagement, finding_id):
        before = len(problems)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            problems.append(f"{path}: invalid JSON: {exc.msg}")
            continue
        normalized, verdict_problems, warnings = normalize_skeptic_verdict(
            path, finding_id, data)
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        problems.extend(verdict_problems)
        if normalized is not None:
            label = normalized.get("label")
            if isinstance(label, str) and label in seen_labels:
                problems.append(f"{path}: duplicate skeptic label {label!r}")
            elif isinstance(label, str):
                seen_labels.add(label)
        if len(problems) == before and normalized is not None:
            valid += 1
            if normalized_out is not None:
                normalized_out.append(normalized)

    if len(skeptic_jsons(engagement, finding_id)) == 0:
        problems.append("no skeptic verdict files found (run the skeptics first)")
    if valid < required:
        problems.append(f"needs {required} valid skeptic pass(es); only {valid} valid present")
    return problems, proposed, valid, required


def _panel_invalid_message(finding_id: str, proposed: object, valid: int, required: int,
                           problems: list[str]) -> str:
    lines = [
        f"{finding_id}: panel INVALID ({valid} valid, required {required}, proposed {proposed})",
        *[f"  error: {problem}" for problem in problems],
        "  recovery: re-run the missing/failed pass under a fresh label (e.g. skeptic-a2); "
        "never reuse a label",
    ]
    return "\n".join(lines)


def cmd_check_panel(args: argparse.Namespace) -> int:
    """Validate a finding's structured prosecutor/skeptic panel before decide (issue #29 P1-5)."""
    engagement = args.engagement.resolve()
    fid = args.finding_id
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    rec = next((r for r in records if r.get("finding_id") == fid), None)
    if rec is None:
        print(f"error: finding {fid} not found in findings.jsonl", file=sys.stderr)
        return 1

    try:
        problems, proposed, valid, required = validate_panel(
            engagement, fid, rec, minimum=args.min)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if problems:
        print(_panel_invalid_message(fid, proposed, valid, required, problems))
        return 1

    print(f"{fid}: panel ok ({valid} valid, required {required}, proposed {proposed})")
    return 0


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    with open(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    Path(tmp).replace(path)


def cmd_skeptic_write(args: argparse.Namespace) -> int:
    """Single validated writer for a skeptic verdict (.md + .json) (issue #59)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "write a skeptic verdict")
    fid = args.finding_id
    label = args.label.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", label):
        raise SystemExit(
            "error: --label must start with a letter/digit and contain only letters, digits, '.', '_' or '-'")
    verdict = args.verdict
    reason = (args.reason or "").strip()
    if not reason:
        raise SystemExit("error: --reason must be non-empty")
    checked = [item.strip() for item in (args.checked or []) if item.strip()]

    records, warnings = load_findings(engagement)
    for w in warnings:
        if "findings/findings.jsonl not found" in w:
            continue
        print(f"warning: {w}", file=sys.stderr)
    if not any(r.get("finding_id") == fid for r in records):
        raise SystemExit(f"error: finding {fid} not found in findings.jsonl")

    if verdict == "stands":
        if args.well_evidenced:
            raise SystemExit("error: a 'stands' verdict must omit --well-evidenced")
        if args.closes_path is not None:
            raise SystemExit("error: a 'stands' verdict must leave closes_path null (omit --closes-path)")
        if not checked:
            raise SystemExit("error: a 'stands' verdict requires at least one --checked item")
        data = {
            "finding_id": fid,
            "label": label,
            "verdict": "stands",
            "closes_path": None,
            "checked": checked,
            "reason": reason,
        }
    else:
        well = bool(args.well_evidenced)
        closes = None if args.closes_path is None else args.closes_path == "true"
        if closes is not None and not well:
            raise SystemExit(
                "error: --closes-path is only meaningful with --well-evidenced on a 'refuted' verdict")
        data = {
            "finding_id": fid,
            "label": label,
            "verdict": "refuted",
            "well_evidenced": well,
            "closes_path": closes,
            "checked": checked,
            "reason": reason,
        }

    if fcntl is None:
        raise SystemExit("error: skeptic-write needs file locking (fcntl), unavailable on this platform")
    exploitation = engagement / "exploitation"
    exploitation.mkdir(parents=True, exist_ok=True)
    json_path = exploitation / f"{fid}.skeptic-{label}.json"
    md_path = exploitation / f"{fid}.skeptic-{label}.md"

    checked_lines = "\n".join(f"- {item}" for item in checked) if checked else "- (none)"
    defeating = reason if verdict == "refuted" else "not applicable (verdict stands)"
    if verdict == "stands":
        stand_checks = checked_lines
    else:
        stand_checks = "- not applicable (verdict refuted)"
    md_lines = [
        f"## Skeptic verdict (instance: {label})",
        f"**Verdict:** {verdict}",
        f"**Reasoning:** {reason}",
        f"**If refuted, the specific defeating fact:** {defeating}",
        "**If stands, what you checked and could not knock down:**",
        stand_checks,
    ]
    if verdict == "refuted" and checked:
        md_lines += ["", "**Checks performed:**", checked_lines]
    md_text = "\n".join(md_lines) + "\n"

    with open(exploitation / ".skeptic-write.lock", "w") as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        existing = [p for p in (json_path, md_path) if p.exists()]
        if existing and not args.force:
            raise SystemExit(
                f"error: skeptic label {label!r} already exists for {fid} ({json_path.name}); "
                "use a fresh label (e.g. skeptic-a2) or pass --force to overwrite")
        overwrote = bool(existing and args.force)
        if overwrote:
            for path in existing:
                shutil.copy2(path, path.with_name(path.name + ".bak"))
        _atomic_write_text(json_path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        _atomic_write_text(md_path, md_text)

    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    if overwrote:
        print(f"note: overwrote existing label {label!r}; previous files saved as *.bak")
    return 0


def _read_reservations(engagement: Path) -> list[dict]:
    res_path = engagement / "findings" / "reservations.jsonl"
    if not res_path.exists():
        return []
    out: list[dict] = []
    for raw in res_path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def _reservation_owner(engagement: Path) -> dict[str, str]:
    owners: dict[str, str] = {}
    for reservation in _read_reservations(engagement):
        owner = str(reservation.get("agent") or reservation.get("claimed_by") or "")
        for fid in reservation.get("ids", []):
            if owner:
                owners[str(fid)] = owner
    return owners


def cmd_collect(args: argparse.Namespace) -> int:
    """Merge findings/by-agent/*.jsonl into findings.jsonl atomically (issue #82)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "collect per-agent findings")
    if fcntl is None:
        raise SystemExit("error: `collect` needs file locking (fcntl), unavailable on this platform")

    findings_dir = engagement / "findings"
    by_agent_dir = findings_dir / "by-agent"
    if not by_agent_dir.is_dir():
        print("no findings/by-agent/ directory found; nothing to collect")
        return 0

    problems = 0
    collected = 0
    updated = 0
    skipped = 0

    def problem(where: str, message: str) -> None:
        nonlocal problems
        print(f"error: {where}: {message}", file=sys.stderr)
        problems += 1

    with open(findings_dir / ".collect.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existing_records, warnings = load_findings(engagement)
        for w in warnings:
            if "not found" not in w:
                print(f"warning: {w}", file=sys.stderr)
        existing_by_id = {
            str(rec.get("finding_id")): rec for rec in existing_records if rec.get("finding_id")
        }
        known_refs = load_known_ref_ids(discover_reference_dirs())
        owner_by_id = _reservation_owner(engagement)

        items: list[dict] = []
        for path in sorted(by_agent_dir.glob("*.jsonl")):
            writer = path.stem
            for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if not raw.strip():
                    continue
                where = f"findings/by-agent/{path.name}:{line_no}"
                try:
                    record = json.loads(raw)
                except json.JSONDecodeError as exc:
                    problem(where, f"agent={writer}: invalid JSON: {exc.msg}")
                    continue
                if not isinstance(record, dict):
                    problem(where, f"agent={writer}: line is not a JSON object")
                    continue
                report = Report()
                validate_record(record, where, engagement, known_refs, report)
                if report.warnings:
                    blocking, nonblocking = partition_warnings(report.warnings)
                    for warning in nonblocking:
                        print(f"warning: {where}: agent={writer}: {warning}", file=sys.stderr)
                    if blocking:
                        for warning in blocking:
                            problem(where, f"agent={writer}: {warning}")
                        continue
                if writer != "dynamic-runtime-verifier" \
                        and record.get("agent") != writer:
                    problem(
                        where,
                        f"agent={writer}: record agent {record.get('agent')!r} does not match "
                        f"the per-agent file name {writer!r}",
                    )
                    continue
                items.append({
                    "writer": writer, "path": path, "line_no": line_no, "where": where,
                    "record": record,
                })

        counts: dict[str, int] = {}
        for item in items:
            fid = str(item["record"].get("finding_id"))
            counts[fid] = counts.get(fid, 0) + 1
        for fid, count in counts.items():
            if count > 1:
                for item in items:
                    if str(item["record"].get("finding_id")) == fid:
                        problem(
                            item["where"],
                            f"agent={item['writer']}: finding_id collision {fid!r} appears "
                            f"{count} times across per-agent files",
                        )
                items = [item for item in items if str(item["record"].get("finding_id")) != fid]

        new_records: list[dict] = []
        updates: dict[str, dict] = {}
        for item in items:
            record = item["record"]
            writer = item["writer"]
            fid = str(record.get("finding_id"))
            where = item["where"]
            existing = existing_by_id.get(fid)
            if existing is not None:
                if record == existing:
                    skipped += 1
                    continue
                if writer == "dynamic-runtime-verifier":
                    merged = dict(existing)
                    merged_evidence = _union_evidence(
                        existing.get("evidence", []), record.get("evidence", []))
                    changed = merged_evidence != existing.get("evidence", [])
                    merged["evidence"] = merged_evidence
                    if record.get("reproduction_dynamic") not in (None, "") \
                            and record.get("reproduction_dynamic") != existing.get("reproduction_dynamic"):
                        merged["reproduction_dynamic"] = record.get("reproduction_dynamic")
                        changed = True
                    if changed:
                        updates[fid] = merged
                        updated += 1
                    else:
                        skipped += 1
                    continue
                problem(
                    where,
                    f"agent={writer}: finding_id collision {fid!r} already exists in "
                    "findings.jsonl with different content",
                )
                continue

            owner = owner_by_id.get(fid)
            allowed_owners = {writer, str(record.get("agent", ""))}
            if owner and owner not in allowed_owners:
                problem(
                    where,
                    f"agent={writer}: finding_id {fid!r} is reserved for {owner!r} "
                    "in reservations.jsonl (collision)",
                )
                continue
            new_records.append(record)
            existing_by_id[fid] = record

        if updates or new_records:
            records_to_save = [updates.get(str(r.get("finding_id")), r) for r in existing_records]
            records_to_save.extend(new_records)
            save_findings(engagement, records_to_save)
            collected = len(new_records)

    print(f"collected {collected} new, {updated} updated, {skipped} skipped; {problems} problem(s)")
    return 1 if problems else 0


def _claim(records: list[dict], reservations: list[dict], prefix: str, count: int, agent: str | None) -> tuple[list[str], dict]:
    """Compute the next `count` free IDs for a prefix, given findings + reservations."""
    used: set[int] = set()
    for r in records:
        fid = str(r.get("finding_id", ""))
        if fid.startswith(prefix + "-"):
            tail = fid.rsplit("-", 1)[-1]
            if tail.isdigit():
                used.add(int(tail))
    for res in reservations:
        for fid in res.get("ids", []):
            s = str(fid)
            if s.startswith(prefix + "-"):
                tail = s.rsplit("-", 1)[-1]
                if tail.isdigit():
                    used.add(int(tail))
    nxt = (max(used) + 1) if used else 1
    ids = [f"{prefix}-{nxt + i:03d}" for i in range(count)]
    return ids, {"prefix": prefix, "agent": agent, "ids": ids, "count": count}


def cmd_claim(args: argparse.Namespace) -> int:
    """Atomically reserve finding ids for a <PLATFORM>-<DOMAIN> prefix."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "allocate finding ids")
    prefix = args.prefix.upper()
    if not re.match(r"^(AND|IOS|BOTH)-[A-Z0-9]{2,6}$", prefix):
        raise SystemExit(f"error: prefix must be <PLATFORM>-<DOMAIN>, e.g. AND-ADV or BOTH-OAU (got {prefix!r})")

    if fcntl is None:
        raise SystemExit("error: `claim` needs file locking (fcntl), unavailable on this platform")

    findings_dir = engagement / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)
    res_path = findings_dir / "reservations.jsonl"

    with open(findings_dir / ".id-alloc.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        records, warnings = load_findings(engagement)
        reservations: list[dict] = []
        if res_path.exists():
            for raw in res_path.read_text(encoding="utf-8").splitlines():
                if not raw.strip():
                    continue
                try:
                    reservations.append(json.loads(raw))
                except json.JSONDecodeError:
                    continue
        owner = args.for_agent or args.agent
        ids, reservation = _claim(records, reservations, prefix, args.count, owner)
        if args.for_agent and args.agent and args.agent != args.for_agent:
            reservation["claimed_by"] = args.agent
        with open(res_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(reservation) + "\n")

    for w in warnings:
        if "findings/findings.jsonl not found" in w:
            continue  # a fresh engagement legitimately has no findings yet
        print(f"warning: {w}", file=sys.stderr)
    for i in ids:
        print(i)
    return 0


def _decide(records: list[dict], engagement: Path, fid: str, severity_override: str | None) -> tuple[dict, str]:
    """Apply the severity-rating.md decision rule. Returns (record, reason)."""
    rec = next((r for r in records if r.get("finding_id") == fid), None)
    if rec is None:
        raise SystemExit(f"error: finding {fid} not found in findings.jsonl")
    if rec.get("status") in TERMINAL:
        raise SystemExit(f"error: {fid} already terminal ({rec.get('status')})")

    # Issue #58: decide shares the check-panel validation gate. No terminal
    # status is written from an incomplete or malformed panel.
    normalized: list[dict] = []
    problems, proposed, valid, required = validate_panel(
        engagement, fid, rec, normalized_out=normalized)
    if problems:
        raise SystemExit("error: " + _panel_invalid_message(
            fid, proposed, valid, required, problems))

    prosecutor = read_json(prosecutor_json(engagement, fid)) or {}
    proposed = prosecutor.get("proposed_severity") or rec.get("severity_initial")
    gate = required_skeptics(proposed)

    verdicts = sorted(normalized, key=lambda v: v.get("label", ""))
    n = len(verdicts)
    refuted_well = [v for v in verdicts if v.get("verdict") == "refuted" and v.get("well_evidenced")]
    stands_checked = [v for v in verdicts if v.get("verdict") == "stands" and v.get("checked")]
    all_refuted_unproven = (
        all(v.get("verdict") == "refuted" for v in verdicts)
        and not any(v.get("well_evidenced") for v in verdicts)
    )

    has_dynamic = any(e.get("type") == "dynamic" for e in rec.get("evidence", []))
    static_unambiguous = bool(prosecutor.get("static_unambiguous"))
    evidence_bar_met = has_dynamic or static_unambiguous

    final_severity = severity_override or proposed
    if final_severity not in SEVERITIES:
        raise SystemExit(f"error: invalid severity {final_severity!r}")

    if refuted_well:
        closing = next((v for v in refuted_well if v.get("closes_path")), None)
        if closing:
            status = "false-positive"
            reason = "well-evidenced refutation closed the path: " + (closing.get("reason") or "(no detail)")
        else:
            status = "potential"
            reason = "well-evidenced refutation raised doubt without fully closing the path"
    elif all_refuted_unproven:
        status = "potential"
        reason = "all skeptics refuted but none was well-evidenced"
    elif stands_checked and evidence_bar_met:
        if n < gate:
            status = "potential"
            if gate == 3:
                reason = f"critical/high needs 3 skeptic passes; only {n} present"
            else:
                reason = f"needs {gate} skeptic passes; only {n} valid present"
        else:
            status = "confirmed"
            reason = f"{len(stands_checked)}/{n} skeptic(s) stands with specific checks, evidence bar met, no well-evidenced refutation"
    else:
        status = "potential"
        if not evidence_bar_met:
            reason = "evidence bar not met (no dynamic evidence and static proof not marked unambiguous)"
        else:
            reason = "no skeptic returned a stands verdict with specific checks"

    rec["status"] = status
    rec["final_severity"] = final_severity
    rec["final_rating_reason"] = reason
    return rec, reason


def cmd_decide(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "write a panel decision")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    fid = args.finding_id
    prior = next((r for r in records if r.get("finding_id") == fid), None)
    prev_status = prior.get("status") if prior else None
    prev_severity = prior.get("final_severity") if prior else None
    prev_reason = prior.get("final_rating_reason") if prior else None
    fp_changes = panel_fingerprint_changes(engagement, prior) if prior else []
    if fp_changes:
        print(f"warning: {fid}: panel files changed since the last decision "
              f"({', '.join(fp_changes)}); re-deciding from the current panel")

    rec, reason = _decide(records, engagement, fid, args.severity)
    fingerprint = current_panel_fingerprint(engagement, fid)

    print(f"{fid}: {rec['status']} / {rec['final_severity']}")
    print(f"  reason: {reason}")

    if args.dry_run:
        print("  [dry-run] no write")
        return 0

    rec["panel_fingerprint"] = fingerprint
    save_findings(engagement, records)
    append_history(
        engagement, fid, "decide",
        from_status=prev_status, to_status=rec.get("status"),
        from_severity=prev_severity, to_severity=rec.get("final_severity"),
        from_rating_reason=prev_reason, to_rating_reason=rec.get("final_rating_reason"),
        reason=reason, actor=getattr(args, "actor", "orchestrator"),
    )
    print("  wrote status / final_severity / final_rating_reason")
    if _record_panel_if_ready(engagement, records, "orchestrator"):
        print("  recorded phase 'panel' done (by: orchestrator)")
    elif phase_states(engagement).get("panel", {}).get("state") != "done":
        status = build_panel_status(engagement, records)
        print(f"  note: phase 'panel' not recorded yet ({status['pending_count']} pending candidate(s), "
              f"{status['invalid_count']} invalid panel(s))")
    return 0


def cmd_reopen(args: argparse.Namespace) -> int:
    """Move a terminal finding back to under-review, recording history (issue #61)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "reopen a terminal finding")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    fid = args.finding_id
    rec = next((r for r in records if r.get("finding_id") == fid), None)
    if rec is None:
        raise SystemExit(f"error: finding {fid} not found in findings.jsonl")
    if rec.get("status") not in TERMINAL:
        raise SystemExit(
            f"error: {fid} is {rec.get('status')}; reopen only applies to terminal findings")
    reason = (args.reason or "").strip()
    if not reason:
        raise SystemExit("error: --reason must be non-empty")

    old_status = rec.get("status")
    old_severity = rec.get("final_severity")
    old_reason = rec.get("final_rating_reason")
    if args.dry_run:
        print(f"[dry-run] would reopen {fid}: {old_status}/{old_severity} -> under-review")
        return 0

    rec["status"] = "under-review"
    rec["final_severity"] = None
    rec["final_rating_reason"] = None
    save_findings(engagement, records)
    append_history(
        engagement, fid, "reopen",
        from_status=old_status, to_status="under-review",
        from_severity=old_severity, to_severity=None,
        from_rating_reason=old_reason, to_rating_reason=None,
        reason=reason, actor=getattr(args, "actor", "orchestrator"),
    )
    print(f"reopened {fid}: {old_status}/{old_severity} -> under-review")
    return 0


def cmd_revise(args: argparse.Namespace) -> int:
    """Revise final_severity/final_rating_reason of a terminal finding (issue #61)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "revise a terminal finding")
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    fid = args.finding_id
    rec = next((r for r in records if r.get("finding_id") == fid), None)
    if rec is None:
        raise SystemExit(f"error: finding {fid} not found in findings.jsonl")
    if rec.get("status") not in TERMINAL:
        raise SystemExit(
            f"error: {fid} is {rec.get('status')}; revise only applies to terminal findings")
    reason = (args.reason or "").strip()
    if not reason:
        raise SystemExit("error: --reason must be non-empty")
    new_severity = args.severity if args.severity is not None else rec.get("final_severity")
    if new_severity not in SEVERITIES:
        raise SystemExit(
            f"error: severity {new_severity!r} is not one of {sorted(SEVERITIES)}")
    old_severity = rec.get("final_severity")
    old_reason = rec.get("final_rating_reason")
    if args.dry_run:
        print(f"[dry-run] would revise {fid}: {old_severity} -> {new_severity}")
        return 0

    rec["final_severity"] = new_severity
    rec["final_rating_reason"] = reason
    save_findings(engagement, records)
    append_history(
        engagement, fid, "revise",
        from_status=rec.get("status"), to_status=rec.get("status"),
        from_severity=old_severity, to_severity=new_severity,
        from_rating_reason=old_reason, to_rating_reason=reason,
        reason=reason, actor=getattr(args, "actor", "orchestrator"),
    )
    print(f"revised {fid}: severity {old_severity} -> {new_severity}")
    return 0


def cmd_consolidate(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, "consolidate panel transcripts")
    fid = args.finding_id

    pmd = prosecutor_md(engagement, fid)
    if not pmd.exists():
        raise SystemExit(f"error: {pmd} not found (prosecutor has not written its case)")

    parts = [pmd.read_text(encoding="utf-8").rstrip()]
    for smd in skeptic_mds(engagement, fid):
        parts.append(smd.read_text(encoding="utf-8").rstrip())

    records, warnings = load_findings(engagement)
    rec = next((r for r in records if r.get("finding_id") == fid), None)
    if rec and rec.get("status") in TERMINAL:
        decision = (
            f"\n\n## Orchestrator decision\n"
            f"**Status:** {rec.get('status')}\n\n"
            f"**Final severity:** {rec.get('final_severity')}\n\n"
            f"**Reason:** {rec.get('final_rating_reason') or ''}\n"
        )
        parts.append(decision)

    out = "\n\n---\n\n".join(parts).rstrip() + "\n"

    if args.dry_run:
        print(f"[dry-run] would write {pmd} ({len(out)} bytes)")
        return 0

    pmd.write_text(out, encoding="utf-8")
    print(f"wrote consolidated transcript to {pmd}")
    if rec and rec.get("status") in TERMINAL and _record_panel_if_ready(
            engagement, records, "orchestrator"):
        print("recorded phase 'panel' done (by: orchestrator)")
    return 0


def cmd_phase(args: argparse.Namespace) -> int:
    """Record a pipeline phase in findings/phases.jsonl (issue #13 ledger)."""
    engagement = args.engagement.resolve()
    ensure_authorized(engagement, f"record phase '{args.phase}'")
    if not valid_phase(args.phase):
        print(f"error: unknown phase '{args.phase}' (one of: {', '.join(PHASES)}, or prepass:<bundle>)",
              file=sys.stderr)
        return 2
    if getattr(args, "start", False) and getattr(args, "done", False):
        print("error: choose --start or --done, not both", file=sys.stderr)
        return 2
    state = "start" if args.start else "done"
    by = args.by or "orchestrating-session"
    meta_data = None
    meta_rel = None
    meta_sha = None
    if args.phase.startswith("prepass:") and state == "done":
        bundle = args.phase.split(":", 1)[1]
        meta_arg = getattr(args, "meta", None)
        bundle_meta = (BUNDLES.get(bundle) or {}).get("meta")
        if bundle_meta is None and bundle == "manifest-plist":
            bundle_meta = "manifest-plist.meta.json"
        candidate = Path(meta_arg) if meta_arg else (
            engagement / "findings" / bundle_meta if bundle_meta else None)
        if candidate is not None and not candidate.is_absolute() and not candidate.exists():
            alt = engagement / candidate
            if alt.exists():
                candidate = alt
        if candidate is None or not candidate.exists():
            print(f"error: prepass phase '{args.phase}' requires --meta <meta.json> "
                  "(or the bundle's default findings/*.meta.json)", file=sys.stderr)
            return 2
        try:
            meta_data = json.loads(candidate.read_text(encoding="utf-8"))
            meta_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read --meta {candidate}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(meta_data, dict):
            print("error: --meta must contain a JSON object", file=sys.stderr)
            return 2
        try:
            meta_rel = candidate.resolve().relative_to(engagement.resolve()).as_posix()
        except ValueError:
            meta_rel = str(candidate.resolve())
    if args.phase == "panel" and state == "done":
        records, warnings = load_findings(engagement)
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        status = build_panel_status(engagement, records)
        if not status["ready"]:
            print(
                "error: refusing to record phase 'panel' done: "
                f"{status['pending_count']} pending candidate(s), "
                f"{status['invalid_count']} invalid panel(s)",
                file=sys.stderr,
            )
            if status["pending_candidates"]:
                print("  pending candidates: " + ", ".join(status["pending_candidates"]),
                      file=sys.stderr)
            if status["invalid_panels"]:
                print("  invalid panels: " + ", ".join(status["invalid_panels"]),
                      file=sys.stderr)
            print("  finish the panel (decide/shortcut), then record the phase "
                  "(orchestrate.py phase <engagement>/ panel --done --by orchestrator)",
                  file=sys.stderr)
            return 1
    if args.phase == "report" and state == "done":
        model_path = engagement / "findings" / "report-model.json"
        if not model_path.exists():
            print("error: refusing to record phase 'report' done: findings/report-model.json "
                  "missing (run scripts/build_report_model.py and scripts/render_report.py, "
                  "then scripts/verify_report.py)", file=sys.stderr)
            return 1
        from verify_report import verify as verify_report_against_model
        report_problems = verify_report_against_model(engagement / "report", model_path)
        if report_problems:
            print("error: refusing to record phase 'report' done: the report does not match "
                  "findings/report-model.json", file=sys.stderr)
            for problem in report_problems:
                print(f"  {problem}", file=sys.stderr)
            return 1
    if args.phase == "recon-triage" and state == "done" and "mobile-recon-triage" not in by:
        print("warning: recon-triage recorded as done by someone other than the mobile-recon-triage "
              "agent; an orchestrator-authored target-profile is a coverage gap (issue #13)",
              file=sys.stderr)
    record_phase(engagement, args.phase, by, state, meta=meta_data,
                 meta_path=meta_rel, meta_sha256=meta_sha)
    extra = ""
    if meta_data is not None:
        extra = (f" [input_mode={meta_data.get('input_mode', meta_data.get('manifest_mode', '?'))}, "
                 f"warnings={len(meta_data.get('warnings', []) or [])}]")
    print(f"recorded phase '{args.phase}' {state} (by: {by}){extra}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    engagement = args.engagement.resolve()
    records, warnings = load_findings(engagement)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    problems = 0
    if scope_basis(parse_scope(engagement)) is None:
        print(
            "error: no valid authorization record: scope.md is missing or its "
            "Authorization line is not one of own-app|engagement|ctf (SKILL.md Step 0)"
        )
        problems += 1

    seen: set[str] = set()
    for r in records:
        fid = r.get("finding_id", "?")
        status = r.get("status")
        if fid in seen:
            print(f"error: duplicate finding_id {fid}")
            problems += 1
        seen.add(fid)

        if status in TERMINAL:
            changed_files = panel_fingerprint_changes(engagement, r)
            if changed_files:
                print(f"warning: {fid} panel files changed after the decision "
                      f"({', '.join(changed_files)}); reopen and re-decide")
                problems += 1
        if status in TERMINAL and status != "informational":
            if not (prosecutor_json(engagement, fid).exists() or prosecutor_md(engagement, fid).exists()):
                print(f"warning: {fid} is {status} but has no prosecutor transcript")
                problems += 1
            if status == "confirmed":
                sev = r.get("final_severity") or r.get("severity_initial")
                need = required_skeptics(sev)
                got = len(skeptic_jsons(engagement, fid))
                if got < need:
                    print(f"warning: {fid} confirmed with {got} skeptic(s), expected {need}")
                    problems += 1
                has_dynamic = any(e.get("type") == "dynamic" for e in r.get("evidence", []))
                has_justified_static = any(
                    e.get("type") == "static" and str(e.get("notes", "")).strip()
                    for e in r.get("evidence", [])
                )
                if not (has_dynamic or has_justified_static):
                    print(f"warning: {fid} confirmed without dynamic evidence or a static justification")
                    problems += 1
        if status == "candidate":
            print(f"note: {fid} still candidate (not yet handed to the panel)")

    if getattr(args, "coverage", False):
        problems += _validate_coverage(engagement, records)

    print(f"checked {len(records)} record(s); {problems} problem(s)")
    return 0 if problems == 0 else 1


def _validate_coverage(engagement: Path, records: list[dict]) -> int:
    """issue #13: a full-audit engagement must have actually run the static phases."""
    fields = parse_scope(engagement) or {}
    coverage = (fields.get("coverage") or "full-audit").strip()
    dynamic = (fields.get("dynamic testing") or "none").strip()
    problems = 0

    if coverage != "full-audit":
        print(f"note: scope.md says Coverage: {coverage}; phase-coverage checks skipped")
        return problems

    states = phase_states(engagement)
    preflight = read_json(engagement / "preflight.json")

    recon = states.get("recon-triage", {})
    if recon.get("state") != "done" or "mobile-recon-triage" not in str(recon.get("by", "")):
        print("error: Phase 1 recon-triage not recorded as run by the mobile-recon-triage agent "
              "(record with: orchestrate.py phase <engagement>/ recon-triage --done --by mobile-recon-triage)")
        problems += 1

    if states.get("preflight", {}).get("state") != "done":
        print("error: Phase 1b preflight not recorded as run "
              "(scripts/preflight.py <artifact> --engagement <engagement>/; then "
              "orchestrate.py phase <engagement>/ preflight --done --by scripts/preflight.py)")
        problems += 1

    if states.get("taint-prepass", {}).get("state") != "done":
        print("error: taint pre-pass not recorded as run (mandatory for a full audit; "
              "taint_engine.py scan <src-dir> <engagement>/; then orchestrate.py phase <engagement>/ "
              "taint-prepass --done --by scripts/taint_engine.py)")
        problems += 1

    if preflight is None:
        print("error: preflight.json missing — Phase 2 routing cannot be verified (run scripts/preflight.py)")
        return problems + 1

    if preflight.get("allow_missing"):
        print("warning: preflight ran with --allow-missing; this is a degraded run and the report "
              "must say so (missing: " + ", ".join(preflight.get("missing_required", [])) + ")")

    routing = preflight.get("routing", {})
    ran_specialists = {str(rec.get("by", "")) for rec in read_phases(engagement)
                       if rec.get("phase") == "specialists" and rec.get("state") == "done"}
    missing = [a for a in routing.get("required", []) if a not in ran_specialists]
    if missing:
        print("error: REQUIRED specialists never recorded as run (issue #13):")
        for a in missing:
            print(f"  - {a}  (record with: orchestrate.py phase <engagement>/ specialists --done --by {a})")
        problems += 1

    panel_status = build_panel_status(engagement, records)
    if panel_status["pending_count"]:
        print(f"error: Phase 4 panel still has {panel_status['pending_count']} pending candidate(s) "
              f"for a full audit: {', '.join(panel_status['pending_candidates'])} "
              "(run decide/shortcut, then: orchestrate.py phase <engagement>/ panel --done --by orchestrator)")
        problems += 1
    if panel_status["invalid_count"]:
        print(f"error: Phase 4 panel has {panel_status['invalid_count']} invalid panel(s): "
              f"{', '.join(panel_status['invalid_panels'])} "
              "(fix or reopen + re-decide; check: orchestrate.py panel-status <engagement>/)")
        problems += 1

    for bundle in declared_bundles(scope_path(engagement)):
        phase_name = f"prepass:{bundle}"
        state = states.get(phase_name, {})
        entry = BUNDLES.get(bundle, {})
        script = entry.get("prepass", "<prepass>.py")
        meta_file = f"findings/{entry.get('meta', '<meta>.json')}"
        if state.get("state") != "done":
            print(f"error: bundle '{bundle}' is declared in scope.md but its pre-pass is not recorded "
                  f"(record with: orchestrate.py phase <engagement>/ {phase_name} --by scripts/{script} "
                  f"--meta {meta_file})")
            problems += 1
            continue
        meta_path = state.get("meta_path")
        if meta_path:
            current_path = Path(meta_path)
            if not current_path.is_absolute():
                current_path = engagement / current_path
            if not current_path.exists():
                print(f"error: bundle '{bundle}' pre-pass meta file missing: {meta_path} (stale record)")
                problems += 1
            else:
                current_sha = hashlib.sha256(current_path.read_bytes()).hexdigest()
                if state.get("meta_sha256") and current_sha != state.get("meta_sha256"):
                    print(f"error: bundle '{bundle}' pre-pass meta changed after it was recorded "
                          f"(stale record); re-run the pre-pass and record {phase_name} again")
                    problems += 1

    platform = str(preflight.get("platform") or "").lower()
    if platform in {"android", "ios", "both"}:
        base_phase = "prepass:manifest-plist"
        base_state = states.get(base_phase, {})
        if base_state.get("state") != "done":
            print("error: base manifest/plist pre-pass not recorded for a full audit "
                  f"(record with: orchestrate.py phase <engagement>/ {base_phase} "
                  "--by scripts/manifest_plist_scan.py --meta findings/manifest-plist.meta.json)")
            problems += 1
        else:
            base_meta_path = base_state.get("meta_path")
            if base_meta_path:
                current_path = Path(base_meta_path)
                if not current_path.is_absolute():
                    current_path = engagement / current_path
                if not current_path.exists():
                    print(f"error: base pre-pass meta file missing: {base_meta_path} (stale record)")
                    problems += 1
                else:
                    current_sha = hashlib.sha256(current_path.read_bytes()).hexdigest()
                    if base_state.get("meta_sha256") and current_sha != base_state.get("meta_sha256"):
                        print("error: base pre-pass meta changed after it was recorded (stale record); "
                              "re-run the pre-pass and record prepass:manifest-plist again")
                        problems += 1

    if platform in {"android", "both"}:
        rs_phase = "prepass:request-signing"
        rs_state = states.get(rs_phase, {})
        if rs_state.get("state") != "done":
            print("error: request-signing crypto pre-pass not recorded for an Android full audit "
                  "(record with: orchestrate.py phase <engagement>/ prepass:request-signing "
                  "--by scripts/request_signing_scan.py --meta findings/request-signing.meta.json)")
            problems += 1
        else:
            rs_meta_path = rs_state.get("meta_path")
            if rs_meta_path:
                current_path = Path(rs_meta_path)
                if not current_path.is_absolute():
                    current_path = engagement / current_path
                if not current_path.exists():
                    print(f"error: request-signing pre-pass meta file missing: {rs_meta_path} (stale record)")
                    problems += 1
                else:
                    current_sha = hashlib.sha256(current_path.read_bytes()).hexdigest()
                    if rs_state.get("meta_sha256") and current_sha != rs_state.get("meta_sha256"):
                        print("error: request-signing pre-pass meta changed after it was recorded "
                              "(stale record); re-run the pre-pass and record prepass:request-signing again")
                        problems += 1

    if states.get("panel", {}).get("state") != "done":
        print("error: Phase 4 panel not recorded for a full audit (decide records it automatically; "
              "or record with: orchestrate.py phase <engagement>/ panel --done --by orchestrator)")
        problems += 1

    if states.get("report", {}).get("state") != "done":
        report_dir = engagement / "report"
        report_files = sorted(report_dir.glob("final-report.*")) if report_dir.exists() else []
        if report_files:
            print("error: Phase 5 report file(s) exist but no 'report' ledger row "
                  "(record with: orchestrate.py phase <engagement>/ report --done --by orchestrator)")
            problems += 1
        else:
            print("warning: Phase 5 report not recorded yet (after report-synthesizer returns, record with: "
                  "orchestrate.py phase <engagement>/ report --done --by orchestrator)")

    if dynamic in ("adb", "adb+mcp") and states.get("dynamic", {}).get("state") != "done":
        print("warning: dynamic testing is enabled but the dynamic phase is not recorded; "
              "if the device was unavailable, the report's Appendix C must say so explicitly")

    orchestrator_authored = [r.get("finding_id") for r in records
                             if str(r.get("agent", "")).lower().startswith("orchestrator")]
    if orchestrator_authored:
        print("warning: findings authored by the orchestrator instead of a specialist agent "
              f"({', '.join(orchestrator_authored)}); Phase 2 coverage is not what a full audit promises")

    print(f"coverage: {'ok' if problems == 0 else 'GAPS'} "
          f"(stack={preflight.get('primary_stack', '?')}, required={len(routing.get('required', []))}, "
          f"recorded={len(ran_specialists)})")
    return problems


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

SELF_TESTS = [
    # (name, proposed_severity, static_unambiguous, has_dynamic, verdicts, expected_status)
    ("2/2 stands + dynamic -> confirmed (medium needs 2)",
     "medium", False, True,
     [{"verdict": "stands", "closes_path": None, "checked": ["x"]},
      {"verdict": "stands", "closes_path": None, "checked": ["y"]}],
     "confirmed"),
    ("3/3 stands + dynamic -> confirmed (high needs 3)",
     "high", False, True,
     [{"verdict": "stands", "closes_path": None, "checked": ["x"]},
      {"verdict": "stands", "closes_path": None, "checked": ["y"]},
      {"verdict": "stands", "closes_path": None, "checked": ["z"]}],
     "confirmed"),
    ("2/2 stands + no dynamic + static ambiguous -> potential",
     "medium", False, False,
     [{"verdict": "stands", "closes_path": None, "checked": ["x"]},
      {"verdict": "stands", "closes_path": None, "checked": ["y"]}],
     "potential"),
    ("static marked unambiguous + 2 stands -> confirmed",
     "medium", True, False,
     [{"verdict": "stands", "closes_path": None, "checked": ["x"]},
      {"verdict": "stands", "closes_path": None, "checked": ["y"]}],
     "confirmed"),
    ("well-evidenced refuted that closes path -> false-positive",
     "medium", False, True,
     [{"verdict": "refuted", "well_evidenced": True, "closes_path": True, "reason": "sanitizer is exact-match"},
      {"verdict": "stands", "closes_path": None, "checked": ["x"]}],
     "false-positive"),
    ("well-evidenced refuted that only raises doubt -> potential",
     "medium", False, True,
     [{"verdict": "refuted", "well_evidenced": True, "closes_path": False, "reason": "precondition unverified"},
      {"verdict": "stands", "closes_path": None, "checked": ["x"]}],
     "potential"),
    ("all refuted but none well-evidenced -> potential",
     "medium", False, True,
     [{"verdict": "refuted", "well_evidenced": False, "closes_path": None, "reason": "vague"},
      {"verdict": "refuted", "well_evidenced": False, "closes_path": None, "reason": "vague"}],
     "potential"),
]


def run_self_test() -> int:
    failures = 0
    for name, sev, static_unamb, has_dynamic, verdicts, expected in SELF_TESTS:
        with tempfile.TemporaryDirectory() as tmp:
            eng = Path(tmp) / "engagement-selftest"
            (eng / "findings").mkdir(parents=True)
            (eng / "exploitation").mkdir(parents=True)
            fid = "AND-TST-001"
            rec = {
                "finding_id": fid, "status": "under-review", "severity_initial": sev,
                "evidence": [{"type": "dynamic"}] if has_dynamic else [{"type": "static", "notes": ""}],
            }
            (eng / "findings" / "findings.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
            (eng / "exploitation" / f"{fid}.prosecutor.json").write_text(
                json.dumps({"finding_id": fid, "proposed_severity": sev,
                            "static_unambiguous": static_unamb}), encoding="utf-8")
            for i, v in enumerate(verdicts, 1):
                v = dict(v, finding_id=fid, label=str(i))
                (eng / "exploitation" / f"{fid}.skeptic-{i}.json").write_text(
                    json.dumps(v), encoding="utf-8")
            records, _ = load_findings(eng)
            rec_out, _ = _decide(records, eng, fid, None)
            ok = rec_out["status"] == expected
            print(f"self-test [{'ok' if ok else 'FAIL'}] {name}: got {rec_out['status']}, expected {expected}")
            if not ok:
                failures += 1

    # P0-2 (issue #29): an unparseable skeptic verdict is a hard error; it may
    # neither shrink the panel nor be dropped while a status gets written.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-bad-skeptic"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        fid = "AND-TST-002"
        (eng / "findings" / "findings.jsonl").write_text(json.dumps({
            "finding_id": fid, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        }) + "\n", encoding="utf-8")
        (eng / "exploitation" / f"{fid}.prosecutor.json").write_text(
            json.dumps({"finding_id": fid, "proposed_severity": "medium",
                        "static_unambiguous": False}), encoding="utf-8")
        (eng / "exploitation" / f"{fid}.skeptic-a.json").write_text(
            json.dumps({"finding_id": fid, "label": "a", "verdict": "stands",
                        "closes_path": None, "checked": ["x"]}),
            encoding="utf-8")
        (eng / "exploitation" / f"{fid}.skeptic-b.json").write_text("{not valid json", encoding="utf-8")

        try:
            cmd_decide(argparse.Namespace(engagement=eng, finding_id=fid, severity=None, dry_run=False))
            raised = False
        except SystemExit as exc:
            raised = "invalid JSON" in str(exc)
        after, _ = load_findings(eng)
        ok = raised and bool(after) and after[0].get("status") == "under-review"
        print(f"self-test [{'ok' if ok else 'FAIL'}] decide fails loudly on an unparseable skeptic verdict and writes no status")
        if not ok:
            failures += 1

    # P0-3 (issue #29): explicit near-duplicate merge for records the
    # fingerprint cannot collide (different component/sink/ref_ids).
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-merge"
        (eng / "findings").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        save_findings(eng, [
            {"finding_id": "AND-MRG-001", "status": "candidate",
             "agent": "webview-security-auditor",
             "component": "com.example.app.WebActivity", "sink": "loadUrl",
             "ref_ids": ["WEB-01"], "severity_initial": "medium",
             "evidence": [{"type": "static", "artifact": "findings/evidence/AND-MRG-001/a.txt"}],
             "notes": ""},
            {"finding_id": "AND-MRG-002", "status": "candidate",
             "agent": "taint-flow-analyst",
             "component": "AuthBridge", "sink": "getToken exposed to JS",
             "ref_ids": ["TNT-02"], "severity_initial": "high",
             "evidence": [{"type": "dynamic", "artifact": "findings/evidence/AND-MRG-002/b.txt"}],
             "notes": ""},
        ])
        cmd_merge(argparse.Namespace(
            engagement=eng, canonical_id="AND-MRG-001", dup_ids=["AND-MRG-002"],
            reason="same JS bridge root cause described by two specialists", dry_run=False))
        merged, _ = load_findings(eng)
        by_id = {r["finding_id"]: r for r in merged}
        canonical, dup = by_id["AND-MRG-001"], by_id["AND-MRG-002"]
        ok = (dup.get("status") == "informational"
              and dup.get("merged_into") == "AND-MRG-001"
              and dup.get("final_rating_reason") ==
              "merged into AND-MRG-001 (same JS bridge root cause described by two specialists)"
              and canonical.get("ref_ids") == ["TNT-02", "WEB-01"]
              and len(canonical.get("evidence", [])) == 2
              and canonical.get("severity_initial") == "high"
              and "merged AND-MRG-002 into AND-MRG-001" in canonical.get("notes", "")
              and "merged into AND-MRG-001" in dup.get("notes", ""))
        print(f"self-test [{'ok' if ok else 'FAIL'}] merge unions ref_ids/evidence and marks the dup informational with its reason")
        if not ok:
            failures += 1

        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=False))
        ok = rc == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] merge keeps validate clean")
        if not ok:
            failures += 1

        # A terminal finding already has a decision; merge must not overwrite it.
        save_findings(eng, [
            {"finding_id": "AND-MRG-003", "status": "confirmed", "severity_initial": "high",
             "final_severity": "high"},
            {"finding_id": "AND-MRG-004", "status": "candidate", "severity_initial": "medium"},
        ])
        try:
            cmd_merge(argparse.Namespace(
                engagement=eng, canonical_id="AND-MRG-004", dup_ids=["AND-MRG-003"],
                reason="test", dry_run=False))
            refused = False
        except SystemExit:
            refused = True
        print(f"self-test [{'ok' if refused else 'FAIL'}] merge refuses to overwrite a terminal finding")
        if not refused:
            failures += 1

    # claim self-test
    recs = [{"finding_id": "AND-ADV-001"}, {"finding_id": "AND-ADV-002"}]
    resvs = [{"ids": ["AND-ADV-003"]}]
    ids, _ = _claim(recs, resvs, "AND-ADV", 2, "network-backend-auditor")
    expected_ids = ["AND-ADV-004", "AND-ADV-005"]
    ok = ids == expected_ids
    print(f"self-test [{'ok' if ok else 'FAIL'}] claim next-free (skips findings + reservations): got {ids}, expected {expected_ids}")
    if not ok:
        failures += 1

    # P1-9 (issue #29): a fresh engagement claims quietly and per specialist range.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-claim"
        (eng / "findings").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            cmd_claim(argparse.Namespace(
                engagement=eng, prefix="AND-ADV", count=2, agent=None,
                for_agent="android-ipc-ui-auditor"))
            cmd_claim(argparse.Namespace(
                engagement=eng, prefix="AND-ADV", count=2, agent=None,
                for_agent="resilience-anti-tamper-auditor"))
            cmd_claim(argparse.Namespace(
                engagement=eng, prefix="AND-ADV", count=1, agent="orchestrator",
                for_agent="webview-security-auditor"))
        reservations = [
            json.loads(line)
            for line in (eng / "findings" / "reservations.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        ok = (stderr.getvalue() == ""
              and reservations[0].get("agent") == "android-ipc-ui-auditor"
              and reservations[0].get("ids") == ["AND-ADV-001", "AND-ADV-002"]
              and reservations[1].get("agent") == "resilience-anti-tamper-auditor"
              and reservations[1].get("ids") == ["AND-ADV-003", "AND-ADV-004"]
              and reservations[2].get("agent") == "webview-security-auditor"
              and reservations[2].get("claimed_by") == "orchestrator"
              and reservations[2].get("ids") == ["AND-ADV-005"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] claim is quiet on a fresh engagement and records per-range ownership (--for)")
        if not ok:
            failures += 1

    # authorization-gate self-tests
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-auth"
        args = argparse.Namespace(
            engagement=eng, basis="own-app", target="com.example.app",
            detail="I own this app, it is my team's production build",
            in_scope=None, out_of_scope=None, destructive=None, force=False,
            coverage="full-audit", concern=None,
            dynamic="none", mcp_tools=None, mcp_available=None,
        )
        cmd_authorize(args)
        fields = parse_scope(eng)
        ok = fields is not None and fields.get("target") == "com.example.app" \
            and scope_basis(fields) == "own-app" \
            and fields.get("coverage") == "full-audit" \
            and fields.get("dynamic testing") == "none" \
            and fields.get("mcp tools for dynamic phase") == "n/a"
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize writes a parseable, valid scope.md (incl. Coverage: full-audit)")
        if not ok:
            failures += 1

        try:
            cmd_authorize(args)
            ok = False
        except SystemExit:
            ok = True
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize refuses to overwrite without --force")
        if not ok:
            failures += 1

        args.force = True
        try:
            cmd_authorize(args)
            ok = scope_basis(parse_scope(eng)) == "own-app"
        except SystemExit:
            ok = False
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize --force overwrites the record")
        if not ok:
            failures += 1

        noauth = Path(tmp) / "engagement-noauth"
        try:
            ensure_authorized(noauth, "allocate finding ids")
            ok = False
        except SystemExit:
            ok = True
        print(f"self-test [{'ok' if ok else 'FAIL'}] guard refuses an engagement without scope.md")
        if not ok:
            failures += 1

        badbasis = Path(tmp) / "engagement-badbasis"
        badbasis.mkdir()
        scope_path(badbasis).write_text(
            "# Scope\n- Authorization: maybe\n- Target: x\n", encoding="utf-8")
        try:
            ensure_authorized(badbasis, "allocate finding ids")
            ok = False
        except SystemExit:
            ok = True
        print(f"self-test [{'ok' if ok else 'FAIL'}] guard refuses an invalid Authorization basis")
        if not ok:
            failures += 1

        destr = Path(tmp) / "engagement-destr"
        cmd_authorize(argparse.Namespace(
            engagement=destr, basis="ctf", target="vulnapp", detail="public training target",
            in_scope="full sweep", out_of_scope=None,
            coverage="full-audit", concern=None,
            destructive="reinstall on emulator-5554, user confirmed this session", force=False,
            dynamic="adb+mcp", mcp_tools="raspilot/session, raspilot/device", mcp_available=None,
        ))
        text = scope_path(destr).read_text(encoding="utf-8")
        ok = "Destructive actions authorized: reinstall on emulator-5554" in text
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize --destructive records the Step 0b line")
        if not ok:
            failures += 1

        deferred = Path(tmp) / "engagement-mcp-deferred"
        cmd_authorize(argparse.Namespace(
            engagement=deferred, basis="engagement", target="com.corp.app",
            detail="authorized internal engagement, scope doc attached",
            in_scope=None, out_of_scope=None, destructive=None, force=False,
            coverage="full-audit", concern=None,
            dynamic="mcp", mcp_tools=None,
            mcp_available="raspilot (device control, frida hooks), proxyfarm (mitm)",
        ))
        dfields = parse_scope(deferred)
        mcp_line = (dfields or {}).get("mcp tools for dynamic phase", "")
        ok = (dfields or {}).get("dynamic testing") == "mcp" \
            and "deferred" in mcp_line and "raspilot" in mcp_line
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize --dynamic mcp --mcp-available records the deferred choice + catalog")
        if not ok:
            failures += 1

        # coverage gate (issue #13): 'static only' is full-audit, never a narrower one;
        # a targeted check is an explicit user choice with a named concern.
        targeted = Path(tmp) / "engagement-targeted"
        try:
            cmd_authorize(argparse.Namespace(
                engagement=targeted, basis="own-app", target="com.example.app",
                detail="just tell me if the pinning holds", in_scope=None, out_of_scope=None,
                destructive=None, force=False, coverage="targeted-check", concern=None,
                dynamic="none", mcp_tools=None, mcp_available=None,
            ))
            ok = False
        except SystemExit:
            ok = True
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize refuses targeted-check without --concern")
        if not ok:
            failures += 1

        cmd_authorize(argparse.Namespace(
            engagement=targeted, basis="own-app", target="com.example.app",
            detail="just tell me if the pinning holds", in_scope=None, out_of_scope=None,
            destructive=None, force=False, coverage="targeted-check",
            concern="certificate pinning of the login flow",
            dynamic="none", mcp_tools=None, mcp_available=None,
        ))
        tfields = parse_scope(targeted) or {}
        ok = tfields.get("coverage") == "targeted-check" \
            and tfields.get("targeted concern") == "certificate pinning of the login flow"
        print(f"self-test [{'ok' if ok else 'FAIL'}] authorize records Coverage + Targeted concern for a targeted check")
        if not ok:
            failures += 1

    # coverage-ledger self-tests (issue #13): the panel cannot start on
    # non-deduplicated findings, and a full audit must have run its phases.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-coverage"
        (eng / "findings").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        save_findings(eng, [
            {"finding_id": "AND-TNT-001", "status": "candidate", "agent": "taint-flow-analyst",
             "component": "WebActivity", "sink": "loadUrl", "ref_ids": ["TNT-01"],
             "severity_initial": "low"},
            {"finding_id": "AND-TNT-002", "status": "candidate", "agent": "taint-flow-analyst",
             "component": "WebActivity", "sink": "loadUrl", "ref_ids": ["TNT-01"],
             "severity_initial": "low"},
        ])

        cmd_under_review(argparse.Namespace(engagement=eng, ids=["AND-TNT-001"], all=False, dry_run=False))
        records, _ = load_findings(eng)
        merged = [r for r in records if r.get("status") == "informational"
                  and str(r.get("final_rating_reason", "")).startswith("merged into")]
        states = phase_states(eng)
        ok = len(merged) == 1 \
            and merged[0].get("merged_into") == "AND-TNT-001" \
            and states.get("dedup", {}).get("state") == "done" \
            and "auto" in str(states.get("dedup", {}).get("by", ""))
        print(f"self-test [{'ok' if ok else 'FAIL'}] under-review auto-runs dedup when the ledger has no dedup record")
        if not ok:
            failures += 1

        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage fails a full audit with no phases recorded")
        if not ok:
            failures += 1

        record_phase(eng, "recon-triage", "mobile-recon-triage")
        record_phase(eng, "preflight", "scripts/preflight.py")
        record_phase(eng, "taint-prepass", "scripts/taint_engine.py")
        (eng / "preflight.json").write_text(json.dumps({
            "primary_stack": "native-android", "allow_missing": False, "missing_required": [],
            "routing": {"required": ["android-manifest-auditor", "storage-crypto-auditor"]},
        }), encoding="utf-8")
        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc != 0  # REQUIRED specialists still missing
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage fails while REQUIRED specialists are unrecorded")
        if not ok:
            failures += 1

        record_phase(eng, "specialists", "android-manifest-auditor")
        record_phase(eng, "specialists", "storage-crypto-auditor")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        out = buf.getvalue()
        ok = rc != 0 and "panel --done --by orchestrator" in out
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage fails while the panel is unrecorded (with the remediation command)")
        if not ok:
            failures += 1

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_refuse = cmd_phase(argparse.Namespace(
                engagement=eng, phase="panel", start=False, done=True, by="orchestrator"))
        ok = (rc_refuse != 0 and "refusing to record phase 'panel' done" in err.getvalue()
              and "panel" not in phase_states(eng))
        print(f"self-test [{'ok' if ok else 'FAIL'}] phase panel --done is refused while a candidate is still open")
        if not ok:
            failures += 1

        rc = cmd_shortcut(argparse.Namespace(
            engagement=eng, ids=["AND-TNT-001"], reason="cosmetic low-risk note", dry_run=False))
        panel_status = build_panel_status(eng, load_findings(eng)[0])
        ok = (rc == 0 and panel_status["ready"]
              and phase_states(eng).get("panel", {}).get("state") == "done")
        print(f"self-test [{'ok' if ok else 'FAIL'}] panel row is recorded once all findings are terminal/shortcut")
        if not ok:
            failures += 1

        cmd_phase(argparse.Namespace(engagement=eng, phase="panel", start=False, done=True,
                                     by="orchestrator"))
        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc == 0  # report is only a warning until its files exist
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage passes once the panel is recorded (report still a warning)")
        if not ok:
            failures += 1

        (eng / "report").mkdir()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_no_model = cmd_phase(argparse.Namespace(
                engagement=eng, phase="report", start=False, done=True, by="orchestrator"))
        ok = rc_no_model != 0 and "report-model.json" in err.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] phase report --done is refused without report-model.json")
        if not ok:
            failures += 1

        from render_report import render as render_report
        fixture_model = {
            "model_version": 1, "engagement": eng.name,
            "freshness": {"input_sha256": {}, "latest_history_timestamp": None,
                          "latest_decision_timestamp": None},
            "scope": {"coverage": "full-audit", "dynamic_testing": "none",
                      "targeted_concern": None, "embedded_module_scope": []},
            "counts": {"records_total": 0, "merged_count": 0, "distinct_count": 0,
                       "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                       "status_counts": {"confirmed": 0, "potential": 0, "informational": 0,
                                         "false-positive": 0, "candidate": 0, "under-review": 0}},
            "canonicals": {}, "findings": [], "top_risks": [], "divergences": [],
            "attribution": {"first_party": [], "embedded": [], "modules": [], "scope_decision": []},
            "attack_surface": {}, "masvs_rows": [], "coverage_gaps": [], "phases": [],
            "self_check": {"ok": True, "problems": []},
        }
        (eng / "findings" / "report-model.json").write_text(
            json.dumps(fixture_model), encoding="utf-8")
        render_report(eng)
        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage fails when report files exist but no report row")
        if not ok:
            failures += 1

        rc_report_phase = cmd_phase(argparse.Namespace(
            engagement=eng, phase="report", start=False, done=True, by="orchestrator"))
        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc_report_phase == 0 and rc == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage passes once the report row is recorded (verified against model)")
        if not ok:
            failures += 1

        record_phase(eng, "specialists", "resilience-anti-tamper-auditor")  # beyond REQUIRED: fine
        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] extra recorded specialists do not break coverage validation")
        if not ok:
            failures += 1

    # P0-4 (issue #29): decide records the panel phase on its first terminal write.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-panel-ledger"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        fid = "AND-TST-003"
        save_findings(eng, [{
            "finding_id": fid, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        }])
        (eng / "exploitation" / f"{fid}.prosecutor.json").write_text(
            json.dumps({"finding_id": fid, "proposed_severity": "medium",
                        "static_unambiguous": False}), encoding="utf-8")
        for i in (1, 2):
            (eng / "exploitation" / f"{fid}.skeptic-{i}.json").write_text(json.dumps({
                "finding_id": fid, "label": str(i), "verdict": "stands",
                "closes_path": None, "checked": ["x"],
            }), encoding="utf-8")
        cmd_decide(argparse.Namespace(engagement=eng, finding_id=fid, severity=None, dry_run=False))
        _ensure_phase_recorded(eng, "panel", "orchestrator")
        panel_rows = [p for p in read_phases(eng) if p.get("phase") == "panel"]
        ok = (len(panel_rows) == 1
              and panel_rows[0].get("state") == "done"
              and panel_rows[0].get("by") == "orchestrator")
        print(f"self-test [{'ok' if ok else 'FAIL'}] decide records the panel phase once (by orchestrator)")
        if not ok:
            failures += 1

    # P1-5 (issue #29): check-panel rejects missing/invalid/inconsistent verdicts.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-check-panel"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        fid = "AND-PNL-001"
        save_findings(eng, [{
            "finding_id": fid, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        }])
        (eng / "exploitation" / f"{fid}.prosecutor.json").write_text(json.dumps({
            "finding_id": fid, "proposed_severity": "medium", "static_unambiguous": False,
        }), encoding="utf-8")

        def write_skeptic(label: str, **overrides) -> None:
            data = {"finding_id": fid, "label": label, "verdict": "stands",
                    "closes_path": None, "checked": ["x"]}
            data.update(overrides)
            (eng / "exploitation" / f"{fid}.skeptic-{label}.json").write_text(
                json.dumps(data), encoding="utf-8")

        def check_panel(minimum=None, stderr_out=None) -> int:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(stderr_out or io.StringIO()):
                return cmd_check_panel(argparse.Namespace(
                    engagement=eng, finding_id=fid, min=minimum))

        write_skeptic("a")
        write_skeptic("b")
        ok = check_panel() == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel accepts a healthy 2-pass panel")
        if not ok:
            failures += 1

        ok = check_panel(minimum=3) != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel --min can tighten the required panel size")
        if not ok:
            failures += 1

        (eng / "exploitation" / f"{fid}.skeptic-b.json").unlink()
        ok = check_panel() != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel rejects a missing skeptic pass")
        if not ok:
            failures += 1

        (eng / "exploitation" / f"{fid}.skeptic-b.json").write_text("{not valid json", encoding="utf-8")
        ok = check_panel() != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel rejects an unparseable skeptic verdict")
        if not ok:
            failures += 1

        write_skeptic("b", well_evidenced=True)
        stderr_buf = io.StringIO()
        ok = check_panel(stderr_out=stderr_buf) == 0 \
            and "must omit well_evidenced" in stderr_buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel normalizes stands + well_evidenced with a warning")
        if not ok:
            failures += 1

        write_skeptic("b", closes_path=False)
        stderr_buf = io.StringIO()
        ok = check_panel(stderr_out=stderr_buf) == 0 \
            and "normalized false -> null" in stderr_buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel normalizes closes_path=false on stands with a warning")
        if not ok:
            failures += 1

        write_skeptic("b", closes_path=True)
        ok = check_panel() != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel rejects closes_path=true on a stands verdict")
        if not ok:
            failures += 1

        write_skeptic("b", verdict="refuted", well_evidenced=False, closes_path=True)
        ok = check_panel() != 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel rejects closes_path without well-evidenced refutation")
        if not ok:
            failures += 1

        write_skeptic("b", verdict="refuted", well_evidenced=True, closes_path=True)
        ok = check_panel() == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel accepts a well-evidenced refuted closing the path")
        if not ok:
            failures += 1

    # Issue #59: skeptic-write is the single validated writer with a label lock.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-skeptic-write"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        fid = "AND-SKW-001"
        save_findings(eng, [{
            "finding_id": fid, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        }])

        def sw(**overrides):
            values = dict(
                engagement=eng, finding_id=fid, label="a", verdict="stands",
                reason="checked the sanitizer at line 42", checked=["line 42", "targetSdk 33"],
                well_evidenced=False, closes_path=None, force=False,
            )
            values.update(overrides)
            with contextlib.redirect_stdout(io.StringIO()):
                return cmd_skeptic_write(argparse.Namespace(**values))

        rc = sw()
        json_path = eng / "exploitation" / f"{fid}.skeptic-a.json"
        md_path = eng / "exploitation" / f"{fid}.skeptic-a.md"
        data = json.loads(json_path.read_text(encoding="utf-8"))
        ok = (rc == 0 and md_path.exists()
              and data.get("verdict") == "stands"
              and "well_evidenced" not in data
              and data.get("closes_path") is None
              and data.get("checked") == ["line 42", "targetSdk 33"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] skeptic-write writes exact stands schema (.md + .json)")
        if not ok:
            failures += 1

        try:
            sw(reason="different reason")
            refused = False
        except SystemExit:
            refused = True
        unchanged = json.loads(json_path.read_text(encoding="utf-8")).get("reason") == \
            "checked the sanitizer at line 42"
        ok = refused and unchanged
        print(f"self-test [{'ok' if ok else 'FAIL'}] skeptic-write refuses to overwrite an existing label without --force")
        if not ok:
            failures += 1

        rc = sw(reason="corrected reason", force=True)
        replaced = json.loads(json_path.read_text(encoding="utf-8")).get("reason") == "corrected reason"
        bak_ok = (eng / "exploitation" / f"{fid}.skeptic-a.json.bak").exists() \
            and (eng / "exploitation" / f"{fid}.skeptic-a.md.bak").exists()
        ok = rc == 0 and replaced and bak_ok
        print(f"self-test [{'ok' if ok else 'FAIL'}] skeptic-write --force overwrites and keeps *.bak")
        if not ok:
            failures += 1

        try:
            sw(label="b", verdict="stands", well_evidenced=True)
            rejected = False
        except SystemExit:
            rejected = True
        try:
            sw(label="c", verdict="refuted", well_evidenced=False, closes_path="true")
            rejected2 = False
        except SystemExit:
            rejected2 = True
        ok = rejected and rejected2
        print(f"self-test [{'ok' if ok else 'FAIL'}] skeptic-write rejects contradictory verdict combinations")
        if not ok:
            failures += 1

    # P1-8 (issue #29): low/info shortcut is mechanical and refuses above low.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-shortcut"
        (eng / "findings").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        save_findings(eng, [
            {"finding_id": "AND-SCT-001", "status": "candidate", "severity_initial": "low"},
            {"finding_id": "AND-SCT-002", "status": "candidate", "severity_initial": "info"},
            {"finding_id": "AND-SCT-003", "status": "candidate", "severity_initial": "medium"},
        ])
        rc = cmd_shortcut(argparse.Namespace(
            engagement=eng, ids=["AND-SCT-001", "AND-SCT-002"],
            reason="cosmetic best-practice deviations", dry_run=False))
        records, _ = load_findings(eng)
        by_id = {r["finding_id"]: r for r in records}
        expected_reason = ("routed straight to informational per SKILL.md low-severity shortcut: "
                           "cosmetic best-practice deviations")
        ok = (rc == 0
              and by_id["AND-SCT-001"].get("status") == "informational"
              and by_id["AND-SCT-001"].get("final_severity") == "low"
              and by_id["AND-SCT-001"].get("final_rating_reason") == expected_reason
              and by_id["AND-SCT-002"].get("status") == "informational"
              and by_id["AND-SCT-002"].get("final_severity") == "info")
        print(f"self-test [{'ok' if ok else 'FAIL'}] shortcut writes status/final_severity/final_rating_reason for low+info")
        if not ok:
            failures += 1

        rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=False))
        ok = rc == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] shortcut keeps validate clean")
        if not ok:
            failures += 1

        rc = cmd_shortcut(argparse.Namespace(
            engagement=eng, ids=["AND-SCT-003"], reason="not allowed", dry_run=False))
        records, _ = load_findings(eng)
        by_id = {r["finding_id"]: r for r in records}
        ok = rc == 2 and by_id["AND-SCT-003"].get("status") == "candidate"
        print(f"self-test [{'ok' if ok else 'FAIL'}] shortcut refuses a medium finding and writes nothing")
        if not ok:
            failures += 1

    # Issue #58: decide enforces the same validation gate as check-panel.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-decide-gate"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        fid = "AND-GAT-001"
        save_findings(eng, [{
            "finding_id": fid, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        }])
        (eng / "exploitation" / f"{fid}.prosecutor.json").write_text(
            json.dumps({"finding_id": fid, "proposed_severity": "medium",
                        "static_unambiguous": False}), encoding="utf-8")
        (eng / "exploitation" / f"{fid}.skeptic-a.json").write_text(json.dumps({
            "finding_id": fid, "label": "a", "verdict": "stands",
            "closes_path": None, "checked": ["x"],
        }), encoding="utf-8")

        def decide_refused() -> bool:
            try:
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    cmd_decide(argparse.Namespace(
                        engagement=eng, finding_id=fid, severity=None, dry_run=False))
                return False
            except SystemExit:
                return True

        refused = decide_refused()
        after, _ = load_findings(eng)
        ok = refused and after[0].get("status") == "under-review" \
            and after[0].get("final_severity") in (None, "medium") \
            and "final_severity" not in after[0]
        print(f"self-test [{'ok' if ok else 'FAIL'}] decide refuses an insufficient panel and writes nothing")
        if not ok:
            failures += 1

        (eng / "exploitation" / f"{fid}.skeptic-b.json").write_text(json.dumps({
            "finding_id": fid, "label": "b", "verdict": "stands",
            "closes_path": None, "checked": ["y"],
        }), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            panel_ok = cmd_check_panel(argparse.Namespace(engagement=eng, finding_id=fid, min=None)) == 0
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cmd_decide(argparse.Namespace(
                engagement=eng, finding_id=fid, severity=None, dry_run=False))
        after, _ = load_findings(eng)
        ok = panel_ok and after[0].get("status") == "confirmed"
        print(f"self-test [{'ok' if ok else 'FAIL'}] check-panel and decide accept the same valid panel")
        if not ok:
            failures += 1

        fid_bad = "AND-GAT-002"
        records, _ = load_findings(eng)
        records.append({
            "finding_id": fid_bad, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        })
        save_findings(eng, records)
        (eng / "exploitation" / f"{fid_bad}.prosecutor.json").write_text(
            json.dumps({"finding_id": fid_bad, "proposed_severity": "medium",
                        "static_unambiguous": False}), encoding="utf-8")
        for label in ("a", "b"):
            (eng / "exploitation" / f"{fid_bad}.skeptic-{label}.json").write_text(json.dumps({
                "finding_id": fid_bad, "label": label, "verdict": "stands",
                "closes_path": True, "checked": ["x"],
            }), encoding="utf-8")
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                cmd_decide(argparse.Namespace(
                    engagement=eng, finding_id=fid_bad, severity=None, dry_run=False))
            refused_bad = False
        except SystemExit:
            refused_bad = True
        (eng / "exploitation" / f"{fid_bad}.skeptic-b.json").write_text(json.dumps({
            "finding_id": fid_bad, "label": "b", "verdict": "maybe",
            "checked": ["x"],
        }), encoding="utf-8")
        refused_schema = False
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                cmd_decide(argparse.Namespace(
                    engagement=eng, finding_id=fid_bad, severity=None, dry_run=False))
        except SystemExit:
            refused_schema = True
        after, _ = load_findings(eng)
        bad_rec = next(r for r in after if r["finding_id"] == fid_bad)
        ok = refused_bad and refused_schema and bad_rec.get("status") == "under-review" \
            and "final_severity" not in bad_rec
        print(f"self-test [{'ok' if ok else 'FAIL'}] decide refuses an invalid verdict schema and writes nothing")
        if not ok:
            failures += 1

    # Issue #61: reopen/revise with audit history + panel fingerprint staleness.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-reopen"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        fid = "AND-REO-001"
        save_findings(eng, [{
            "finding_id": fid, "status": "under-review", "severity_initial": "medium",
            "evidence": [{"type": "dynamic"}],
        }])
        (eng / "exploitation" / f"{fid}.md").write_text(
            f"# Prosecutor case for {fid}\n## Attacker model\nlocal\n## Attack path\n1. step\n",
            encoding="utf-8")
        (eng / "exploitation" / f"{fid}.prosecutor.json").write_text(
            json.dumps({"finding_id": fid, "proposed_severity": "medium",
                        "static_unambiguous": False}), encoding="utf-8")
        for label in ("a", "b"):
            (eng / "exploitation" / f"{fid}.skeptic-{label}.json").write_text(json.dumps({
                "finding_id": fid, "label": label, "verdict": "stands",
                "closes_path": None, "checked": ["checked " + label],
            }), encoding="utf-8")
        (eng / "preflight.json").write_text(json.dumps({
            "primary_stack": "native-android", "allow_missing": False, "missing_required": [],
            "routing": {"required": [], "recommended": [], "not_applicable": []},
        }), encoding="utf-8")
        record_phase(eng, "recon-triage", "mobile-recon-triage")
        record_phase(eng, "preflight", "scripts/preflight.py")
        record_phase(eng, "taint-prepass", "scripts/taint_engine.py")

        cmd_decide(argparse.Namespace(
            engagement=eng, finding_id=fid, severity=None, actor="orchestrator", dry_run=False))
        rec = next(r for r in load_findings(eng)[0] if r["finding_id"] == fid)
        history = [json.loads(line) for line in
                   history_path(eng).read_text(encoding="utf-8").splitlines() if line.strip()]
        ok = (rec.get("status") == "confirmed"
              and "exploitation/" + f"{fid}.prosecutor.json" in rec.get("panel_fingerprint", {})
              and len(history) == 1
              and history[0].get("action") == "decide"
              and history[0].get("from_status") == "under-review"
              and history[0].get("to_status") == "confirmed"
              and history[0].get("to_severity") == "medium"
              and history[0].get("actor") == "orchestrator")
        print(f"self-test [{'ok' if ok else 'FAIL'}] decide stores the panel fingerprint and appends history")
        if not ok:
            failures += 1

        # A late skeptic verdict changes the panel after the decision.
        (eng / "exploitation" / f"{fid}.skeptic-b.json").write_text(json.dumps({
            "finding_id": fid, "label": "b", "verdict": "refuted",
            "well_evidenced": True, "closes_path": True, "reason": "late exact-match sanitizer",
        }), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=False))
        ok = rc != 0 and "panel files changed after the decision" in buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] changed skeptic file triggers a re-decision error")
        if not ok:
            failures += 1

        cmd_reopen(argparse.Namespace(
            engagement=eng, finding_id=fid, reason="late skeptic verdict arrived",
            actor="orchestrator", dry_run=False))
        rec = next(r for r in load_findings(eng)[0] if r["finding_id"] == fid)
        history = [json.loads(line) for line in
                   history_path(eng).read_text(encoding="utf-8").splitlines() if line.strip()]
        ok = (rec.get("status") == "under-review"
              and rec.get("final_severity") is None
              and rec.get("final_rating_reason") is None
              and rec.get("severity_initial") == "medium"
              and history[-1].get("action") == "reopen"
              and history[-1].get("from_status") == "confirmed"
              and history[-1].get("to_status") == "under-review"
              and history[-1].get("from_severity") == "medium")
        print(f"self-test [{'ok' if ok else 'FAIL'}] reopen moves terminal -> under-review and records history")
        if not ok:
            failures += 1

        cmd_decide(argparse.Namespace(
            engagement=eng, finding_id=fid, severity=None, actor="orchestrator", dry_run=False))
        rec = next(r for r in load_findings(eng)[0] if r["finding_id"] == fid)
        history = [json.loads(line) for line in
                   history_path(eng).read_text(encoding="utf-8").splitlines() if line.strip()]
        decisions = [h for h in history if h.get("action") == "decide"]
        ok = (rec.get("status") == "false-positive"
              and len(decisions) == 2
              and decisions[0].get("to_status") == "confirmed"
              and decisions[1].get("to_status") == "false-positive"
              and rec.get("severity_initial") == "medium")
        print(f"self-test [{'ok' if ok else 'FAIL'}] reopen + re-decide writes the new panel outcome and keeps both decisions")
        if not ok:
            failures += 1

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc == 0
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage still passes after reopen/re-decide")
        if not ok:
            failures += 1
            print(buf.getvalue())

        cmd_revise(argparse.Namespace(
            engagement=eng, finding_id=fid, severity="high",
            reason="corrected impact after producer confirmed token theft",
            actor="orchestrator", dry_run=False))
        rec = next(r for r in load_findings(eng)[0] if r["finding_id"] == fid)
        history = [json.loads(line) for line in
                   history_path(eng).read_text(encoding="utf-8").splitlines() if line.strip()]
        ok = (rec.get("final_severity") == "high"
              and rec.get("final_rating_reason") ==
              "corrected impact after producer confirmed token theft"
              and rec.get("severity_initial") == "medium"
              and rec.get("status") == "false-positive"
              and history[-1].get("action") == "revise"
              and history[-1].get("from_severity") == "medium"
              and history[-1].get("to_severity") == "high"
              and history[-1].get("reason") ==
              "corrected impact after producer confirmed token theft")
        print(f"self-test [{'ok' if ok else 'FAIL'}] revise updates terminal severity/reason with history and keeps severity_initial")
        if not ok:
            failures += 1

    # Issue #69: panel-status inventory + Phase 4 completion gate.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-panel-status"
        (eng / "findings").mkdir(parents=True)
        (eng / "exploitation").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        save_findings(eng, [
            {"finding_id": "AND-PST-001", "status": "candidate", "severity_initial": "low",
             "evidence": [{"type": "static", "notes": ""}]},
            {"finding_id": "AND-PST-002", "status": "informational", "severity_initial": "low",
             "final_severity": "low",
             "final_rating_reason": SHORTCUT_REASON_PREFIX + ": cosmetic"},
            {"finding_id": "AND-PST-003", "status": "potential", "severity_initial": "medium",
             "final_severity": "medium", "evidence": [{"type": "dynamic"}]},
        ])
        status = build_panel_status(eng, load_findings(eng)[0])
        by_id = {entry["finding_id"]: entry for entry in status["findings"]}
        ok = (status["pending_count"] == 1 and status["invalid_count"] == 1
              and not status["ready"]
              and status["pending_candidates"] == ["AND-PST-001"]
              and status["invalid_panels"] == ["AND-PST-003"]
              and by_id["AND-PST-001"]["panel"] == "pending"
              and by_id["AND-PST-002"]["panel"] == "shortcut"
              and by_id["AND-PST-003"]["panel"] == "invalid")
        print(f"self-test [{'ok' if ok else 'FAIL'}] panel-status inventories pending/shortcut/invalid panel states")
        if not ok:
            failures += 1

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_panel_status(argparse.Namespace(engagement=eng, json=True))
        parsed = json.loads(buf.getvalue())
        ok = (rc == 0 and parsed["pending_count"] == 1
              and parsed["invalid_panels"] == ["AND-PST-003"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] panel-status --json prints machine-readable inventory")
        if not ok:
            failures += 1

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_refuse = cmd_phase(argparse.Namespace(
                engagement=eng, phase="panel", start=False, done=True, by="orchestrator"))
        ok = (rc_refuse != 0 and "1 pending candidate(s)" in err.getvalue()
              and "1 invalid panel(s)" in err.getvalue()
              and "panel" not in phase_states(eng))
        print(f"self-test [{'ok' if ok else 'FAIL'}] phase panel --done is refused with pending and invalid panels")
        if not ok:
            failures += 1

        # Make the candidate terminal via the recorded low shortcut and give the
        # potential record a valid panel, then the phase can be recorded.
        cmd_shortcut(argparse.Namespace(
            engagement=eng, ids=["AND-PST-001"], reason="informational note", dry_run=False))
        (eng / "exploitation" / "AND-PST-003.prosecutor.json").write_text(json.dumps({
            "finding_id": "AND-PST-003", "proposed_severity": "medium",
            "static_unambiguous": False}), encoding="utf-8")
        for label in ("a", "b"):
            (eng / "exploitation" / f"AND-PST-003.skeptic-{label}.json").write_text(json.dumps({
                "finding_id": "AND-PST-003", "label": label, "verdict": "refuted",
                "well_evidenced": False, "closes_path": None, "reason": "doubt",
            }), encoding="utf-8")
        status = build_panel_status(eng, load_findings(eng)[0])
        ok = (status["ready"] and status["pending_count"] == 0
              and status["invalid_count"] == 0
              and {e["finding_id"]: e["panel"] for e in status["findings"]} == {
                  "AND-PST-001": "shortcut", "AND-PST-002": "shortcut", "AND-PST-003": "valid"})
        print(f"self-test [{'ok' if ok else 'FAIL'}] panel-status reports ready when every finding is terminal/shortcut")
        if not ok:
            failures += 1

        rc = cmd_phase(argparse.Namespace(
            engagement=eng, phase="panel", start=False, done=True, by="orchestrator"))
        ok = rc == 0 and phase_states(eng).get("panel", {}).get("state") == "done"
        print(f"self-test [{'ok' if ok else 'FAIL'}] phase panel --done succeeds once every finding is terminal with a valid panel")
        if not ok:
            failures += 1

    # Issue #82: per-agent findings files + atomic/idempotent collect.
    with tempfile.TemporaryDirectory() as tmp:
        from concurrent.futures import ThreadPoolExecutor

        eng = Path(tmp) / "engagement-collect"
        by_agent = eng / "findings" / "by-agent"
        by_agent.mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")

        def make_record(fid: str, agent: str, idx: int, **overrides) -> dict:
            record = {
                "finding_id": fid,
                "title": f"title {idx}",
                "agent": agent,
                "platform": "android",
                "ref_ids": ["MAN-01"],
                "masvs": [],
                "cwe": "CWE-200",
                "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "category": "test",
                "component": f"Component{idx}",
                "sink": f"Sink{idx}",
                "attacker_model": "physical",
                "evidence": [{"type": "static", "detail": "d"}],
                "severity_initial": "medium",
                "confidence_initial": "static-only",
                "status": "candidate",
                "final_severity": None,
                "final_rating_reason": None,
                "notes": "",
            }
            record.update(overrides)
            return record

        def write_agent(idx: int) -> None:
            agent = f"agent-{idx}"
            (by_agent / f"{agent}.jsonl").write_text(
                json.dumps(make_record(f"AND-COL-00{idx + 1}", agent, idx)) + "\n",
                encoding="utf-8",
            )

        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(write_agent, range(5)))
        rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        ok = (rc == 0 and len(list(by_agent.glob("*.jsonl"))) == 5
              and len(records) == 5
              and {r["finding_id"] for r in records} ==
              {f"AND-COL-00{i + 1}" for i in range(5)})
        print(f"self-test [{'ok' if ok else 'FAIL'}] collect merges N parallel per-agent files with no lost records")
        if not ok:
            failures += 1

        rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        ok = rc == 0 and len(records) == 5
        print(f"self-test [{'ok' if ok else 'FAIL'}] re-running collect is idempotent (no duplicates)")
        if not ok:
            failures += 1

        bad_path = by_agent / "agent-bad.jsonl"
        bad_path.write_text(
            json.dumps(make_record("AND-COL-010", "agent-bad", 10)) + "\n"
            + '{"finding_id": "AND-COL-011", "title": "broken"}\n',
            encoding="utf-8",
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        ids = {r["finding_id"] for r in records}
        ok = (rc != 0 and "findings/by-agent/agent-bad.jsonl:2" in err.getvalue()
              and "agent=agent-bad" in err.getvalue()
              and "AND-COL-010" in ids and "AND-COL-011" not in ids)
        print(f"self-test [{'ok' if ok else 'FAIL'}] collect reports malformed records with agent/file/line and merges valid ones")
        if not ok:
            failures += 1
        bad_path.unlink()

        (by_agent / "agent-x.jsonl").write_text(
            json.dumps(make_record("AND-COL-020", "agent-x", 20)) + "\n", encoding="utf-8")
        (by_agent / "agent-y.jsonl").write_text(
            json.dumps(make_record("AND-COL-020", "agent-y", 21)) + "\n", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        ok = (rc != 0 and "finding_id collision" in err.getvalue()
              and "AND-COL-020" not in {r["finding_id"] for r in records})
        print(f"self-test [{'ok' if ok else 'FAIL'}] collect rejects finding_id collision across per-agent files")
        if not ok:
            failures += 1
        (by_agent / "agent-x.jsonl").unlink()
        (by_agent / "agent-y.jsonl").unlink()

        (eng / "findings" / "reservations.jsonl").write_text(json.dumps({
            "prefix": "AND-RES", "agent": "owner-agent", "ids": ["AND-RES-001"], "count": 1,
        }) + "\n", encoding="utf-8")
        intruder = by_agent / "intruder.jsonl"
        intruder.write_text(
            json.dumps(make_record("AND-RES-001", "intruder", 30)) + "\n", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        ok = (rc != 0 and "reserved for 'owner-agent'" in err.getvalue()
              and "AND-RES-001" not in {r["finding_id"] for r in records})
        print(f"self-test [{'ok' if ok else 'FAIL'}] collect rejects finding_id reserved for another agent")
        if not ok:
            failures += 1
        intruder.unlink()

        # Dynamic verifier enriches an existing finding through its own per-agent file.
        base = make_record("AND-DYN-001", "storage-crypto-auditor", 40)
        existing_records, _ = load_findings(eng)
        save_findings(eng, existing_records + [base])
        dyn = make_record(
            "AND-DYN-001", "storage-crypto-auditor", 40,
            evidence=[{"type": "static", "detail": "d"},
                      {"type": "dynamic", "detail": "hook output"}],
            reproduction_dynamic="frida -U -f com.example.app",
        )
        (by_agent / "dynamic-runtime-verifier.jsonl").write_text(
            json.dumps(dyn) + "\n", encoding="utf-8")
        rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        dyn_rec = next(r for r in records if r["finding_id"] == "AND-DYN-001")
        ok = (rc == 0 and sum(1 for r in records if r["finding_id"] == "AND-DYN-001") == 1
              and len(dyn_rec.get("evidence", [])) == 2
              and dyn_rec.get("reproduction_dynamic") == "frida -U -f com.example.app")
        print(f"self-test [{'ok' if ok else 'FAIL'}] collect merges dynamic verifier evidence into an existing finding")
        if not ok:
            failures += 1
        rc = cmd_collect(argparse.Namespace(engagement=eng))
        records, _ = load_findings(eng)
        dyn_rec = next(r for r in records if r["finding_id"] == "AND-DYN-001")
        ok = rc == 0 and len(dyn_rec.get("evidence", [])) == 2
        print(f"self-test [{'ok' if ok else 'FAIL'}] dynamic evidence enrichment is idempotent on re-collect")
        if not ok:
            failures += 1

    # Issue #68: complementary bundle prepass phases in the coverage ledger.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-prepass"
        (eng / "findings").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n"
            "- Bundles: race-condition-scan\n", encoding="utf-8")
        save_findings(eng, [])
        phases_path(eng).write_text("", encoding="utf-8")
        record_phase(eng, "recon-triage", "mobile-recon-triage")
        record_phase(eng, "preflight", "scripts/preflight.py")
        record_phase(eng, "taint-prepass", "scripts/taint_engine.py")
        (eng / "preflight.json").write_text(json.dumps({
            "primary_stack": "native-android", "allow_missing": False,
            "missing_required": [], "routing": {"required": []},
        }), encoding="utf-8")
        meta_path = eng / "findings" / "race-candidates.meta.json"
        meta_path.write_text(json.dumps({
            "input_mode": "raw-archive", "candidates": 2, "warnings": ["oversized entry"]}),
            encoding="utf-8")
        rc = cmd_phase(argparse.Namespace(
            engagement=eng, phase="prepass:race-condition-scan", start=False, done=True,
            by="scripts/race_scan.py", meta=str(meta_path)))
        rows = [r for r in read_phases(eng) if r.get("phase") == "prepass:race-condition-scan"]
        ok = (rc == 0 and len(rows) == 1
              and rows[0].get("meta", {}).get("input_mode") == "raw-archive"
              and rows[0].get("meta_sha256") and rows[0].get("meta_path"))
        print(f"self-test [{'ok' if ok else 'FAIL'}] phase prepass:<bundle> records meta and hash in the coverage ledger")
        if not ok:
            failures += 1

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = "bundle 'race-condition-scan'" not in buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage accepts a recorded declared-bundle pre-pass")
        if not ok:
            failures += 1

        meta_path.write_text(json.dumps({
            "input_mode": "raw-archive", "candidates": 3, "warnings": ["oversized entry"]}),
            encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = "stale record" in buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage flags a stale bundle pre-pass meta file")
        if not ok:
            failures += 1

    # Issue #118: base manifest/plist pre-pass is required for full-audit on Android/iOS.
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-manifest-prepass"
        (eng / "findings").mkdir(parents=True)
        scope_path(eng).write_text(
            "# Scope\n- Authorization: own-app\n- Coverage: full-audit\n"
            "- Target: com.example.app\n- Dynamic testing: none\n", encoding="utf-8")
        save_findings(eng, [])
        phases_path(eng).write_text("", encoding="utf-8")
        record_phase(eng, "recon-triage", "mobile-recon-triage")
        record_phase(eng, "preflight", "scripts/preflight.py")
        record_phase(eng, "taint-prepass", "scripts/taint_engine.py")
        (eng / "preflight.json").write_text(json.dumps({
            "platform": "android", "primary_stack": "native-android",
            "allow_missing": False, "missing_required": [], "routing": {"required": []},
        }), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = "prepass:manifest-plist" in buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage requires prepass:manifest-plist for Android full-audit")
        if not ok:
            failures += 1
        meta_path = eng / "findings" / "manifest-plist.meta.json"
        meta_path.write_text(json.dumps({"input_mode": "decompiled-tree", "warnings": []}), encoding="utf-8")
        rc = cmd_phase(argparse.Namespace(
            engagement=eng, phase="prepass:manifest-plist", start=False, done=True,
            by="scripts/manifest_plist_scan.py", meta=None))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = (rc == 0 and "prepass:manifest-plist" not in buf.getvalue()
              and "prepass:request-signing" in buf.getvalue())
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage accepts a recorded base manifest/plist pre-pass and requires request-signing")
        if not ok:
            failures += 1
        rs_meta = eng / "findings" / "request-signing.meta.json"
        rs_meta.write_text(json.dumps({
            "input_mode": "decompiled-tree", "warnings": [],
            "counts": {"hmac_call_site": 0}, "control_family": "request_signing",
        }), encoding="utf-8")
        rc = cmd_phase(argparse.Namespace(
            engagement=eng, phase="prepass:request-signing", start=False, done=True,
            by="scripts/request_signing_scan.py", meta="findings/request-signing.meta.json"))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = rc == 0 and "prepass:request-signing" not in buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage accepts a recorded request-signing pre-pass")
        if not ok:
            failures += 1
        rs_meta.write_text(json.dumps({
            "input_mode": "decompiled-tree", "warnings": [],
            "counts": {"hmac_call_site": 1}, "control_family": "request_signing",
        }), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate(argparse.Namespace(engagement=eng, coverage=True))
        ok = "request-signing pre-pass meta changed" in buf.getvalue()
        print(f"self-test [{'ok' if ok else 'FAIL'}] validate --coverage flags a stale request-signing pre-pass meta")
        if not ok:
            failures += 1

    return 1 if failures else 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    def engagement_arg(sp):
        sp.add_argument("engagement", type=Path, help="engagement-<slug>/ directory")

    sp = sub.add_parser(
        "authorize",
        help="record the Step 0 authorization gate (writes scope.md); required by every mutating command",
    )
    engagement_arg(sp)
    sp.add_argument("--basis", required=True, choices=sorted(AUTH_BASES),
                    help="own-app | engagement | ctf")
    sp.add_argument("--target", required=True, help="app name / package id / bundle id")
    sp.add_argument("--detail", required=True, metavar="QUOTE",
                    help="verbatim quote of what the user said this session")
    sp.add_argument("--in-scope", help="what the user wants covered")
    sp.add_argument("--out-of-scope", help="anything explicitly excluded")
    sp.add_argument("--coverage", default="full-audit", choices=["full-audit", "targeted-check"],
                    help="full-audit (default): Phases 1, 1b, routed 2, 4, 5 all run; dynamic may still be 'none'.\n"
                         "targeted-check: the user explicitly asked for one concern; requires --concern.\n"
                         "'Static only' is NOT a targeted check — it only sets --dynamic none (issue #13).")
    sp.add_argument("--concern", metavar="TOPIC",
                    help="the single concern a targeted check is about (required with --coverage targeted-check)")
    sp.add_argument("--destructive",
                    help="Step 0b record: what, on which device, and the user's confirmation")
    sp.add_argument("--dynamic", required=True, choices=["none", "adb", "mcp", "adb+mcp"],
                    help="explicit user decision on live testing: none | adb | mcp | adb+mcp")
    sp.add_argument("--mcp-tools", metavar="LIST",
                    help="MCP servers/tools selected for the dynamic phase (when --dynamic includes mcp and the user chose now)")
    sp.add_argument("--mcp-available", metavar="LIST",
                    help="the MCP catalog shown to the user when the choice was deferred")
    sp.add_argument("--force", action="store_true",
                    help="overwrite an existing authorization record (for corrections only)")
    sp.set_defaults(func=cmd_authorize)

    sp = sub.add_parser("status", help="pipeline state of an engagement")
    engagement_arg(sp)
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("phase", help="record a pipeline phase in findings/phases.jsonl (the coverage ledger)")
    engagement_arg(sp)
    sp.add_argument("phase", help="phase name, or prepass:<bundle> for a complementary bundle pre-pass")
    sp.add_argument("--start", action="store_true", help="record the phase as started instead of done")
    sp.add_argument("--done", action="store_true", help="record the phase as done (the default; explicit form used in remediation messages)")
    sp.add_argument("--by", help="who ran it: an agent name (e.g. mobile-recon-triage) or a script path")
    sp.add_argument("--meta", help="bundle pre-pass meta.json (required for prepass:<bundle> unless a default exists)")
    sp.set_defaults(func=cmd_phase)

    sp = sub.add_parser("collect",
                        help="validate findings/by-agent/*.jsonl and merge into findings.jsonl atomically")
    engagement_arg(sp)
    sp.set_defaults(func=cmd_collect)

    sp = sub.add_parser("dedup", help="merge candidate findings that share a fingerprint")
    engagement_arg(sp)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_dedup)

    sp = sub.add_parser("merge", help="merge explicit near-duplicate findings into a canonical record")
    engagement_arg(sp)
    sp.add_argument("canonical_id", help="finding id that keeps the record")
    sp.add_argument("dup_ids", nargs="+", help="finding id(s) to merge into the canonical record")
    sp.add_argument("--reason", required=True, help="why these records describe the same root cause")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_merge)

    sp = sub.add_parser("shortcut", help="route low/info findings straight to informational")
    engagement_arg(sp)
    sp.add_argument("ids", nargs="+", help="finding id(s) to route to informational")
    sp.add_argument("--reason", required=True, help="why the panel is unnecessary (low/info only)")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_shortcut)

    sp = sub.add_parser("under-review", help="flip candidate -> under-review")
    engagement_arg(sp)
    sp.add_argument("ids", nargs="*", help="finding ids to mark (or use --all)")
    sp.add_argument("--all", action="store_true", help="mark every candidate")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_under_review)

    sp = sub.add_parser("next", help="deterministic queue of findings awaiting a verdict")
    engagement_arg(sp)
    sp.add_argument("--ids", action="store_true", help="print only finding ids")
    sp.set_defaults(func=cmd_next)

    sp = sub.add_parser("panel-status",
                        help="inventory every finding's panel state and pending counts")
    engagement_arg(sp)
    sp.add_argument("--json", action="store_true", help="print machine-readable JSON")
    sp.set_defaults(func=cmd_panel_status)

    sp = sub.add_parser("check-panel", help="validate a finding's structured panel before decide")
    engagement_arg(sp)
    sp.add_argument("finding_id")
    sp.add_argument("--min", type=int,
                    help="raise the required number of valid skeptic verdicts (never lowers the "
                         "severity-rating minimum)")
    sp.set_defaults(func=cmd_check_panel)

    sp = sub.add_parser("skeptic-write",
                        help="validate and atomically write one skeptic verdict (.md + .json) under a label lock")
    engagement_arg(sp)
    sp.add_argument("finding_id")
    sp.add_argument("--label", required=True, help="unique short label (e.g. 1, a, a2)")
    sp.add_argument("--verdict", required=True, choices=["stands", "refuted"])
    sp.add_argument("--reason", required=True, help="one-line reason / defeating fact")
    sp.add_argument("--checked", action="append", default=[], metavar="TEXT",
                    help="specific thing checked (repeatable; required for stands)")
    sp.add_argument("--well-evidenced", action="store_true",
                    help="refuted verdict cites a specific defeating fact (not valid for stands)")
    sp.add_argument("--closes-path", choices=["true", "false"], default=None,
                    help="refuted + well-evidenced only: true fully closes the path, false raises doubt")
    sp.add_argument("--force", action="store_true",
                    help="overwrite an existing label, keeping the previous files as *.bak")
    sp.set_defaults(func=cmd_skeptic_write)

    sp = sub.add_parser("claim", help="atomically reserve finding ids for a <PLATFORM>-<DOMAIN> prefix")
    engagement_arg(sp)
    sp.add_argument("prefix", help="prefix like AND-ADV or BOTH-OAU")
    sp.add_argument("--count", type=int, default=1, help="number of ids to reserve (default 1)")
    sp.add_argument("--agent", help="agent running the claim (recorded as owner when --for is absent)")
    sp.add_argument("--for", dest="for_agent", metavar="SPECIALIST",
                    help="specialist that owns the reserved range; overrides --agent as the owner")
    sp.set_defaults(func=cmd_claim)

    sp = sub.add_parser("decide", help="apply the decision rule and write status/severity")
    engagement_arg(sp)
    sp.add_argument("finding_id", help="finding id to decide")
    sp.add_argument("--severity", help="override final_severity (default: prosecutor's proposed_severity)")
    sp.add_argument("--actor", default="orchestrator", help="who applied the decision (recorded in history)")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_decide)

    sp = sub.add_parser("reopen", help="move a terminal finding back to under-review (with history)")
    engagement_arg(sp)
    sp.add_argument("finding_id")
    sp.add_argument("--reason", required=True, help="why the decision is being reopened")
    sp.add_argument("--actor", default="orchestrator", help="who performed the transition")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_reopen)

    sp = sub.add_parser("revise", help="revise final_severity/final_rating_reason of a terminal finding")
    engagement_arg(sp)
    sp.add_argument("finding_id")
    sp.add_argument("--severity", choices=sorted(SEVERITIES), help="new final_severity")
    sp.add_argument("--reason", required=True, help="explicit reason for the revision")
    sp.add_argument("--actor", default="orchestrator", help="who performed the transition")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_revise)

    sp = sub.add_parser("consolidate", help="merge prosecutor + skeptic transcripts + decision")
    engagement_arg(sp)
    sp.add_argument("finding_id")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_consolidate)

    sp = sub.add_parser("validate", help="check pipeline invariants")
    engagement_arg(sp)
    sp.add_argument("--coverage", action="store_true",
                   help="also verify the issue #13 coverage ledger: for a full-audit scope, "
                        "recon-triage/preflight/taint-prepass must be recorded and every REQUIRED "
                        "specialist in preflight.json routing must have run")
    sp.set_defaults(func=cmd_validate)

    p.add_argument("--self-test", action="store_true", help="run the decision-rule self-tests")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not getattr(args, "func", None):
        build_parser().print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
