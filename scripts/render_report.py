#!/usr/bin/env python3
"""Render the four report files deterministically from findings/report-model.json (issue #64).

No LLM call is required. Both languages (en, pt-BR) are rendered from the
same model and the label table in references/report-i18n.md, so IDs, status,
severity, counts and ordering agree by construction. Optional per-finding
narratives in report/narrative/<finding_id>.json are validated (no invented
IDs or numbers) and fall back to neutral labels when absent. Attack steps and
evidence facts always come verbatim from the model/transcripts.

Usage:
    python3 scripts/render_report.py engagement-<slug>/
    python3 scripts/render_report.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_report_parity import check as check_parity  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
REFERENCES_DIR = REPO_ROOT / "skills" / "mobile-analysis-skill" / "references"
if not REFERENCES_DIR.is_dir():
    REFERENCES_DIR = REPO_ROOT / "references"

LANGS = ("en", "pt-BR")
LANG_CODE = {"en": "en", "pt-BR": "pt-BR"}
LABEL_ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*$")
ENUM_ROW = re.compile(r"^\|\s*(severity|status|attacker)\s*`([^`]+)`\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*$")
FINDING_ID_RE = re.compile(r"\b(?:AND|IOS|BOTH)-[A-Z0-9]{2,6}-\d{3}\b")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_RANK = {"confirmed": 0, "potential": 1, "informational": 2, "candidate": 3, "under-review": 3}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
NEUTRAL = {
    "en": {
        "no_narrative": "No narrative was supplied; the evidence record is rendered verbatim below.",
        "why_matters": "Review the transcript and evidence for impact.",
        "panel": "See the exploitation panel verdict and transcript.",
        "acceptance": "Retest using the reproduction steps and confirm the sink is no longer reachable.",
        "not_recorded": "not recorded",
        "first_party": "First-party",
        "embedded": "Embedded",
        "unknown": "unknown",
    },
    "pt-BR": {
        "no_narrative": "Nenhuma narrativa foi fornecida; o registro de evidência é renderizado literalmente abaixo.",
        "why_matters": "Revise o transcript e as evidências para avaliar o impacto.",
        "panel": "Veja o veredito do painel adversarial e o transcript.",
        "acceptance": "Reteste usando os passos de reprodução e confirme que o sink não é mais alcançável.",
        "not_recorded": "não registrado",
        "first_party": "Primeira parte",
        "embedded": "Embarcado",
        "unknown": "desconhecido",
    },
}


def load_i18n(path: Path | None = None) -> tuple[dict, dict]:
    path = path or (REFERENCES_DIR / "report-i18n.md")
    labels: dict[str, dict[str, str]] = {}
    enums: dict[str, dict[str, dict[str, str]]] = {"severity": {}, "status": {}, "attacker": {}}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            match = LABEL_ROW.match(line)
            if match:
                key, en, pt = match.groups()
                labels[key] = {"en": en, "pt-BR": pt}
                continue
            enum = ENUM_ROW.match(line)
            if enum:
                kind, value, en, pt = enum.groups()
                enums[kind][value] = {"en": en, "pt-BR": pt}
    return labels, enums


def t(labels: dict, key: str, lang: str, fallback: str | None = None) -> str:
    row = labels.get(key)
    if row:
        return row.get(lang, row.get("en", key))
    return fallback if fallback is not None else key


def enum_label(enums: dict, kind: str, value: str, lang: str) -> str:
    if value is None:
        return ""
    return enums.get(kind, {}).get(str(value), {}).get(lang, str(value))


def load_json(path: Path, default=None):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def scope_fields(engagement: Path) -> dict[str, str]:
    path = engagement / "scope.md"
    fields: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^-\s*([^:]+):\s*(.*)$", line)
            if match:
                fields[match.group(1).strip().lower()] = match.group(2).strip()
    return fields


PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_-]+)+$")
VERSION_RE = re.compile(r"^[A-Za-z0-9_.()+-]+$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
IDENTITY_HEADING_RE = re.compile(r"^##\s+Identity\s*$", re.IGNORECASE)
LEGACY_PACKAGE_RE = re.compile(
    r"^(?:-\s*)?[`*]?(?:package|bundle(?: id)?|applicationId)[`*]?\s*[:=]\s*"
    r"[`*]?([A-Za-z0-9_.-]+)[`*]?\s*$",
    re.IGNORECASE | re.MULTILINE,
)
LEGACY_VERSIONNAME_RE = re.compile(
    r"^(?:-\s*)?[`*]?versionName[`*]?\s*[:=]\s*[`*]?([A-Za-z0-9_.()+-]+)",
    re.IGNORECASE | re.MULTILINE,
)
LEGACY_VERSIONCODE_RE = re.compile(
    r"^(?:-\s*)?[`*]?(?:versionCode|version|build)[`*]?\s*[:=]\s*[`*]?([A-Za-z0-9_.()+-]+)",
    re.IGNORECASE | re.MULTILINE,
)


def parse_identity_block(profile: str) -> dict[str, str]:
    """Parse the explicit ``## Identity`` block of target-profile.md."""
    fields: dict[str, str] = {}
    in_block = False
    for raw in profile.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            if in_block:
                break
            if IDENTITY_HEADING_RE.match(line):
                in_block = True
            continue
        if not in_block or not line or line.startswith("|") or line.startswith("<!--"):
            continue
        line = re.sub(r"^[-*]\s+", "", line)
        match = re.match(r"^([^:]+):\s*(.*)$", line)
        if not match:
            continue
        key = re.sub(r"[`*]", "", match.group(1)).strip().lower()
        key = re.sub(r"\s+", " ", key)
        value = re.sub(r"^[\s`*]+|[\s`*]+$", "", match.group(2)).strip()
        if not value:
            continue
        if key in {"package", "bundle", "bundle id", "applicationid", "application id"}:
            fields.setdefault("package", value)
        elif key in {"versionname", "version name"}:
            fields.setdefault("versionName", value)
        elif key in {"versioncode", "version code"}:
            fields.setdefault("versionCode", value)
        elif key in {"artifact sha256", "artifact sha-256", "artifact_sha256"}:
            fields.setdefault("artifact_sha256", value)
    return fields


def _valid_package(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().strip("`")
    return candidate if PACKAGE_RE.fullmatch(candidate) else None


def _valid_version(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().strip("`")
    return candidate if VERSION_RE.fullmatch(candidate) else None


def load_metadata(engagement: Path) -> dict:
    preflight = load_json(engagement / "preflight.json") or {}
    manifest_meta = load_json(engagement / "findings" / "manifest-plist.meta.json") or {}
    profile = (engagement / "target-profile.md").read_text(encoding="utf-8") \
        if (engagement / "target-profile.md").exists() else ""
    meta_identity = manifest_meta.get("identity") if isinstance(manifest_meta, dict) else None
    if not isinstance(meta_identity, dict):
        meta_identity = {}
    identity = parse_identity_block(profile)

    package = None
    for candidate in (meta_identity.get("package"), identity.get("package")):
        package = _valid_package(candidate)
        if package:
            break
    if not package:
        first_heading = re.search(r"^#\s+Target Profile:\s*(.+)$", profile, re.MULTILINE)
        if first_heading:
            package = _valid_package(first_heading.group(1))
    if not package:
        match = LEGACY_PACKAGE_RE.search(profile)
        if match:
            package = _valid_package(match.group(1))

    version = None
    for candidate in (
        meta_identity.get("versionName"), identity.get("versionName"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            version = candidate.strip()
            break
    if not version:
        match = LEGACY_VERSIONNAME_RE.search(profile)
        if match:
            version = _valid_version(match.group(1))
    if not version:
        for candidate in (
            meta_identity.get("versionCode"), identity.get("versionCode"),
        ):
            if isinstance(candidate, str) and candidate.strip():
                version = candidate.strip()
                break
    if not version:
        match = LEGACY_VERSIONCODE_RE.search(profile)
        if match:
            version = _valid_version(match.group(1))

    sha = None
    for candidate in (preflight.get("artifact_sha256"), identity.get("artifact_sha256")):
        if isinstance(candidate, str) and SHA256_RE.fullmatch(candidate.strip()):
            sha = candidate.strip().lower()
            break

    tools = []
    for tool in preflight.get("tools", []) or []:
        name = tool.get("name")
        if not name:
            continue
        ver = tool.get("version")
        tools.append(f"{name} {ver}".strip() if ver else str(name))
    return {
        "package": package,
        "version": version,
        "sha256": sha,
        "tools": ", ".join(tools) if tools else None,
        "platform": preflight.get("platform"),
        "primary_stack": preflight.get("primary_stack"),
    }


def validate_narrative_data(data: object) -> dict | None:
    if not isinstance(data, dict):
        return None
    allowed = ("summary", "why_it_matters", "panel_verdict_sentence")
    out = {}
    for key in allowed:
        value = data.get(key)
        if value is None:
            continue
        if not isinstance(value, str) or FINDING_ID_RE.search(value) or re.search(r"\d", value):
            return None
        out[key] = value.strip()
    return out or None


def narrative_cache_key(engagement: Path, entry: dict) -> str:
    transcript = engagement / "exploitation" / f"{entry.get('finding_id')}.md"
    transcript_bytes = transcript.read_bytes() if transcript.exists() else b""
    stable = {
        "finding_id": entry.get("finding_id"),
        "title": entry.get("title"),
        "status": entry.get("status"),
        "final_severity": entry.get("final_severity"),
        "severity_initial": entry.get("severity_initial"),
        "cvss_vector": entry.get("cvss_vector"),
        "transcript_sha256": hashlib.sha256(transcript_bytes).hexdigest(),
    }
    return hashlib.sha256(json.dumps(stable, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def narrative_cache_path(engagement: Path) -> Path:
    return engagement / "report" / "narrative" / "_cache.json"


def load_narrative_cache(engagement: Path) -> dict:
    data = load_json(narrative_cache_path(engagement))
    return data if isinstance(data, dict) else {}


def save_narrative_cache(engagement: Path, cache: dict) -> None:
    path = narrative_cache_path(engagement)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                     encoding="utf-8")


def load_narrative(engagement: Path, entry: dict, cache: dict) -> dict | None:
    fid = str(entry.get("finding_id"))
    path = engagement / "report" / "narrative" / f"{fid}.json"
    key = narrative_cache_key(engagement, entry)
    if path.exists():
        validated = validate_narrative_data(load_json(path))
        if validated is not None:
            cache[fid] = {"key": key, "narrative": validated}
            return validated
        return None
    cached = cache.get(fid)
    if isinstance(cached, dict) and cached.get("key") == key:
        validated = validate_narrative_data(cached.get("narrative"))
        if validated is not None:
            return validated
    return None


def ordered_findings(model: dict) -> tuple[list[dict], list[dict]]:
    findings = model.get("findings", []) or []
    active = [f for f in findings if f.get("status") != "false-positive"]
    false_positives = [f for f in findings if f.get("status") == "false-positive"]
    active.sort(key=lambda f: (
        STATUS_RANK.get(f.get("status"), 9),
        SEVERITY_RANK.get(f.get("final_severity") or f.get("severity_initial"), 9),
        -(f.get("cvss_score") or 0.0),
        f.get("finding_id", ""),
    ))
    false_positives.sort(key=lambda f: f.get("finding_id", ""))
    return active, false_positives


def attribution_label(model: dict, fid: str, lang: str) -> str:
    attribution = model.get("attribution", {}) or {}
    if fid in (attribution.get("first_party") or []):
        return NEUTRAL[lang]["first_party"]
    for group in attribution.get("embedded", []) or []:
        if fid in (group.get("finding_ids") or []):
            owner = group.get("owner") or NEUTRAL[lang]["unknown"]
            module = group.get("module") or NEUTRAL[lang]["unknown"]
            details = " ".join(x for x in [group.get("package"), group.get("version")] if x)
            suffix = f" ({details})" if details else ""
            return f"{NEUTRAL[lang]['embedded']}: {owner} / {module}{suffix}"
    return NEUTRAL[lang]["first_party"]


def phase_rows(model: dict) -> list[dict]:
    last: dict[str, dict] = {}
    for rec in model.get("phases", []) or []:
        if isinstance(rec, dict) and rec.get("phase"):
            last[str(rec["phase"])] = rec
    rows = []
    for name, rec in sorted(last.items()):
        state = rec.get("state", "missing")
        meta = rec.get("meta") if isinstance(rec.get("meta"), dict) else {}
        if meta and (meta.get("warnings") or "degraded" in str(
                meta.get("input_mode", meta.get("manifest_mode", "")))):
            state = "degraded"
        rows.append({"phase": name, "state": state, "by": rec.get("by", "unknown")})
    return rows


def severity_note(entry: dict) -> str | None:
    for flag in entry.get("cvss_flags", []) or []:
        if flag.get("code") == "E-CVSS-BAND":
            return flag.get("message")
    return None


def attack_steps(entry: dict) -> list[str]:
    transcript = entry.get("transcript") or {}
    return list(transcript.get("attack_path_steps") or [])


def neutral_narrative(entry: dict, narrative: dict | None, lang: str) -> dict:
    narrative = narrative or {}
    transcript = entry.get("transcript") or {}
    summary = narrative.get("summary") or NEUTRAL[lang]["no_narrative"]
    why = narrative.get("why_it_matters") or transcript.get("gaps_in_current_evidence") \
        or NEUTRAL[lang]["why_matters"]
    panel = narrative.get("panel_verdict_sentence") or NEUTRAL[lang]["panel"]
    return {"summary": summary, "why_it_matters": why, "panel_verdict_sentence": panel}


def build_context(engagement: Path, model: dict) -> dict:
    labels, enums = load_i18n()
    metadata = load_metadata(engagement)
    scope = scope_fields(engagement)
    active, false_positives = ordered_findings(model)
    narrative_cache = load_narrative_cache(engagement)
    narratives = {f["finding_id"]: load_narrative(engagement, f, narrative_cache)
                  for f in model.get("findings", []) or []}
    save_narrative_cache(engagement, narrative_cache)
    counts = model.get("counts", {}) or {}
    severity_counts = {s: int((counts.get("severity_counts") or {}).get(s, 0))
                       for s in SEVERITY_ORDER}
    status_counts = counts.get("status_counts", {}) or {}
    top_risks = [r["finding_id"] for r in model.get("top_risks", []) or []]
    return {
        "labels": labels,
        "enums": enums,
        "metadata": metadata,
        "scope": scope,
        "active": active,
        "false_positives": false_positives,
        "narratives": narratives,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "top_risks": top_risks,
    }


def render_markdown(model: dict, ctx: dict, lang: str) -> str:
    L = ctx["labels"]
    E = ctx["enums"]
    meta = ctx["metadata"]
    scope = ctx["scope"]
    counts = model.get("counts", {}) or {}
    lines: list[str] = []
    title = t(L, "H_TITLE", lang)
    lines.append(f"# {title}: {meta.get('package') or NEUTRAL[lang]['not_recorded']} "
                 f"{meta.get('version') or ''}".rstrip())
    lines.append("")
    lines.append(f"> {t(L, 'CLASSIFICATION_VALUE', lang)}")
    lines.append("")
    lines.append(f"- **{t(L, 'L_PLATFORMS', lang)}:** {meta.get('platform') or NEUTRAL[lang]['not_recorded']}")
    lines.append(f"- **{t(L, 'L_FRAMEWORK', lang)}:** {meta.get('primary_stack') or NEUTRAL[lang]['not_recorded']}")
    lines.append(f"- **{t(L, 'L_ARTIFACT_SHA256', lang)}:** `{meta.get('sha256') or NEUTRAL[lang]['not_recorded']}`")
    lines.append(f"- **{t(L, 'L_TOOLS', lang)}:** {meta.get('tools') or NEUTRAL[lang]['not_recorded']}")
    lines.append(f"- **{t(L, 'L_AUTHORIZATION', lang)}:** {scope.get('authorization') or NEUTRAL[lang]['not_recorded']} "
                 f"({t(L, 'L_WINDOW', lang)}: {scope.get('date') or NEUTRAL[lang]['not_recorded']})")
    lines.append("")
    lines.append(f"## {t(L, 'S_EXEC', lang)}")
    status_parts = [
        f"{int(ctx['status_counts'].get(s, 0))} {enum_label(E, 'status', s, lang)}"
        for s in ("confirmed", "potential", "informational", "false-positive",
                  "candidate", "under-review")
    ]
    lines.append(" · ".join(status_parts))
    sev_parts = [f"{enum_label(E, 'severity', s, lang)} {ctx['severity_counts'][s]}"
                 for s in SEVERITY_ORDER if ctx["severity_counts"][s]]
    lines.append("")
    lines.append(f"**{t(L, 'L_SEVERITY_DISTRIBUTION', lang)}:** " + (", ".join(sev_parts) or t(L, "NONE_IDENTIFIED", lang)))
    lines.append("")
    lines.append(f"**Top risks:** " + (", ".join(ctx["top_risks"]) or t(L, "NONE_IDENTIFIED", lang)))
    lines.append("")
    lines.append(f"## {t(L, 'S_SCOPE', lang)}")
    lines.append(f"- {t(L, 'L_ATTRIBUTION_SCOPE', lang)}: "
                 + ("; ".join((model.get("attribution", {}) or {}).get("scope_decision", []) or [])
                    or NEUTRAL[lang]["not_recorded"]))
    if model.get("scope", {}).get("declared_bundles"):
        lines.append(f"- Declared bundles: {', '.join(model['scope']['declared_bundles'])}")
    lines.append(f"- Coverage: {model.get('scope', {}).get('coverage', 'full-audit')}")
    lines.append(f"- Dynamic testing: {model.get('scope', {}).get('dynamic_testing', 'none')}")
    lines.append(f"- Basis: {scope.get('basis (user\'s words)', scope.get('basis', NEUTRAL[lang]['not_recorded']))}")
    lines.append(f"- In scope: {scope.get('in scope', NEUTRAL[lang]['not_recorded'])}")
    lines.append(f"- Out of scope: {scope.get('out of scope', NEUTRAL[lang]['not_recorded'])}")
    lines.append("")
    lines.append(f"## {t(L, 'S_METHOD', lang)}")
    lines.append("- Static analysis, dynamic analysis when enabled, and the adversarial Phase 4 panel.")
    lines.append("")
    lines.append(f"## {t(L, 'S_ATTESTATION', lang)}")
    lines.append("")
    lines.append(f"| {t(L, 'H_PHASE', lang)} | {t(L, 'H_STATE', lang)} | {t(L, 'H_RUN_BY', lang)} |")
    lines.append("|---|---|---|")
    for row in phase_rows(model):
        lines.append(f"| `{row['phase']}` | {row['state']} | `{row['by']}` |")
    for prepass in model.get("bundle_prepasses", []) or []:
        lines.append(f"- Bundle pre-pass `{prepass.get('phase')}`: input_mode="
                     f"`{prepass.get('input_mode')}`, counts=`{json.dumps(prepass.get('counts', {}), sort_keys=True)}`, "
                     f"warnings={len(prepass.get('warnings') or [])}")
    lines.append("")
    lines.append(f"## {t(L, 'S_COVERAGE', lang)}")
    lines.append("")
    lines.append(f"| {t(L, 'H_COVERAGE_AREA', lang)} | {t(L, 'H_COVERAGE_STATUS', lang)} | {t(L, 'H_COVERAGE_FINDINGS', lang)} |")
    lines.append("|---|---|---|")
    for row in model.get("masvs_rows", []) or []:
        ids = ", ".join(row.get("finding_ids", []) or []) or t(L, "NONE_IDENTIFIED", lang)
        status = "tested" if row.get("finding_ids") else "not-tested"
        lines.append(f"| {row.get('control')} | {status} | {ids} |")
    lines.append("")
    lines.append(f"## {t(L, 'S_SUMMARY', lang)}")
    lines.append("")
    lines.append(f"| {t(L, 'H_NUM', lang)} | {t(L, 'H_FINDING', lang)} | {t(L, 'H_SEVERITY', lang)} | "
                 f"{t(L, 'H_STATUS', lang)} | {t(L, 'H_ATTACKER', lang)} | {t(L, 'H_CVSS', lang)} | "
                 f"{t(L, 'H_ATTRIBUTION', lang)} | {t(L, 'H_REFS', lang)} |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for index, entry in enumerate(ctx["active"], 1):
        sev = enum_label(E, "severity", entry.get("final_severity") or entry.get("severity_initial"), lang)
        status = enum_label(E, "status", entry.get("status"), lang)
        lines.append(
            f"| {index} | {entry['finding_id']}: {entry.get('title') or ''} | {sev} | {status} | "
            f"{entry.get('attacker_model') or ''} | {fmt_score(entry.get('cvss_score'))} `{entry.get('cvss_vector') or ''}` | "
            f"{attribution_label(model, entry['finding_id'], lang)} | {', '.join(entry.get('ref_ids') or [])} |"
        )
    lines.append("")
    for section_status, heading_key in (("confirmed", "S_CONFIRMED"), ("potential", "S_POTENTIAL")):
        lines.append(f"## {t(L, heading_key, lang)}")
        lines.append("")
        for entry in [f for f in ctx["active"] if f.get("status") == section_status]:
            fid = entry["finding_id"]
            narrative = neutral_narrative(entry, ctx["narratives"].get(fid), lang)
            transcript = entry.get("transcript") or {}
            sev = enum_label(E, "severity", entry.get("final_severity") or entry.get("severity_initial"), lang)
            status = enum_label(E, "status", entry.get("status"), lang)
            lines.append(f"### {fid}: {entry.get('title') or ''}")
            lines.append(f"- **{t(L, 'L_SEVERITY', lang)}:** {sev} · **{t(L, 'L_STATUS', lang)}:** {status} · "
                         f"**{t(L, 'L_ATTACKER', lang)}:** {entry.get('attacker_model') or ''}")
            lines.append(f"- **{t(L, 'L_ATTRIBUTION', lang)}:** {attribution_label(model, fid, lang)}")
            lines.append(f"- **{t(L, 'L_CWE', lang)}:** {entry.get('cwe') or ''} · "
                         f"**{t(L, 'L_CVSS', lang)}:** `{entry.get('cvss_vector') or ''}` = {fmt_score(entry.get('cvss_score'))} · "
                         f"**{t(L, 'L_MASVS', lang)}:** {', '.join(entry.get('masvs') or [])}")
            note = severity_note(entry)
            if note:
                lines.append(f"- **{t(L, 'L_SEVERITY_NOTE', lang)}:** {note}")
            if entry.get("decompiler_badge"):
                lines.append(f"- **Decompile coverage:** {entry['decompiler_badge']}")
            lines.append(f"- **{t(L, 'L_DESCRIPTION', lang)}:** {narrative['summary']}")
            lines.append(f"- **{t(L, 'L_PRECONDITIONS', lang)}:** "
                         f"{transcript.get('attacker_model_statement') or NEUTRAL[lang]['not_recorded']}")
            lines.append(f"- **{t(L, 'L_EXPLOIT_STEPS', lang)}:**")
            for step in attack_steps(entry):
                lines.append(f"  {step}")
            if not attack_steps(entry):
                lines.append(f"  - {t(L, 'NONE_IDENTIFIED', lang)}")
            lines.append(f"- **{t(L, 'L_WHY_NOT_CONFIRMED', lang) if section_status == 'potential' else t(L, 'L_DESCRIPTION', lang)}:** "
                         f"{transcript.get('gaps_in_current_evidence') or narrative['why_it_matters']}")
            lines.append(f"- **{t(L, 'L_PANEL', lang)}:** {narrative['panel_verdict_sentence']}")
            lines.append(f"- **{t(L, 'L_EVIDENCE', lang)}:** {entry.get('evidence_count', 0)} evidence record(s)")
            lines.append(f"- **{t(L, 'L_REMEDIATION', lang)}:** {t(L, 'L_FIX', lang)}")
            lines.append(f"- **{t(L, 'L_ACCEPTANCE', lang)}:** {NEUTRAL[lang]['acceptance']}")
            lines.append(f"- **{t(L, 'L_REFS', lang)}:** {', '.join(entry.get('ref_ids') or [])}")
            lines.append("")
    lines.append(f"## {t(L, 'S_INFO', lang)}")
    lines.append("")
    info_entries = [f for f in ctx["active"] if f.get("status") not in {"confirmed", "potential"}]
    if not info_entries:
        lines.append(t(L, "NONE_IDENTIFIED", lang))
    for entry in info_entries:
        lines.append(f"- **{entry['finding_id']}** · {entry.get('title') or ''} · "
                     f"{enum_label(E, 'status', entry.get('status'), lang)} · "
                     f"{attribution_label(model, entry['finding_id'], lang)} · "
                     f"{', '.join(entry.get('ref_ids') or [])}")
    lines.append("")
    lines.append(f"## {t(L, 'S_PLAN', lang)}")
    lines.append("")
    lines.append(f"| {t(L, 'H_PRIORITY', lang)} | {t(L, 'H_FINDING', lang)} | {t(L, 'H_ACTION', lang)} | {t(L, 'H_VERIFY', lang)} |")
    lines.append("|---|---|---|---|")
    plan_entries = [f for f in ctx["active"] if f.get("status") in {"confirmed", "potential"}]
    if not plan_entries:
        lines.append(f"| - | {t(L, 'NONE_IDENTIFIED', lang)} | - | - |")
    for entry in plan_entries:
        sev = entry.get("final_severity") or entry.get("severity_initial")
        priority = "P1" if entry.get("status") == "confirmed" and sev in {"high", "critical"} else (
            "P2" if entry.get("status") == "confirmed" or sev in {"high", "critical"} else "P3")
        lines.append(f"| {priority} | {entry['finding_id']} {entry.get('title') or ''} | "
                     f"{t(L, 'L_FIX', lang)} | {NEUTRAL[lang]['acceptance']} |")
    lines.append("")
    lines.append(f"## {t(L, 'S_APPX_A', lang)}")
    lines.append("")
    lines.append(f"| {t(L, 'H_FINDING', lang)} | {t(L, 'H_SUSPECTED', lang)} | {t(L, 'H_REFUTATION', lang)} |")
    lines.append("|---|---|---|")
    if not ctx["false_positives"]:
        lines.append(f"| {t(L, 'NONE_IDENTIFIED', lang)} | - | - |")
    for entry in ctx["false_positives"]:
        verdicts = (entry.get("panel") or {}).get("skeptic_verdicts", []) or []
        defeating = next((v.get("reason") for v in verdicts
                          if v.get("verdict") == "refuted" and v.get("reason")), None) \
            or (entry.get("transcript") or {}).get("gaps_in_current_evidence") \
            or entry.get("notes") or NEUTRAL[lang]["not_recorded"]
        suspected = entry.get("title") or ""
        hypothetical = entry.get("severity_if_real")
        if hypothetical:
            suspected += f" ({t(L, 'L_SEVERITY_IF_REAL', lang)}: "
            suspected += f"{enum_label(E, 'severity', hypothetical, lang)})"
        lines.append(f"| {entry['finding_id']} {suspected} | {entry.get('transcript', {}).get('attacker_model_statement') or NEUTRAL[lang]['not_recorded']} | {defeating} |")
    lines.append("")
    lines.append(f"## {t(L, 'S_APPX_B', lang)}")
    lines.append("")
    attack_surface = model.get("attack_surface", {}) or {}
    if not attack_surface:
        lines.append(t(L, "NONE_IDENTIFIED", lang))
    for heading, items in sorted(attack_surface.items()):
        lines.append(f"- **{heading}:** " + ("; ".join(items) if items else NEUTRAL[lang]["unknown"]))
    lines.append("")
    lines.append(f"## {t(L, 'S_APPX_C', lang)}")
    lines.append("")
    lines.append(f"- **{t(L, 'L_DYNAMIC_COVERAGE', lang)}:** {model.get('scope', {}).get('dynamic_testing', 'none')}")
    for gap in model.get("coverage_gaps", []) or []:
        lines.append(f"- {gap}")
    decompile = model.get("decompile_coverage")
    if decompile:
        lines.append(f"- **Decompile coverage:** {decompile.get('total_methods', 0)} methods, "
                     f"{decompile.get('skipped_methods', 0)} skipped "
                     f"({decompile.get('skipped_percent', 0)}%) across "
                     f"{decompile.get('classes_with_skipped', 0)} class(es)")
    for prepass in model.get("bundle_prepasses", []) or []:
        lines.append(f"- Bundle pre-pass `{prepass.get('phase')}`: input_mode="
                     f"`{prepass.get('input_mode')}`, warnings="
                     f"{'; '.join(prepass.get('warnings') or []) or 'none'}")
    corrections = model.get("recon_corrections") or []
    if corrections:
        lines.append(f"- **{t(L, 'L_RECON_CORRECTIONS', lang)}:**")
        for entry in corrections:
            lines.append(f"  - {entry}")
    else:
        lines.append(f"- **{t(L, 'L_RECON_CORRECTIONS', lang)}:** {NEUTRAL[lang]['not_recorded']}")
    lines.append(f"- **{t(L, 'L_INCONSISTENCIES', lang)}:** "
                 f"{len(model.get('divergences', []) or [])} divergence flag(s)")
    lines.append("")
    lines.append(f"## {t(L, 'S_APPX_D', lang)}")
    lines.append("")
    lines.append(f"| {t(L, 'H_GLOSSARY_TERM', lang)} | {t(L, 'H_GLOSSARY_MEANING', lang)} |")
    lines.append("|---|---|")
    lines.append(f"| {t(L, 'L_ATTRIBUTION', lang)} | {t(L, 'L_ATTRIBUTION_SCOPE', lang)} |")
    lines.append("")
    lines.append(f"## {t(L, 'S_APPX_E', lang)}")
    lines.append("")
    lines.append(t(L, "NOT_APPLICABLE", lang))
    lines.append("")
    return "\n".join(lines)


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def fmt_score(value: object) -> str:
    """Render a CVSS score as text, keeping a real 0.0; only None is blank."""
    return "" if value is None else str(value)


def render_html(model: dict, ctx: dict, lang: str) -> str:
    L = ctx["labels"]
    E = ctx["enums"]
    meta = ctx["metadata"]
    scope = ctx["scope"]
    counts = model.get("counts", {}) or {}
    sev_groups = {s: [] for s in SEVERITY_ORDER}
    for finding in ctx["active"]:
        key = finding.get("final_severity") or finding.get("severity_initial") or "info"
        sev_groups[key if key in sev_groups else "info"].append(finding)
    title = f"{t(L, 'H_TITLE', lang)}: {meta.get('package') or NEUTRAL[lang]['not_recorded']} {meta.get('version') or ''}".strip()
    parts: list[str] = [
        "<!DOCTYPE html>",
        f'<html lang="{LANG_CODE[lang]}">',
        "<head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">",
        f"<title>{esc(title)}</title>",
        "<style>body{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:980px;margin:0 auto;padding:24px;color:#1a202c;line-height:1.55}"
        ".badge{display:inline-block;padding:1px 8px;border:1px solid #cbd5e1;border-radius:999px;font-size:.78rem}"
        ".finding,.appendix-item{border:1px solid #e2e8f0;border-radius:8px;padding:14px;margin:12px 0}"
        "pre{background:#f7fafc;padding:10px;border-radius:6px;overflow:auto}table{border-collapse:collapse;width:100%}"
        "th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top}.muted{color:#4a5568}"
        ".filterbar{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}.filterbar input,.filterbar select{padding:6px}"
        ".hidden-by-filter{display:none!important}"
        ".tabs{display:flex;gap:6px;flex-wrap:wrap;margin:18px 0;padding:6px;border:1px solid #e2e8f0;border-radius:10px;background:#f7fafc}"
        ".tab-link{padding:6px 12px;border-radius:8px;text-decoration:none;color:#1a202c;border:1px solid transparent}"
        ".tab-link.is-active{background:#1e3a5f;color:#fff;border-color:#1e3a5f}"
        ".tab-panel{margin-bottom:24px}"
        ".js-tabs .tab-panel{display:none}"
        ".js-tabs .tab-panel.is-active{display:block}"
        "@media print{.tabs{display:none!important}.js-tabs .tab-panel{display:block!important}"
        "details.finding{display:block;break-inside:avoid}.filterbar,.back{display:none!important}}"
        "</style>",
        "</head><body>",
        f"<h1>{esc(title)}</h1>",
        f"<p class=\"muted\">{esc(t(L, 'CLASSIFICATION_VALUE', lang))}</p>",
        f'<div id="scope-badges" data-fact="scope-badges"><span class="badge">{esc(t(L, "L_AUTHORIZATION", lang))}: '
        f'{esc(scope.get("authorization") or NEUTRAL[lang]["not_recorded"])}</span> '
        f'<span class="badge">coverage: {esc(model.get("scope", {}).get("coverage", "full-audit"))}</span> '
        f'<span class="badge">dynamic: {esc(model.get("scope", {}).get("dynamic_testing", "none"))}</span></div>',
    ]
    meta_rows = [
        (t(L, "L_PLATFORMS", lang), meta.get("platform") or NEUTRAL[lang]["not_recorded"]),
        (t(L, "L_FRAMEWORK", lang), meta.get("primary_stack") or NEUTRAL[lang]["not_recorded"]),
        (t(L, "L_ARTIFACT_SHA256", lang), meta.get("sha256") or NEUTRAL[lang]["not_recorded"]),
        (t(L, "L_TOOLS", lang), meta.get("tools") or NEUTRAL[lang]["not_recorded"]),
        (t(L, "L_AUTHORIZATION", lang), f"{scope.get('authorization') or NEUTRAL[lang]['not_recorded']} "
                                      f"({t(L, 'L_WINDOW', lang)}: {scope.get('date') or NEUTRAL[lang]['not_recorded']})"),
    ]
    parts.append("<table><tbody>" + "".join(
        f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k, v in meta_rows) + "</tbody></table>")

    parts.append(f'<nav class="tabs" role="tablist" aria-label="{esc(t(L, "L_TABS", lang, "Report sections"))}">')
    parts.append(
        f'<a class="tab-link is-active" role="tab" data-tab="home" href="#tab-home" '
        f'aria-controls="tab-home" aria-selected="true">{esc(t(L, "S_HOME", lang, "Home"))}</a>'
    )
    for sev_key in SEVERITY_ORDER:
        parts.append(
            f'<a class="tab-link" role="tab" data-tab="sev-{esc(sev_key)}" href="#tab-sev-{esc(sev_key)}" '
            f'aria-controls="tab-sev-{esc(sev_key)}" aria-selected="false">'
            f'{esc(enum_label(E, "severity", sev_key, lang))} ({len(sev_groups[sev_key])})</a>'
        )
    parts.append("</nav>")
    parts.append('<div class="tab-panel is-active" id="tab-home" data-tab-panel="home">')

    sev_parts = [f"{enum_label(E, 'severity', s, lang)} {ctx['severity_counts'][s]}"
                 for s in SEVERITY_ORDER if ctx["severity_counts"][s]]
    parts.append(f"<section id=\"dashboard\"><h2>{esc(t(L, 'S_DASHBOARD', lang, 'Dashboard'))}</h2>"
                 "<div class=\"card\"><h3>Status</h3><div class=\"counts\">")
    for status_key in ("confirmed", "potential", "informational", "false-positive", "candidate", "under-review"):
        parts.append(
            f'<span class="badge status-{esc(status_key)}" data-fact="status-count" data-status="{esc(status_key)}" '
            f'data-count="{int(ctx["status_counts"].get(status_key, 0))}">'
            f'{int(ctx["status_counts"].get(status_key, 0))} {esc(enum_label(E, "status", status_key, lang))}</span> ')
    parts.append("</div><h3>Severity</h3><div class=\"counts\">")
    for sev_key in SEVERITY_ORDER:
        parts.append(
            f'<span class="badge sev-{esc(sev_key)}" data-fact="severity-count" data-severity="{esc(sev_key)}" '
            f'data-count="{ctx["severity_counts"][sev_key]}">'
            f'{esc(enum_label(E, "severity", sev_key, lang))} {ctx["severity_counts"][sev_key]}</span> ')
    parts.append("</div><p class=\"legend muted\">Status and severity are separate series; "
                 "false positives are excluded from severity counts.</p></div></section>")
    parts.append(f"<section id=\"exec-summary\"><h2>{esc(t(L, 'S_EXEC', lang))}</h2>")
    parts.append("<div class=\"card\">")
    status_parts_html = [
        f"{int(ctx['status_counts'].get(s, 0))} {esc(enum_label(E, 'status', s, lang))}"
        for s in ("confirmed", "potential", "informational", "false-positive",
                  "candidate", "under-review")
    ]
    parts.append(f"<p>{' · '.join(status_parts_html)}</p>")
    parts.append(f"<p><strong>{esc(t(L, 'L_SEVERITY_DISTRIBUTION', lang))}:</strong> "
                 f"{esc(', '.join(sev_parts) or t(L, 'NONE_IDENTIFIED', lang))}</p>")
    risk_links = ", ".join(f'<a href="#f-{esc(fid)}">{esc(fid)}</a>' for fid in ctx["top_risks"]) \
        or esc(t(L, "NONE_IDENTIFIED", lang))
    parts.append(f"<p><strong>{esc(t(L, 'S_SUMMARY', lang))}:</strong> {risk_links}</p>")
    parts.append("</div></section>")

    parts.append(f"<section id=\"scope\"><h2>{esc(t(L, 'S_SCOPE', lang))}</h2><div class=\"card\"><p>"
                 f"<strong>{esc(t(L, 'L_ATTRIBUTION_SCOPE', lang))}:</strong> "
                 f"{esc('; '.join((model.get('attribution', {}) or {}).get('scope_decision', []) or []) or NEUTRAL[lang]['not_recorded'])}"
                 f"</p><p>Coverage: {esc(model.get('scope', {}).get('coverage', 'full-audit'))} · "
                 f"Dynamic testing: {esc(model.get('scope', {}).get('dynamic_testing', 'none'))}</p></div></section>")

    parts.append(f"<section id=\"method\"><h2>{esc(t(L, 'S_METHOD', lang))}</h2><div class=\"card\">"
                 "<p>Static analysis, dynamic analysis when enabled, and the adversarial Phase 4 panel.</p></div></section>")

    parts.append(f"<section id=\"attestation\"><h2>{esc(t(L, 'S_ATTESTATION', lang))}</h2>"
                 f"<p class=\"muted\">{esc(t(L, 'ATTESTATION_NOTE', lang))}</p><table><thead><tr>"
                 f"<th>{esc(t(L, 'H_PHASE', lang))}</th><th>{esc(t(L, 'H_STATE', lang))}</th>"
                 f"<th>{esc(t(L, 'H_RUN_BY', lang))}</th></tr></thead><tbody>")
    for row in phase_rows(model):
        parts.append(
            f'<tr data-fact="phase" data-phase="{esc(row["phase"])}" data-state="{esc(row["state"])}" '
            f'data-by="{esc(row["by"])}"><td><code>{esc(row["phase"])}</code></td>'
            f'<td>{esc(row["state"])}</td><td><code>{esc(row["by"])}</code></td></tr>')
    parts.append("</tbody></table>")
    if model.get("bundle_prepasses"):
        parts.append("<ul>")
        for prepass in model.get("bundle_prepasses", []) or []:
            parts.append(
                f"<li>Bundle pre-pass <code>{esc(prepass.get('phase'))}</code>: "
                f"input_mode=<code>{esc(prepass.get('input_mode'))}</code>, "
                f"counts=<code>{esc(json.dumps(prepass.get('counts', {}), sort_keys=True))}</code>, "
                f"warnings={len(prepass.get('warnings') or [])}</li>")
        parts.append("</ul>")
    parts.append("</section>")

    active_ids = {f["finding_id"] for f in ctx["active"]}
    parts.append(f"<section id=\"coverage\"><h2>{esc(t(L, 'S_COVERAGE', lang))}</h2>")
    if model.get("coverage_gaps"):
        parts.append(f"<div class=\"card\"><h3>{esc(t(L, 'L_COVERAGE_GAPS', lang, 'Coverage gaps'))}</h3><ul>"
                     + "".join(f"<li>{esc(gap)}</li>" for gap in model.get("coverage_gaps", []))
                     + "</ul></div>")
    parts.append("<table><thead><tr>"
                 f"<th>{esc(t(L, 'H_COVERAGE_AREA', lang))}</th><th>{esc(t(L, 'H_COVERAGE_STATUS', lang))}</th>"
                 f"<th>{esc(t(L, 'H_COVERAGE_FINDINGS', lang))}</th></tr></thead><tbody>")
    for row in model.get("masvs_rows", []) or []:
        control = str(row.get("control"))
        ids = row.get("finding_ids", []) or []
        status = "tested" if ids else "not-tested"
        links = ", ".join(
            f'<a href="#f-{esc(fid)}">{esc(fid)}</a>' if fid in active_ids
            else f'<code>{esc(fid)}</code>'
            for fid in ids
        ) or esc(t(L, "NONE_IDENTIFIED", lang))
        parts.append(
            f'<tr data-fact="coverage" data-control="{esc(control)}" data-coverage="{esc(status)}">'
            f"<td>{esc(control)}</td><td>{esc(status)}</td><td>{links}</td></tr>")
    parts.append("</tbody></table></section>")

    parts.append(f"<section id=\"findings-summary\"><h2>{esc(t(L, 'S_SUMMARY', lang))}</h2>"
                 "<div class=\"filterbar\">"
                 f"<input id=\"f-search\" type=\"search\" placeholder=\"{esc(t(L, 'L_FILTER_SEARCH', lang, 'Search ID/title/CWE'))}\" aria-label=\"search\">"
                 f"<select id=\"f-status\" aria-label=\"status\"><option value=\"\">{esc(t(L, 'L_FILTER_STATUS', lang, 'Status'))}</option>"
                 + "".join(f'<option value="{esc(s)}">{esc(enum_label(E, "status", s, lang))}</option>'
                           for s in ("confirmed", "potential", "informational", "candidate", "under-review"))
                 + f"</select><select id=\"f-severity\" aria-label=\"severity\"><option value=\"\">{esc(t(L, 'L_FILTER_SEVERITY', lang, 'Severity'))}</option>"
                 + "".join(f'<option value="{esc(s)}">{esc(enum_label(E, "severity", s, lang))}</option>' for s in SEVERITY_ORDER)
                 + f"</select><select id=\"f-attribution\" aria-label=\"attribution\"><option value=\"\">{esc(t(L, 'L_FILTER_ATTRIBUTION', lang, 'Attribution'))}</option>"
                 + "".join(f'<option value="{esc(label)}">{esc(label)}</option>'
                           for label in sorted({attribution_label(model, f["finding_id"], lang) for f in ctx["active"]}))
                 + "</select></div><table id=\"findings-table\"><thead><tr>"
                 f"<th>{esc(t(L, 'H_NUM', lang))}</th><th>ID</th><th>{esc(t(L, 'H_FINDING', lang))}</th>"
                 f"<th>{esc(t(L, 'H_SEVERITY', lang))}</th><th>{esc(t(L, 'H_STATUS', lang))}</th>"
                 f"<th>{esc(t(L, 'H_ATTACKER', lang))}</th><th>{esc(t(L, 'H_CVSS', lang))}</th>"
                 f"<th>CWE</th><th>{esc(t(L, 'H_ATTRIBUTION', lang))}</th><th>{esc(t(L, 'H_REFS', lang))}</th>"
                 "</tr></thead><tbody>")
    for index, entry in enumerate(ctx["active"], 1):
        fid = entry["finding_id"]
        sev_key = entry.get("final_severity") or entry.get("severity_initial") or ""
        status = entry.get("status") or ""
        attr_label = attribution_label(model, fid, lang)
        parts.append(
            f'<tr data-fact="finding" data-id="{esc(fid)}" data-status="{esc(status)}" '
            f'data-severity="{esc(sev_key)}" data-cwe="{esc(entry.get("cwe") or "")}" '
            f'data-cvss="{esc(entry.get("cvss_vector") or "")}" data-score="{esc(fmt_score(entry.get("cvss_score")))}" '
            f'data-attribution="{esc(attr_label)}">'
            f'<td class="num">{index}</td><td><a href="#f-{esc(fid)}">{esc(fid)}</a></td>'
            f'<td>{esc(entry.get("title") or "")}</td>'
            f'<td><span class="badge sev-{esc(sev_key)}">{esc(enum_label(E, "severity", sev_key, lang))}</span></td>'
            f'<td><span class="badge status-{esc(status)}">{esc(enum_label(E, "status", status, lang))}</span></td>'
            f'<td>{esc(entry.get("attacker_model") or "")}</td>'
            f'<td class="num">{esc(fmt_score(entry.get("cvss_score")))} '
            f'<span class="muted">{esc(entry.get("cvss_band") or "")}</span></td>'
            f'<td>{esc(entry.get("cwe") or "")}</td>'
            f'<td>{esc(attr_label)}</td>'
            f'<td>{esc(", ".join(entry.get("ref_ids") or []))}</td></tr>')
    parts.append("""</tbody></table>
<script>
(function(){
  var search=document.getElementById('f-search'), status=document.getElementById('f-status'),
      sev=document.getElementById('f-severity'), attr=document.getElementById('f-attribution');
  if(!search||!status||!sev||!attr) return;
  var rows=Array.prototype.slice.call(document.querySelectorAll('#findings-table tbody tr'));
  function apply(){
    var q=(search.value||'').toLowerCase(), st=status.value, sv=sev.value, at=attr.value;
    rows.forEach(function(row){
      var hay=((row.getAttribute('data-id')||'')+' '+(row.getAttribute('data-cwe')||'')+' '+row.textContent).toLowerCase();
      var ok=(!q||hay.indexOf(q)>=0)&&(!st||row.getAttribute('data-status')===st)&&
             (!sv||row.getAttribute('data-severity')===sv)&&(!at||row.getAttribute('data-attribution')===at);
      row.classList.toggle('hidden-by-filter',!ok);
      var id=row.getAttribute('data-id'), card=document.getElementById('f-'+id);
      if(card && card.classList.contains('finding')) card.classList.toggle('hidden-by-filter',!ok);
    });
  }
  [search,status,sev,attr].forEach(function(el){el.addEventListener('input',apply);el.addEventListener('change',apply);});
})();
</script>
</section>""")

    attribution = model.get("attribution", {}) or {}
    parts.append(f"<section id=\"attribution-split\"><h2>{esc(t(L, 'S_ATTRIBUTION', lang, 'Attribution split'))}</h2><div class=\"card\">"
                 f"<p><strong>{esc(t(L, 'L_ATTRIBUTION_SCOPE', lang))}:</strong> "
                 f"{esc('; '.join(attribution.get('scope_decision', []) or []) or NEUTRAL[lang]['not_recorded'])}</p>")
    first_party = [fid for fid in (attribution.get("first_party") or []) if fid in active_ids]
    parts.append(f"<p><strong>{esc(NEUTRAL[lang]['first_party'])}:</strong> "
                 + (", ".join(f'<a href="#f-{esc(fid)}">{esc(fid)}</a>' for fid in first_party)
                    or esc(t(L, "NONE_IDENTIFIED", lang))) + "</p>")
    for group in attribution.get("embedded", []) or []:
        ids = [fid for fid in (group.get("finding_ids") or []) if fid in active_ids]
        if not ids:
            continue
        details = " ".join(x for x in [group.get("owner"), group.get("module"),
                                       group.get("package"), group.get("version")] if x)
        parts.append(f"<p><strong>{esc(NEUTRAL[lang]['embedded'])} — {esc(details)}:</strong> "
                     + ", ".join(f'<a href="#f-{esc(fid)}">{esc(fid)}</a>' for fid in ids) + "</p>")
    parts.append("</div></section>")
    parts.append(f"<section id=\"divergences\"><h2>{esc(t(L, 'S_DIVERGENCES', lang, 'Divergences and procedure'))}</h2><div class=\"card\">")
    if not model.get("divergences"):
        parts.append(f"<p>{esc(t(L, 'NONE_IDENTIFIED', lang))}</p>")
    else:
        parts.append("<ul>")
        for div in model.get("divergences", []) or []:
            fid = div.get("finding_id")
            link = (f'<a href="#f-{esc(fid)}">{esc(fid)}</a>' if fid in active_ids else esc(fid))
            parts.append(f"<li>{link} <code>{esc(div.get('code'))}</code>: {esc(div.get('message'))}</li>")
        parts.append("</ul>")
    parts.append("</div></section>")

    parts.append(f"<section id=\"plan\"><h2>{esc(t(L, 'S_PLAN', lang))}</h2><table><thead><tr>"
                 f"<th>{esc(t(L, 'H_PRIORITY', lang))}</th><th>{esc(t(L, 'H_FINDING', lang))}</th>"
                 f"<th>{esc(t(L, 'H_ACTION', lang))}</th><th>{esc(t(L, 'H_VERIFY', lang))}</th></tr></thead><tbody>")
    plan_entries = [f for f in ctx["active"] if f.get("status") in {"confirmed", "potential"}]
    if not plan_entries:
        parts.append(f"<tr><td>-</td><td>{esc(t(L, 'NONE_IDENTIFIED', lang))}</td><td>-</td><td>-</td></tr>")
    for entry in plan_entries:
        fid = entry["finding_id"]
        sev = entry.get("final_severity") or entry.get("severity_initial")
        priority = "P1" if entry.get("status") == "confirmed" and sev in {"high", "critical"} else (
            "P2" if entry.get("status") == "confirmed" or sev in {"high", "critical"} else "P3")
        fix = entry.get("fix_verification") or {}
        parts.append(f"<tr><td>{priority}</td><td><a href=\"#f-{esc(fid)}\">{esc(fid)}</a> "
                     f"{esc(entry.get('title') or '')}</td><td>{esc(fix.get('remediation') or t(L, 'L_FIX', lang))}</td>"
                     f"<td>{esc(fix.get('acceptance_criterion') or NEUTRAL[lang]['acceptance'])}</td></tr>")
    parts.append("</tbody></table></section>")

    parts.append(f"<section id=\"appendix-a\"><h2>{esc(t(L, 'S_APPX_A', lang))}</h2><table><thead><tr>"
                 f"<th>{esc(t(L, 'H_FINDING', lang))}</th><th>{esc(t(L, 'H_SUSPECTED', lang))}</th>"
                 f"<th>{esc(t(L, 'H_REFUTATION', lang))}</th></tr></thead><tbody>")
    if not ctx["false_positives"]:
        parts.append(f"<tr><td colspan=\"3\">{esc(t(L, 'NONE_IDENTIFIED', lang))}</td></tr>")
    for entry in ctx["false_positives"]:
        verdicts = (entry.get("panel") or {}).get("skeptic_verdicts", []) or []
        defeating = next((v.get("reason") for v in verdicts
                          if v.get("verdict") == "refuted" and v.get("reason")), None) \
            or (entry.get("transcript") or {}).get("gaps_in_current_evidence") \
            or entry.get("notes") or NEUTRAL[lang]["not_recorded"]
        hypothetical = entry.get("severity_if_real")
        extra = f"<br><span class=\"muted\">{esc(t(L, 'L_SEVERITY_IF_REAL', lang))}: " \
                f"{esc(enum_label(E, 'severity', hypothetical, lang))}</span>" if hypothetical else ""
        parts.append(f"<tr><td>{esc(entry['finding_id'])} {esc(entry.get('title') or '')}{extra}</td>"
                     f"<td>{esc((entry.get('transcript') or {}).get('attacker_model_statement') or NEUTRAL[lang]['not_recorded'])}</td>"
                     f"<td>{esc(defeating)}</td></tr>")
    parts.append("</tbody></table></section>")

    parts.append(f"<section id=\"appendix-b\"><h2>{esc(t(L, 'S_APPX_B', lang))}</h2><div class=\"card\">")
    attack_surface = model.get("attack_surface", {}) or {}
    if not attack_surface:
        parts.append(f"<p>{esc(t(L, 'NONE_IDENTIFIED', lang))}</p>")
    for heading, items in sorted(attack_surface.items()):
        parts.append(f"<p><strong>{esc(heading)}:</strong> "
                     f"{esc('; '.join(items) if items else NEUTRAL[lang]['unknown'])}</p>")
    parts.append("</div></section>")

    parts.append(f"<section id=\"appendix-c\"><h2>{esc(t(L, 'S_APPX_C', lang))}</h2><div class=\"card\">")
    parts.append(f"<p><strong>{esc(t(L, 'L_DYNAMIC_COVERAGE', lang))}:</strong> "
                 f"{esc(model.get('scope', {}).get('dynamic_testing', 'none'))}</p>")
    for gap in model.get("coverage_gaps", []) or []:
        parts.append(f"<p>{esc(gap)}</p>")
    decompile = model.get("decompile_coverage")
    if decompile:
        parts.append(f"<p><strong>Decompile coverage:</strong> "
                     f"{esc(decompile.get('total_methods', 0))} methods, "
                     f"{esc(decompile.get('skipped_methods', 0))} skipped "
                     f"({esc(decompile.get('skipped_percent', 0))}%) across "
                     f"{esc(decompile.get('classes_with_skipped', 0))} class(es)</p>")
    for prepass in model.get("bundle_prepasses", []) or []:
        parts.append(f"<p>Bundle pre-pass <code>{esc(prepass.get('phase'))}</code>: "
                     f"input_mode=<code>{esc(prepass.get('input_mode'))}</code>, warnings="
                     f"{esc('; '.join(prepass.get('warnings') or []) or 'none')}</p>")
    corrections = model.get("recon_corrections") or []
    if corrections:
        items = "".join(f"<li>{esc(entry)}</li>" for entry in corrections)
        parts.append(f"<p><strong>{esc(t(L, 'L_RECON_CORRECTIONS', lang))}:</strong></p>"
                     f"<ul>{items}</ul>")
    else:
        parts.append(f"<p><strong>{esc(t(L, 'L_RECON_CORRECTIONS', lang))}:</strong> {esc(NEUTRAL[lang]['not_recorded'])}</p>")
    parts.append(f"<p><strong>{esc(t(L, 'L_INCONSISTENCIES', lang))}:</strong> "
                 f"{len(model.get('divergences', []) or [])} divergence flag(s)</p>")
    parts.append("</div></section>")

    parts.append(f"<section id=\"appendix-d\"><h2>{esc(t(L, 'S_APPX_D', lang))}</h2><table><thead><tr>"
                 f"<th>{esc(t(L, 'H_GLOSSARY_TERM', lang))}</th><th>{esc(t(L, 'H_GLOSSARY_MEANING', lang))}</th>"
                 f"</tr></thead><tbody><tr><td>{esc(t(L, 'L_ATTRIBUTION', lang))}</td>"
                 f"<td>{esc(t(L, 'L_ATTRIBUTION_SCOPE', lang))}</td></tr></tbody></table></section>")

    parts.append(f"<section id=\"appendix-e\"><h2>{esc(t(L, 'S_APPX_E', lang))}</h2>"
                 f"<div class=\"card\"><p>{esc(t(L, 'NOT_APPLICABLE', lang))}</p></div></section>")
    parts.append("</div>")

    for sev_key in SEVERITY_ORDER:
        entries = sev_groups[sev_key]
        panel_id = f"tab-sev-{sev_key}"
        parts.append(f'<div class="tab-panel" id="{esc(panel_id)}" data-tab-panel="sev-{esc(sev_key)}">')
        parts.append(
            f"<section id=\"severity-{esc(sev_key)}\"><h2>{esc(enum_label(E, 'severity', sev_key, lang))} "
            f"({len(entries)})</h2>"
        )
        if not entries:
            parts.append(f"<p>{esc(t(L, 'NONE_IDENTIFIED', lang))}</p>")
        for entry in entries:
            fid = entry["finding_id"]
            status_key = entry.get("status") or ""
            if status_key in {"confirmed", "potential"}:
                sev_key_card = entry.get("final_severity") or entry.get("severity_initial") or sev_key
                narrative = neutral_narrative(entry, ctx["narratives"].get(fid), lang)
                transcript = entry.get("transcript") or {}
                parts.append(
                    f'<details class="finding sev-{esc(sev_key_card)} status-{esc(status_key)}" id="f-{esc(fid)}" open>'
                    f"<summary><span class=\"badge sev-{esc(sev_key_card)}\">{esc(enum_label(E, 'severity', sev_key_card, lang))}</span> "
                    f"<span class=\"badge status-{esc(status_key)}\">{esc(enum_label(E, 'status', status_key, lang))}</span> "
                    f"<strong>{esc(entry.get('title') or '')}</strong> <span class=\"muted\">{esc(fid)}</span></summary>"
                    f"<div class=\"body\"><div class=\"chip-row\">"
                    f"<span class=\"chip\">{esc(t(L, 'L_ATTRIBUTION', lang))}: {esc(attribution_label(model, fid, lang))}</span> "
                    f"<span class=\"chip\">{esc(t(L, 'L_CWE', lang))}: {esc(entry.get('cwe') or '')}</span> "
                    f"<span class=\"chip\">{esc(t(L, 'L_CVSS', lang))}: <code>{esc(entry.get('cvss_vector') or '')}</code> = "
                    f"{esc(fmt_score(entry.get('cvss_score')))}</span></div>")
                note = severity_note(entry)
                if note:
                    parts.append(f"<div class=\"severity-note\"><strong>{esc(t(L, 'L_SEVERITY_NOTE', lang))}:</strong> {esc(note)}</div>")
                if entry.get("decompiler_badge"):
                    parts.append(f"<div class=\"severity-note\"><strong>Decompile coverage:</strong> "
                                 f"{esc(entry['decompiler_badge'])}</div>")
                parts.append(f"<h4>{esc(t(L, 'L_DESCRIPTION', lang))}</h4><p>{esc(narrative['summary'])}</p>")
                locations = entry.get("locations") or []
                if locations:
                    parts.append(f"<h4>{esc(t(L, 'L_LOCATIONS', lang, 'Locations'))}</h4><ul>")
                    for loc in locations[:12]:
                        loc_line = loc.get("line_start")
                        line_text = f":{loc_line}" if loc_line else ""
                        parts.append(f"<li><code>{esc(loc.get('type'))}</code> "
                                     f"<code>{esc(loc.get('file'))}{esc(line_text)}</code> "
                                     f"{esc(loc.get('symbol') or '')}</li>")
                    parts.append("</ul>")
                parts.append(f"<h4>{esc(t(L, 'L_PRECONDITIONS', lang))}</h4><p>"
                             f"{esc(transcript.get('attacker_model_statement') or NEUTRAL[lang]['not_recorded'])}</p>")
                parts.append(f"<h4>{esc(t(L, 'L_EXPLOIT_STEPS', lang))}</h4><ol class=\"steps\">")
                steps = attack_steps(entry)
                if steps:
                    for step in steps:
                        parts.append(f"<li>{esc(step)}</li>")
                else:
                    parts.append(f"<li>{esc(t(L, 'NONE_IDENTIFIED', lang))}</li>")
                parts.append("</ol>")
                if status_key == "potential":
                    parts.append(f"<h4>{esc(t(L, 'L_WHY_NOT_CONFIRMED', lang))}</h4><p>"
                                 f"{esc(transcript.get('gaps_in_current_evidence') or narrative['why_it_matters'])}</p>")
                verdicts = (entry.get("panel") or {}).get("skeptic_verdicts", []) or []
                votes_html = ""
                if verdicts:
                    votes_html = ("<ul class=\"panel-votes\">" + "".join(
                        f"<li><strong>{esc(v.get('label'))}</strong>: {esc(v.get('verdict'))} "
                        f"(well_evidenced={esc(v.get('well_evidenced'))}, closes_path={esc(v.get('closes_path'))})"
                        f"{(' — ' + esc(v.get('reason'))) if v.get('reason') else ''}</li>"
                        for v in verdicts) + "</ul>")
                parts.append(f"<h4>{esc(t(L, 'L_PANEL_VOTES', lang, 'Panel votes'))}</h4>{votes_html or '<p>' + esc(NEUTRAL[lang]['not_recorded']) + '</p>'}")
                parts.append(f"<h4>{esc(t(L, 'L_PANEL', lang))}</h4><blockquote>"
                             f"{esc(narrative['panel_verdict_sentence'])} "
                             f'<a href="../exploitation/{esc(fid)}.md">{esc(t(L, "L_TRANSCRIPT", lang))}</a></blockquote>')
                fix = entry.get("fix_verification") or {}
                acceptance = fix.get("acceptance_criterion") or NEUTRAL[lang]["acceptance"]
                remediation = fix.get("remediation") or t(L, "L_FIX", lang)
                retest = fix.get("retest")
                parts.append(f"<div class=\"fix-block\"><h4>{esc(t(L, 'L_FIX', lang))}</h4>"
                             f"<p><strong>{esc(t(L, 'L_ACCEPTANCE', lang))}:</strong> {esc(acceptance)}</p>"
                             f"<p>{esc(remediation)}</p>"
                             + (f"<p><strong>Retest:</strong> <code>{esc(retest)}</code></p>" if retest else "")
                             + "</div>")
                parts.append(f'<a class="back" href="#findings-summary">{esc(t(L, "L_BACK_TO_TOP", lang))}</a>')
                parts.append("</div></details>")
            else:
                parts.append(
                    f'<div class="appendix-item" id="f-{esc(fid)}"><strong>{esc(fid)}</strong> '
                    f'<span class="badge status-{esc(status_key)}">{esc(enum_label(E, "status", status_key, lang))}</span> '
                    f'{esc(entry.get("title") or "")} <span class="muted">· {esc(", ".join(entry.get("ref_ids") or []))} · '
                    f'{esc(t(L, "L_ATTRIBUTION", lang))}: {esc(attribution_label(model, fid, lang))}</span></div>')
        parts.append("</section></div>")

    parts.append("""<script>
(function(){
  var root=document.documentElement;
  var tabs=Array.prototype.slice.call(document.querySelectorAll('.tabs [role="tab"]'));
  var panels=Array.prototype.slice.call(document.querySelectorAll('.tab-panel'));
  if(!tabs.length||!panels.length) return;
  root.classList.add('js-tabs');
  var printActive='home';
  function activate(name){
    tabs.forEach(function(tab){
      var on=tab.getAttribute('data-tab')===name;
      tab.classList.toggle('is-active',on);
      tab.setAttribute('aria-selected',on?'true':'false');
      if(on) tab.removeAttribute('tabindex'); else tab.setAttribute('tabindex','-1');
    });
    panels.forEach(function(panel){
      panel.classList.toggle('is-active',panel.getAttribute('data-tab-panel')===name);
    });
  }
  function targetPanel(el){
    if(!el) return null;
    if(el.classList && el.classList.contains('tab-panel')) return el.getAttribute('data-tab-panel');
    var panel=el.closest ? el.closest('.tab-panel') : null;
    return panel ? panel.getAttribute('data-tab-panel') : null;
  }
  function reveal(el){
    var name=targetPanel(el);
    if(name) activate(name);
    var details=el && (el.tagName==='DETAILS' ? el : (el.closest ? el.closest('details') : null));
    if(details) details.open=true;
  }
  function fromHash(){
    var id=decodeURIComponent((location.hash||'').slice(1));
    if(!id) return;
    var el=document.getElementById(id);
    if(el) reveal(el);
  }
  document.addEventListener('click', function(ev){
    var link=ev.target && ev.target.closest ? ev.target.closest('a[href^="#"]') : null;
    if(!link) return;
    var id=decodeURIComponent(link.getAttribute('href').slice(1));
    if(!id) return;
    var el=document.getElementById(id);
    if(!el) return;
    reveal(el);
  });
  window.addEventListener('hashchange', fromHash);
  window.addEventListener('beforeprint', function(){
    var current=document.querySelector('.tab-panel.is-active');
    printActive=current ? current.getAttribute('data-tab-panel') : 'home';
    panels.forEach(function(panel){panel.classList.add('is-active');});
    Array.prototype.forEach.call(document.querySelectorAll('details'), function(d){d.open=true;});
  });
  window.addEventListener('afterprint', function(){ activate(printActive||'home'); });
  fromHash();
  if(!document.querySelector('.tab-panel.is-active')) activate('home');
})();
</script>
</body></html>""")
    return "\n".join(parts) + "\n"


def render(engagement: Path) -> dict[str, Path]:
    model = load_json(engagement / "findings" / "report-model.json")
    if not isinstance(model, dict):
        raise FileNotFoundError(
            f"{engagement}/findings/report-model.json not found; run build_report_model.py first")
    ctx = build_context(engagement, model)
    report_dir = engagement / "report"
    report_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for lang in LANGS:
        md = render_markdown(model, ctx, lang)
        html_text = render_html(model, ctx, lang)
        md_path = report_dir / f"final-report.{lang}.md"
        html_path = report_dir / f"final-report.{lang}.html"
        md_path.write_text(md, encoding="utf-8")
        html_path.write_text(html_text, encoding="utf-8")
        written[f"{lang}.md"] = md_path
        written[f"{lang}.html"] = html_path
    return written


def run_self_test() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        eng = Path(tmp) / "engagement-render"
        (eng / "findings").mkdir(parents=True)
        (eng / "report" / "narrative").mkdir(parents=True)
        (eng / "scope.md").write_text(
            "# Scope\n- Target: com.example.app\n- Authorization: own-app\n"
            "- Coverage: full-audit\n- Dynamic testing: none\n"
            "- Embedded module scope: assets/mini -> separate-reporting\n", encoding="utf-8")
        (eng / "preflight.json").write_text(json.dumps({
            "platform": "android", "primary_stack": "native-android",
            "tools": [{"name": "jadx", "version": "1.5.0", "available": True}],
        }), encoding="utf-8")
        (eng / "target-profile.md").write_text(
            "# Target Profile: com.example.app\n## Identity\n\n"
            "package: com.example.app\nversionName: 1.2.3\n"
            "artifact sha256: " + "a" * 64 + "\n"
            "signing certificate sha256: " + "b" * 64 + "\n",
            encoding="utf-8")
        model = {
            "model_version": 1, "engagement": eng.name,
            "freshness": {"input_sha256": {}, "latest_history_timestamp": None,
                          "latest_decision_timestamp": None},
            "scope": {"coverage": "full-audit", "dynamic_testing": "none",
                      "targeted_concern": None,
                      "embedded_module_scope": ["assets/mini -> separate-reporting"]},
            "counts": {
                "records_total": 3, "merged_count": 1, "distinct_count": 2,
                "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                "status_counts": {"confirmed": 1, "potential": 0, "informational": 0,
                                  "false-positive": 0, "candidate": 0, "under-review": 0},
            },
            "canonicals": {"AND-RND-001": ["AND-RND-002"]},
            "findings": [{
                "finding_id": "AND-RND-001", "title": "Confirmed bridge", "platform": "android",
                "status": "confirmed", "severity_initial": "high", "final_severity": "high",
                "severity_changed": False, "severity_if_real": None, "attacker_model": "remote",
                "cwe": "CWE-749", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "cvss_score": 8.8, "cvss_band": "high", "cvss_flags": [],
                "masvs": ["MASVS-PLATFORM"], "ref_ids": ["WEB-02"],
                "confidence_initial": "dynamic-confirmed", "agent": "webview-security-auditor",
                "component": "WebActivity", "merged_into": None, "notes": "",
                "attribution": None, "evidence_count": 1,
                "transcript": {"attacker_model_statement": "Remote attacker loads a URL.",
                               "attack_path_steps": ["1. Open link (WebActivity.java:10).",
                                                      "2. JS calls bridge (WebActivity.java:42)."],
                               "gaps_in_current_evidence": "None.",
                               "proposed_severity_statement": "high"},
                "panel": {"prosecutor": {"proposed_severity": "high"},
                          "skeptic_verdicts": [], "fingerprint_changed": []},
            }],
            "top_risks": [{"finding_id": "AND-RND-001", "status": "confirmed",
                           "final_severity": "high", "cvss_score": 8.8}],
            "divergences": [],
            "attribution": {"first_party": ["AND-RND-001"], "embedded": [],
                            "modules": [], "scope_decision": ["assets/mini -> separate-reporting"]},
            "attack_surface": {"Exported components": ["- MainActivity"]},
            "masvs_rows": [{"control": "MASVS-PLATFORM", "finding_ids": ["AND-RND-001"]},
                           {"control": "MASVS-STORAGE", "finding_ids": []}],
            "coverage_gaps": ["dynamic testing declined by the user at Step 0"],
            "recon_corrections": ["preflight said native-android — found Hermes bundle (verified by mobile-recon-triage)"],
            "phases": [{"phase": "recon-triage", "state": "done", "by": "mobile-recon-triage"}],
            "self_check": {"ok": True, "problems": []},
        }
        (eng / "findings" / "report-model.json").write_text(json.dumps(model), encoding="utf-8")
        (eng / "report" / "narrative" / "AND-RND-001.json").write_text(json.dumps({
            "summary": "Bad bridge exposes tokens.",
            "why_it_matters": "Token theft enables account access.",
            "panel_verdict_sentence": "The panel confirmed the bridge is reachable.",
        }), encoding="utf-8")

        written = render(eng)
        problems = check_parity(eng / "report")
        texts = {p.name: p.read_text(encoding="utf-8") for p in written.values()}
        ok = (len(texts) == 4 and not problems
              and all("{{" not in text and "to be filled" not in text.lower()
                      for text in texts.values())
              and "1. Open link (WebActivity.java:10)." in texts["final-report.en.md"]
              and "1. Open link (WebActivity.java:10)." in texts["final-report.pt-BR.md"]
              and "Bad bridge exposes tokens." in texts["final-report.en.md"]
              and "a" * 64 in texts["final-report.en.html"]
              and "jadx 1.5.0" in texts["final-report.en.md"]
              and "preflight said native-android" in texts["final-report.en.md"]
              and "<li>preflight said native-android" in texts["final-report.en.html"]
              and "preflight said native-android" in texts["final-report.pt-BR.md"])
        print(f"self-test [{'ok' if ok else 'FAIL'}] render_report generates four valid EN/PT files from the model with zero LLM calls")
        if not ok:
            failures += 1
            for problem in problems:
                print(f"  {problem}")

        required_tokens = ("data-fact=\"finding\"", "id=\"f-AND-RND-001\"",
                           "href=\"#f-AND-RND-001\"", "data-fact=\"phase\"",
                           "data-fact=\"coverage\"")
        html_doc = texts["final-report.en.html"]
        ok = all(token in html_doc for token in required_tokens) \
            and "AND-RND-001" in texts["final-report.en.md"] \
            and "AND-RND-001" in texts["final-report.pt-BR.html"]
        print(f"self-test [{'ok' if ok else 'FAIL'}] rendered reports keep anchors, facts and same IDs in both languages")
        if not ok:
            failures += 1

        # Incremental narrative cache: deleting the narrative file reuses cached narrative.
        (eng / "report" / "narrative" / "AND-RND-001.json").unlink()
        render(eng)
        cached_md = (eng / "report" / "final-report.en.md").read_text(encoding="utf-8")
        ok = "Bad bridge exposes tokens." in cached_md
        print(f"self-test [{'ok' if ok else 'FAIL'}] narrative cache reuses validated narrative after reopen/revise")
        if not ok:
            failures += 1

        # Narrative with an invented finding ID must be ignored (neutral fallback).
        (eng / "report" / "narrative" / "AND-RND-001.json").write_text(json.dumps({
            "summary": "See AND-RND-999 for details.",
        }), encoding="utf-8")
        model["findings"][0]["transcript"]["attack_path_steps"] = []
        (eng / "findings" / "report-model.json").write_text(json.dumps(model), encoding="utf-8")
        render(eng)
        md_en = (eng / "report" / "final-report.en.md").read_text(encoding="utf-8")
        ok = "AND-RND-999" not in md_en and "No narrative was supplied" in md_en
        print(f"self-test [{'ok' if ok else 'FAIL'}] narrative with invented IDs/numbers is rejected for a neutral fallback")
        if not ok:
            failures += 1

        model["recon_corrections"] = []
        (eng / "findings" / "report-model.json").write_text(json.dumps(model), encoding="utf-8")
        render(eng)
        md_en = (eng / "report" / "final-report.en.md").read_text(encoding="utf-8")
        html_en = (eng / "report" / "final-report.en.html").read_text(encoding="utf-8")
        ok = ("**Recon corrections:** not recorded" in md_en
              and "Recon corrections:</strong> not recorded" in html_en)
        print(f"self-test [{'ok' if ok else 'FAIL'}] empty recon corrections render the neutral label")
        if not ok:
            failures += 1

        # Issue #150: structured metadata sources, explicit identity, no generic hash guesses.
        meta_eng = Path(tmp) / "engagement-meta"
        (meta_eng / "findings").mkdir(parents=True)
        meta_eng.joinpath("preflight.json").write_text(json.dumps({
            "platform": "android", "primary_stack": "native-android",
            "artifact_sha256": "c" * 64, "tools": [],
        }), encoding="utf-8")
        meta_eng.joinpath("findings", "manifest-plist.meta.json").write_text(json.dumps({
            "identity": {"package": "com.meta.app", "versionName": "9.9.9", "versionCode": "99"},
        }), encoding="utf-8")
        meta_eng.joinpath("target-profile.md").write_text(
            "# Target Profile: Golden Demo App\n"
            "## Identity\npackage: com.fallback.app\nversionName: 1.0.0\n"
            "signing certificate sha256: " + "d" * 64 + "\n",
            encoding="utf-8")
        metadata = load_metadata(meta_eng)
        ok = (metadata["package"] == "com.meta.app"
              and metadata["version"] == "9.9.9"
              and metadata["sha256"] == "c" * 64)
        print(f"self-test [{'ok' if ok else 'FAIL'}] manifest-plist identity and preflight artifact SHA win over profile fallbacks")
        if not ok:
            failures += 1

        meta_eng.joinpath("preflight.json").write_text(json.dumps({
            "platform": "android", "primary_stack": "native-android", "tools": [],
        }), encoding="utf-8")
        meta_eng.joinpath("findings", "manifest-plist.meta.json").write_text(json.dumps({
            "identity": {"package": "", "versionName": "", "versionCode": ""},
        }), encoding="utf-8")
        meta_eng.joinpath("target-profile.md").write_text(
            "# Target Profile: com.example-ios.app\n"
            "## Identity\npackage: com.example-ios.app\nversionName: 4.5.6\n"
            "signing certificate sha256: " + "e" * 64 + "\n"
            "targetSdkVersion: 34\nminSdkVersion: 23\n"
            "## Attack surface\n- src/Main.kt:10\n",
            encoding="utf-8")
        metadata = load_metadata(meta_eng)
        ok = (metadata["package"] == "com.example-ios.app"
              and metadata["version"] == "4.5.6"
              and metadata["sha256"] is None)
        print(f"self-test [{'ok' if ok else 'FAIL'}] empty raw-archive identity falls back to explicit Identity and never invents a cert SHA")
        if not ok:
            failures += 1

        meta_eng.joinpath("target-profile.md").write_text(
            "# Target Profile: App Name (not a package)\n"
            "targetSdkVersion: 34\nminSdkVersion: 23\nversionName: 4.5.6\n"
            "| package | com.table.row.app |\n"
            "SHA-256: " + "f" * 64 + "\n",
            encoding="utf-8")
        metadata = load_metadata(meta_eng)
        ok = (metadata["package"] is None
              and metadata["version"] == "4.5.6"
              and metadata["sha256"] is None)
        print(f"self-test [{'ok' if ok else 'FAIL'}] app-name headings and table rows are not accepted as package identity")
        if not ok:
            failures += 1

        meta_eng.joinpath("target-profile.md").write_text(
            "# Target Profile: My App\n"
            "## Identity\npackage: com.identity.app\nversionName: 2.0.0\n"
            "artifact sha256: " + "a" * 64 + "\n"
            "signing certificate sha256: " + "b" * 64 + "\n",
            encoding="utf-8")
        metadata = load_metadata(meta_eng)
        ok = (metadata["package"] == "com.identity.app"
              and metadata["version"] == "2.0.0"
              and metadata["sha256"] == "a" * 64)
        print(f"self-test [{'ok' if ok else 'FAIL'}] signing certificate SHA is never reported as the artifact SHA")
        if not ok:
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("engagement", nargs="?", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--self-test", action="store_true", help="run the renderer self-tests")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.engagement is None:
        parser.error("pass an engagement directory or --self-test")
    engagement = args.engagement.resolve()
    try:
        written = render(engagement)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for key, path in written.items():
        print(f"wrote {path.relative_to(engagement.parent)} ({key})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
