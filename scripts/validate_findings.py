#!/usr/bin/env python3
"""Check an engagement's findings.jsonl against the finding schema and the rating rules.

This is a contract check, not an audit: it confirms that each record follows
``skills/mobile-analysis-skill/references/finding-schema.md`` and that the
Confirmed gate in ``severity-rating.md`` has its required artifacts on disk. It
never decides whether a finding is true. Problems are reported as warnings and
the exit code is 0 either way, so it can be run in CI and locally without
blocking report generation.

Usage:
    python3 scripts/validate_findings.py engagement-<slug>/
    python3 scripts/validate_findings.py engagement-<slug>/ --fix-paths
    python3 scripts/validate_findings.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss31  # noqa: E402
import make_evidence as evidence_tool  # noqa: E402  (issue #65 shared excerpt helper)

REPO_ROOT = Path(__file__).resolve().parent.parent
# Repository layout: skills/mobile-analysis-skill/references/. Installed bundle
# layout (scripts/ copied next to SKILL.md): references/ sits right beside it.
REFERENCES_DIR = REPO_ROOT / "skills" / "mobile-analysis-skill" / "references"
if not REFERENCES_DIR.is_dir():
    REFERENCES_DIR = REPO_ROOT / "references"


def discover_reference_dirs(
    explicit: list[Path] | None = None,
    *,
    base: Path = REFERENCES_DIR,
    skills_root: Path | None = None,
) -> list[Path]:
    """Return the base reference directory plus any sibling bundle ones.

    Complementary bundles keep their own documentation in
    ``<bundle>/references/``; findings may cite ref IDs declared there (for
    example ``RCE-01`` from ``race-condition-scan``). The index therefore covers
    the base bundle and every sibling ``references/`` directory. In both the
    checkout and the installed layout the base lives at
    ``<skills-root>/<bundle>/references``. ``explicit`` dirs (``--references-dir``)
    cover a bundle installed outside that tree.
    """
    if skills_root is None:
        skills_root = base.parent.parent
    candidates: list[Path] = [base, *(explicit or [])]
    if skills_root.is_dir():
        candidates.extend(sorted(skills_root.glob("*/references")))
    found: list[Path] = []
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:  # pragma: no cover - unreadable path
            continue
        if resolved.is_dir() and resolved not in found:
            found.append(resolved)
    return found


STATUS_VALUES = {
    "candidate",
    "under-review",
    "confirmed",
    "potential",
    "informational",
    "false-positive",
}
FINAL_SEVERITY_VALUES = {"critical", "high", "medium", "low", "info", None}
EVIDENCE_TYPES = {"static", "dynamic", "poc"}
PLATFORMS = {"AND", "IOS", "BOTH"}

REQUIRED_FIELDS = [
    "finding_id",
    "title",
    "agent",
    "platform",
    "ref_ids",
    "masvs",
    "cwe",
    "cvss_vector",
    "category",
    "attacker_model",
    "evidence",
    "severity_initial",
    "confidence_initial",
    "status",
    "final_severity",
]
ATTACKER_MODELS = {"remote", "other-app", "physical", "local-root", "none"}
ATTRIBUTION_KEYS = {"owner", "module", "package", "version", "source"}
# Issue #81: severity labels use info for the CVSS none band; the rest map 1:1.
SEVERITY_BAND_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CVSS_BAND_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Minimum attacker-model consistency with the CVSS base vector's AV/PR metrics.
MODEL_METRIC_RULES = {
    "remote": {"AV": {"N"}},
    "other-app": {"AV": {"L"}, "PR": {"N", "L"}},
    "physical": {"AV": {"P"}},
    "local-root": {"AV": {"L"}, "PR": {"L", "H"}},
}


def cvss_consistency_issues(record: dict) -> list[tuple[str, str]]:
    """Return (code, message) pairs for issue #81 CVSS/severity/model inconsistencies.

    ``E-CVSS-BAND`` flags a CVSS base band differing by >= 1 band from the
    severity (severity_initial, plus final_severity when it differs from it).
    ``E-CVSS-MODEL`` flags an attacker_model contradicting AV/PR metrics.
    These are warnings only; the panel's recorded severity is never changed.
    """
    vector = record.get("cvss_vector")
    if not isinstance(vector, str):
        return []
    try:
        parsed = cvss31.parse(vector)
        score = cvss31.base_score(vector)
    except ValueError:
        return []
    band = cvss31.severity_band(score)
    issues: list[tuple[str, str]] = []

    initial = record.get("severity_initial")
    final = record.get("final_severity")
    checks: list[tuple[str, object]] = [("severity_initial", initial)]
    if final is not None and final != initial:
        checks.append(("final_severity", final))
    for field, value in checks:
        if value not in SEVERITY_BAND_RANK:
            continue
        delta = abs(SEVERITY_BAND_RANK[value] - CVSS_BAND_RANK[band])
        if delta >= 1:
            issues.append((
                "E-CVSS-BAND",
                f"`cvss_vector` band `{band}` (score {score}) differs from `{field}` "
                f"`{value}` by {delta} band(s)",
            ))

    attacker_model = record.get("attacker_model")
    rules = MODEL_METRIC_RULES.get(str(attacker_model))
    if rules:
        for metric, allowed in rules.items():
            actual = parsed.get(metric)
            if actual is not None and actual not in allowed:
                expected = "/".join(sorted(allowed))
                issues.append((
                    "E-CVSS-MODEL",
                    f"`attacker_model` `{attacker_model}` contradicts `cvss_vector` "
                    f"{metric}:{actual} (expected {metric}:{expected})",
                ))
    return issues
ID_PATTERN = re.compile(r"^(AND|IOS|BOTH)-([A-Z0-9]{2,6})-(\d{3})$")
REF_ID_PATTERN = re.compile(r"\b([A-Z]{2,4}-\d{2,3})\b")
REF_TABLE_ID_PATTERN = re.compile(r"^\|\s*([A-Z]{2,4}-\d{2,3})\s*\|", re.MULTILINE)
REF_TABLE_ID_LOOSE = re.compile(r"^\|\s*`?([A-Z]{2,4}-\d{2,3})`?\s*\|", re.MULTILINE)
CWE_PATTERN = re.compile(r"CWE-\d{1,4}")

DETAIL_LOCATION = re.compile(
    r"([A-Za-z0-9_./\\-]+\.(?:java|kt|kts|swift|m|mm|js|jsx|ts|tsx|xml|json|ya?ml|smali|txt|gradle|plist)):(\d+)",
    re.IGNORECASE,
)

CODE_CUSTOM = "CUSTOM"
CONTROL_FAMILY_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")


def load_known_ref_ids(references: Path | Iterable[Path]) -> set[str]:
    """Collect every ref ID declared in the reference documents.

    A ref ID counts when it is the first cell of a table row or appears in a
    ``##``-``####`` heading. ``references`` is one directory or an iterable of
    them (the base bundle plus any complementary-bundle ``references/``).
    """
    directories = [references] if isinstance(references, (str, Path)) else list(references)
    known: set[str] = set()
    for directory in directories:
        for doc in sorted(Path(directory).glob("*.md")):
            text = doc.read_text(encoding="utf-8")
            known.update(REF_TABLE_ID_PATTERN.findall(text))
            known.update(REF_TABLE_ID_LOOSE.findall(text))
            for heading in re.findall(r"^#{2,4} .*", text, re.MULTILINE):
                known.update(REF_ID_PATTERN.findall(heading))
    return known


def normalize_fingerprint_part(value: object) -> str:
    text = "" if value is None else str(value).lower()
    text = re.sub(r"\(.*?\)", "", text)
    text = re.sub(r"[`\"'\s]+", "", text)
    return text


def fingerprint(finding: dict) -> tuple[str, str, tuple[str, ...]]:
    component = normalize_fingerprint_part(finding.get("component")) or normalize_fingerprint_part(
        finding.get("category")
    )
    sink = normalize_fingerprint_part(finding.get("sink"))
    refs = tuple(sorted(finding.get("ref_ids") or []))
    return component, sink, refs


class Report:
    def __init__(self) -> None:
        self.warnings: list[str] = []

    def warn(self, where: str, code: str, message: str) -> None:
        self.warnings.append(f"WARN {code} [{where}] {message}")


def _artifact_parts(artifact: str) -> tuple[str, str]:
    """Split an artifact into its path and any ``:L<line>`` suffix."""
    path_part, sep, rest = artifact.partition(":L")
    return path_part, (f":L{rest}" if sep else "")


def check_artifact_path(engagement_root: Path, artifact: str) -> Path | None:
    """Return the path the artifact points to, or None if it is not a local file reference.

    Resolution also retries under ``findings/`` so the legacy ``evidence/<id>/x``
    shape still finds a file stored at ``findings/evidence/<id>/x``.
    """
    if not artifact or "://" in artifact:
        return None
    path_part, _ = _artifact_parts(artifact)
    candidate = Path(path_part)
    if candidate.is_absolute():
        return candidate
    for base in (engagement_root, engagement_root.parent):
        if (base / candidate).exists():
            return base / candidate
    under_findings = engagement_root / "findings" / candidate
    if under_findings.exists():
        return under_findings
    return engagement_root / candidate


def canonical_artifact(engagement_root: Path, finding_id: str, artifact: str) -> str | None:
    """Return the canonical rewrite of ``artifact`` when the file exists under findings/."""
    if not artifact or "://" in artifact:
        return None
    path_part, suffix = _artifact_parts(artifact)
    rel = Path(path_part)
    if rel.is_absolute():
        return None
    rel_posix = rel.as_posix()
    if not rel_posix.startswith(f"evidence/{finding_id}/"):
        return None
    canonical = f"findings/{rel_posix}"
    if (engagement_root / canonical).exists():
        return canonical + suffix
    return None


def fix_artifact_paths(engagement_root: Path) -> int:
    """Rewrite legacy ``evidence/<id>/...`` artifact paths under ``findings/`` in place."""
    findings_file = engagement_root / "findings" / "findings.jsonl"
    if not findings_file.exists():
        print(f"error: {findings_file} not found", file=sys.stderr)
        return 0
    lines = findings_file.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    changed = 0
    for line_no, raw in enumerate(lines, start=1):
        if not raw.strip():
            out.append(raw)
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            out.append(raw)
            continue
        if not isinstance(record, dict):
            out.append(raw)
            continue
        fid = str(record.get("finding_id", ""))
        record_changed = False
        evidence = record.get("evidence")
        if isinstance(evidence, list):
            for index, entry in enumerate(evidence):
                if not isinstance(entry, dict):
                    continue
                artifact = entry.get("artifact")
                if not isinstance(artifact, str) or not artifact:
                    # Issue #65: a source_ref (decompiled/..., extracted/...) can be
                    # materialized into the canonical evidence tree deterministically.
                    source_ref = entry.get("source_ref")
                    if isinstance(source_ref, str) and source_ref.strip():
                        try:
                            result = evidence_tool.make_evidence(engagement_root, fid, source_ref)
                        except FileNotFoundError:
                            pass
                        else:
                            entry["artifact"] = result["artifact"]
                            print(f"fixed {findings_file.name}:{line_no} evidence[{index}].artifact "
                                  f"-> `{result['artifact']}` (from source_ref `{source_ref}`)")
                            changed += 1
                            record_changed = True
                    continue
                rewrite = canonical_artifact(engagement_root, fid, artifact)
                if rewrite and rewrite != artifact:
                    entry["artifact"] = rewrite
                    print(f"fixed {findings_file.name}:{line_no} evidence[{index}].artifact "
                          f"`{artifact}` -> `{rewrite}`")
                    changed += 1
                    record_changed = True
        out.append(json.dumps(record, ensure_ascii=False) if record_changed else raw)
    if changed:
        fd, tmp = tempfile.mkstemp(dir=str(findings_file.parent), prefix=".findings.", suffix=".tmp")
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out) + "\n")
        Path(tmp).replace(findings_file)
    print(f"fixed {changed} evidence artifact path(s)")
    return changed


def _detail_locations(detail: str) -> list[tuple[str, int]]:
    """Return local ``file:line`` references in an evidence detail string."""
    found: list[tuple[str, int]] = []
    for match in DETAIL_LOCATION.finditer(detail):
        context = detail[max(0, match.start() - 8):match.start() + len(match.group(0))]
        if "://" in context or match.group(1).startswith("//"):
            continue
        found.append((match.group(1), int(match.group(2))))
    return found


def _read_text_artifact(path: Path) -> str | None:
    """Read a small text artifact; None for binary, huge or unreadable files."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if not data or b"\x00" in data or len(data) > 2_000_000:
        return None
    return data.decode("utf-8", errors="replace")


def _artifact_mentions_location(text: str, file_name: str, line: int) -> bool:
    names = {file_name, Path(file_name).name}
    if any(f"{name}:{line}" in text for name in names):
        return True
    patterns = (
        rf"(?m)^\s*{line}\s*[:|>.-]?\s",
        rf"(?m)^\s*\[?{line}\]?\s*[:|]\s",
        rf"(?mi)\bline\s+{line}\b",
    )
    return any(re.search(pattern, text) for pattern in patterns)


_DECOMPILE_CACHE: dict[str, tuple[int, int, dict[str, int]]] = {}
DOTTED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+)(?![A-Za-z0-9_$])"
)
CLASS_FILE_RE = re.compile(r"([A-Za-z0-9_./\\$-]+)\.(?:java|kts?|smali)\b")
NON_BLOCKING_WARNING_CODES = {"W-DECOMPILE"}
WARNING_CODE_RE = re.compile(r"^WARN\s+([A-Z]+-[A-Z0-9-]+)\b")


def partition_warnings(warnings: list[str]) -> tuple[list[str], list[str]]:
    """Split warnings into blocking schema errors and non-blocking warnings."""
    blocking: list[str] = []
    nonblocking: list[str] = []
    for line in warnings:
        match = WARNING_CODE_RE.match(line)
        code = match.group(1) if match else ""
        if code in NON_BLOCKING_WARNING_CODES:
            nonblocking.append(line)
        else:
            blocking.append(line)
    return blocking, nonblocking


def _iter_strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def cited_skipped_classes(record: dict, coverage: dict) -> list[tuple[str, int]]:
    """Return (FQN, skipped count) pairs whose class is cited by this record.

    Matches exact dotted FQNs/inner-class forms and .java/.kt/.smali file stems
    rather than bare word substrings, so one-letter obfuscated class names and
    ordinary prose or short class names (Log/App/Url) do not collide.
    """
    if not isinstance(coverage, dict) or not coverage:
        return []
    dotted: set[str] = set()
    stems: set[str] = set()
    for text in _iter_strings(record):
        dotted.update(DOTTED_TOKEN_RE.findall(text))
        for match in CLASS_FILE_RE.finditer(text):
            path = match.group(1).replace("\\", "/")
            stems.add(path.rsplit("/", 1)[-1])
    affected: list[tuple[str, int]] = []
    for fqn, skipped in sorted(coverage.items(), key=lambda item: str(item[0])):
        fqn = str(fqn)
        try:
            count = int(skipped)
        except (TypeError, ValueError):
            continue
        simple = fqn.rsplit(".", 1)[-1]
        outer = simple.split("$", 1)[0]
        fqn_match = any(token == fqn or token.startswith(fqn + "$") for token in dotted)
        stem_match = simple in stems or ("$" in simple and outer in stems)
        if fqn_match or stem_match:
            affected.append((fqn, count))
    return affected


def load_decompile_coverage(engagement_root: Path) -> dict[str, int]:
    path = engagement_root / "findings" / "decompile-coverage.json"
    try:
        stat = path.stat()
    except OSError:
        return {}
    key = str(path)
    cached = _DECOMPILE_CACHE.get(key)
    if cached and cached[0] == stat.st_mtime_ns and cached[1] == stat.st_size:
        return cached[2]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("skipped_by_class"), dict):
        return {}
    parsed = {str(k): int(v) for k, v in data["skipped_by_class"].items()}
    _DECOMPILE_CACHE[key] = (stat.st_mtime_ns, stat.st_size, parsed)
    return parsed


def validate_record(
    record: dict,
    where: str,
    engagement_root: Path,
    known_refs: set[str],
    report: Report,
) -> None:
    for field in REQUIRED_FIELDS:
        if field not in record:
            report.warn(where, "E-FIELD", f"missing required field `{field}`")

    finding_id = record.get("finding_id", "")
    match = ID_PATTERN.match(finding_id) if isinstance(finding_id, str) else None
    if not match:
        report.warn(where, "E-ID", f"`{finding_id}` does not match <PLATFORM>-<DOMAIN>-<NNN>")
    elif match.group(1) not in PLATFORMS:
        report.warn(where, "E-ID", f"platform `{match.group(1)}` is not one of {sorted(PLATFORMS)}")

    if record.get("platform") and record.get("platform") not in {"android", "ios", "both"}:
        report.warn(where, "E-PLATFORM", f"`platform` is `{record.get('platform')}`, expected android|ios|both")

    status = record.get("status")
    if status not in STATUS_VALUES:
        report.warn(where, "E-STATUS", f"`status` `{status}` is not in the schema enum")

    final_severity = record.get("final_severity")
    if final_severity not in FINAL_SEVERITY_VALUES:
        report.warn(where, "E-SEVERITY", f"`final_severity` `{final_severity}` is not valid")

    if record.get("attacker_model") not in ATTACKER_MODELS:
        report.warn(where, "E-ATTACKER", f"`attacker_model` `{record.get('attacker_model')}` is not valid")

    # Issue #67: attribution is optional (old findings stay valid) but when present
    # must carry the structured {owner, module, package, version, source} shape.
    if "attribution" in record and record.get("attribution") is not None:
        attribution = record.get("attribution")
        if not isinstance(attribution, dict):
            report.warn(where, "E-ATTRIB", "`attribution` must be an object")
        else:
            missing = sorted(ATTRIBUTION_KEYS - set(attribution))
            if missing:
                report.warn(where, "E-ATTRIB",
                            f"`attribution` is missing field(s): {', '.join(missing)}")
            for key in ("owner", "module", "source"):
                if key in attribution and not (
                    isinstance(attribution.get(key), str) and attribution.get(key).strip()
                ):
                    report.warn(where, "E-ATTRIB",
                                f"`attribution.{key}` must be a non-empty string")
            for key in ("package", "version"):
                value = attribution.get(key)
                if key in attribution and value is not None and not isinstance(value, str):
                    report.warn(where, "E-ATTRIB",
                                f"`attribution.{key}` must be a string or null")

    cwe = record.get("cwe")
    if not isinstance(cwe, str) or not CWE_PATTERN.fullmatch(cwe):
        report.warn(where, "E-CWE", f"`cwe` `{cwe}` is not in the form CWE-<number>")

    if "control_family" in record and record.get("control_family") is not None:
        control_family = record.get("control_family")
        if not isinstance(control_family, str) or not CONTROL_FAMILY_RE.fullmatch(control_family):
            report.warn(
                where, "E-CONTROL-FAMILY",
                f"`control_family` `{control_family}` must match ^[a-z][a-z0-9_]{{1,63}}$",
            )

    vector = record.get("cvss_vector")
    if not isinstance(vector, str):
        report.warn(where, "E-CVSS", "`cvss_vector` is missing or not a string")
    else:
        try:
            cvss31.parse(vector)
        except ValueError as exc:
            report.warn(where, "E-CVSS", f"`cvss_vector` is invalid: {exc}")
        else:
            for code, message in cvss_consistency_issues(record):
                report.warn(where, code, message)

    ref_ids = record.get("ref_ids") or []
    if not isinstance(ref_ids, list):
        report.warn(where, "E-REFID", "`ref_ids` must be a list")
        ref_ids = []
    if not ref_ids:
        report.warn(where, "E-REFID", "`ref_ids` is empty; cite a reference ID or use CUSTOM with notes")
    for ref in ref_ids:
        if ref == CODE_CUSTOM:
            if not str(record.get("notes", "")).strip():
                report.warn(where, "E-REFID", "`CUSTOM` ref requires a justification in `notes`")
        elif ref not in known_refs:
            report.warn(where, "E-REFID", f"`{ref}` does not appear in any reference document")

    evidence = record.get("evidence") or []
    if not isinstance(evidence, list):
        report.warn(where, "E-EVIDENCE", "`evidence` must be a list")
        evidence = []
    for index, entry in enumerate(evidence):
        if not isinstance(entry, dict):
            report.warn(where, "E-EVIDENCE", f"evidence[{index}] is not an object")
            continue
        etype = entry.get("type")
        if etype not in EVIDENCE_TYPES:
            report.warn(where, "E-EVIDTYPE", f"evidence[{index}].type `{etype}` is not static|dynamic|poc")
        source_ref = entry.get("source_ref")
        if source_ref is not None:
            if not isinstance(source_ref, str) or not source_ref.strip():
                report.warn(where, "E-SOURCE-REF",
                            f"evidence[{index}].source_ref must be a non-empty string")
            elif "://" in source_ref:
                report.warn(where, "E-SOURCE-REF",
                            f"evidence[{index}].source_ref `{source_ref}` must be a local "
                            "engagement-relative reference, not a URL")
            else:
                ref_path, _ = evidence_tool.split_source_ref(source_ref)
                resolved = evidence_tool.resolve_source_path(engagement_root, ref_path)
                if not resolved.is_file():
                    report.warn(where, "E-SOURCE-REF",
                                f"evidence[{index}].source_ref `{source_ref}` does not exist "
                                f"under the engagement (tried {resolved})")
        artifact = entry.get("artifact")
        if artifact:
            path = check_artifact_path(engagement_root, artifact)
            path_part, _ = _artifact_parts(artifact)
            normalized = Path(path_part).as_posix()
            if normalized.startswith("./"):
                normalized = normalized[2:]
            canonical_prefix = f"findings/evidence/{finding_id}/"
            is_canonical = normalized.startswith(canonical_prefix)
            if path is not None and not path.exists():
                report.warn(where, "E-ARTIFACT", f"evidence[{index}].artifact `{artifact}` does not exist")
            elif path is not None and not is_canonical:
                rewrite = canonical_artifact(engagement_root, str(finding_id), artifact)
                if rewrite:
                    report.warn(
                        where,
                        "E-ARTIFACT",
                        f"evidence[{index}].artifact `{artifact}` is not canonical; the file exists "
                        f"under findings/ — run `validate_findings.py --fix-paths` to rewrite it to "
                        f"`{rewrite}`",
                    )
                else:
                    report.warn(
                        where,
                        "E-ARTIFACT",
                        f"evidence[{index}].artifact `{artifact}` must be engagement-relative and "
                        f"start with `{canonical_prefix}`",
                    )
            detail = entry.get("detail")
            if isinstance(detail, str) and path is not None and path.exists():
                locations = _detail_locations(detail)
                if locations:
                    text = _read_text_artifact(path)
                    if text is not None:
                        missing = [loc for loc in locations if not _artifact_mentions_location(text, *loc)]
                        if missing:
                            file_name, line = missing[0]
                            report.warn(
                                where,
                                "E-ARTIFACT-LINE",
                                f"evidence[{index}].detail cites `{file_name}:{line}` but artifact "
                                f"`{artifact}` does not contain that location",
                            )

    # Issue #83: warn when a finding cites a class whose methods jadx skipped.
    coverage = load_decompile_coverage(engagement_root)
    for fqn, skipped in cited_skipped_classes(record, coverage):
        report.warn(
            where, "W-DECOMPILE",
            f"cited class `{fqn}` has {skipped} skipped method(s) in "
            "findings/decompile-coverage.json (part of the cited path was not "
            "decompiled); run the bounded smali/jadx fallback from target-profile.md",
        )

    if status == "confirmed":
        transcript = engagement_root / "exploitation" / f"{finding_id}.md"
        if not transcript.exists():
            report.warn(where, "E-CONFIRMED", f"`confirmed` requires {transcript.relative_to(engagement_root.parent)}")
        has_dynamic = any(isinstance(e, dict) and e.get("type") == "dynamic" for e in evidence)
        has_justified_static = any(
            isinstance(e, dict) and e.get("type") == "static" and str(e.get("notes", "")).strip()
            for e in evidence
        )
        if not (has_dynamic or has_justified_static):
            report.warn(
                where,
                "E-CONFIRMED",
                "`confirmed` needs dynamic evidence, or static evidence with a `notes` justification of why it is unambiguous",
            )

    # Issue #84 (option B): `false-positive` keeps final_severity as the hypothetical
    # severity the issue would have had if real (report consumers expose it as
    # severity_if_real and exclude it from every severity count/distribution/ranking).
    # The field is still required on false-positive, so no record loses its audit value.
    if status in {"confirmed", "potential", "false-positive"} and final_severity is None:
        report.warn(where, "E-FINAL", f"status `{status}` requires a `final_severity` set by the orchestrator")
    elif status in {"candidate", "under-review"} and final_severity is not None:
        report.warn(where, "E-FINAL", f"status `{status}` has not been through the panel; `final_severity` must be null")

    if status not in {"candidate", "under-review", "informational", None} and status in STATUS_VALUES:
        transcript = engagement_root / "exploitation" / f"{finding_id}.md"
        if not transcript.exists() and status != "informational":
            report.warn(where, "E-PANEL", f"status `{status}` without {transcript.relative_to(engagement_root.parent)}")


def validate_engagement(
    engagement_root: Path, report: Report, references: list[Path] | None = None
) -> int:
    findings_file = engagement_root / "findings" / "findings.jsonl"
    if not findings_file.exists():
        report.warn(str(engagement_root), "E-FILE", "findings/findings.jsonl not found")
        return 0

    known_refs = load_known_ref_ids(references or discover_reference_dirs())
    records: list[tuple[int, dict]] = []
    seen_ids: dict[str, int] = {}

    for line_no, raw in enumerate(findings_file.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        where = f"{findings_file.name}:{line_no}"
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            report.warn(where, "E-JSON", f"invalid JSON: {exc.msg}")
            continue
        if not isinstance(record, dict):
            report.warn(where, "E-JSON", "line is not a JSON object")
            continue
        records.append((line_no, record))

        finding_id = record.get("finding_id")
        if finding_id in seen_ids:
            report.warn(where, "E-DUP-ID", f"`{finding_id}` already used on line {seen_ids[finding_id]}")
        elif isinstance(finding_id, str):
            seen_ids[finding_id] = line_no

        validate_record(record, where, engagement_root, known_refs, report)

    by_fingerprint: dict[tuple, list[str]] = {}
    for line_no, record in records:
        if record.get("status") != "candidate":
            continue
        key = fingerprint(record)
        if not key[0] or not key[1] or not key[2]:
            continue
        by_fingerprint.setdefault(key, []).append(str(record.get("finding_id")))
    for key, ids in by_fingerprint.items():
        if len(ids) > 1:
            report.warn(
                str(findings_file.name),
                "W-DEDUP",
                f"candidates {', '.join(ids)} share a fingerprint (component/sink/ref_ids); consider merging",
            )

    return len(records)


SELF_TEST_CASES = [
    (
        "candidate with a final_severity set by nobody",
        {
            "finding_id": "AND-MAN-007",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["MAN-02"],
            "masvs": [],
            "cwe": "CWE-530",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x",
            "attacker_model": "physical",
            "evidence": [{"type": "static", "detail": "d"}],
            "severity_initial": "medium",
            "confidence_initial": "static-only",
            "status": "candidate",
            "final_severity": "medium",
        },
        {"E-FINAL"},
    ),
    (
        "valid candidate",
        {
            "finding_id": "AND-MAN-001",
            "title": "t",
            "agent": "android-manifest-auditor",
            "platform": "android",
            "ref_ids": ["MAN-01"],
            "masvs": ["MASVS-RESILIENCE-2"],
            "cwe": "CWE-489",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "category": "debug-config",
            "component": ".App",
            "sink": "debugger attach",
            "attacker_model": "physical",
            "evidence": [{"type": "static", "detail": "d", "artifact": ""}],
            "severity_initial": "medium",
            "confidence_initial": "static-only",
            "status": "candidate",
            "final_severity": None,
        },
        set(),
    ),
    (
        "bad status, bad ref, bad type, bad id, bad cwe and cvss",
        {
            "finding_id": "and-mAN-1",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["ZZZ-99"],
            "masvs": [],
            "cwe": "312",
            "cvss_vector": "CVSS:3.0/AV:N",
            "category": "x",
            "attacker_model": "remote",
            "evidence": [{"type": "guess", "detail": "d"}],
            "severity_initial": "high",
            "confidence_initial": "static-only",
            "status": "false-positive-candidate",
            "final_severity": None,
        },
        {"E-ID", "E-STATUS", "E-REFID", "E-EVIDTYPE", "E-CWE", "E-CVSS"},
    ),
    (
        "confirmed without transcript or dynamic evidence",
        {
            "finding_id": "AND-MAN-002",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["MAN-02"],
            "masvs": [],
            "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x",
            "attacker_model": "physical",
            "evidence": [{"type": "static", "detail": "d"}],
            "severity_initial": "high",
            "confidence_initial": "static-only",
            "status": "confirmed",
            "final_severity": "high",
        },
        {"E-CONFIRMED", "E-PANEL"},
    ),
    (
        "candidate with structured embedded-module attribution",
        {
            "finding_id": "AND-MAN-003",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["MAN-01"],
            "masvs": [],
            "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x",
            "attacker_model": "physical",
            "attribution": {
                "owner": "partner-team", "module": "assets/mini/index.android.bundle",
                "package": "com.partner.mini", "version": "1.2.0",
                "source": "target-profile.md + preflight.json",
            },
            "evidence": [{"type": "static", "detail": "d"}],
            "severity_initial": "medium",
            "confidence_initial": "static-only",
            "status": "candidate",
            "final_severity": None,
        },
        set(),
    ),
    (
        "candidate with malformed attribution",
        {
            "finding_id": "AND-MAN-004",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["MAN-01"],
            "masvs": [],
            "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x",
            "attacker_model": "physical",
            "attribution": {"owner": "partner-team"},
            "evidence": [{"type": "static", "detail": "d"}],
            "severity_initial": "medium",
            "confidence_initial": "static-only",
            "status": "candidate",
            "final_severity": None,
        },
        {"E-ATTRIB"},
    ),
]


def run_self_test() -> int:
    failures = 0
    known_refs = {"MAN-01", "MAN-02"}
    for name, record, expected_codes in SELF_TEST_CASES:
        with tempfile.TemporaryDirectory() as tmp:
            engagement = Path(tmp) / "engagement-selftest"
            (engagement / "exploitation").mkdir(parents=True)
            report = Report()
            validate_record(record, name, engagement, known_refs, report)
            found = {w.split()[1] for w in report.warnings}
            if expected_codes:
                missing = expected_codes - found
                ok = not missing
            else:
                ok = not report.warnings
            status = "ok" if ok else "FAIL"
            print(f"self-test [{status}] {name}: codes={sorted(found)}")
            if not ok:
                failures += 1
    ref_count = len(load_known_ref_ids(discover_reference_dirs()))
    if ref_count < 50:
        print(f"self-test [FAIL] reference index too small ({ref_count} IDs parsed)")
        failures += 1
    else:
        print(f"self-test [ok] reference index parsed {ref_count} IDs")

    # Complementary bundles keep their reference docs in their own references/.
    # The index covers the base bundle plus sibling bundle references (and any
    # explicit --references-dir), so RCE-*/ELF-*/SDK-* IDs validate without
    # copying the docs into the base skill.
    with tempfile.TemporaryDirectory() as tmp:
        skills_root = Path(tmp) / "skills"
        base_dir = skills_root / "base" / "references"
        bundle_dir = skills_root / "bundle" / "references"
        external_dir = Path(tmp) / "elsewhere"
        base_dir.mkdir(parents=True)
        bundle_dir.mkdir(parents=True)
        external_dir.mkdir(parents=True)
        (base_dir / "core.md").write_text("| MAN-01 | core check |\n", encoding="utf-8")
        (bundle_dir / "bundle.md").write_text("| RCE-01 | race check |\n", encoding="utf-8")
        (external_dir / "extra.md").write_text("| SDK-01 | sdk check |\n", encoding="utf-8")

        dirs = discover_reference_dirs(base=base_dir, skills_root=skills_root)
        ids = load_known_ref_ids(dirs)
        ok = (
            base_dir.resolve() in dirs
            and bundle_dir.resolve() in dirs
            and {"MAN-01", "RCE-01"} <= ids
        )
        print(f"self-test [{'ok' if ok else 'FAIL'}] sibling bundle references are indexed")
        if not ok:
            failures += 1

        dirs = discover_reference_dirs([external_dir], base=base_dir, skills_root=skills_root)
        ok = external_dir.resolve() in dirs and "SDK-01" in load_known_ref_ids(dirs)
        print(f"self-test [{'ok' if ok else 'FAIL'}] --references-dir adds an out-of-tree bundle")
        if not ok:
            failures += 1

    # P1-6 (issue #29): evidence artifacts normalize to findings/evidence/<id>/.
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-paths"
        evidence_dir = engagement / "findings" / "evidence" / "AND-MAN-001"
        evidence_dir.mkdir(parents=True)
        (evidence_dir / "a.txt").write_text("x\n", encoding="utf-8")
        record = {
            "finding_id": "AND-MAN-001",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["CUSTOM"],
            "masvs": [],
            "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x",
            "attacker_model": "physical",
            "evidence": [
                {"type": "static", "detail": "d", "artifact": "evidence/AND-MAN-001/a.txt"},
                {"type": "static", "detail": "d2", "artifact": "evidence/AND-MAN-001/a.txt:L12"},
            ],
            "severity_initial": "high",
            "confidence_initial": "static-only",
            "status": "candidate",
            "final_severity": None,
            "notes": "self-test CUSTOM ref",
        }
        findings_file = engagement / "findings" / "findings.jsonl"
        findings_file.write_text(json.dumps(record) + "\n", encoding="utf-8")

        resolved = check_artifact_path(engagement, "evidence/AND-MAN-001/a.txt")
        ok = resolved == evidence_dir / "a.txt"
        print(f"self-test [{'ok' if ok else 'FAIL'}] check_artifact_path retries under findings/")
        if not ok:
            failures += 1

        report = Report()
        validate_engagement(engagement, report)
        ok = any("E-ARTIFACT" in w and "--fix-paths" in w for w in report.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] validator explains the --fix-paths rewrite for a legacy path")
        if not ok:
            failures += 1

        fixed = fix_artifact_paths(engagement)
        rewritten = json.loads(findings_file.read_text(encoding="utf-8").splitlines()[0])
        ok = (fixed == 2
              and rewritten["evidence"][0]["artifact"] == "findings/evidence/AND-MAN-001/a.txt"
              and rewritten["evidence"][1]["artifact"] == "findings/evidence/AND-MAN-001/a.txt:L12")
        print(f"self-test [{'ok' if ok else 'FAIL'}] --fix-paths rewrites both artifact shapes and keeps :L suffixes")
        if not ok:
            failures += 1

        report = Report()
        validate_engagement(engagement, report)
        ok = not any("E-ARTIFACT" in w for w in report.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] validator is clean after --fix-paths")
        if not ok:
            failures += 1

    # Smaller item (issue #29): a detail that cites file:line must be in the artifact.
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-lines"
        evidence_dir = engagement / "findings" / "evidence" / "AND-MAN-001"
        evidence_dir.mkdir(parents=True)
        (evidence_dir / "a.txt").write_text(
            "jadx snippet\nWebActivity.java:142 addJavascriptInterface(bridge)\n", encoding="utf-8")
        (evidence_dir / "b.txt").write_text("unrelated snippet\n", encoding="utf-8")
        record = {
            "finding_id": "AND-MAN-001",
            "title": "t",
            "agent": "a",
            "platform": "android",
            "ref_ids": ["CUSTOM"],
            "masvs": [],
            "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x",
            "attacker_model": "physical",
            "evidence": [
                {"type": "static", "detail": "jadx shows WebActivity.java:142 addJavascriptInterface",
                 "artifact": "findings/evidence/AND-MAN-001/a.txt"},
                {"type": "static", "detail": "see Other.java:99 for the sink",
                 "artifact": "findings/evidence/AND-MAN-001/b.txt"},
            ],
            "severity_initial": "high",
            "confidence_initial": "static-only",
            "status": "candidate",
            "final_severity": None,
            "notes": "self-test CUSTOM ref",
        }
        (engagement / "findings" / "findings.jsonl").write_text(
            json.dumps(record) + "\n", encoding="utf-8")

        ok = _detail_locations("see https://x.test/a.js:10 and WebActivity.java:142") == [
            ("WebActivity.java", 142)
        ]
        print(f"self-test [{'ok' if ok else 'FAIL'}] detail-location parser ignores URLs")
        if not ok:
            failures += 1

        report = Report()
        validate_engagement(engagement, report)
        line_warnings = [w for w in report.warnings if "E-ARTIFACT-LINE" in w]
        ok = len(line_warnings) == 1 and "Other.java:99" in line_warnings[0]
        print(f"self-test [{'ok' if ok else 'FAIL'}] validator flags a cited file:line missing from the artifact")
        if not ok:
            failures += 1

    # Issue #84: false-positive keeps final_severity as hypothetical severity_if_real;
    # the validator accepts it (with transcript) and still requires the field.
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-fp"
        (engagement / "exploitation").mkdir(parents=True)
        base = {
            "finding_id": "AND-MAN-003", "title": "t", "agent": "a", "platform": "android",
            "ref_ids": ["MAN-01"], "masvs": [], "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x", "attacker_model": "physical",
            "evidence": [{"type": "static", "detail": "d"}],
            "severity_initial": "medium", "confidence_initial": "static-only",
            "status": "false-positive", "final_severity": "medium",
            "final_rating_reason": "well-evidenced refutation closed the path",
        }
        (engagement / "exploitation" / "AND-MAN-003.md").write_text("refuted\n", encoding="utf-8")
        report = Report()
        validate_record(base, "fp-valid", engagement, known_refs, report)
        ok = not any("E-FINAL" in w for w in report.warnings) and not report.warnings
        print(f"self-test [{'ok' if ok else 'FAIL'}] false-positive accepts final_severity as hypothetical severity_if_real")
        if not ok:
            failures += 1

        missing = dict(base)
        missing["final_severity"] = None
        report = Report()
        validate_record(missing, "fp-missing", engagement, known_refs, report)
        ok = any("E-FINAL" in w for w in report.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] false-positive still requires final_severity (hypothetical) in the schema")
        if not ok:
            failures += 1

    # Issue #81: CVSS band vs severity and attacker_model vs vector metrics.
    high_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"  # 8.8 high
    model_record = {
        "finding_id": "AND-MAN-005", "title": "t", "agent": "a", "platform": "android",
        "ref_ids": ["MAN-01"], "masvs": [], "cwe": "CWE-200",
        "cvss_vector": high_vector, "category": "x", "attacker_model": "remote",
        "evidence": [{"type": "static", "detail": "d"}],
        "severity_initial": "low", "confidence_initial": "static-only",
        "status": "candidate", "final_severity": None,
    }
    issues = cvss_consistency_issues(model_record)
    band_issues = [msg for code, msg in issues if code == "E-CVSS-BAND"]
    ok = len(band_issues) == 1 and "high" in band_issues[0] and "low" in band_issues[0]
    print(f"self-test [{'ok' if ok else 'FAIL'}] CVSS high band vs low severity produces E-CVSS-BAND naming both values")
    if not ok:
        failures += 1

    model_record["severity_initial"] = "high"  # consistent band
    model_record["attacker_model"] = "local-root"
    issues = cvss_consistency_issues(model_record)
    model_issues = [msg for code, msg in issues if code == "E-CVSS-MODEL"]
    ok = len(model_issues) == 1 and "local-root" in model_issues[0] and "AV:N" in model_issues[0]
    print(f"self-test [{'ok' if ok else 'FAIL'}] attacker_model local-root with AV:N produces E-CVSS-MODEL")
    if not ok:
        failures += 1

    consistent = dict(model_record, cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                      attacker_model="local-root", severity_initial="high")
    ok = cvss_consistency_issues(consistent) == []
    print(f"self-test [{'ok' if ok else 'FAIL'}] consistent CVSS/severity/attacker_model produces no new warnings")
    if not ok:
        failures += 1

    # Issue #65: engagement-relative source_ref validates clean and --fix-paths
    # materializes the excerpt + manifest via make_evidence.
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-source-ref"
        (engagement / "decompiled").mkdir(parents=True)
        (engagement / "findings").mkdir(parents=True)
        (engagement / "decompiled" / "Foo.java").write_text(
            "class Foo {\n  sink(\"x\");\n}\n", encoding="utf-8")
        record = {
            "finding_id": "AND-SRC-001", "title": "t", "agent": "a", "platform": "android",
            "ref_ids": ["CUSTOM"], "masvs": [], "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x", "attacker_model": "physical",
            "evidence": [{
                "type": "static", "detail": "Foo.java:2 calls sink",
                "source_ref": "decompiled/Foo.java:2",
            }],
            "severity_initial": "medium", "confidence_initial": "static-only",
            "status": "candidate", "final_severity": None, "notes": "CUSTOM ref",
        }
        findings_file = engagement / "findings" / "findings.jsonl"
        findings_file.write_text(json.dumps(record) + "\n", encoding="utf-8")
        report = Report()
        validate_engagement(engagement, report)
        ok = not report.warnings
        print(f"self-test [{'ok' if ok else 'FAIL'}] finding citing decompiled/ via source_ref validates with zero warnings")
        if not ok:
            failures += 1
            for warning in report.warnings:
                print(f"  {warning}")

        missing = dict(record, finding_id="AND-SRC-002")
        missing["evidence"] = [{"type": "static", "detail": "x",
                                "source_ref": "decompiled/Missing.java:1"}]
        report = Report()
        validate_record(missing, "missing-ref", engagement, known_refs | {"CUSTOM"}, report)
        ok = any("E-SOURCE-REF" in w for w in report.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] missing source_ref produces E-SOURCE-REF")
        if not ok:
            failures += 1

        fixed = fix_artifact_paths(engagement)
        rewritten = json.loads(findings_file.read_text(encoding="utf-8").splitlines()[0])
        entry = rewritten["evidence"][0]
        artifact_path = engagement / entry["artifact"]
        manifest_path = engagement / "findings" / "evidence" / "AND-SRC-001" / "manifest.json"
        report = Report()
        validate_engagement(engagement, report)
        ok = (fixed == 1 and entry["artifact"].startswith("findings/evidence/AND-SRC-001/")
              and artifact_path.exists() and manifest_path.exists() and not report.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] --fix-paths materializes source_ref excerpt + manifest via make_evidence")
        if not ok:
            failures += 1

    # Issue #83: a finding citing a class with skipped methods gets W-DECOMPILE.
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-decompile"
        (engagement / "findings").mkdir(parents=True)
        (engagement / "findings" / "decompile-coverage.json").write_text(json.dumps({
            "total_methods": 10, "skipped_methods": 2,
            "skipped_by_class": {"com.example.pay.PayActivity": 2},
        }), encoding="utf-8")
        record = {
            "finding_id": "AND-DCP-001", "title": "t", "agent": "a", "platform": "android",
            "ref_ids": ["CUSTOM"], "masvs": [], "cwe": "CWE-200",
            "cvss_vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "category": "x", "attacker_model": "physical", "component": "com.example.pay.PayActivity",
            "evidence": [{"type": "static", "detail": "PayActivity.java:10"}],
            "severity_initial": "medium", "confidence_initial": "static-only",
            "status": "candidate", "final_severity": None, "notes": "CUSTOM ref",
        }
        report = Report()
        validate_record(record, "decompile", engagement, known_refs | {"CUSTOM"}, report)
        ok = any("W-DECOMPILE" in w and "PayActivity" in w for w in report.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] finding citing skipped class gets W-DECOMPILE warning")
        if not ok:
            failures += 1

        # Issue #145: obfuscated one-letter classes and prose words must not collide.
        coverage = {
            "com.obf.a": 1, "com.obf.b": 1, "com.obf.e": 1, "com.obf.f": 1, "com.obf.R": 1,
        }
        clean = {
            "component": "com.example.net.ApiClient",
            "notes": "a note mentioning a single letter",
            "evidence": [{"type": "static", "detail": ".../ApiClient.java:42"}],
        }
        cited = {
            "component": "com.obf.a",
            "evidence": [{"type": "static", "detail": ".../com/obf/a.java:L10"}],
        }
        clean_matches = cited_skipped_classes(clean, coverage)
        cited_matches = cited_skipped_classes(cited, coverage)
        ok = (clean_matches == [] and cited_matches == [("com.obf.a", 1)]
              and partition_warnings(["WARN W-DECOMPILE [x] msg"])[0] == []
              and partition_warnings(["WARN E-FIELD [x] msg"])[1] == [])
        print(f"self-test [{'ok' if ok else 'FAIL'}] decompile class matching uses exact FQN/path stems and warning partition")
        if not ok:
            failures += 1

    # Issue #149: optional control_family groups sibling mechanisms without
    # making dedup auto-merge distinct root causes.
    with tempfile.TemporaryDirectory() as tmp:
        engagement = Path(tmp) / "engagement-control-family"
        (engagement / "exploitation").mkdir(parents=True)
        record = {
            "finding_id": "AND-CF-001", "title": "Signing", "agent": "a",
            "platform": "android", "ref_ids": ["CUSTOM"], "masvs": [],
            "cwe": "CWE-345",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "category": "crypto", "attacker_model": "remote",
            "evidence": [{"type": "static", "detail": "x"}],
            "severity_initial": "high", "confidence_initial": "static-only",
            "status": "candidate", "final_severity": None, "notes": "CUSTOM ref",
            "control_family": "request_signing",
        }
        report = Report()
        validate_record(record, "control-family-ok", engagement, known_refs | {"CUSTOM"}, report)
        ok = not any("E-CONTROL-FAMILY" in w for w in report.warnings)
        record_bad = dict(record, control_family="Request Signing")
        report_bad = Report()
        validate_record(record_bad, "control-family-bad", engagement, known_refs | {"CUSTOM"}, report_bad)
        ok = ok and any("E-CONTROL-FAMILY" in w for w in report_bad.warnings)
        print(f"self-test [{'ok' if ok else 'FAIL'}] control_family pattern is validated")
        if not ok:
            failures += 1

    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("engagement", nargs="?", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--self-test", action="store_true", help="run the validator against built-in cases")
    parser.add_argument("--fix-paths", action="store_true",
                        help="rewrite evidence artifact paths to findings/evidence/<finding_id>/ when the file exists there")
    parser.add_argument("--references-dir", action="append", type=Path, metavar="DIR",
                        help="additional reference-doc directory to index (repeatable); sibling bundle "
                             "references/ dirs are discovered automatically")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.engagement is None:
        parser.error("pass an engagement directory or --self-test")

    engagement_root = args.engagement.resolve()
    if args.fix_paths:
        fix_artifact_paths(engagement_root)
    report = Report()
    references = discover_reference_dirs(args.references_dir)
    count = validate_engagement(engagement_root, report, references)

    for warning in report.warnings:
        print(warning)
    print(f"checked {count} record(s); {len(report.warnings)} warning(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
