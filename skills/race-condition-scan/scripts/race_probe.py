#!/usr/bin/env python3
"""Opt-in concurrent replay probe for the race-condition-scan bundle (issue #45).

The static pre-pass (``race_scan.py``) finds *signal sites*. This probe is the
only honest way to turn a tier-1 (server-authoritative) candidate into evidence:
replay the user's own captured request N times concurrently and record which
responses succeeded. It is **not** a verdict and never writes a finding status;
the Phase 4 panel decides.

Guardrails, enforced in code:
- dry-run by default; firing requires ``--confirm``;
- the request host must match a normalized host allow-list entry (structured
  ``- In scope hosts:`` list preferred, free-text ``- In scope:`` parsed as
  fallback; exact and ``*.example.com`` wildcards; IDN/port/trailing-dot safe)
  and must not match ``- Out of scope:``;
- bounded: concurrency <= 32, attempts <= 5, at most 64 requests per run;
- hard stop on 429/403/503, no automatic retry;
- response bodies are reduced to length + hash unless ``--include-bodies``.

Usage:
    python3 race_probe.py --engagement engagement-<slug>/ --request flow.curl --concurrency 5
    python3 race_probe.py --engagement engagement-<slug>/ --request flow.har --har-index 3 --confirm
    python3 race_probe.py --engagement engagement-<slug>/ --request flow.json --confirm
    python3 race_probe.py --engagement engagement-<slug>/ --frida-template out.js --hook 'com.example.Promo#submit'
    python3 race_probe.py --self-test

Outputs into ``<engagement>/findings/``:
    race-probe.jsonl    one record per batch of concurrent requests
    race-probe.md       readable summary (fired requests, status counts, stop reason)
    race-probe.meta.json request metadata (secrets redacted), dry-run flag and scope line
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shlex
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

MAX_CONCURRENCY = 32
MAX_ATTEMPTS = 5
MAX_REQUESTS = 64
MAX_BODY_BYTES = 64 * 1024
STOP_STATUSES = {403, 429, 503}
REDACT_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
}


# --------------------------------------------------------------------------- #
# request parsing
# --------------------------------------------------------------------------- #

@dataclass
class HttpRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None


def _redact(headers: dict[str, str]) -> dict[str, str]:
    return {
        key: ("<redacted>" if key.lower() in REDACT_HEADERS else value)
        for key, value in headers.items()
    }


def parse_curl(text: str) -> HttpRequest:
    """Parse the common subset of ``curl`` that Burp/Chrome 'Copy as cURL' emits."""
    text = re.sub(r"\\\r?\n", " ", text).strip()
    tokens = shlex.split(text)
    if tokens and tokens[0].lower() == "curl":
        tokens = tokens[1:]
    method: str | None = None
    url: str | None = None
    headers: dict[str, str] = {}
    body: str | None = None
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token in ("-X", "--request") and i + 1 < len(tokens):
            method = tokens[i + 1]
            i += 2
        elif token in ("-H", "--header") and i + 1 < len(tokens):
            key, sep, value = tokens[i + 1].partition(":")
            if sep:
                headers[key.strip()] = value.strip()
            i += 2
        elif token in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode") and i + 1 < len(tokens):
            body = tokens[i + 1]
            i += 2
        elif token in ("-b", "--cookie") and i + 1 < len(tokens):
            headers["Cookie"] = tokens[i + 1]
            i += 2
        elif token in ("-A", "--user-agent") and i + 1 < len(tokens):
            headers["User-Agent"] = tokens[i + 1]
            i += 2
        elif token in (
            "-o", "--output", "--connect-timeout", "-m", "--max-time", "--retry",
            "-w", "--write-out", "--proxy", "-x", "--cacert", "--cert", "--key",
            "-u", "--user", "--resolve",
        ) and i + 1 < len(tokens):
            i += 2
        elif token.startswith("-"):
            i += 1
        else:
            url = token
            i += 1
    if not url:
        raise ValueError("no URL found in the curl command")
    return HttpRequest(method=method or ("POST" if body is not None else "GET"), url=url,
                       headers=headers, body=body)


def parse_request_spec(data: dict) -> HttpRequest:
    headers = data.get("headers") or {}
    if isinstance(headers, list):
        headers = {
            str(entry.get("name", "")).strip(): str(entry.get("value", "")).strip()
            for entry in headers
            if isinstance(entry, dict) and entry.get("name")
        }
    if not isinstance(headers, dict):
        headers = {}
    url = str(data.get("url") or "")
    if not url:
        raise ValueError("request spec has no url")
    body = data.get("body")
    if body is not None and not isinstance(body, str):
        body = json.dumps(body)
    return HttpRequest(
        method=str(data.get("method") or ("POST" if body else "GET")).upper(),
        url=url,
        headers={str(k): str(v) for k, v in headers.items()},
        body=body,
    )


def parse_har(text: str, index: int = 0, match_url: str | None = None) -> HttpRequest:
    """Pick one request from a HAR export."""
    try:
        har = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"HAR is not valid JSON: {exc}") from exc
    entries = ((har.get("log") or {}).get("entries")) or []
    if not entries:
        raise ValueError("HAR has no log.entries")
    if match_url:
        chosen = next((e for e in entries if match_url in str((e.get("request") or {}).get("url", ""))), None)
        if chosen is None:
            raise ValueError(f"no HAR entry matches {match_url!r}")
    else:
        if index < 0 or index >= len(entries):
            raise ValueError(f"--har-index {index} is out of range (0..{len(entries) - 1})")
        chosen = entries[index]
    request = chosen.get("request") or {}
    post_data = request.get("postData") or {}
    body = post_data.get("text")
    if body is None and post_data.get("params"):
        body = "&".join(f"{p.get('name')}={p.get('value')}" for p in post_data["params"] if isinstance(p, dict))
    return parse_request_spec({
        "method": request.get("method"),
        "url": request.get("url"),
        "headers": request.get("headers") or [],
        "body": body,
    })


def load_request(args: argparse.Namespace) -> HttpRequest:
    if args.request:
        path: Path = args.request
        text = path.read_text(encoding="utf-8", errors="replace")
        suffix = path.suffix.lower()
        if suffix == ".har":
            return parse_har(text, index=args.har_index, match_url=args.match_url)
        if suffix == ".json":
            return parse_request_spec(json.loads(text))
        return parse_curl(text)
    if not args.url:
        raise ValueError("pass --request <curl|har|json> or --url <URL>")
    return HttpRequest(
        method=(args.method or ("POST" if args.body else "GET")).upper(),
        url=args.url,
        headers=dict(header.partition(":")[::2] for header in args.header),
        body=args.body,
    )


# --------------------------------------------------------------------------- #
# scope gate
# --------------------------------------------------------------------------- #

def read_scope(engagement: Path) -> dict[str, str]:
    scope_file = engagement / "scope.md"
    if not scope_file.is_file():
        return {}
    fields: dict[str, str] = {}
    for line in scope_file.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(
            r"^-\s+(In scope hosts|Allowed hosts|Host allow-list|In scope|Out of scope):\s*(.*)$",
            line.strip(), re.IGNORECASE)
        if match:
            fields[match.group(1).strip().lower()] = match.group(2).strip()
        elif line.strip().startswith("- Target:"):
            fields["target"] = line.split(":", 1)[1].strip()
    return fields


def _normalize_host(host: str) -> str:
    value = (host or "").strip().strip("[]").rstrip(".").lower()
    if not value:
        return ""
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return value


def _normalize_pattern(pattern: str) -> str:
    value = (pattern or "").strip().lower().rstrip(".")
    if not value:
        return ""
    wildcard = value.startswith("*.")
    raw = value[2:] if wildcard else value
    raw = raw.split("/", 1)[0]
    if ":" in raw and raw.count(":") == 1:
        raw = raw.rsplit(":", 1)[0]
    normalized = _normalize_host(raw)
    if not normalized:
        return ""
    return f"*.{normalized}" if wildcard else normalized


def _extract_host_patterns(value: object) -> list[str]:
    text = " ".join(value) if isinstance(value, (list, tuple)) else str(value or "")
    patterns: list[str] = []
    for raw in re.findall(r"(?i)https?://[^\s,;)\]>]+", text):
        try:
            hostname = urlparse(raw).hostname or ""
        except ValueError:
            hostname = ""
        normalized = _normalize_host(hostname)
        if normalized:
            patterns.append(normalized)
    token_re = re.compile(
        r"(?i)(?<![\w@.-])(?:\*\.)?(?:[a-z0-9\u00c0-\u024f](?:[a-z0-9\u00c0-\u024f-]*[a-z0-9\u00c0-\u024f])?\.)+"
        r"[a-z\u00c0-\u024f]{2,63}\.?(?::\d+)?|(?<![\w.-])localhost(?::\d+)?|(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?"
    )
    for match in token_re.finditer(text):
        normalized = _normalize_pattern(match.group(0))
        if normalized:
            patterns.append(normalized)
    out: list[str] = []
    for pattern in patterns:
        if pattern and pattern not in out:
            out.append(pattern)
    return out


def _host_matches_pattern(host: str, pattern: str) -> bool:
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host.endswith("." + suffix) and host != suffix
    return host == pattern


def _scope_allow_patterns(scope: dict) -> list[str]:
    for key in ("in scope hosts", "allowed hosts", "host allow-list"):
        if key in scope and scope.get(key):
            return _extract_host_patterns(scope[key])
    return _extract_host_patterns(scope.get("in scope", ""))


def scope_allows(scope: dict, url: str) -> tuple[bool, str]:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False, "the request URL is malformed"
    if parsed.scheme not in {"http", "https"}:
        return False, "the request URL must be an absolute http(s) URL with a host"
    host = _normalize_host(parsed.hostname or "")
    if not host:
        return False, "the request URL has no host"
    out_patterns = _extract_host_patterns(scope.get("out of scope", ""))
    if any(_host_matches_pattern(host, pattern) for pattern in out_patterns):
        return False, f"host `{host}` matches `- Out of scope:`"
    allow = _scope_allow_patterns(scope)
    if not any(_host_matches_pattern(host, pattern) for pattern in allow):
        return False, (
            f"host `{host}` is not in the engagement host allow-list "
            f"(found: {', '.join(allow) or '(missing)'}); record it with "
            "`orchestrate.py authorize ... --in-scope '<host and what is authorized>'` "
            "or add a structured `- In scope hosts: api.example.com, *.example.com` line"
        )
    return True, f"host `{host}` matches the allow-list"


# --------------------------------------------------------------------------- #
# firing
# --------------------------------------------------------------------------- #

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib API
        return None


def _fire_once(request: HttpRequest, timeout: float, include_bodies: bool) -> dict:
    index_headers = dict(request.headers)
    data = request.body.encode("utf-8") if request.body is not None else None
    req = urllib.request.Request(request.url, data=data, method=request.method, headers=index_headers)
    started = time.perf_counter()
    status: int | None = None
    raw = b""
    error: str | None = None
    try:
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(req, timeout=timeout) as response:
            status = response.status
            raw = response.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read(MAX_BODY_BYTES)
        except Exception:  # pragma: no cover - body already consumed
            raw = b""
        error = f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error = f"{type(exc).__name__}: {exc}"
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "status": status,
        "elapsed_ms": elapsed_ms,
        "error": error,
        "body_len": len(raw),
        "body_sha256": hashlib.sha256(raw).hexdigest()[:16] if raw else None,
        "body_excerpt": raw[:400].decode("utf-8", "replace") if include_bodies and raw else None,
    }


def fire_batch(
    request: HttpRequest,
    concurrency: int,
    timeout: float,
    jitter_ms: int,
    include_bodies: bool,
    rng: random.Random,
) -> list[dict]:
    def task(index: int) -> dict:
        if jitter_ms:
            time.sleep(rng.uniform(0, jitter_ms / 1000.0))
        result = _fire_once(request, timeout, include_bodies)
        result["index"] = index
        return result

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        return list(pool.map(task, range(concurrency)))


def run_probe(
    request: HttpRequest,
    concurrency: int,
    attempts: int,
    timeout: float,
    jitter_ms: int,
    include_bodies: bool,
    seed: int,
) -> tuple[list[dict], bool, str | None]:
    rng = random.Random(seed)
    batches: list[dict] = []
    stopped = False
    stop_reason: str | None = None
    for batch_index in range(1, attempts + 1):
        responses = fire_batch(request, concurrency, timeout, jitter_ms, include_bodies, rng)
        status_counts: dict[str, int] = {}
        for response in responses:
            key = str(response["status"]) if response["status"] is not None else "error"
            status_counts[key] = status_counts.get(key, 0) + 1
        success = sum(1 for r in responses if r["status"] and 200 <= r["status"] < 300)
        hashes = {r["body_sha256"] for r in responses if r["body_sha256"]}
        batches.append({
            "batch": batch_index,
            "concurrency": concurrency,
            "status_counts": status_counts,
            "success_count": success,
            "distinct_body_hashes": len(hashes),
            "responses": responses,
        })
        hit = sorted({r["status"] for r in responses if r["status"] in STOP_STATUSES})
        if hit:
            stopped = True
            stop_reason = f"hard stop on {', '.join(str(s) for s in hit)}"
            break
    return batches, stopped, stop_reason


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #

def write_plan(engagement: Path, request: HttpRequest, concurrency: int, attempts: int,
               scope: dict[str, str], allowed: bool, reason: str, frida_path: Path | None) -> None:
    findings = engagement / "findings"
    findings.mkdir(parents=True, exist_ok=True)
    meta = {
        "dry_run": True,
        "fired": 0,
        "would_fire": concurrency * attempts,
        "concurrency": concurrency,
        "attempts": attempts,
        "method": request.method,
        "url": request.url,
        "headers": _redact(request.headers),
        "body_bytes": len(request.body.encode("utf-8")) if request.body else 0,
        "scope_line": scope.get("in scope"),
        "scope_allows": allowed,
        "scope_reason": reason,
        "frida_template": str(frida_path) if frida_path else None,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (findings / "race-probe.meta.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [
        "# Concurrent replay probe — plan (dry run)",
        "",
        f"- Would fire: **{concurrency * attempts}** request(s) "
        f"({concurrency} concurrent × {attempts} attempt(s))",
        f"- Request: `{request.method} {request.url}`",
        f"- Scope check: {'allowed' if allowed else '**refused**'} — {reason}",
        "",
        "Nothing was sent. Re-run with `--confirm` only after the host is on the "
        "engagement's `- In scope:` line and the user has authorized backend traffic.",
        "",
    ]
    (findings / "race-probe.md").write_text("\n".join(lines), encoding="utf-8")


def write_results(
    engagement: Path,
    request: HttpRequest,
    batches: list[dict],
    stopped: bool,
    stop_reason: str | None,
    concurrency: int,
    attempts: int,
    scope: dict[str, str],
    reason: str,
) -> None:
    findings = engagement / "findings"
    findings.mkdir(parents=True, exist_ok=True)
    with open(findings / "race-probe.jsonl", "w", encoding="utf-8") as fh:
        for batch in batches:
            fh.write(json.dumps(batch, ensure_ascii=False) + "\n")

    total = sum(len(b["responses"]) for b in batches)
    successes = sum(b["success_count"] for b in batches)
    meta = {
        "dry_run": False,
        "fired": total,
        "concurrency": concurrency,
        "attempts_requested": attempts,
        "attempts_completed": len(batches),
        "stopped": stopped,
        "stop_reason": stop_reason,
        "method": request.method,
        "url": request.url,
        "headers": _redact(request.headers),
        "body_bytes": len(request.body.encode("utf-8")) if request.body else 0,
        "scope_line": scope.get("in scope"),
        "scope_reason": reason,
        "successful_responses": successes,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (findings / "race-probe.meta.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# Concurrent replay probe — results",
        "",
        f"- Request: `{request.method} {request.url}`",
        f"- Fired: **{total}** ({concurrency} concurrent, {len(batches)} batch(es))",
        f"- 2xx responses: **{successes}**",
        f"- Stopped early: {'yes — ' + stop_reason if stopped else 'no'}",
        f"- Scope: {reason}",
        "",
        "This file is **evidence, not a verdict**. Two 2xx responses do not prove a "
        "double-spend unless the side effect also repeated; check the server state "
        "or the account statement, then let the Phase 4 panel decide.",
        "",
        "| batch | status counts | 2xx | distinct bodies |",
        "|---|---|---|---|",
    ]
    for batch in batches:
        counts = ", ".join(f"{k}×{v}" for k, v in sorted(batch["status_counts"].items()))
        lines.append(
            f"| {batch['batch']} | {counts} | {batch['success_count']} | "
            f"{batch['distinct_body_hashes']} |"
        )
    lines.append("")
    (findings / "race-probe.md").write_text("\n".join(lines), encoding="utf-8")


# --------------------------------------------------------------------------- #
# Frida template
# --------------------------------------------------------------------------- #

def frida_template(hook: str | None) -> str:
    target = hook or "com.example.ClassName#methodName"
    class_name, _, method = target.partition("#")
    method = method or "methodName"
    return f"""/*
 * race-condition-scan: local-race hook template (generated, not executed).
 *
 * Run only through dynamic-runtime-verifier, under the engagement's Step 0/0b
 * authorization. This template only logs calls/arguments; it does not patch a
 * check or bypass a control. To confirm a client-local race, drive the flow
 * concurrently (two taps, two activities/processes, or two calls) and compare
 * the resulting state with one application.
 *
 * Target: {target}
 */
Java.perform(function () {{
  var target = Java.use("{class_name}");
  var hook = target.{method};
  hook.implementation = function () {{
    var args = Array.prototype.slice.call(arguments);
    console.log("[race-condition-scan] {method} called with " + args.length + " arg(s): " +
                args.map(function (a) {{ return String(a); }}).join(", "));
    return hook.apply(this, arguments);
  }};
}});
"""


def write_frida_template(path: Path, hook: str | None) -> None:
    path.write_text(frida_template(hook), encoding="utf-8")


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

def run_self_test() -> int:
    failures = 0

    def check(label: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        print(f"self-test [{'ok' if condition else 'FAIL'}] {label}{(': ' + detail) if detail and not condition else ''}")
        if not condition:
            failures += 1

    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    state = {"count": 0, "lock": threading.Lock()}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence the test server
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            with state["lock"]:
                state["count"] += 1
                current = state["count"]
            if self.path.startswith("/limited") and current > 3:
                self.send_response(429)
                self.end_headers()
                self.wfile.write(b"slow down")
                return
            payload = json.dumps({"ok": True, "n": current}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        curl = (
            "curl 'http://127.0.0.1:%d/promo/redeem' -X POST "
            "-H 'Authorization: Bearer SECRET' -H 'Content-Type: application/json' "
            "--data-raw '{\"code\":\"PROMO\"}'\n" % port
        )
        parsed = parse_curl(curl)
        check("curl parser extracts method, url, headers and body",
              parsed.method == "POST" and parsed.url.endswith("/promo/redeem")
              and parsed.headers.get("Content-Type") == "application/json"
              and parsed.body == '{"code":"PROMO"}',
              str(parsed))

        har = json.dumps({"log": {"entries": [{"request": {
            "method": "POST", "url": f"http://127.0.0.1:{port}/checkout/confirm",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "postData": {"text": "{\"id\":1}"},
        }}]}})
        har_req = parse_har(har)
        check("HAR parser extracts the request",
              har_req.method == "POST" and har_req.url.endswith("/checkout/confirm")
              and har_req.body == '{"id":1}',
              str(har_req))

        scope = {"in scope": "app backend 127.0.0.1", "out of scope": "other.example"}
        allowed, _ = scope_allows(scope, f"http://127.0.0.1:{port}/promo/redeem")
        check("scope gate accepts a host on the In scope line", allowed)
        refused, _ = scope_allows({"in scope": "api.example.com"}, "http://evil.test/x")
        check("scope gate refuses an unlisted host", not refused)
        refused, _ = scope_allows(
            {"in scope": "api.example.com", "out of scope": "api.example.com/delete"},
            "http://api.example.com/delete",
        )
        check("scope gate refuses a host also listed out of scope", not refused)
        # Issue #70 hardening matrix.
        structured = {"in scope hosts": "api.example.com, *.example.com",
                      "in scope": "do not touch evil.test", "out of scope": "admin.example.com"}
        check("scope gate accepts exact host from structured allow-list",
              scope_allows(structured, "https://API.EXAMPLE.COM.:8443/x")[0])
        check("scope gate wildcard matches subdomain",
              scope_allows(structured, "https://pay.example.com/x")[0])
        check("scope gate wildcard does not match apex",
              not scope_allows(structured, "https://example.com/x")[0])
        check("scope gate refuses suffix spoofing",
              not scope_allows(structured, "https://api.example.com.evil.test/x")[0])
        check("scope gate ignores free-text mentions when structured list exists",
              not scope_allows(structured, "https://evil.test/x")[0])
        check("scope gate out-of-scope beats wildcard allow",
              not scope_allows(structured, "https://admin.example.com/x")[0])
        check("scope gate normalizes IDN/punycode",
              scope_allows({"in scope hosts": "api.example.com"}, "https://api.example.com/x")[0]
              and scope_allows({"in scope hosts": "bücher.example"}, "https://xn--bcher-kva.example/x")[0])
        check("scope gate refuses port host not allow-listed",
              not scope_allows({"in scope hosts": "api.example.com"},
                               "https://api.example.com.evil.test:443/x")[0])
        check("scope gate rejects URL-less or host-less targets",
              not scope_allows({"in scope hosts": "api.example.com"}, "api.example.com/x")[0]
              and not scope_allows({"in scope hosts": "api.example.com"}, "http:///x")[0])
        check("free-text fallback extracts URLs/hosts and normalizes",
              scope_allows({"in scope": "backend https://api.example.com:8443/v1"},
                           "https://api.example.com/x")[0]
              and scope_allows({"in scope": "staging *.example.com"},
                               "https://pay.example.com/x")[0])

        with tempfile.TemporaryDirectory() as tmp:
            engagement = Path(tmp) / "engagement-probe"
            (engagement / "findings").mkdir(parents=True)
            (engagement / "scope.md").write_text(
                "# Scope\n- Target: demo\n- Authorization: own-app\n"
                "- In scope: 127.0.0.1 (local test server)\n- Out of scope: (not stated)\n",
                encoding="utf-8",
            )
            request = parsed
            request.url = f"http://127.0.0.1:{port}/promo/redeem"
            scope_data = read_scope(engagement)
            allowed, reason = scope_allows(scope_data, request.url)
            check("read_scope + scope_allows prepare a confirmable run", allowed, reason)

            before = state["count"]
            write_plan(engagement, request, 3, 1, scope_data, allowed, reason, None)
            plan = json.loads((engagement / "findings" / "race-probe.meta.json").read_text(encoding="utf-8"))
            check("dry-run plan fires nothing and redacts the token",
                  state["count"] == before and plan["dry_run"] is True and plan["fired"] == 0
                  and plan["headers"]["Authorization"] == "<redacted>",
                  str(plan))

            batches, stopped, stop_reason = run_probe(request, 3, 1, 5.0, 0, False, 1)
            check("confirm fires exactly concurrency × attempts requests",
                  state["count"] == before + 3 and not stopped,
                  f"count={state['count']} stopped={stopped} {stop_reason}")
            check("batch records statuses and body hashes",
                  batches and batches[0]["status_counts"].get("200") == 3
                  and batches[0]["success_count"] == 3
                  and all(r["body_sha256"] for r in batches[0]["responses"]),
                  str(batches))
            write_results(engagement, request, batches, stopped, stop_reason, 3, 1, scope_data, reason)
            meta = json.loads((engagement / "findings" / "race-probe.meta.json").read_text(encoding="utf-8"))
            check("result metadata records fired count and redaction",
                  meta["fired"] == 3 and meta["successful_responses"] == 3
                  and meta["headers"]["Authorization"] == "<redacted>",
                  str(meta))

            limited = HttpRequest(method="POST", url=f"http://127.0.0.1:{port}/limited")
            batches, stopped, stop_reason = run_probe(limited, 2, 3, 5.0, 0, False, 1)
            check("hard stop on 429 prevents later batches",
                  stopped and len(batches) == 1 and "429" in (stop_reason or ""),
                  f"batches={len(batches)} reason={stop_reason}")

            template_path = Path(tmp) / "hook.js"
            write_frida_template(template_path, "com.example.Promo#submit")
            template = template_path.read_text(encoding="utf-8")
            check("Frida template names the hook target and does not patch it",
                  "com.example.Promo" in template and "submit" in template
                  and "implementation" in template)

        # Argument validation bounds are enforced by the caller; assert the caps exist.
        check("probe caps are bounded", MAX_CONCURRENCY <= 32 and MAX_ATTEMPTS <= 5 and MAX_REQUESTS <= 64)
    finally:
        server.shutdown()
        server.server_close()

    print(f"\n{'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 1 if failures else 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--engagement", type=Path, help="engagement-<slug>/ directory")
    parser.add_argument("--request", type=Path, help="captured request: .curl/.txt, .har or .json")
    parser.add_argument("--har-index", type=int, default=0, help="HAR entry to use (default: 0)")
    parser.add_argument("--match-url", help="pick the first HAR entry whose URL contains this substring")
    parser.add_argument("--url", help="request URL when not using --request")
    parser.add_argument("--method", help="HTTP method (default: POST when --body is set, else GET)")
    parser.add_argument("--header", action="append", default=[], metavar="'K: V'", help="request header (repeatable)")
    parser.add_argument("--body", help="request body")
    parser.add_argument("--concurrency", type=int, default=4,
                        help=f"parallel requests per batch (default 4, max {MAX_CONCURRENCY})")
    parser.add_argument("--attempts", type=int, default=1,
                        help=f"batches to fire (default 1, max {MAX_ATTEMPTS})")
    parser.add_argument("--jitter-ms", type=int, default=0, help="random delay per request in ms (default 0)")
    parser.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default 10)")
    parser.add_argument("--include-bodies", action="store_true",
                        help="include a 400-byte body excerpt in the output (default: length + hash only)")
    parser.add_argument("--seed", type=int, default=1, help="jitter seed for reproducibility (default 1)")
    parser.add_argument("--frida-template", type=Path, metavar="FILE",
                        help="write a local-race Frida hook template to FILE")
    parser.add_argument("--hook", metavar="CLASS#METHOD",
                        help="hook target for --frida-template")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="plan only, fire nothing (default)")
    mode.add_argument("--confirm", action="store_true",
                      help="actually fire the bounded concurrent replay (requires an in-scope host)")
    parser.add_argument("--self-test", action="store_true", help="run the built-in self-tests and exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.engagement is None:
        parser.error("--engagement is required")
    if not 1 <= args.concurrency <= MAX_CONCURRENCY:
        parser.error(f"--concurrency must be between 1 and {MAX_CONCURRENCY}")
    if not 1 <= args.attempts <= MAX_ATTEMPTS:
        parser.error(f"--attempts must be between 1 and {MAX_ATTEMPTS}")
    if args.concurrency * args.attempts > MAX_REQUESTS:
        parser.error(f"concurrency × attempts must not exceed {MAX_REQUESTS} requests")

    engagement = args.engagement.resolve()
    if not (engagement / "scope.md").is_file():
        print("error: no scope.md in the engagement directory; run Step 0 first", file=sys.stderr)
        return 2

    try:
        request = load_request(args)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read the captured request: {exc}", file=sys.stderr)
        return 2
    if urlparse(request.url).scheme not in {"http", "https"}:
        print("error: only http/https requests are supported", file=sys.stderr)
        return 2

    frida_path = None
    if args.frida_template:
        args.frida_template.parent.mkdir(parents=True, exist_ok=True)
        write_frida_template(args.frida_template, args.hook)
        frida_path = args.frida_template

    scope = read_scope(engagement)
    allowed, reason = scope_allows(scope, request.url)

    if not args.confirm:
        write_plan(engagement, request, args.concurrency, args.attempts, scope, allowed, reason, frida_path)
        print(f"dry run: would fire {args.concurrency * args.attempts} request(s) against "
              f"{request.method} {request.url}")
        print(f"scope: {'allowed' if allowed else 'REFUSED'} — {reason}")
        if frida_path:
            print(f"wrote Frida template to {frida_path}")
        print("nothing was sent; re-run with --confirm to fire")
        return 0

    if not allowed:
        print(f"error: refusing to fire — {reason}", file=sys.stderr)
        return 2

    batches, stopped, stop_reason = run_probe(
        request,
        args.concurrency,
        args.attempts,
        args.timeout,
        args.jitter_ms,
        args.include_bodies,
        args.seed,
    )
    write_results(engagement, request, batches, stopped, stop_reason,
                  args.concurrency, args.attempts, scope, reason)
    total = sum(len(b["responses"]) for b in batches)
    successes = sum(b["success_count"] for b in batches)
    print(f"fired {total} request(s); 2xx responses: {successes}")
    if stopped:
        print(f"stopped early: {stop_reason}")
    print(f"wrote {engagement / 'findings' / 'race-probe.jsonl'}")
    print("evidence, not a verdict: confirm the side effect before writing a finding")
    return 0


if __name__ == "__main__":
    sys.exit(main())
