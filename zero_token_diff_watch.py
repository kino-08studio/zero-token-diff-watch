#!/usr/bin/env python3
"""
Deterministic Stdlib Diff Gatekeeper & Loop Circuit Breaker (macOS / Windows / Linux)
- Python 3.9+ standard library only (zero pip dependencies, zero outbound network calls)
- Tracks both UTF-8 text files and binary attachments (.pdf, .xlsx, .docx) via SHA-256 without crashing
- Loads escalation regexes from `config/business_profile.json` (with word-boundary safe defaults)
"""

from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

def _configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _resolve_default_profile_path() -> Path:
    here = Path(__file__).resolve().parent
    for cand in (here, *here.parents):
        cfg = cand / "config" / "business_profile.json"
        if cfg.is_file():
            return cfg
    return here / "config" / "business_profile.json"


DEFAULT_PROFILE_PATH = _resolve_default_profile_path()
BINARY_ATTACHMENT_EXTS = {".pdf", ".xlsx", ".xls", ".docx", ".doc", ".zip", ".png", ".jpg", ".jpeg"}

FALLBACK_PATTERNS = [
    (
        "Pricing, totals & payment terms",
        re.compile(
            r"\$\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|[€£¥]\s*[\d,]+(?:\.\d+)?"
            r"|\b(?:USD|EUR|GBP|JPY|CAD|AUD)\s*[\d,]+(?:\.\d+)?"
            r"|\b[\d,]+(?:\.\d+)?\s*(?:USD|EUR|GBP|JPY|CAD|AUD|%)"
            r"|\b(?:unit price|price|pricing|fee|fees|rate|total|invoice|quote|payment|wire|free|paid|billed|included|excluded|surcharge|shipping|tariff|tax|installation)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Contact, phone & routing numbers",
        re.compile(
            r"\b(?:\+?\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]\d{3,4}[\s.-]\d{4}\b"
            r"|\+?\d[\d\s().-]{7,}\d"
            r"|\b(?:tel|phone|contact|iban|routing|account)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Deadlines, cutoff times & effective dates",
        re.compile(
            r"\b\d{4}[./-]\d{1,2}[./-]\d{1,2}\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b"
            r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s+\d{2,4})?\b"
            r"|\b\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?(?:,?\s+\d{2,4})?\b"
            r"|(?<!\d)(?:[01]?\d|2[0-3]):[0-5]\d(?:\s*(?:AM|PM|am|pm|UTC|EST|PST|JST)\b|(?!\d))"
            r"|\b(?:deadline|due date|lead[- ]?time|hours|effective|expires|cutoff|bookings|stays|existing customers|new orders|eligibility)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Contract risk, SLA, stock & policy terms",
        re.compile(
            r"\b(?:sla|rate[- ]?limit|quota|scope|polic(?:y|ies)|addendum|warrant(?:y|ies)"
            r"|in[- ]stock|out[- ]of[- ]stock|low[- ]stock|backorder(?:ed)?|stockout|sold[- ]out|inventory"
            r"|suspended|suspend|discontinued|closed|unavailable|terminated|terminate|termination"
            r"|deprecated|deprecation|paused|outage|cancel|cancelled|canceled|cancellation|penalty|breach|refund|delayed|liability|indemnity)\b"
            r"|(?:\.|\b)pdf\b",
            re.IGNORECASE,
        ),
    ),
]

AUTO_DEMO_FILENAME_RE = re.compile(r"^demo_review_.+_[0-9a-f]{8}\.md$")
AUTO_DEMO_SENTINEL_RE = re.compile(r"^<!-- AUTO_GENERATED_DEMO_REVIEW_PACKET(?::sha256=([0-9a-f]{16}))? -->\n?", re.MULTILINE)


def _is_unmodified_auto_demo_file(p: Path) -> bool:
    if not p.is_file() or not AUTO_DEMO_FILENAME_RE.match(p.name):
        return False
    try:
        txt = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return False
    m = AUTO_DEMO_SENTINEL_RE.search(txt)
    if not m:
        return False
    expected_sig = m.group(1)
    if not expected_sig:
        return False
    stripped_body = AUTO_DEMO_SENTINEL_RE.sub("", txt, count=1)
    actual_sig = hashlib.sha256(stripped_body.encode("utf-8")).hexdigest()[:16]
    return actual_sig == expected_sig


def cleanup_auto_demo_reviews(review_dir: Path | None) -> int:
    if review_dir is None or not review_dir.exists() or not review_dir.is_dir():
        return 0
    removed = 0
    for p in review_dir.glob("demo_review_*.md"):
        if _is_unmodified_auto_demo_file(p):
            try:
                p.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def load_critical_patterns(profile_path: Path | None = None) -> list[tuple[str, re.Pattern[str]]]:
    target = profile_path or DEFAULT_PROFILE_PATH
    if not target.is_file():
        if profile_path is not None and profile_path != DEFAULT_PROFILE_PATH:
            raise ValueError(f"Business profile file not found: {profile_path}")
        return FALLBACK_PATTERNS
    try:
        data = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse business profile JSON ({target}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Business profile JSON ({target}) root must be an object")
    if "critical_escalation_rules" not in data:
        return FALLBACK_PATTERNS
    rules_raw = data.get("critical_escalation_rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise ValueError(f"critical_escalation_rules in {target} must be a non-empty list")
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for idx, item in enumerate(rules_raw):
        if not isinstance(item, dict):
            raise ValueError(f"critical_escalation_rules[{idx}] in {target} must be an object")
        label = item.get("label")
        expr = item.get("regex")
        if not isinstance(label, str) or not label.strip() or not isinstance(expr, str) or not expr.strip():
            raise ValueError(f"critical_escalation_rules[{idx}] in {target} requires non-empty string 'label' and 'regex'")
        try:
            compiled.append((label.strip(), re.compile(expr.strip(), re.IGNORECASE)))
        except re.error as exc:
            raise ValueError(f"Invalid regex in critical_escalation_rules[{idx}] ({label.strip()!r}): {exc}") from exc
    return compiled


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_text_file(raw: bytes, suffix: str = "") -> str | None:
    if suffix.lower() in BINARY_ATTACHMENT_EXTS or raw.startswith(b"%PDF-"):
        return None
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            return raw.decode("utf-32")
        except UnicodeDecodeError:
            return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


GENERATED_MONITOR_JS_HEADERS = (
    "// Generated automatically by zero_token_diff_watch.py",
    "// Generated automatically by local_ai_prereader.py",
)


def _has_generated_monitor_js_header(js_path: Path) -> bool:
    if not js_path.is_file() or not js_path.name.endswith(".js"):
        return False
    try:
        head = js_path.read_bytes()[:240].decode("utf-8-sig", errors="ignore").lstrip()
    except OSError:
        return False
    return any(head.startswith(h) for h in GENERATED_MONITOR_JS_HEADERS) and "window.LATEST_STATUS =" in head


def _is_generated_monitor_artifact(file_path: Path) -> bool:
    if file_path.name in ("status.js", "status.latest.json"):
        if file_path.parent.name == "monitor" and file_path.parent.parent.name == "tools":
            return True
    if file_path.name.endswith(".js") and _has_generated_monitor_js_header(file_path):
        return True
    if file_path.name == "status.latest.json" and _has_generated_monitor_js_header(file_path.parent / "status.js"):
        return True
    if _is_unmodified_auto_demo_file(file_path):
        return True
    return False


def collect_target_files(target_dir: Path, exclude_paths: set[Path] | None = None) -> tuple[list[tuple[str, Path]], list[tuple[str, str]]]:
    excl = exclude_paths or set()
    found: list[tuple[str, Path]] = []
    walk_errors: list[tuple[str, str]] = []

    def _on_err(err: OSError) -> None:
        err_p = getattr(err, "filename", None) or str(target_dir)
        try:
            rel_e = Path(err_p).resolve().relative_to(target_dir.resolve()).as_posix()
        except Exception:
            rel_e = str(err_p)
        walk_errors.append((rel_e, str(err)))

    for dirpath, dirnames, filenames in os.walk(target_dir, onerror=_on_err):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "__pycache__")
        dp = Path(dirpath)
        for fn in sorted(filenames):
            if fn.startswith("."):
                continue
            p = dp / fn
            if not p.is_file():
                continue
            try:
                if p.resolve() in excl:
                    continue
            except OSError:
                pass
            if _is_generated_monitor_artifact(p):
                continue
            rel_parts = p.relative_to(target_dir).parts
            if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
                continue
            found.append((p.relative_to(target_dir).as_posix(), p))
    found.sort(key=lambda pair: pair[0])
    return found, walk_errors


def extract_changed_lines(old_text: str, new_text: str) -> tuple[list[str], list[str]]:
    diff = difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), fromfile="", tofile="", lineterm="", n=0)
    prefixed: list[str] = []
    stripped: list[str] = []
    in_hunk = False
    for line in diff:
        if line.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith(("+", "-")):
            prefixed.append(line)
            stripped.append(line[1:])
    return prefixed, stripped


def _extract_changed_table_header_contexts(old_text: str, new_text: str) -> list[str]:
    first_nonempty = next((ln for ln in (new_text.splitlines() or old_text.splitlines()) if ln.strip()), "")
    delim = "\t" if "\t" in first_nonempty else ("," if "," in first_nonempty else None)
    if delim is None:
        return []
    try:
        headers = [h.strip() for h in next(csv.reader([first_nonempty], delimiter=delim))]
    except Exception:
        return []
    if len(headers) < 2 or not any(headers):
        return []

    def _parse_row(ln: str) -> list[str]:
        try:
            return [c.strip() for c in next(csv.reader([ln], delimiter=delim))]
        except Exception:
            return []

    contexts: list[str] = []
    hunk_rem: list[str] = []
    hunk_add: list[str] = []

    def _flush_hunk() -> None:
        paired = min(len(hunk_rem), len(hunk_add))
        for idx in range(paired):
            r_cells = _parse_row(hunk_rem[idx])
            a_cells = _parse_row(hunk_add[idx])
            if len(r_cells) < 2 and len(a_cells) < 2:
                continue
            max_c = min(len(headers), max(len(r_cells), len(a_cells)))
            for c_i in range(max_c):
                rv = r_cells[c_i] if c_i < len(r_cells) else ""
                av = a_cells[c_i] if c_i < len(a_cells) else ""
                if rv != av and headers[c_i]:
                    h_lbl = f"{headers[c_i]} ({headers[c_i].replace('_', ' ')})" if "_" in headers[c_i] else headers[c_i]
                    contexts.append(f"{h_lbl}: {rv} -> {av}")
        for extra_ln in hunk_rem[paired:] + hunk_add[paired:]:
            e_cells = _parse_row(extra_ln)
            if len(e_cells) >= 2:
                for c_i in range(min(len(headers), len(e_cells))):
                    if e_cells[c_i] and headers[c_i]:
                        h_lbl = f"{headers[c_i]} ({headers[c_i].replace('_', ' ')})" if "_" in headers[c_i] else headers[c_i]
                        contexts.append(f"{h_lbl}: {e_cells[c_i]}")

    in_hunk = False
    for line in difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), fromfile="", tofile="", lineterm="", n=0):
        if line.startswith("@@"):
            if in_hunk:
                _flush_hunk()
            in_hunk = True
            hunk_rem = []
            hunk_add = []
            continue
        if not in_hunk:
            continue
        if line.startswith("-"):
            hunk_rem.append(line[1:])
        elif line.startswith("+"):
            hunk_add.append(line[1:])
    if in_hunk:
        _flush_hunk()
    return contexts


PREVIEW_EMAIL_MASK_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_-])")
PREVIEW_BEARER_MASK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}")
PREVIEW_KV_SECRET_MASK_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])((?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\s*[:=]\s*['\"]?)[A-Za-z0-9._~+/=-]{10,}"
)
PREVIEW_SECRET_MASK_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|AKIA[0-9A-Z]{16}"
    r")(?![A-Za-z0-9_-])"
)


def _mask_terminal_text(text: str) -> str:
    s = PREVIEW_EMAIL_MASK_RE.sub("[EMAIL_MASKED]", text)
    s = PREVIEW_BEARER_MASK_RE.sub(r"\1[SECRET_MASKED]", s)
    s = PREVIEW_KV_SECRET_MASK_RE.sub(r"\1[SECRET_MASKED]", s)
    s = PREVIEW_SECRET_MASK_RE.sub("[SECRET_MASKED]", s)
    return s


def _mask_terminal_preview_lines(lines: list[str]) -> list[str]:
    """Redact raw emails and secret keys in terminal JSON previews while keeping disk source files untouched."""
    out: list[str] = []
    for ln in lines:
        if ln[:1] in ("+", "-"):
            out.append(ln[0] + _mask_terminal_text(ln[1:]))
        else:
            out.append(_mask_terminal_text(ln))
    return out


def detect_critical_reasons(stripped_lines: list[str], patterns: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    joined = "\n".join(stripped_lines)
    return [label for label, pattern in patterns if pattern.search(joined)]


def _count_uncounted_backlog(review_dir: Path | None, escalated_sigs: dict[Path, str]) -> int:
    if review_dir is None or not review_dir.exists() or not review_dir.is_dir():
        return 0
    path_re = re.compile(r"^- (?:Current|変更後ファイル): `([^`]+)`", re.MULTILINE)
    sig_re = re.compile(r"^- (?:Current SHA-256|変更後SHA-256): `([0-9a-f]{12})`", re.MULTILINE)
    matched_once: set[Path] = set()
    extra = 0
    for p in sorted(review_dir.glob("review_*.md")):
        if not p.is_file():
            continue
        try:
            head = p.read_text(encoding="utf-8-sig", errors="ignore")[:1400]
            m = path_re.search(head)
            if m:
                ref_p = Path(m.group(1)).resolve()
                if ref_p in escalated_sigs and ref_p not in matched_once:
                    m_sig = sig_re.search(head)
                    exp_sig = escalated_sigs[ref_p]
                    if not m_sig or not exp_sig or m_sig.group(1) == exp_sig:
                        matched_once.add(ref_p)
                        continue
        except OSError:
            pass
        extra += 1
    return extra


def build_monitor_payload(
    check_result: dict[str, Any],
    review_dir: Path | None = None,
    target_dir: Path | None = None,
    precomputed_escalated_sigs: dict[Path, str] | None = None,
) -> dict[str, Any]:
    counts = check_result["counts"]
    now_str = time.strftime("%Y-%m-%d %H:%M")
    now_hm = time.strftime("%H:%M")
    warnings = counts["FETCH_ERROR"]
    escalate = counts["ESCALATE_HIGH_AI"]
    local_minor = counts["LOCAL_AI_SUMMARY"]
    cloud_minor = counts["TOP_AI_DIFF"]
    untracked = len(check_result.get("new_files_untracked") or [])
    ai_calls = check_result["ai_calls_needed"]
    rdir = review_dir
    if rdir is None:
        ws_cand = Path(__file__).resolve().parents[2]
        rdir = (ws_cand / "inbox_review") if (ws_cand / "tools").is_dir() else (Path.cwd() / "inbox_review")
    escalated_sigs: dict[Path, str] = dict(precomputed_escalated_sigs or {})
    if not escalated_sigs and target_dir is not None:
        for it in check_result.get("items") or []:
            raw_f = it.get("_raw_file") or it.get("file") if isinstance(it, dict) else None
            if isinstance(it, dict) and it.get("status") == "ESCALATE_HIGH_AI" and raw_f:
                try:
                    fp = (target_dir / str(raw_f)).resolve()
                    sig12 = sha256_bytes(fp.read_bytes())[:12] if fp.is_file() else ""
                    escalated_sigs[fp] = sig12
                except OSError:
                    pass
    inbox_backlog = _count_uncounted_backlog(rdir, escalated_sigs)
    total_open = escalate + inbox_backlog

    alerts: list[str] = []
    if warnings > 0:
        alerts.append(f"[FETCH_ERROR] {warnings} file(s) failed to read (held separately from UNCHANGED).")
    if escalate > 0:
        alerts.append(f"[ESCALATE_HIGH_AI] {escalate} file(s) touched critical fields or binary attachments.")
    if inbox_backlog > 0:
        alerts.append(f"[BACKLOG] {inbox_backlog} unreviewed file(s) remain in inbox_review/ ({escalate} critical diff(s) in this run).")
    if local_minor > 0:
        alerts.append(f"[MINOR_DIFF] {local_minor} file(s) have routine text edits queued for localhost pre-reader summary.")
    if cloud_minor > 0:
        alerts.append(f"[MINOR_DIFF] {cloud_minor} file(s) have routine text edits (two-tier mode: changed hunks routed to cloud AI).")
    if untracked > 0:
        alerts.append(f"[UNTRACKED] {untracked} new file(s) found in target directory; review before re-running --init.")
    if not alerts:
        alerts.append("All tracked files matched SHA-256 baseline. 0 LLM calls triggered.")
    alerts.append("Layers 1-4 are not observed by this standalone gatekeeper and render as 'Unmeasured'.")

    l5_status = "error" if warnings > 0 else ("warn" if (escalate > 0 or untracked > 0) else "ok")
    l5_task = (
        f"Checked {check_result['total_tracked']} files in {check_result['elapsed_ms']} ms "
        f"(UNCHANGED: {counts['UNCHANGED']}, AI calls needed: {ai_calls})"
    )

    if inbox_backlog > 0:
        l1_task = f"{total_open} pending review(s) ({escalate} new + {inbox_backlog} remaining in inbox_review/)"
    elif escalate > 0:
        l1_task = f"{escalate} critical diff(s) awaiting sign-off (unobserved)"
    else:
        l1_task = "Not observed by standalone diff script"

    if local_minor > 0:
        l4_task = f"Not observed ({local_minor} routine diff(s) queued for localhost pre-reader)"
    elif cloud_minor > 0:
        l4_task = f"Bypassed in two-tier mode ({cloud_minor} routine diff(s) routed as hunks to cloud AI)"
    else:
        l4_task = "Not observed by standalone diff script"

    return {
        "project_label": "Workspace Telemetry (Auto-Updated by Diff Gate)",
        "updated_at": now_str,
        "summary": {"warnings": warnings + untracked, "stalled": 0, "open_issues": total_open},
        "alerts": alerts,
        "roles": [
            {"name": "Human Owner", "layer": "Layer 1", "task": l1_task, "status": None, "open_issues": total_open, "last_seen": None},
            {"name": "Primary Coding / Ops Session", "layer": "Layer 2", "task": "Not observed by standalone diff script", "status": None, "open_issues": 0, "last_seen": None},
            {"name": "Independent Review Session", "layer": "Layer 3", "task": "Not observed by standalone diff script", "status": None, "open_issues": 0, "last_seen": None},
            {"name": "Localhost Pre-Reader (127.0.0.1)", "layer": "Layer 4", "task": l4_task, "status": None, "open_issues": 0, "last_seen": None},
            {"name": "$0 Python Diff Gatekeeper", "layer": "Layer 5", "task": l5_task, "status": l5_status, "open_issues": 0, "last_seen": now_hm},
        ],
    }


def write_monitor_js(output_path: Path, payload: dict[str, Any]) -> None:
    if output_path.exists() and output_path.is_dir():
        raise IsADirectoryError(f"--emit-monitor-js target cannot be a directory (specify a .js file path): {output_path}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.name == "status.js":
        latest_json = output_path.parent / "status.latest.json"
        if not latest_json.is_dir():
            latest_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    body = (
        "// Generated automatically by zero_token_diff_watch.py (--emit-monitor-js)\n"
        "window.LATEST_STATUS = " + json.dumps(payload, ensure_ascii=False, indent=2) + ";\n"
    )
    output_path.write_text(body, encoding="utf-8")


def _validate_state_vs_monitor_output(state_path: Path, emit_monitor_js: Path | None) -> str | None:
    if emit_monitor_js is None:
        return None
    st_abs = state_path.resolve()
    mon_abs = emit_monitor_js.resolve()
    if st_abs == mon_abs:
        return "--state and --emit-monitor-js must point to different file paths"
    if emit_monitor_js.name == "status.js" and st_abs == (mon_abs.parent / "status.latest.json").resolve():
        return "--state cannot point to status.latest.json alongside --emit-monitor-js status.js (would overwrite baseline state)"
    return None


def cmd_init(target_dir: Path, state_path: Path, emit_monitor_js: Path | None = None) -> int:
    if not target_dir.is_dir():
        print(json.dumps({"ok": False, "error": f"Target directory not found: {target_dir}"}))
        return 1
    if state_path.exists() and state_path.is_dir():
        print(json.dumps({"ok": False, "error": f"--state target cannot be a directory: {state_path}"}))
        return 1
    collision_err = _validate_state_vs_monitor_output(state_path, emit_monitor_js)
    if collision_err is not None:
        print(json.dumps({"ok": False, "error": collision_err}))
        return 1

    entries: dict[str, dict[str, Any]] = {}
    binary_count = 0
    excl_init = {state_path.resolve()}
    if emit_monitor_js is not None:
        excl_init.add(emit_monitor_js.resolve())
        if emit_monitor_js.name == "status.js":
            excl_init.add((emit_monitor_js.resolve().parent / "status.latest.json"))
    target_files, walk_errors = collect_target_files(target_dir, exclude_paths=excl_init)
    if walk_errors:
        rel_e, msg_e = walk_errors[0]
        print(json.dumps({"ok": False, "error": f"Failed to scan subdirectory during --init ({rel_e}): {msg_e}"}))
        return 1
    for rel_key, file_path in target_files:
        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            print(json.dumps({"ok": False, "error": f"Failed to read file ({rel_key}): {exc}"}))
            return 1
        digest = sha256_bytes(raw)
        decoded = decode_text_file(raw, file_path.suffix)
        if decoded is not None:
            entries[rel_key] = {"sha256": digest, "binary": False, "text": decoded}
        else:
            binary_count += 1
            entries[rel_key] = {"sha256": digest, "binary": True}

    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 2,
            "initialized_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "target_dir": str(target_dir),
            "files": entries,
        }
        state_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(json.dumps({"ok": False, "error": f"Failed to write baseline state JSON: {exc}"}))
        return 1
    print(json.dumps({
        "ok": True,
        "mode": "init",
        "tracked_files": len(entries),
        "binary_files": binary_count,
        "state_path": str(state_path),
    }, indent=2))
    return 0


def cmd_check(
    target_dir: Path,
    state_path: Path,
    has_local_ai: bool,
    emit_monitor_js: Path | None,
    profile_path: Path | None = None,
    fail_on_diff: bool = False,
) -> int:
    started = time.perf_counter()
    collision_err = _validate_state_vs_monitor_output(state_path, emit_monitor_js)
    if collision_err is not None:
        print(json.dumps({"ok": False, "error": collision_err}))
        return 1
    if not state_path.is_file():
        print(json.dumps({"ok": False, "error": f"Baseline state not found. Run --init first: {state_path}"}))
        return 1
    if not target_dir.is_dir():
        print(json.dumps({"ok": False, "error": f"Target directory not found: {target_dir}"}))
        return 1

    try:
        state = json.loads(state_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": f"Corrupt or unreadable state JSON: {exc}"}))
        return 1
    if not isinstance(state, dict) or not isinstance(state.get("files"), dict):
        print(json.dumps({"ok": False, "error": f"Invalid baseline state schema (run --init again): {state_path}"}))
        return 1

    tracked: dict[str, dict[str, Any]] = state["files"]
    for rel_key, baseline in tracked.items():
        if (
            not isinstance(rel_key, str)
            or not rel_key.strip()
            or not isinstance(baseline, dict)
            or not isinstance(baseline.get("sha256"), str)
            or not baseline["sha256"].strip()
            or not isinstance(baseline.get("binary"), bool)
            or (not baseline["binary"] and not isinstance(baseline.get("text", ""), str))
        ):
            print(json.dumps({"ok": False, "error": f"Corrupt baseline record for {rel_key!r} in state JSON (run --init again)"}))
            return 1

    try:
        patterns = load_critical_patterns(profile_path)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1

    counts = {
        "UNCHANGED": 0,
        "ESCALATE_HIGH_AI": 0,
        "LOCAL_AI_SUMMARY": 0,
        "TOP_AI_DIFF": 0,
        "FETCH_ERROR": 0,
    }
    items: list[dict[str, Any]] = []
    escalated_sigs_map: dict[Path, str] = {}

    for rel_key, baseline in sorted(tracked.items()):
        disp_key = _mask_terminal_text(rel_key)
        file_path = target_dir / rel_key
        try:
            raw = file_path.read_bytes()
            new_hash = sha256_bytes(raw)
        except OSError as exc:
            counts["FETCH_ERROR"] += 1
            items.append({"file": disp_key, "status": "FETCH_ERROR", "reason": _mask_terminal_text(f"Read failure (never merged into UNCHANGED): {exc}")})
            continue

        if new_hash == baseline.get("sha256"):
            counts["UNCHANGED"] += 1
            items.append({"file": disp_key, "status": "UNCHANGED", "reason": "Exact SHA-256 match (0 AI calls)"})
            continue

        if baseline.get("binary") or file_path.suffix.lower() in BINARY_ATTACHMENT_EXTS or raw.startswith(b"%PDF-"):
            counts["ESCALATE_HIGH_AI"] += 1
            escalated_sigs_map[file_path.resolve()] = new_hash[:12]
            items.append({
                "file": disp_key,
                "status": "ESCALATE_HIGH_AI",
                "reasons": ["Binary or PDF attachment hash changed"],
                "binary": True,
            })
            continue

        new_text = decode_text_file(raw, file_path.suffix)
        if new_text is None:
            counts["ESCALATE_HIGH_AI"] += 1
            escalated_sigs_map[file_path.resolve()] = new_hash[:12]
            items.append({
                "file": disp_key,
                "status": "ESCALATE_HIGH_AI",
                "reasons": ["File changed to binary/non-UTF-8 content"],
                "binary": True,
            })
            continue

        old_txt = str(baseline.get("text", ""))
        prefixed_lines, stripped_lines = extract_changed_lines(old_txt, new_text)
        if not prefixed_lines:
            counts["UNCHANGED"] += 1
            items.append({
                "file": disp_key,
                "status": "UNCHANGED",
                "reason": "Text lines identical (line-ending, trailing-newline, or BOM change only; 0 AI calls)",
            })
            continue
        table_contexts = _extract_changed_table_header_contexts(old_txt, new_text)
        critical_reasons = detect_critical_reasons(stripped_lines + table_contexts, patterns)
        truncated = len(prefixed_lines) > 20
        trunc_extra = {"inspect_full_file": True} if truncated else {}
        preview_lines = _mask_terminal_preview_lines(prefixed_lines[:20])

        if critical_reasons:
            counts["ESCALATE_HIGH_AI"] += 1
            escalated_sigs_map[file_path.resolve()] = new_hash[:12]
            items.append({
                "file": disp_key,
                "status": "ESCALATE_HIGH_AI",
                "reasons": critical_reasons,
                "changed_line_count": len(prefixed_lines),
                "truncated": truncated,
                **trunc_extra,
                "changed_lines": preview_lines,
            })
        elif has_local_ai:
            counts["LOCAL_AI_SUMMARY"] += 1
            items.append({
                "file": disp_key,
                "status": "LOCAL_AI_SUMMARY",
                "reasons": ["Routine text diff (route to localhost pre-reader)"],
                "changed_line_count": len(prefixed_lines),
                "truncated": truncated,
                **trunc_extra,
                "changed_lines": preview_lines,
            })
        else:
            counts["TOP_AI_DIFF"] += 1
            items.append({
                "file": disp_key,
                "status": "TOP_AI_DIFF",
                "reasons": ["Routine text diff (send changed hunks only to cloud AI)"],
                "changed_line_count": len(prefixed_lines),
                "truncated": truncated,
                **trunc_extra,
                "changed_lines": preview_lines,
            })

    excl_check = {state_path.resolve()}
    if emit_monitor_js is not None:
        excl_check.add(emit_monitor_js.resolve())
        if emit_monitor_js.name == "status.js":
            excl_check.add((emit_monitor_js.resolve().parent / "status.latest.json"))
    scanned_files, walk_errors = collect_target_files(target_dir, exclude_paths=excl_check)
    for rel_err, msg_err in walk_errors:
        counts["FETCH_ERROR"] += 1
        items.append({
            "file": _mask_terminal_text(rel_err),
            "status": "FETCH_ERROR",
            "reason": _mask_terminal_text(f"Subdirectory scan failure (never merged into UNCHANGED): {msg_err}"),
        })
    current_names = {rel for rel, _ in scanned_files}
    new_files = [_mask_terminal_text(f) for f in sorted(current_names - set(tracked.keys()))]
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    ai_calls_needed = counts["ESCALATE_HIGH_AI"] + counts["LOCAL_AI_SUMMARY"] + counts["TOP_AI_DIFF"]

    result = {
        "ok": counts["FETCH_ERROR"] == 0,
        "mode": "check",
        "elapsed_ms": elapsed_ms,
        "total_tracked": len(tracked),
        "ai_calls_needed": ai_calls_needed,
        "counts": counts,
        "new_files_untracked": new_files,
        "items": items,
        "note": "Text and binary/PDF files are tracked via SHA-256. When truncated is true, inspect the full file on disk rather than only the 20-line preview. Re-run --init only after human review.",
    }
    if emit_monitor_js is not None:
        try:
            mon_abs = emit_monitor_js.resolve()
            inferred_rev = (
                mon_abs.parents[2] / "inbox_review"
                if len(mon_abs.parents) >= 3 and mon_abs.parent.name == "monitor" and mon_abs.parents[1].name == "tools"
                else (Path.cwd() / "inbox_review")
            )
            cleanup_auto_demo_reviews(inferred_rev)
            write_monitor_js(
                emit_monitor_js,
                build_monitor_payload(
                    result,
                    review_dir=inferred_rev,
                    target_dir=target_dir,
                    precomputed_escalated_sigs=escalated_sigs_map,
                ),
            )
            result["monitor_js_written"] = str(emit_monitor_js)
        except OSError as exc:
            print(json.dumps({"ok": False, "error": f"Failed to write monitor JS output: {exc}"}))
            return 1
    print(json.dumps(result, indent=2))
    if counts["FETCH_ERROR"] > 0:
        return 1
    if fail_on_diff and (ai_calls_needed > 0 or bool(new_files)):
        return 1
    return 0


def cmd_issue_guard(
    issue_id: str,
    author: str,
    bot_author: str,
    result_kind: str,
    guard_state_path: Path,
    max_retries: int,
) -> int:
    max_retries = max(1, int(max_retries))
    if result_kind == "check" and author.strip().lower() == bot_author.strip().lower():
        print(json.dumps({
            "ok": True,
            "mode": "issue-guard",
            "issue_id": issue_id,
            "decision": "SKIP_SELF_COMMENT",
            "reason": "Ignored bot self-comment to prevent infinite agent ping-pong.",
        }, indent=2))
        return 0

    guard_state: dict[str, Any] = {}
    if guard_state_path.exists() and guard_state_path.is_dir():
        print(json.dumps({
            "ok": False,
            "mode": "issue-guard",
            "issue_id": issue_id,
            "decision": "HARD_STOP_NEEDS_HUMAN",
            "error": f"--guard-state path cannot be a directory: {guard_state_path}",
        }, indent=2))
        return 1
    if guard_state_path.is_file():
        try:
            loaded_gs = json.loads(guard_state_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(json.dumps({
                "ok": False,
                "mode": "issue-guard",
                "issue_id": issue_id,
                "decision": "HARD_STOP_NEEDS_HUMAN",
                "error": f"Corrupt guard-state JSON; halted for human inspection ({exc})",
            }, indent=2))
            return 1
        if not isinstance(loaded_gs, dict):
            print(json.dumps({
                "ok": False,
                "mode": "issue-guard",
                "issue_id": issue_id,
                "decision": "HARD_STOP_NEEDS_HUMAN",
                "error": "Invalid guard-state JSON root; halted for human inspection",
            }, indent=2))
            return 1
        guard_state = loaded_gs

    if issue_id in guard_state:
        raw_entry = guard_state[issue_id]
        raw_f = raw_entry.get("failures", 0) if isinstance(raw_entry, dict) else None
        raw_s = raw_entry.get("stopped", False) if isinstance(raw_entry, dict) else None
        if (
            not isinstance(raw_entry, dict)
            or not isinstance(raw_f, int)
            or isinstance(raw_f, bool)
            or raw_f < 0
            or not isinstance(raw_s, bool)
        ):
            print(json.dumps({
                "ok": False,
                "mode": "issue-guard",
                "issue_id": issue_id,
                "decision": "HARD_STOP_NEEDS_HUMAN",
                "error": f"Invalid guard-state entry for {issue_id!r}; halted for human inspection",
            }, indent=2))
            return 1
        entry: dict[str, Any] = {"failures": raw_f, "stopped": raw_s}
    else:
        entry = {"failures": 0, "stopped": False}

    def _save() -> bool:
        tmp = guard_state_path.parent / f".{guard_state_path.name}.tmp"
        try:
            guard_state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(guard_state, indent=2) + "\n", encoding="utf-8")
            tmp.replace(guard_state_path)
            return True
        except OSError as exc:
            try:
                if tmp.is_file():
                    tmp.unlink()
            except OSError:
                pass
            print(json.dumps({
                "ok": False,
                "mode": "issue-guard",
                "issue_id": issue_id,
                "decision": "HARD_STOP_NEEDS_HUMAN",
                "error": f"Failed to write guard-state JSON: {exc}",
            }, indent=2))
            return False

    if result_kind == "ok":
        guard_state[issue_id] = {"failures": 0, "stopped": False}
        if not _save():
            return 1
        print(json.dumps({"ok": True, "mode": "issue-guard", "issue_id": issue_id, "decision": "RESET_OK", "failures": 0}, indent=2))
        return 0

    if result_kind == "check":
        decision = "HARD_STOP_NEEDS_HUMAN" if entry.get("stopped") else "ALLOW_RUN"
        print(json.dumps({"ok": True, "mode": "issue-guard", "issue_id": issue_id, "decision": decision, "failures": entry.get("failures", 0), "max_retries": max_retries}, indent=2))
        return 0

    failures = int(entry.get("failures", 0)) + 1
    stopped = failures >= max_retries
    guard_state[issue_id] = {"failures": failures, "stopped": stopped}
    if not _save():
        return 1
    rem = max_retries - failures
    noun = "retry" if rem == 1 else "retries"
    decision = "HARD_STOP_NEEDS_HUMAN" if stopped else "ALLOW_RETRY"
    reason = (
        f"Circuit breaker tripped at {max_retries} consecutive failures. Halted for human inspection."
        if stopped else
        f"Failure {failures}/{max_retries}. {rem} {noun} remaining."
    )
    print(json.dumps({
        "ok": True,
        "mode": "issue-guard",
        "issue_id": issue_id,
        "decision": decision,
        "failures": failures,
        "max_retries": max_retries,
        "reason": reason,
    }, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Deterministic stdlib diff gatekeeper & loop circuit breaker")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", action="store_true", help="Initialize baseline SHA-256 state JSON (supports UTF-8 & binary/PDFs)")
    group.add_argument("--check", action="store_true", help="Read-only diff check (0 LLM calls when unchanged)")
    group.add_argument("--issue-guard", action="store_true", help="Self-comment & retry-limit circuit breaker")

    parser.add_argument("--target-dir", type=Path, help="Directory of files to monitor (scanned recursively)")
    parser.add_argument("--state", type=Path, help="Path to baseline state JSON")
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE_PATH, help="Path to config/business_profile.json")
    parser.add_argument("--has-local-ai", action="store_true", help="Route non-critical diffs to localhost pre-reader")
    parser.add_argument("--emit-monitor-js", type=Path, default=None, help="Optional path to write status.js for monitor.html")
    parser.add_argument("--fail-on-diff", action="store_true", help="Exit with code 1 when diffs, untracked files, or errors exist")

    parser.add_argument("--issue-id", help="Issue or ticket ID")
    parser.add_argument("--author", help="Event author handle")
    parser.add_argument("--bot-author", help="Agent bot handle")
    parser.add_argument("--result", choices=["check", "ok", "error"], default="check", help="Circuit-breaker state transition")
    parser.add_argument("--guard-state", type=Path, help="Path to guard state JSON")
    parser.add_argument("--max-retries", type=int, default=3, help="Max consecutive failures before hard stop (default: 3)")
    return parser


def main() -> int:
    _configure_utf8_stdio()
    args = build_parser().parse_args()
    if args.init:
        if not args.target_dir or not args.state:
            print("--init requires --target-dir and --state.", file=sys.stderr)
            return 2
        return cmd_init(args.target_dir, args.state, args.emit_monitor_js)
    if args.check:
        if not args.target_dir or not args.state:
            print("--check requires --target-dir and --state.", file=sys.stderr)
            return 2
        return cmd_check(args.target_dir, args.state, args.has_local_ai, args.emit_monitor_js, args.profile, args.fail_on_diff)
    if args.issue_guard:
        if not args.issue_id or not args.author or not args.bot_author or not args.guard_state:
            print("--issue-guard requires --issue-id, --author, --bot-author, and --guard-state.", file=sys.stderr)
            return 2
        return cmd_issue_guard(args.issue_id, args.author, args.bot_author, args.result, args.guard_state, args.max_retries)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
