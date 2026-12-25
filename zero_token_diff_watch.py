#!/usr/bin/env python3
"""
Deterministic Stdlib Diff Gatekeeper & Loop Circuit Breaker (macOS / Windows / Linux)
- Python 3.9+ standard library only (zero pip dependencies, zero outbound network calls)
- Tracks both UTF-8 text files and binary attachments (.pdf, .xlsx, .docx) via SHA-256 without crashing
- Loads escalation regexes from `config/business_profile.json` (with word-boundary safe defaults)
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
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

FALLBACK_PATTERNS = [
    (
        "Pricing, totals & payment terms",
        re.compile(
            r"\$(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|[€£¥]\s*[\d,]+(?:\.\d+)?"
            r"|\b[\d,]+(?:\.\d+)?\s*(?:USD|EUR|GBP|JPY|%)"
            r"|\b(?:price|pricing|fee|fees|rate|total|invoice|quote|payment|wire|free|paid|billed)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Contact, phone & routing numbers",
        re.compile(r"\+?\d[\d\s().-]{7,}\d|\b(?:tel|phone|contact|iban|routing|account)\b", re.IGNORECASE),
    ),
    (
        "Deadlines, cutoff times & effective dates",
        re.compile(
            r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b"
            r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2}\b"
            r"|\b\d{1,2}:\d{2}\s*(?:AM|PM|am|pm)\b"
            r"|\b(?:deadline|due date|effective|expires|cutoff)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Contract risk, SLA & outage terms",
        re.compile(
            r"\b(?:suspended|suspend|discontinued|closed|unavailable|terminated|terminate"
            r"|deprecated|paused|outage|cancel|cancelled|canceled|penalty|breach|refund|delayed)\b",
            re.IGNORECASE,
        ),
    ),
]


def load_critical_patterns(profile_path: Path | None = None) -> list[tuple[str, re.Pattern[str]]]:
    target = profile_path or DEFAULT_PROFILE_PATH
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            compiled: list[tuple[str, re.Pattern[str]]] = []
            for item in data.get("critical_escalation_rules", []):
                label = str(item.get("label", "")).strip()
                expr = str(item.get("regex", "")).strip()
                if label and expr:
                    compiled.append((label, re.compile(expr, re.IGNORECASE)))
            if compiled:
                return compiled
        except (OSError, json.JSONDecodeError, re.error):
            pass
    return FALLBACK_PATTERNS


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def collect_target_files(target_dir: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for p in sorted(target_dir.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(target_dir).parts
        if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
            continue
        found.append((p.relative_to(target_dir).as_posix(), p))
    return found


def extract_changed_lines(old_text: str, new_text: str) -> tuple[list[str], list[str]]:
    diff = difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), lineterm="", n=0)
    prefixed: list[str] = []
    stripped: list[str] = []
    for line in diff:
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")):
            prefixed.append(line)
            stripped.append(line[1:])
    return prefixed, stripped


def detect_critical_reasons(stripped_lines: list[str], patterns: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    joined = "\n".join(stripped_lines)
    return [label for label, pattern in patterns if pattern.search(joined)]


def build_monitor_payload(check_result: dict[str, Any], review_dir: Path | None = None) -> dict[str, Any]:
    counts = check_result["counts"]
    now_str = time.strftime("%Y-%m-%d %H:%M")
    now_hm = time.strftime("%H:%M")
    warnings = counts["FETCH_ERROR"]
    escalate = counts["ESCALATE_HIGH_AI"]
    minor = counts["LOCAL_AI_SUMMARY"] + counts["TOP_AI_DIFF"]
    untracked = len(check_result.get("new_files_untracked") or [])
    ai_calls = check_result["ai_calls_needed"]
    rdir = review_dir
    if rdir is None:
        ws_cand = Path(__file__).resolve().parents[2]
        rdir = (ws_cand / "inbox_review") if (ws_cand / "tools").is_dir() else (Path.cwd() / "inbox_review")
    inbox_backlog = sum(1 for p in rdir.glob("review_*.md") if p.is_file()) if rdir.is_dir() else 0
    total_open = escalate + inbox_backlog

    alerts: list[str] = []
    if warnings > 0:
        alerts.append(f"[FETCH_ERROR] {warnings} file(s) failed to read (held separately from UNCHANGED).")
    if escalate > 0:
        alerts.append(f"[ESCALATE_HIGH_AI] {escalate} file(s) touched critical fields or binary attachments.")
    if inbox_backlog > 0:
        alerts.append(f"[BACKLOG] {inbox_backlog} unreviewed file(s) remain in inbox_review/ ({escalate} critical diff(s) in this run).")
    if minor > 0:
        alerts.append(f"[MINOR_DIFF] {minor} file(s) have routine text edits queued for pre-read summary.")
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

    return {
        "project_label": "Workspace Telemetry (Auto-Updated by Diff Gate)",
        "updated_at": now_str,
        "summary": {"warnings": warnings + untracked, "stalled": 0, "open_issues": total_open},
        "alerts": alerts,
        "roles": [
            {"name": "Human Owner", "layer": "Layer 1", "task": l1_task, "status": None, "open_issues": total_open, "last_seen": None},
            {"name": "Primary Coding / Ops Session", "layer": "Layer 2", "task": "Not observed by standalone diff script", "status": None, "open_issues": 0, "last_seen": None},
            {"name": "Independent Review Session", "layer": "Layer 3", "task": "Not observed by standalone diff script", "status": None, "open_issues": 0, "last_seen": None},
            {"name": "Localhost Pre-Reader (127.0.0.1)", "layer": "Layer 4", "task": f"Not observed ({minor} routine diff(s) queued)" if minor else "Not observed by standalone diff script", "status": None, "open_issues": 0, "last_seen": None},
            {"name": "$0 Python Diff Gatekeeper", "layer": "Layer 5", "task": l5_task, "status": l5_status, "open_issues": 0, "last_seen": now_hm},
        ],
    }


def write_monitor_js(output_path: Path, payload: dict[str, Any]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    body = "window.LATEST_STATUS = " + json.dumps(payload, ensure_ascii=False, indent=2) + ";\n"
    output_path.write_text(body, encoding="utf-8")


def cmd_init(target_dir: Path, state_path: Path) -> int:
    if not target_dir.is_dir():
        print(json.dumps({"ok": False, "error": f"Target directory not found: {target_dir}"}))
        return 1

    entries: dict[str, dict[str, Any]] = {}
    binary_count = 0
    for rel_key, file_path in collect_target_files(target_dir):
        raw = file_path.read_bytes()
        digest = sha256_bytes(raw)
        try:
            text = raw.decode("utf-8")
            entries[rel_key] = {"sha256": digest, "binary": False, "text": text}
        except UnicodeDecodeError:
            binary_count += 1
            entries[rel_key] = {"sha256": digest, "binary": True}

    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 2,
        "initialized_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "target_dir": str(target_dir),
        "files": entries,
    }
    state_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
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
    if not state_path.is_file():
        print(json.dumps({"ok": False, "error": f"Baseline state not found. Run --init first: {state_path}"}))
        return 1

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": f"Corrupt or unreadable state JSON: {exc}"}))
        return 1

    patterns = load_critical_patterns(profile_path)
    tracked: dict[str, dict[str, Any]] = state.get("files", {})

    counts = {
        "UNCHANGED": 0,
        "ESCALATE_HIGH_AI": 0,
        "LOCAL_AI_SUMMARY": 0,
        "TOP_AI_DIFF": 0,
        "FETCH_ERROR": 0,
    }
    items: list[dict[str, Any]] = []

    for rel_key, baseline in sorted(tracked.items()):
        file_path = target_dir / rel_key
        try:
            raw = file_path.read_bytes()
            new_hash = sha256_bytes(raw)
        except OSError as exc:
            counts["FETCH_ERROR"] += 1
            items.append({"file": rel_key, "status": "FETCH_ERROR", "reason": f"Read failure (never merged into UNCHANGED): {exc}"})
            continue

        if new_hash == baseline.get("sha256"):
            counts["UNCHANGED"] += 1
            items.append({"file": rel_key, "status": "UNCHANGED", "reason": "Exact SHA-256 match (0 AI calls)"})
            continue

        if baseline.get("binary"):
            counts["ESCALATE_HIGH_AI"] += 1
            items.append({
                "file": rel_key,
                "status": "ESCALATE_HIGH_AI",
                "reasons": ["Binary or PDF attachment hash changed"],
                "binary": True,
            })
            continue

        try:
            new_text = raw.decode("utf-8")
        except UnicodeDecodeError:
            counts["ESCALATE_HIGH_AI"] += 1
            items.append({
                "file": rel_key,
                "status": "ESCALATE_HIGH_AI",
                "reasons": ["File changed to binary/non-UTF-8 content"],
                "binary": True,
            })
            continue

        prefixed_lines, stripped_lines = extract_changed_lines(str(baseline.get("text", "")), new_text)
        critical_reasons = detect_critical_reasons(stripped_lines, patterns)
        truncated = len(prefixed_lines) > 20

        if critical_reasons:
            counts["ESCALATE_HIGH_AI"] += 1
            items.append({
                "file": rel_key,
                "status": "ESCALATE_HIGH_AI",
                "reasons": critical_reasons,
                "changed_line_count": len(prefixed_lines),
                "truncated": truncated,
                "changed_lines": prefixed_lines[:20],
            })
        elif has_local_ai:
            counts["LOCAL_AI_SUMMARY"] += 1
            items.append({
                "file": rel_key,
                "status": "LOCAL_AI_SUMMARY",
                "reasons": ["Routine text diff (route to localhost pre-reader)"],
                "changed_line_count": len(prefixed_lines),
                "truncated": truncated,
                "changed_lines": prefixed_lines[:20],
            })
        else:
            counts["TOP_AI_DIFF"] += 1
            items.append({
                "file": rel_key,
                "status": "TOP_AI_DIFF",
                "reasons": ["Routine text diff (send changed hunks only to cloud AI)"],
                "changed_line_count": len(prefixed_lines),
                "truncated": truncated,
                "changed_lines": prefixed_lines[:20],
            })

    current_names = {rel for rel, _ in collect_target_files(target_dir)} if target_dir.is_dir() else set()
    new_files = sorted(current_names - set(tracked.keys()))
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
        "note": "Text and binary/PDF files are tracked via SHA-256. Re-run --init only after human review.",
    }
    if emit_monitor_js is not None:
        mon_abs = emit_monitor_js.resolve()
        inferred_rev = (
            mon_abs.parents[2] / "inbox_review"
            if len(mon_abs.parents) >= 3 and mon_abs.parent.name == "monitor" and mon_abs.parents[1].name == "tools"
            else None
        )
        write_monitor_js(emit_monitor_js, build_monitor_payload(result, review_dir=inferred_rev))
        result["monitor_js_written"] = str(emit_monitor_js)
    print(json.dumps(result, indent=2))
    if fail_on_diff and (ai_calls_needed > 0 or counts["FETCH_ERROR"] > 0 or bool(new_files)):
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

    try:
        guard_state = json.loads(guard_state_path.read_text(encoding="utf-8")) if guard_state_path.is_file() else {}
    except (OSError, json.JSONDecodeError):
        guard_state = {}
    entry = guard_state.get(issue_id, {"failures": 0, "stopped": False})

    def _save() -> None:
        guard_state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = guard_state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(guard_state, indent=2) + "\n", encoding="utf-8")
        tmp.replace(guard_state_path)

    if result_kind == "ok":
        guard_state[issue_id] = {"failures": 0, "stopped": False}
        _save()
        print(json.dumps({"ok": True, "mode": "issue-guard", "issue_id": issue_id, "decision": "RESET_OK", "failures": 0}, indent=2))
        return 0

    if result_kind == "check":
        decision = "HARD_STOP_NEEDS_HUMAN" if entry.get("stopped") else "ALLOW_RUN"
        print(json.dumps({"ok": True, "mode": "issue-guard", "issue_id": issue_id, "decision": decision, "failures": entry.get("failures", 0), "max_retries": max_retries}, indent=2))
        return 0

    failures = int(entry.get("failures", 0)) + 1
    stopped = failures >= max_retries
    guard_state[issue_id] = {"failures": failures, "stopped": stopped}
    _save()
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
        return cmd_init(args.target_dir, args.state)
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
