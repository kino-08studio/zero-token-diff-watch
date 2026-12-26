# zero-token-diff-watch

A zero-dependency Python stdlib diff gatekeeper and bot-loop circuit breaker for coding agents and LLM workflows on `macOS`, `Windows`, and `Linux`.

![Local Diff Gate: 27-Second Silent Demo](assets/local-diff-gate-demo.gif)

## Why Pre-Check Before Waking Your Agent?

Background automations burn through weekly coding-agent caps fast. Watchers wake full sessions every few minutes just to reload workspace rules and conclude nothing changed, or swallow read timeouts as `"no changes"`.

Post-hoc output compressors still wake your paid agent first and risk dropping subtle pricing or date clauses, forcing full-file re-reads. `zero_token_diff_watch.py` runs **before** any LLM call using Python 3.9+ stdlib alone with zero `pip` dependencies and zero network calls:

1. **Byte-identical files** -> `SHA-256` match returns `UNCHANGED` with `0` LLM calls in `<1 ms` on small sets and `~3 ms` warm for 120 files.
2. **Binary attachment & critical clause detection** -> Hashes UTF-8 text and binary files like `.pdf`, `.xlsx`, and `.docx` recursively. Flags `ESCALATE_HIGH_AI` when prices, dates, routing numbers, outage terms, or PDF hashes change.
3. **Routine prose edits** -> Flags `LOCAL_AI_SUMMARY` when `--has-local-ai` is passed, or `TOP_AI_DIFF` to isolate changed lines without a local LLM.
4. **Missing or unreadable targets** -> Flags `FETCH_ERROR` instead of merging failures into `UNCHANGED`, and surfaces newly dropped untracked files.
5. **Bot-loop circuit breaker** -> `--issue-guard` blocks self-reply ping-pong and trips a hard stop after N consecutive failures.

## Quick Start in 60 Seconds

```bash
mkdir -p sample_docs
printf 'Starter Plan: $49 USD\nStatus: Active\n' > sample_docs/pricing.txt

# 1. Record SHA-256 baseline across UTF-8 text and binary PDFs
python3 zero_token_diff_watch.py --init --target-dir sample_docs --state state.json

# 2. Check unchanged directory -> <1ms, ai_calls_needed: 0
python3 zero_token_diff_watch.py --check --target-dir sample_docs --state state.json

# 3. Simulate a price edit -> flags ESCALATE_HIGH_AI
printf 'Starter Plan: $59 USD\nStatus: Active\n' > sample_docs/pricing.txt
python3 zero_token_diff_watch.py --check --target-dir sample_docs --state state.json
```

## Minimal Shell Gate Before Calling Claude Code, Cursor, or Codex

Run the check in cron, `launchd`, or CI with `--fail-on-diff`. Unchanged files exit `0` immediately, while diffs, newly dropped untracked files, or read errors return exit code `1` to wake your agent:

```bash
if OUT=$(python3 zero_token_diff_watch.py --check --target-dir sample_docs --state state.json --fail-on-diff); then
  exit 0
fi
# Diff, untracked file, or read error detected -> pass $OUT to your coding agent.
# Whenever an item reports "truncated": true, inspect the full file on disk rather than only the 20-line preview.
printf '%s\n' "$OUT"
```

## Free MIT Script vs. Full Local Diff Gate Workspace

| Capability | Free MIT Repo | Full Local Diff Gate Kit |
|---|---|---|
| Stdlib `SHA-256` text + binary PDF gate & bot-loop breaker | Included | Included |
| Configurable `business_profile.json` + 4 starter presets | Not included | Included |
| `127.0.0.1` file-locked `llama.cpp` pre-reader with `Gemma 4` & `Muse` profiles | Not included | Included |
| 4-tab offline `monitor.html` dashboard (`PLANNED_STOP` & `UNMEASURED` states) | Not included | Included |
| `Memory Core Pack` rules core, 3-stage phishing quarantine tool, and X bookmark sync | Not included | Included |

Get the full **Local Diff Gate** workspace on Polar for `$59` for the first 20 buyers, then `$79` one-time:
https://buy.polar.sh/polar_cl_CVskZ0TAOUYIVD6giacVxIDBfZDTqNQUTKM8E24L3uH?utm_source=github

Questions about your stack or hardware? Open an issue here or ping `@satopichihkks` on X anytime, and we'll reply as soon as we spot it.

## License

MIT License.
