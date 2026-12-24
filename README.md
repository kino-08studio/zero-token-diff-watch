# zero-token-diff-watch

A zero-dependency Python stdlib diff gatekeeper and bot-loop circuit breaker for coding agents and LLM workflows (`macOS`, `Windows`, `Linux`).

## Why This Exists

Background automations burn through weekly coding-agent caps fast. Watchers wake sessions every few minutes just to discover nothing changed, or swallow read failures as `"no changes"`.

`zero_token_diff_watch.py` runs in front of your LLM workflows using Python 3.9+ stdlib alone (`0` pip deps, `0` network calls):

1. **Byte-identical files (`SHA-256` match)** -> `UNCHANGED` (`0` LLM calls, `<1 ms` on small sets, `~3 ms` warm for 120 files).
2. **Binary attachment & critical clause detection** -> Hashes UTF-8 text and binary files (`.pdf`, `.xlsx`, `.docx`) recursively. Flags `ESCALATE_HIGH_AI` when prices, dates, routing numbers, outage terms, or PDF hashes change.
3. **Routine prose edits** -> Flags `LOCAL_AI_SUMMARY` (`--has-local-ai`) or `TOP_AI_DIFF` (changed lines only, no local LLM needed).
4. **Missing or unreadable targets** -> Flags `FETCH_ERROR` instead of merging failures into `UNCHANGED`. Surfaces newly dropped untracked files.
5. **Bot-loop circuit breaker (`--issue-guard`)** -> Blocks self-reply ping-pong and trips a hard stop after N failures.

## Quick Start (60 Seconds)

```bash
mkdir -p sample_docs
printf 'Starter Plan: $49 USD\nStatus: Active\n' > sample_docs/pricing.txt

# 1. Record SHA-256 baseline (UTF-8 text + binary PDFs)
python3 zero_token_diff_watch.py --init --target-dir sample_docs --state state.json

# 2. Check unchanged directory -> <1ms, ai_calls_needed: 0
python3 zero_token_diff_watch.py --check --target-dir sample_docs --state state.json

# 3. Simulate a price edit -> flags ESCALATE_HIGH_AI
printf 'Starter Plan: $59 USD\nStatus: Active\n' > sample_docs/pricing.txt
python3 zero_token_diff_watch.py --check --target-dir sample_docs --state state.json
```

## Full Local Diff Gate Workspace

This standalone gatekeeper is the open-source core of **Local Diff Gate**. The full workspace wires into Claude Code, Cursor, Codex, and Antigravity. It adds per-client `business_profile.json` configs, a `127.0.0.1` file-locked `llama.cpp` pre-reader (`Gemma 4` and `Muse` profiles for `16GB` to `128GB` machines), an offline `monitor.html` dashboard, and a `<=3,000-char` rules core.

## License

MIT License.
