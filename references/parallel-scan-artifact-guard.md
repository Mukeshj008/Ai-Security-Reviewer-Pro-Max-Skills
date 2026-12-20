# Parallel scan artifact guard

**When:** User runs **more than one** security skill or agent against the same repo in parallel.

## Problem

Two agents writing default names (`<repo>_security_report.md`, shared `scan-session-memory.md`, `files-read.log`) cause **last-writer-wins** — e.g. deep-exploit HTML correct while markdown is overwritten by another agent.

## Rules

1. **One writer per artifact** — Agent 2 uses `<repo>_security_report.*`; deep-exploit uses `<repo>_deep_exploit_security_report.*` only. Never copy Agent 2 markdown into the deep-exploit filename.
2. **Do not re-run `--ack`** on the same batch from two processes; parallel `next_read_batch.py` races `files-read.log`.
3. **Sequential scans** preferred for comparison studies; if parallel, each agent must use **distinct** report stems and merge only in an explicit comparison doc.
4. **Session memory:** append `scan_agent: agent-N` and do not set `status: complete` until the owning agent finishes adjudication.

## Comparison handoff

When comparing skills, publish `<repo>_scan_comparison.md` — never treat one agent's path as the other's deliverable.