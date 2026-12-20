# No partial handoff (v4.72 — mandatory)

**Purpose:** Agents must not stop early, chat partial findings, or write user-facing reports until **inventory coverage is 100%** (`check_coverage_gate.py` exits **0**).

Load this file in **Phase A** (with `coverage-complete-gate.md`). Re-read the **forbidden outputs** table before every user-visible message and before writing any `*_security_report.*` file.

---

## Hard contract

| Until `check_coverage_gate.py` exits 0 | Required behavior |
|----------------------------------------|-------------------|
| User chat | **No** finding lists, Executive Summary, severity tables, PoCs, “here’s what I found so far,” High/Critical deltas, or “preview” reports |
| Repo artifacts | **No** `<repo>_security_report.md`, `.html`, `_gap_analysis.md`, or `_delta.md` anywhere under the scan root |
| Work location | Candidates, ledger, hypotheses → **only** under `.security-review/` (e.g. `candidate-ledger.md`, `scan-session-memory.md`, `files-read.log`) |
| End of turn | **Do not** end to wait for the user. **Do not** ask them to type `continue`. Next tool call = `next_read_batch.py` or `--ack` |

**Exception — user explicitly says `stop and ship partial`:** Still **not** `status: complete`. One minimal `in_progress` markdown is allowed **only** if the user demanded it; Residual must list every unread path. Default is: keep scanning.

**Exception — platform forces a new turn (context limit):** User message may be **exactly one line**, no markdown sections:

`Security scan in progress: {files_read}/{must_read} files logged. Resuming next batch.`

Next turn: open `scan-session-memory.md`, run `next_read_batch.py` immediately — no re-summary of prior findings.

---

## Forbidden outputs (before gate PASS)

### In chat

- Any `VULN-*` / `AUTH-*` / `LEAK-*` / `IAC-*` detailed write-up
- “Top critical issues,” “delta report,” “initial findings,” “summary so far”
- Burp PoCs or remediation advice tied to un-adjudicated candidates
- `scan complete` · `review complete` · `audit finished` · `comprehensive` · `full coverage`
- Questions: “Should I continue?” · “Want me to scan the rest?”

### On disk (scan repo root)

- `*_security_report.md` / `.html` / `_gap_analysis.md` / `_delta.md`
- Legacy `security_report.md` / `security_report.html`

### Allowed on disk during scan (internal only)

- `.security-review/inventory.json`
- `.security-review/files-read.log`
- `.security-review/scan-session-memory.md`
- `.security-review/candidate-ledger.md` (optional internal ledger)

---

## Allowed workflow while gate is open

1. `enumerate_inventory.py` once (or resume fresh memory)
2. Loop until `BATCH_EMPTY`:

   ```bash
   python3 ~/.cursor/skills/ai-security-reviewer/scripts/next_read_batch.py
   python3 ~/.cursor/skills/ai-security-reviewer/scripts/next_read_batch.py --ack
   ```

3. Update `scan-session-memory.md` counters after config batches and HTTP modules
4. Close candidate ledger internally (Finding / Appendix A / Residual) — **do not paste into chat**
5. When **and only when** gate passes:
   - Set `status: complete` in memory
   - Write `<repo>_security_report.md` with `Review status: complete`
   - `generate_html_report.py --strict`
   - **Then** deliver full report + chat summary in **one** handoff

---

## Phase order (no report before step 12)

Do **not** write Phase D report sections early “as you go.” Steps 1–11 from `SKILL.md` Review sequence complete first; step 12 is a single write after gate PASS.

`generate_html_report.py` **before** gate PASS is forbidden (except debugging with `--no-strict` on a throwaway path under `.security-review/` only).

---

## G8 — enforced by `check_coverage_gate.py`

If any user-facing report file exists while G1–G3 or `status: complete` would fail, the gate adds:

**G8 premature handoff:** remove or relocate `*_security_report.*` until coverage is 100%; deliver findings only after PASS.

---

## Relation to other references

- **Inventory 100%** = every `must_read_files` path in `files-read.log` (tests included) — see `coverage-complete-gate.md`
- **Not** “zero vulnerabilities” and **not** dependency CVEs (SCA out of scope)
- Large repos: `large-repo-runner.md` — same no-handoff rule; file count is not a stop condition