# Coverage complete gate (v4.75 — mandatory before “scan complete”)

**No partial handoff:** Until this gate passes, follow **`no-partial-handoff.md`** — no chat findings, no `*_security_report.*` on disk, no stopping for the user.

**Purpose:** Separate two ideas agents often confuse:

| Term | Meaning |
|------|---------|
| **Inventory coverage 100%** | Every path in `must_read_files` (tests included) is in `.security-review/files-read.log` after a full-text batch. Required before **`status: complete`**. |
| **“Zero vulnerabilities”** | **Never claim.** Undecidable in general; not what “100%” means here. |

Load this file at the **start** of Phase D (report) and again **before** any user-facing “done / complete” message.

---

## When you may say “scan complete”

Only when **all** gates below pass **and** `python3 …/scripts/check_coverage_gate.py` exits **0**.

Forbidden until then (in chat, report title, Executive Summary, or HTML hero):

- “scan complete” · “review complete” · “security audit complete” · “full coverage” · “comprehensive review finished”
- `Review status: complete` in the report header
- `Checks executed: 94` (unless every gate passes)
- Delivering **any** `<repo>_security_report.md` / `.html` / `_gap_analysis.md` / `_delta.md` (v4.72 — no in-repo drafts; internal notes only under `.security-review/`)
- Delivering **final** HTML as handoff (only after PASS)

**Allowed while gates fail:**

- Keep reading. The next tool call is `next_read_batch.py` or `--ack`, not a question to the user.
- Internal ledger updates under `.security-review/` only.
- User explicitly says **`stop and ship partial`** → exceptional; still not `complete`; may write one `in_progress` report **only if user demanded**; Residual lists every skipped path

**Forbidden in the user-facing message, always:**

- “Say continue” / “type continue” / `CONTINUE` / `CONTINUE LARGE-REPO`
- Ending the turn because one module, one config batch, or the test suite is still unread

---

## Gate checklist (all must pass)

| # | Gate | Pass condition |
|---|------|----------------|
| G1 | **Every code file** | `files-read.log` contains every `must_read_files` path, tests included. The gate diffs the log. Typing `files_read: 333` does not pass. |
| G2 | **Configs** | `configs_read == configs_enumerated` (every profile in inventory config list **Read** once) |
| G3 | **HTTP modules + authorization** | `http_modules_walked == http_modules_enumerated`. When the logical lane is active, this includes `per-method-auth-audit.md`, logic walk per module, and the horizontal/vertical authorization matrix (`idor-bola-audit.md` + `authorization-privilege-escalation-audit.md`). When static-only, it includes route-table/module coverage for handler-local missing auth without forcing logical audits |
| G3b | **SPA / BFF client surface** (when inventory has no in-repo server routes) | `spa-bff-surface-audit.md` completed: client `httpFetch`/`genericProxy` catalog with `path:line`; BOLA/SSRF-enabler rows in Completeness Register — **not** satisfied by walking `src/routes` alone |
| G4 | **Ledger** | No candidate rows in `pending` (each → Firm/Confirmed Finding, Appendix A, or Residual with reason). Tentative/NMR is internal only. Every **False Positive** is Appendix A only — zero FP rows in Detailed Findings (`ai-validate-precision-pass.md`) |
| G4b | **Precision pass** | Every Detailed Finding has verdict **True Positive** with **Firm** or **Confirmed** confidence only (v4.68 — no Hardening/Tentative rows); FP/hardening in Appendix A; FP count in Scan Attestation precision line |
| G4c | **Severity alignment (v4.69)** | Every Detailed Finding has `### Severity Rationale` with four factors + **Severity** row; title, Classification, Register, and Rationale bands match; caps in `severity-calibration.md` honored (`--strict` HTML) |
| G5 | **Taxonomy** | Completeness & Residual Risk Register published; only SCA/CVE rows may be “not in skill scope”; XML/SOAP/SAML surfaces have `XXE-ADJ-01` + `XML-ADJ-01` disposition |
| G5b | **OWASP 2021 core rows** | Register explicitly includes **A03, A04, A06** (see `standards-coverage-map.md` §1) with Covered / N/A / Residual — not omitted. `check_coverage_gate.py` warns if the published report register is missing any of these three |
| G6 | **Memory** | `.security-review/scan-session-memory.md` has `status: complete` and counters match inventory |
| G7 | **Report** | `generate_html_report.py --strict` succeeds **only after** G1–G6, G9, and G10 |
| G8 | **No premature handoff** (v4.72) | No `*_security_report.*` in repo root while G1–G3 fail; no Detailed Findings or PoCs in user chat before PASS (`no-partial-handoff.md`) |
| G9 | **Lane completeness** (v4.74) | Every field under `## Lane completeness (v4.74)` in memory is `complete` or `na` (with one-line justification for `na`). Procedures: `lane-completeness-gate.md` |
| G10 | **Reasoning completeness** (v4.75) | Every field under `## Reasoning completeness (v4.75)` is `complete` or `na`; required `.security-review/*.md` artifacts exist and are non-empty. Procedures: `reasoning-completeness-gate.md` |
| G11 | **Finding recall** (v4.77) | `finding_recall_gate: complete`; `http-route-inventory.md` + `sensitive-route-verdicts.md` + closed `candidate-ledger.md`; every **sensitive** route has finding instance, Appendix A, or Residual. Procedures: `finding-recall-gate.md` |

Putting an unread path, including a **test** path, in the Residual Register **does not** satisfy G1 and **does not** end the turn. Keep reading it.

---

## Application vs integration (no P0-only “done”)

**Forbidden:** Finishing after a “P0 slice” (payments, webhooks only) while merchant APIs, UI, RBAC, channel admin, AI, or ads modules remain unwalked.

**Required:** HTTP module walk follows **inventory order** (or memory `next_http_module`) until `walked == enumerated`. Priority tables in `large-repo-playbook.md` only set **order**, not **stop early**.

---

## Session memory counters (mandatory updates)

After each config batch and each HTTP module, update `scan-session-memory.md`:

```yaml
status: in_progress   # only complete when check_coverage_gate.py exits 0
files_read: 0
must_read_count: 0    # copy from inventory.json; includes tests
configs_read: 0
configs_enumerated: 0
http_modules_walked: 0
http_modules_enumerated: 0
next_http_module: services/...

## Lane completeness (v4.74)
archetype_brief: pending
bfla_route_matrix: pending
rpc_authz_matrix: na
egress_log_lens: pending
credential_surface_inventory: pending
trust_integrity_failopen: pending
crypto_session_lane: pending
module_parity_walk: pending
ledger_structural_categories: pending

## Reasoning completeness (v4.75)
codebase_synthesis: pending
integration_trust_map: pending
hypothesis_backlog: pending
attack_chains: pending
autonomous_investigation: pending
```

When `files_read` increments, append paths to an internal log or rely on ordered walk — **do not** mark a file read without opening it in the editor/Read tool.

---

## User asked for “100% coverage”

Treat that as **production coverage 100%** (G1–G7), not “top findings only” and not “every test file.” Finish in this session. Do not ask the user to continue. When the gate script passes, hand off HTML + `status: complete`.
