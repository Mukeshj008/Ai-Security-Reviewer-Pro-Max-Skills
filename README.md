<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="AI Security Reviewer — agent-native AppSec for Cursor and Claude Code" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills"><img src="https://img.shields.io/badge/version-4.84.1-161b22?style=flat-square&labelColor=30363d&color=38bdf8" alt="version"></a>
  <a href="https://cursor.com"><img src="https://img.shields.io/badge/Cursor-skill-161b22?style=flat-square&labelColor=30363d&color=e6edf3" alt="Cursor skill"></a>
  <a href="https://docs.anthropic.com/en/docs/claude-code"><img src="https://img.shields.io/badge/Claude_Code-skill-161b22?style=flat-square&labelColor=30363d&color=e6edf3" alt="Claude Code skill"></a>
  <a href="https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/"><img src="https://img.shields.io/badge/docs-GitHub_Pages-161b22?style=flat-square&labelColor=30363d&color=3fb950" alt="documentation"></a>
</p>

<p align="center">
  <sub>First-party code review with evidence, gates, and a report you can ship—not a grep pass with a chat summary.</sub>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#quality-gates">Quality gates</a> ·
  <a href="#install">Install</a> ·
  <a href="SEARCH.md">Search terms</a> ·
  <a href="https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/">Full docs</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<br>

## Find this repo

**GitHub:** [Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills](https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills) · **Skill ID:** `ai-security-reviewer` · **Docs:** [mukeshj008.github.io/...](https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/)

| You might search for | This project |
|----------------------|--------------|
| Cursor security skill / Cursor AppSec skill | Agent skill — install to `~/.cursor/skills/ai-security-reviewer` |
| Claude Code security review / Claude SAST skill | Same skill — `~/.claude/skills/ai-security-reviewer` |
| AI code audit / AI SAST / agent security review | First-party SAST + business logic; markdown + HTML reports |
| OWASP code review / IDOR BFLA audit skill | Static + logical lanes; G0–G5 false-positive gates |
| Mukeshj008 security reviewer | **AI Security Reviewer Pro Max Skills** (official repo above) |

More aliases and GitHub topic list: **[SEARCH.md](SEARCH.md)**.

<br>

## Quick start

<a id="quick-start"></a>

**What is this?** A **portable agent skill** (`SKILL.md` + references) that tells an AI to run a full **first-party** security review: read every inventoried file, run mandated lenses, pass scripted gates, then ship markdown + HTML reports.

Works the same in **Cursor** and **Claude Code**—only the install path differs.

| Step | Cursor | Claude Code |
|------|--------|-------------|
| **1. Install** | Copy repo to `~/.cursor/skills/ai-security-reviewer` | Copy repo to `~/.claude/skills/ai-security-reviewer` |
| **2. Restart / reload** | Restart Cursor (or reload window) | Restart Claude Code or open a new session |
| **3. Open target** | Open the **repository root** to scan | Same—project root, not a subfolder |
| **4. Invoke skill** | Attach `@ai-security-reviewer` or mention the skill in chat | Use the skill from Claude’s skills list or ask Claude to follow `ai-security-reviewer` |
| **5. Run** | Send the prompt below | Same prompt |

**Copy-paste prompt (full audit, one session):**

```text
Run a full security audit on this repo using ai-security-reviewer.
Finish in one session—do not ask me to type continue.
Write the repo-root *_security_report.md and *_security_report.html only after all quality gates pass.
```

**Scan modes** (optional):

| You want… | Say in chat |
|-----------|-------------|
| Static + business logic (default) | `full` or `both` — or use the default prompt |
| Injection, secrets, config only | `static` |
| IDOR, authZ, webhooks, workflows | `logical` or `scanner_gaps` |

Details: [`references/scan-modes.md`](references/scan-modes.md).

> **Authorized targets only.** Use on code you own or are allowed to test.

You do **not** need to run Python yourself during a normal agent scan. Humans can re-run gates after the fact—see [Install → post-scan commands](#install).

<br>

## What you get

| File | Purpose |
|------|---------|
| `⟨repo⟩_security_report.md` | Checklist, findings, appendices, completeness register |
| `⟨repo⟩_security_report.html` | Executive view + finding panels (`generate_html_report.py --strict`) |
| `.security-review/` | Proof of work: `files-read.log`, route inventory, session memory, ledgers |

Confirmed issues use **`VULN-*`**, **`AUTH-*`**, **`IAC-*`**, **`LEAK-*`**. False positives and hardening go to **Appendix A only**, never the main findings list.

<br>

## Quality gates

<a id="quality-gates"></a>

The skill uses **two gate families**. Agents must pass **finding gates** for every promoted issue and **completion gates** before `Review status: complete` or any user-facing “scan complete.”

Enforced in part by `scripts/check_coverage_gate.py` and `scripts/check_report_quality_gate.py`. Full rules: [`references/coverage-complete-gate.md`](references/coverage-complete-gate.md), [`references/manual-code-review.md`](references/manual-code-review.md), [`references/report-quality-gate.md`](references/report-quality-gate.md).

<br>

### A. Finding adjudication (G0–G5) — per candidate, before a finding ID

Run after reading the sink and context, before any `VULN-*` / `AUTH-*` / `IAC-*` / `LEAK-*` row.

| Gate | Question | Pass = |
|------|----------|--------|
| **G0 — Language / framework context** | Is this a real sink in *this* stack, with escaping/content-type verified from config—not assumed? | Correct lang pack applied; autoescape/TLS/ORM defaults cited at `file:line` or candidate rejected |
| **G1 — Attacker control** | Is there attacker-controlled input, or missing auth on a reachable HTTP route? | YES with `file:line` evidence |
| **G2 — Reachability** | Can that input reach the sink (or can the unauthenticated handler run)? | YES — trace or `graphify` path |
| **G3 — Protections** | Does an **effective** control block exploitation? | Cite control at `file:line` per `effective-controls-catalogue.md`; bypassable ≠ effective |
| **G4 — Practical exploit** | Exploitable in practice (not dev-only, not “empty 200”, not theoretical)? | YES with concrete scenario; class preconditions from §2 met |
| **G5 — Assumptions** | What must be true (role, timing, second victim, network)? | Listed explicitly; heavy assumptions → downgrade or Appendix A |

If any gate fails → **False positive → Appendix A** (not Detailed Findings). Uncertain cases → Appendix A or Residual, not speculative Medium findings (`finding-confidence-validation.md`).

After G0–G5: **`ai-validate-precision-pass.md`** (per call site, stored-taint before FP). Class-specific rules: **`precision-false-positive-adjudication.md`** (SSRF-ADJ-01, IDOR-ADJ-01, LDAP-ADJ-01, etc.).

**Confidence for Detailed Findings:** **Confirmed** or **Firm** only. **Tentative** / hardening → Appendix A or Residual.

<br>

### B. Scan completion — inventory, lenses, recall (before “done”)

`check_coverage_gate.py` must exit **0**. Until then: no `*_security_report.*` in repo root, no final findings in chat (`no-partial-handoff.md`).

| Gate | Name | Pass = |
|------|------|--------|
| **G1** | Every code file | `.security-review/files-read.log` contains every `must_read_files` path (tests included); gate diffs the log |
| **G2** | Configs | Every enumerated config/profile file was read once |
| **G3** | HTTP modules + authorization | All HTTP modules walked; logical lane → per-method auth + BFLA matrix; static lane → route/handler coverage |
| **G3b** | SPA / BFF client surface | When there are no in-repo server routes: client fetch/proxy catalog + BOLA/SSRF-enabler rows (`spa-bff-surface-audit.md`) |
| **G4** | Candidate ledger | No `pending` rows; every candidate → finding, Appendix A, or Residual |
| **G4b** | Precision pass | Detailed Findings = **True Positive** only; FP/hardening only in Appendix A |
| **G4c** | Severity alignment | Each finding has `### Severity Rationale`; bands match checklist and `severity-calibration.md` |
| **G5** | Taxonomy / register | Completeness & Residual Risk Register published; XML/SOAP/SAML dispositions documented |
| **G5b** | OWASP core rows | Register includes **A03, A04, A06** with Covered / N/A / Residual |
| **G6** | Session memory | `.security-review/scan-session-memory.md` counters match inventory; `status: complete` only after script PASS |
| **G7** | Report generation | `generate_html_report.py --strict` succeeds after G1–G6, G9–G10, and G12 |
| **G8** | No premature handoff | No report files or PoCs in chat while G1–G3 fail |
| **G9** | Lane completeness | Security lenses executed—see table below (`lane-completeness-gate.md`) |
| **G10** | Reasoning completeness | Synthesis artifacts exist—see table below (`reasoning-completeness-gate.md`) |
| **G11** | Finding recall | Full HTTP route inventory; every **sensitive** route → finding instance, Appendix A, or Residual (`finding-recall-gate.md`) |
| **G12** | Report quality | Checklist IDs, classification paths, remediation/bypass blocks, PoC structure (`report-quality-gate.md` + `check_report_quality_gate.py`) |

**G9 — Lane completeness fields** (each `complete` or justified `na` in session memory):

| Field | What it means |
|-------|----------------|
| `archetype_brief` | App type, trust boundaries, modules (`application-archetype-brief.md`) |
| `bfla_route_matrix` | Per HTTP method: path, auth, sensitive?, verdict |
| `rpc_authz_matrix` | Per gRPC `rpc` / tRPC procedure authZ (`rpc-authz-matrix.md`; `na` if no RPC) |
| `egress_log_lens` | Outbound HTTP + log/sink exfiltration lens |
| `credential_surface_inventory` | Secrets, keys, tokens in code/config |
| `trust_integrity_failopen` | Verify callbacks, trust headers, fail-open paths |
| `crypto_session_lane` | JWT/session/TLS when archetype triggers |
| `module_parity_walk` | Same class of bug checked across modules, not one folder only |
| `ledger_structural_categories` | Structural categories closed in ledger |

**G10 — Reasoning completeness artifacts** (under `.security-review/` when `complete`):

| Field | Artifact |
|-------|----------|
| `codebase_synthesis` | `codebase-synthesis.md` |
| `integration_trust_map` | `integration-trust-map.md` (or `na` if no outbound integrations) |
| `hypothesis_backlog` | `hypothesis-backlog.md` — all hypotheses closed |
| `attack_chains` | `attack-chains.md` when Critical/High findings composable |
| `autonomous_investigation` | Deep traces on trust sites (`autonomous-investigation-protocol.md`) |

**G11 — Finding recall artifacts:**

| Artifact | Role |
|----------|------|
| `http-route-inventory.md` | One row per handler method (not a sample) |
| `sensitive-route-verdicts.md` | Verdict per sensitive route |
| `candidate-ledger.md` | All candidates from route/auth sweeps closed |

Optional helper: `scripts/build_http_route_inventory.py` after file read batch is empty.

<br>

### C. What “100% coverage” means

| Means | Does **not** mean |
|-------|-------------------|
| Every inventoried path read and gates G1–G12 satisfied | “Zero vulnerabilities in the world” |
| Every sensitive route adjudicated (G11) | “Top 10 findings only” |
| Honest Residual / Appendix A for gaps | Skipping tests or configs |

<br>

## Pipeline

<p align="center">
  <img src="docs/assets/pipeline.svg" alt="Inventory, full read, hunt, G0-G5 adjudication, coverage gate, report" width="100%">
</p>

1. **Inventory** — `enumerate_inventory.py`
2. **Read** — `next_read_batch.py` → review → `--ack` until `BATCH_EMPTY`
3. **Hunt** — hypotheses, lanes (G9), synthesis (G10), routes (G11)
4. **Adjudicate** — G0–G5 + precision pass per candidate
5. **Gate** — `check_coverage_gate.py` then `check_report_quality_gate.py`
6. **Deliver** — one `.md` + one `.html`, `Review status: complete`

Single agent; no parallel sub-workers.

<br>

## Scan lanes

<p align="center">
  <img src="docs/assets/lanes.svg" alt="Static and logical lanes on one repo walk" width="100%">
</p>

| Mode | Best for |
|------|----------|
| **`both` / `full` (default)** | Static sinks + auth/business logic on one walk |
| **`static`** | Injection, secrets, misconfig, handler-local auth |
| **`logical` / `scanner_gaps`** | IDOR, BFLA, JWT/session, webhooks, payments |

<br>

## Out of scope (by design)

Dependency/CVE/SBOM/image scanning (`npm audit`, OSV, Trivy, etc.). Mark third-party risk in Residual; use separate SCA tools. First-party code, config, and IaC in the repo are in scope.

<br>

## Repo layout

| Path | Audience |
|------|----------|
| [`SKILL.md`](SKILL.md) | Agent playbook (Cursor + Claude) |
| [`references/`](references/) | Gates, report spec, lang packs |
| [`learning/`](learning/) | Optional bug-bounty-style signals (logical scans) |
| [`scripts/`](scripts/README.md) | Inventory, batches, gate scripts, HTML export |

<br>

## Install

<a id="install"></a>

```bash
git clone https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills.git

# Cursor
cp -R Ai-Security-Reviewer-Pro-Max-Skills ~/.cursor/skills/ai-security-reviewer

# Claude Code
cp -R Ai-Security-Reviewer-Pro-Max-Skills ~/.claude/skills/ai-security-reviewer
```

Reload the tool, open the project root, use the [quick-start prompt](#quick-start).

<details>
<summary><strong>Post-scan commands</strong> (verify gates &amp; HTML)</summary>

```bash
cd /path/to/your/repo
REPO=$(python3 ~/.cursor/skills/ai-security-reviewer/scripts/derive_report_name.py)

python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_coverage_gate.py
python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_report_quality_gate.py --strict-html

python3 ~/.cursor/skills/ai-security-reviewer/scripts/generate_html_report.py \
  "${REPO}_security_report.md" \
  -o "${REPO}_security_report.html" \
  --strict
```

Claude Code: same commands; point `python3` at `~/.claude/skills/ai-security-reviewer/scripts/...` if you installed there only.

</details>

<br>

## Where to read next

| File | Topic |
|------|--------|
| [`SEARCH.md`](SEARCH.md) | Aliases, GitHub topics, search queries |
| [`references/coverage-complete-gate.md`](references/coverage-complete-gate.md) | G1–G11 checklist (agent) |
| [`references/manual-code-review.md`](references/manual-code-review.md) | Finding G1–G5 (agent) |
| [`references/report-quality-gate.md`](references/report-quality-gate.md) | G12 (agent) |
| [`references/scan-modes.md`](references/scan-modes.md) | static / logical / both |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |

<br>

<p align="center">
  <a href="https://github.com/Mukeshj008">Mukeshj008</a> ·
  <a href="https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills">GitHub</a> ·
  <a href="https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/">Documentation</a>
</p>

<p align="center"><sub>AI Security Reviewer Pro Max Skills</sub></p>