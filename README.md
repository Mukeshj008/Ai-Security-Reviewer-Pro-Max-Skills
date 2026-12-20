<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="AI Security Reviewer — agent-native AppSec for Cursor and Claude Code" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills"><img src="https://img.shields.io/badge/version-4.83.0-161b22?style=flat-square&labelColor=30363d&color=38bdf8" alt="version"></a>
  <a href="https://cursor.com"><img src="https://img.shields.io/badge/Cursor-skill-161b22?style=flat-square&labelColor=30363d&color=e6edf3" alt="Cursor skill"></a>
  <a href="https://docs.anthropic.com/en/docs/claude-code"><img src="https://img.shields.io/badge/Claude_Code-skill-161b22?style=flat-square&labelColor=30363d&color=e6edf3" alt="Claude Code skill"></a>
  <a href="https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/"><img src="https://img.shields.io/badge/docs-GitHub_Pages-161b22?style=flat-square&labelColor=30363d&color=3fb950" alt="documentation"></a>
</p>

<p align="center">
  <sub>First-party code review with evidence, gates, and a report you can ship—not a grep pass with a chat summary.</sub>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#install">Install</a> ·
  <a href="https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/">Full docs</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<br>

## Quick start

<a id="quick-start"></a>

**What is this?** A **Cursor / Claude Code skill** is a folder with `SKILL.md` that tells the agent *how* to run a full security review of your repo (read every file, prove coverage, write markdown + HTML reports).

| Step | What you do |
|------|-------------|
| **1. Install** | Copy this folder to `~/.cursor/skills/ai-security-reviewer` (see [Install](#install)). Restart Cursor. |
| **2. Open your project** | Open the **repository root** you want reviewed (not a subfolder). |
| **3. Run a scan** | In chat, **attach** the `ai-security-reviewer` skill (or type `@ai-security-reviewer`) and send a prompt like below. |

**Copy-paste prompt (full audit, one session):**

```text
Run a full security audit on this repo using ai-security-reviewer.
Finish in one session—do not ask me to type continue.
Write the repo-root *_security_report.md and *_security_report.html when coverage passes.
```

**Optional scan modes** (attach the skill, then say which lane you want):

| You want… | Say in chat |
|-----------|-------------|
| Static + business logic (default) | `full` or `both` — or use the default prompt above |
| Injection, secrets, config only | `/ai-security-reviewer static` |
| IDOR, authZ, webhooks, workflows | `/ai-security-reviewer logical` |

> **Authorized targets only.** Use on code you own or are allowed to test.

The agent works in the background until a coverage script passes, then drops reports in your repo root. You do **not** need to run Python scripts yourself unless you are validating CI output ([post-scan commands](#install)).

<br>

## What you get

| File | Purpose |
|------|---------|
| `⟨repo⟩_security_report.md` | Full write-up: checklist, findings, appendices, residual risk |
| `⟨repo⟩_security_report.html` | Same content, executive charts + readable panels |
| `.security-review/` | Proof the agent read the inventory (logs, routes, session memory) |

Findings use IDs **`VULN-*`**, **`AUTH-*`**, **`IAC-*`**, **`LEAK-*`**. Each confirmed issue includes code paths, data flow, **bypass-resistant remediation**, and a **Burp PoC** for HTTP issues when applicable.

<br>

## How this differs from other tools

| | Typical SAST in CI | Ad-hoc “scan my repo” prompt | This skill |
|---|:---:|:---:|:---:|
| Reads interceptors / route context | partial | varies | yes |
| Business logic & authZ walk | no | sometimes | yes (logical lane) |
| Verifiable “every file considered” | no | no | yes (`check_coverage_gate.py`) |
| False positives separated | tool-dependent | rare | Appendix A |
| Engineering-ready remediation | varies | one-liners | bypass-resistant fixes + PoC |

**Out of scope by design:** dependency/CVE scans (`npm audit`, OSV, image CVEs). Run those separately and use this skill for **first-party** code, config, and IaC in the repo.

<br>

## Pipeline (what the agent does)

<p align="center">
  <img src="docs/assets/pipeline.svg" alt="Inventory, full read, hunt, G0-G5 adjudication, coverage gate, report" width="100%">
</p>

1. **Inventory** — enumerate production paths (tests included).
2. **Read in batches** — `next_read_batch.py` until every file is reviewed.
3. **Hunt & adjudicate** — G0–G5 gates; only proven issues go in the main findings list.
4. **Coverage gate** — `check_coverage_gate.py` must exit `0` before any report is published.
5. **Deliver** — one markdown + one HTML handoff.

One agent session; no sub-workers. Partial chat summaries before the gate passes are intentionally forbidden (see `references/no-partial-handoff.md`).

<br>

## Scan lanes

<p align="center">
  <img src="docs/assets/lanes.svg" alt="Static and logical lanes on one repo walk" width="100%">
</p>

| Mode | Best for |
|------|----------|
| **`both` / `full` (default)** | Full review: static sinks + auth/business logic on the same walk |
| **`static`** | XSS/SQLi sinks, secrets, misconfig, handler-local auth gaps |
| **`logical` / `scanner_gaps`** | IDOR, BFLA, JWT/session, webhooks, payment workflows—complements existing SAST |

Details: [`references/scan-modes.md`](references/scan-modes.md).

<br>

## “Done” means (depth gates)

| Gate | Meaning |
|------|---------|
| **G0–G5** | Real sink or auth gap; traced; no silent false positives in findings |
| **G9** | Archetype, BFLA matrix, credentials, trust/fail-open lenses |
| **G10** | Synthesis, integration trust map, closed hypothesis backlog |
| **G11** | Every sensitive HTTP route → finding, Appendix A, or Residual |

OWASP / API Top 10 / CWE / ASVS mapping appears under **Completeness & Residual Risk** in the report.

<br>

## Learning corpus (optional depth for logical scans)

~**125** code-review patterns from public disclosures, OWASP, OAuth GHSA, and [ssrf.guide](https://ssrf.guide).

- **Index:** [`learning/bb-master-catalog.md`](learning/bb-master-catalog.md)
- **When:** logical / `both` scans with HTTP surfaces — see [`learning/README.md`](learning/README.md) and [`references/learning-corpus-integration.md`](references/learning-corpus-integration.md)

<br>

## Repo layout (for humans)

| Path | Who reads it |
|------|----------------|
| [`SKILL.md`](SKILL.md) | **Cursor / Claude agent** — main playbook (start here if you edit behavior) |
| [`references/`](references/) | Agent — gates, report format, language packs, scan modes |
| [`learning/`](learning/) | Agent — bug-bounty-style code signals (logical scans) |
| [`scripts/`](scripts/README.md) | Agent + CI — inventory, batches, coverage gate, HTML export |
| [`CHANGELOG.md`](CHANGELOG.md) | You — release notes (**4.83.0**: agent supply-chain + LLM runtime audit refs) |

<br>

## Install

<a id="install"></a>

```bash
git clone https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills.git
cp -r Ai-Security-Reviewer-Pro-Max-Skills ~/.cursor/skills/ai-security-reviewer
# Claude Code: ~/.claude/skills/ai-security-reviewer
```

Restart the IDE, attach **ai-security-reviewer**, open the project root, and use the [quick-start prompt](#quick-start).

<details>
<summary><strong>Post-scan commands</strong> (verify coverage &amp; HTML yourself)</summary>

```bash
cd /path/to/your/repo
REPO=$(python3 ~/.cursor/skills/ai-security-reviewer/scripts/derive_report_name.py)

python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_coverage_gate.py

python3 ~/.cursor/skills/ai-security-reviewer/scripts/generate_html_report.py \
  "${REPO}_security_report.md" \
  -o "${REPO}_security_report.html" \
  --strict
```

</details>

<br>

## Related skills

| Skill | Role |
|-------|------|
| [`deep-exploit-security-audit`](../deep-exploit-security-audit/README.md) | Deeper exploit-focused pass (payments, SSRF, RCE); reuses this skill’s HTML + coverage tooling |

<br>

## Where to read next

| File | Audience |
|------|----------|
| [`SKILL.md`](SKILL.md) | Agents executing a review |
| [`references/scan-modes.md`](references/scan-modes.md) | Choosing static / logical / both |
| [`references/report-output-spec.md`](references/report-output-spec.md) | Report & HTML layout |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |

<br>

<p align="center">
  <a href="https://github.com/Mukeshj008">Mukeshj008</a> ·
  <a href="https://github.com/Mukeshj008/Ai-Security-Reviewer-Pro-Max-Skills">GitHub</a> ·
  <a href="https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/">Documentation</a>
</p>

<p align="center"><sub>AI Security Reviewer Pro Max Skills</sub></p>