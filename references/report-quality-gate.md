# Report quality gate (G12 — v4.84)

**Purpose:** Ensure the user-facing `*_security_report.md` is presentation-complete before HTML handoff—not only inventory coverage (G1–G11).

## When to run

After `check_coverage_gate.py` exits **0** and before declaring `Review status: complete` or shipping HTML.

```bash
python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_report_quality_gate.py --fix
python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_report_quality_gate.py --strict-html
```

## Pass conditions (G12)

| Check | Requirement |
|-------|----------------|
| Meta | `Review status: complete`; checklist IDs match Detailed Findings |
| Classification | Every finding has `Source (full path)` and `Sink (full path)` (repo-like, not `Confirmed`/`Checklist`) |
| Description | 3+ sentences, issue-specific (`generate_html_report.is_generic_description` = false) |
| Impact Assessment | 2+ sentences, concrete harm (`is_generic_impact` = false) |
| Remediation | `#### Recommended fix`, `#### Bypass resistance` (≥2 bypasses closed), `#### Verification` with bypass negative test |
| Vulnerable Code Snippet | Present (fenced code or precise file:line) |
| Burp Suite PoC (HTTP) | One `http` block per unique **Affected endpoints** row; `#### Instance N — METHOD /path` labels; HTML uses collapsible `<details>` per instance |
| Data Flow Trace | Present |
| Assumptions | `### Assumptions` per finding |
| HTML | `generate_html_report.py --strict` exits 0 when `--strict-html` is used |

## Auto-fix

`--fix` runs `normalize_report_quality.py` (classification tables, section promotion, impact/snippet/data-flow enrichment).

Manual review is still required for finding-specific BEFORE/AFTER code in Remediation.

## Relation to G7

`coverage-complete-gate.md` **G7** = coverage gate **+** G12 **+** `generate_html_report.py --strict`.