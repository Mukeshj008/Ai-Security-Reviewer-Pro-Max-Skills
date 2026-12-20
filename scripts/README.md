# Scripts

Python helpers for the **ai-security-reviewer** skill. The **agent** runs the workflow scripts during a scan; **humans** can run the same scripts to verify gates or regenerate HTML.

> Agents must **not** treat `run_sast_scan.sh` or other CI-only tools as a substitute for reading source—the skill is direction + full file review, not grep-only.

## Agent workflow (required during a scan)

Run from the **target repository root** (not from inside the skill folder).

| Script | When |
|--------|------|
| `enumerate_inventory.py` | Once at start — builds `.security-review/inventory.json` and read list |
| `next_read_batch.py` | Loop: prints next unread files in full (~120KB); then `next_read_batch.py --ack` |
| `check_coverage_gate.py` | **Must exit 0** before writing `*_security_report.md` / `.html` |
| `build_http_route_inventory.py` | Optional starter for G11 HTTP route inventory |
| `derive_report_name.py` | Base name for report files (`⟨repo⟩_security_report`) |
| `normalize_report_quality.py` | Fix report formatting before quality gate |
| `check_report_quality_gate.py` | Validates report contract (`--strict-html` for HTML) |
| `generate_html_report.py` | Markdown → HTML **after** the agent wrote the report |

Typical agent loop:

```bash
python3 ~/.cursor/skills/ai-security-reviewer/scripts/enumerate_inventory.py
python3 ~/.cursor/skills/ai-security-reviewer/scripts/next_read_batch.py
# review printed files, then:
python3 ~/.cursor/skills/ai-security-reviewer/scripts/next_read_batch.py --ack
# repeat until BATCH_EMPTY, then G9–G11 work, then:
python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_coverage_gate.py
```

See [`SKILL.md`](../SKILL.md) for the full playbook. [`references/agent-execution.md`](../references/agent-execution.md) is deprecated.

## Human / CI optional

| Script | Use |
|--------|-----|
| `run_sast_scan.sh` | Batch `rg` patterns for pipelines only |
| `discover_burp_hosts.sh` | Extract hosts for Burp scope |
| `generate_coverage_appendix.py` | Appendix E skeleton generator |
| `check_lang_packs.py` | Validate `references/lang-packs/` |
| `test_generate_html_report.py` | Unit tests for HTML generator |
| `push_to_github.sh` | Maintainer: requires `REPO_URL` + `GITHUB_TOKEN` |
| `publish_github_discoverability.sh` | Maintainer: GitHub Pages / discoverability |

Live Burp/curl probing follows [`references/dast-verification-flow.md`](../references/dast-verification-flow.md) (terminal curl needs explicit user approval).

**Out of scope:** dependency/CVE/SCA (`npm audit`, OSV, image scanners)—not part of this skill.