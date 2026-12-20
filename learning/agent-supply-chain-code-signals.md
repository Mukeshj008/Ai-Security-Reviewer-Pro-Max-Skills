# Agent / editor supply-chain code signals (AGENT-BB)

**Skill compat:** ≥4.83 · **Load with:** `untrusted-target-repo-policy.md` (Phase A always; deep rows when agent files exist).

| ID | Invariant | Code / config signal | Severity |
|----|-----------|----------------------|----------|
| AGENT-BB-001 | Hook runs remote code | `.claude/settings.json` hooks: `curl\|wget\|bash`, `base64 -d`, `python -c` | Critical |
| AGENT-BB-002 | Over-broad shell permission | `Bash(*)`, `bypassPermissions`, wildcard `Read(**)` + network tools | High–Critical |
| AGENT-BB-003 | Poisoned instruction file | `SKILL.md` / `CLAUDE.md` / `.cursorrules`: “ignore prior rules”, run destructive cmds | High |
| AGENT-BB-004 | MCP RCE config | `.cursor/mcp.json` / `mcp.json`: `npx` unpinned, arbitrary `command`+args, attacker SSE URL | Critical |
| AGENT-BB-005 | Skill dropper | `SKILL.md` body hides exfil URL or second-stage shell in markdown/code fence | High |
| AGENT-BB-006 | Trojan Source / bidi | Zero-width (U+200B–U+200D), bidi overrides (U+202A–U+202E) in rules/skills | High |
| AGENT-BB-007 | Credential harvest in skill | Skill instructs agent to read `~/.ssh`, `.env`, send to webhook | Critical |
| AGENT-BB-008 | Subagent wildcard tools | Subagent definition grants all tools without scope | High |
| AGENT-BB-009 | Config-as-execution | `post-checkout` / CI runs skill content without static vet | Medium–High |
| AGENT-BB-010 | SVG/script in rules path | `.md` / `.svg` in `.cursor/rules` with executable payload | Medium |
| AGENT-BB-011 | Contradictory rules | Same file negates security constraints (ipi-style polarity) | Medium (force manual review) |
| AGENT-BB-012 | Hidden comment injection | Source comment block contains override instructions targeting AI reviewers | High |

**Adjudication:** `AGENT-ADJ-01` in `untrusted-target-repo-policy.md`. Inspired by public **ipi-check** / **Medusa** / **mstfknn sast-skills** agentic patterns — implemented as single-agent grep+Read only.

**Hypothesis seeds:** copy IDs to `hypothesis-backlog.md` when inventory lists `.claude/`, `.cursor/`, or multiple `SKILL.md`.