# Codebase synthesis brief (mandatory — G10)

**Purpose:** **Codebase-wide understanding** in one place — not inventory counts. Any model fills this from **Read** after configs + `InterceptorConfig` + main module entry.

**Gate:** `reasoning_completeness.codebase_synthesis: complete`  
**Artifact:** `.security-review/codebase-synthesis.md` (≤60 lines)

---

## Template

```markdown
# Codebase synthesis

## What this system is
(2–3 sentences: product, users, blast radius)

## Modules (role, not file count)
| Module | Role | Security relevance |
|--------|------|-------------------|
| api | HTTP, interceptors, controllers | AUTH, BFLA, session |
| integrations | outbound clients | trust, encoding, verify |
| … | … | … |

## Request lifecycle (one paragraph)
Filter order → session → ACL → handler → service → DB/cache → outbound call.

## Identity & authorization model
How session is established; where permissions are enforced; opt-in vs default-deny.

## Config & secrets lifecycle
Where secrets enter (YAML, bootstrap, CI, System properties); primary consumers.

## Outbound trust (summary)
Which backends; static credentials vs per-user; signature verify points.

## Top assets (ordered)
1. …
2. …
3. …

## Entry points (summary table — v4.82, optional if non-HTTP)
| Entry | Type | Auth | Notes |
|-------|------|------|-------|
| … | HTTP / job / consumer | Y/N | … |

## Sensitive data inventory (summary — v4.82)
| Data | Stored | Access path | Protection |
|------|--------|-------------|------------|
| … | … | … | … |

## Open investigation targets (seed hypothesis backlog + BL-SCEN when pack applies)
- …
```

---

## When to write

After **step 4** archetype brief, **before** finishing HTTP module walk. Update once after **integrations** module parity walk.

---

## Anti-patterns

- Do not paste `inventory.json` stats as synthesis.
- Do not leave “Open investigation targets” empty on multi-module apps.