# Attack Chain Narratives (user report section — mandatory when G10 `attack_chains: complete`)

**Purpose:** Compose multi-finding kill chains for stakeholders. Does not replace individual finding IDs. Internal draft: **`.security-review/attack-chains.md`** per **`attack-chain-protocol.md`** (v4.75 G10).

**Placement:** After **Top Structural Risks**, before **Security Verification Checklist**.

---

## When to include

- ≥2 findings that chain (e.g. unauth endpoint + sensitive actuator + weak JWT)
- Architect review (ARCH-03) identified combined impact

---

## Template

```markdown
## Attack Chain Analysis

### Chain 1: Unauthenticated catalog leak → reconnaissance [VULN-001 → VULN-004]

| Step | Finding | Action | Result |
|------|---------|--------|--------|
| 1 | VULN-001 | GET /v1/test without auth | Internal catalog metadata exposed |
| 2 | VULN-004 | ?debug_panel=true on staging | Framework versions disclosed |
| 3 | — | Attacker maps CVE surface | Targeted exploit planning |

**Impact:** Confidentiality HIGH · No single finding shows full chain — combined severity **High**.

### Chain 2: [title]

...
```

---

## Rules

- Link only **confirmed** findings (checklist IDs).
- Do **not** inflate severity — chain documents **combined narrative**, individual CVSS unchanged.
- Hypothetical steps → mark **Assumption** column.

**Internal STRIDE / trust boundaries** remain in agent notes per `security-architect.md` — chains are the user-facing slice.
