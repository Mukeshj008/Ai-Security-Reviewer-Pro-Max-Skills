# Attack chain protocol (mandatory — G10 when chainable findings exist)

**Purpose:** **Deep reasoning and multi-step analysis** — prove combined impact before report, independent of model eloquence.

**Gate:** `attack_chains: complete` or `na`  
**Artifact:** `.security-review/attack-chains.md`  
**User report:** `## Attack Chain Analysis` per `attack-chain-narrative.md`

---

## Minimum content

When ≥1 **Critical** or **High** finding exists:

- **≥3 chains** documented (or ≥2 if only 2 High+ findings total).
- Each chain **≥3 steps** with **file:line or finding ID** per step.
- Each chain names **combined impact** (not higher CVSS — narrative only).

---

## Chain template

```markdown
### Chain C-1: [short title]

| Step | Finding / hop | Action | Code anchor |
|------|----------------|--------|-------------|
| 1 | AUTH-001 | GET /property/system | AppPropertyUpdateController.java:56 |
| 2 | — | Read static Authorization key from JVM props | GlobalConfigurationProperties / @LoadInSystemProperty |
| 3 | — | Call OAuth admin APIs with panel credential | AdminOauthHelper.java |

**Preconditions:** …  
**Combined impact:** …  
**Findings linked:** AUTH-001, VULN-002 (if replay from logs)
```

---

## Required chain themes (OAuth admin panel archetype)

If applicable code exists, **attempt** chains for:

1. **Property → credential → downstream API abuse**  
2. **Session/token in logs → replay → BFLA route**  
3. **S2S enable via property → bulk block / machine auth weakness**

If a chain fails validation, document in chain table as **blocked by** control (file:line) — counts toward reasoning, not a finding.

---

## After each Critical/High AUTH promotion

Micro-step (30 seconds): *“What does this unlock that is not its own finding?”* — add step to an existing chain or open new chain row.

---

## `na` justification

Only when no High/Critical findings shipped **and** documented in Residual.