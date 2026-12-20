# Business-logic threat scenarios (single agent — v4.82)

**Purpose:** App-specific **business-rule abuse** hypotheses before deep module walks — adapted from public sast-skills *ideas* only. This does **not** replace `trust-boundary-fraud-audit.md`, `business-logic-security-pack.md` (BL-001…), or `business-logic-abuse-checklist.md` (BUS-01…). It **feeds** the existing G10 **`hypothesis-backlog.md`**; it does not add a new coverage gate or parallel workers.

**When (logical / both only):** Load when `business-logic-security-pack.md` would load (money, wallet, refunds, rewards, bookings, multi-step approvals, lifecycle, bulk import). If none apply → skip this file; do not create an empty scenarios artifact.

**Execution model:** **One agent.** Write scenarios during synthesis (step 4c), close them during the normal read loop and investigation protocol. **Never** spawn subagents for scenario batches. **Never** skip `must_read_files` because scenarios exist.

---

## Relationship to existing artifacts

| Artifact | Role |
|----------|------|
| `.security-review/codebase-synthesis.md` | Domain summary; “Open investigation targets” seeds first scenarios |
| `.security-review/business-logic-scenarios.md` | **This procedure** — numbered scenarios for this repo |
| `.security-review/hypothesis-backlog.md` | **Authoritative closure** — every scenario must have ≥1 backlog row |
| Findings | Only after G0–G5 + BL-ADJ / pack rules — same as today |

---

## Phase 1 — Write scenarios (after archetype brief, before HTTP module walk ends)

Create `.security-review/business-logic-scenarios.md` using the template below.

**Minimum:** ≥**3** numbered scenarios when the pack trigger applies; ≥**1** per HTTP module that implements payment, refund, coupon, subscription, or multi-step workflow.

**Quality bar (each scenario):**

- Names a **real** endpoint, handler, model, or job (from synthesis or configs — not placeholders).
- States **what the attacker sends** and **which business rule** should be enforced in code.
- Cites **plausible code locus** (`File.java` or “search `OrderService.confirm`”) — update line numbers as you read.

**Category pick-list** (include only what applies to this app):

1. Price & payment manipulation  
2. Quantity & numeric limits  
3. Workflow & multi-step bypass  
4. Coupon / discount / voucher abuse  
5. Race & concurrency (TOCTOU)  
6. Refund & chargeback abuse  
7. Reward, referral & loyalty  
8. Subscription & entitlement bypass  
9. Auction / bidding (if present)  
10. Inventory & stock  
11. Time & date logic  
12. Transfer & balance logic  

Fintech repos: always consider **1, 3, 5, 6, 8, 12** in addition to `trust-boundary-fraud-audit.md` (client-trusted amount, response-oracle OTP, webhook trust).

---

## Template — `.security-review/business-logic-scenarios.md`

```markdown
# Business logic scenarios: [project]

## Application domain
(2–3 sentences from synthesis)

## Features in scope
- [Feature]: [models / route prefix]

## Scenarios

### BL-SCEN-001. [Short title]
- **Category:**
- **Target:**
- **Attacker action:**
- **Business rule that must be enforced:**
- **Plausible code:**
- **Backlog ID:** H-___ (fill when seeded)

### BL-SCEN-002. …

## Categories not applicable
- [Category]: [why]

## Closure summary (fill before hypothesis_backlog: complete)
| Scenario ID | Backlog outcome | Finding / Appendix A / Residual |
|-------------|-----------------|--------------------------------|
| BL-SCEN-001 | killed | Appendix A — file:line |
```

---

## Phase 2 — Seed hypothesis backlog (same session)

For each `BL-SCEN-*`, add a row to `hypothesis-backlog.md`:

- **Hypothesis** column: one-line abuse claim.
- **Trigger** column: `BL-SCEN-00N` + module.
- Link scenario **Backlog ID** in the scenarios file.

Also seed from `hypothesis-seeds-by-archetype.md` and `learning/` `H-BB-*` as today — scenarios are **additive**, not a replacement.

---

## Phase 3 — Verify during full file read (no shortcutting)

For each open scenario-linked hypothesis:

1. **Read** the cited files (full batch loop — not grep-only).
2. Trace per `business-logic-security-pack.md` analyzers E1–E8 when money/state/events involved.
3. Close backlog row: `confirmed` | `killed` | `residual` with **file:line** (same kill/confirm rules as `hypothesis-backlog-protocol.md`).
4. Update the scenario **Closure summary** table.

**Promotion to Detailed Findings:** unchanged — BL pack confirmed-security rule + G0–G5. Scenarios marked `confirmed` in backlog that fail BL-ADJ still go Appendix A, not Detailed Findings.

---

## What this is NOT

| Not allowed | Why |
|-------------|-----|
| Subagents / parallel class workers | Conflicts with single-agent + gate-complete design |
| “Prioritize sensitive dirs only” | Violates 100% `must_read_files` coverage |
| Publishing from scenario text without trace | Same as keyword hits on `refund` |
| Separate report or `status: complete` without backlog closure | G10 still requires `hypothesis_backlog: complete` |

---

## Scan Attestation (optional one line)

When scenarios file exists:  
`Business logic scenarios: N written · N closed via hypothesis backlog (G10).`

---

**See also:** `hypothesis-backlog-protocol.md` · `codebase-synthesis-brief.md` · `business-logic-security-pack.md`