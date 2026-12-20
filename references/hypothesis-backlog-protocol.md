# Hypothesis backlog protocol (mandatory — G10)

**Purpose:** **Hypothesis generation and validation** that works on any model — enumerated backlog, no silent drops.

**Gate:** `hypothesis_backlog: complete`  
**Artifact:** `.security-review/hypothesis-backlog.md`

---

## Lifecycle

1. **Seed** — from `hypothesis-seeds-by-archetype.md` + synthesis “Open investigation targets” + autonomous-reasoning surprise/substitution prompts. When `business-logic-security-pack.md` applies, also seed from **numbered** `BL-SCEN-*` rows in `.security-review/business-logic-scenarios.md` per `business-logic-threat-scenarios.md` (single agent — no subagents).
2. **Trace** — per `autonomous-investigation-protocol.md` (min depth when queued as investigation).
3. **Close** — every row ends `confirmed` | `killed` | `residual` (never delete rows).

**`complete`** = zero rows in `open` or `tracing` status.

**Business-logic scenarios (v4.82):** If `.security-review/business-logic-scenarios.md` exists, every `BL-SCEN-*` must map to a backlog row in a terminal status and appear in that file’s **Closure summary** before `hypothesis_backlog: complete`. If the pack trigger does not apply, do not create the scenarios file.

---

## Backlog table template

```markdown
# Hypothesis backlog

| ID | Hypothesis | Trigger | Status | Trace depth | Outcome | Finding / Appendix / Residual |
|----|------------|---------|--------|-------------|---------|------------------------------|
| H-001 | Delegated acl_* can grant SUPER_ADMIN to self | synthesis + AclController | killed | 5 | Role scope check at file:line | Appendix A — cite control |
| H-002 | RestClient builds query without encoding | integration-trust-map | confirmed | 4 | RestClient.java:74 | VULN-* or Residual Firm |
```

**Status values:** `open` · `tracing` · `confirmed` · `killed` · `residual`

**Kill rule:** `killed` requires **file:line** of effective control. “Gateway protects” without in-repo evidence → `residual`, not killed.

**Confirm rule:** `confirmed` requires G0–G5 started or finding ID assigned.

---

## Cadence

- Add ≥3 hypotheses by end of config + interceptor read.
- Add ≥1 hypothesis per HTTP module walked.
- Reconcile backlog **before** adjudication step 9.

---

## Report

Scan Attestation: `Hypotheses seeded: N · Confirmed: X · Killed: Y · Residual: Z`