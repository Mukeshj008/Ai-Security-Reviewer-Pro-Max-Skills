# Trust, integrity verification & fail-open audit (mandatory when triggered)

**Purpose:** Catch `verify*` methods that always return true, S2S auth that never checks secrets, and `catch` blocks that **ACCEPT** risk — procedural, not pattern-only.

**Gate:** `lane_completeness.trust_integrity_failopen: complete`  
**`na` allowed only when:** archetype brief states no outbound signed responses, no S2S/machine routes, and no `integrations/` module in inventory.

---

## Step 1 — Inventory trust decision points (Read-driven)

From architecture + module walk, list each place the app **trusts external input or downstream integrity**:

| ID | Kind | Examples to hunt by reading code |
|----|------|----------------------------------|
| T1 | Response signature / HMAC verify | `verify*`, `validateSignature`, `checkSign` |
| T2 | S2S / webhook auth | Basic decode **without** secret compare; header-only “S2S” flags |
| T3 | Callback / internal “admin” paths | Excluded interceptors; query-param status updates |
| T4 | Risk / fraud / policy engines | `catch` → allow / ACCEPT / default permit |
| T5 | Fail-open feature flags | “on error, proceed” comments |

Use `rg` only **after** you know package names from inventory — as a **hint**, not proof.

---

## Step 2 — Per-site adjudication

For each T-row:

1. Read the **full method** and callees one level deep.
2. Ask: **What breaks if attacker sends arbitrary input or skips verify?**
3. Pass G1–G5. Document **Assumptions** (e.g. “internal network only” must be justified from config or Residual).

---

## Step 3 — S2S-specific invariant (when brief mentions S2S)

Prove whether **both** hold when session is skipped:

- Caller identity is bound to **cryptographic secret** or mTLS, not a spoofable header alone.
- Path allowlist is **minimal** — not entire `/api/**`.

If only `clientId` is parsed from Basic auth and secret is ignored → **logical AUTH** candidate.

---

## Step 4 — Fail-open services

For wrappers around external consult/risk APIs:

- On timeout/exception, does code return **permit / ACCEPT / success**?
- If yes → logical finding or Residual with **business justification** quoted from comments.

---

## Deliverable

`.security-review/trust-integrity-notes.md` (optional): site list with TP/FP/Residual.