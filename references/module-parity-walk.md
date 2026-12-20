# Module parity walk (mandatory when inventory has 2+ code modules)

**Purpose:** Do not treat `api/` as the whole app while `integrations/`, `common/`, or `data-access/` hold trust bugs.

**Gate:** `lane_completeness.module_parity_walk: complete`  
**`na`:** single-module repos only.

---

## Step 1 — List modules

From `inventory.json` `module_markers` or top-level Gradle/Maven modules. Typical roles:

| Module | Minimum lenses (Read sample + targeted files) |
|--------|-----------------------------------------------|
| HTTP / `api` | AUTH matrix, egress/log, controllers |
| `integrations` | trust_integrity_failopen, outbound crypto, signature verify |
| `common` | shared auth helpers, crypto utils, constants |
| `data-access` | IDOR/SQL only if logical lane (parameterized vs concat) |

---

## Step 2 — Proof of walk

For each non-HTTP module, log in memory `walked_list` or notes:

- **Files Read** for trust decisions (not only batch-ack pass-through).
- At least one **wrapper**, **util**, or **client** class reviewed end-to-end.

---

## Step 3 — Ledger

Issues in `integrations/` publish as normal IDs — do not dismiss as “out of HTTP module walk.”