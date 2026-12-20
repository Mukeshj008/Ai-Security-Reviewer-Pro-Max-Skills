# Lane completeness gate (v4.74 — mandatory with file coverage)

**Purpose:** **Inventory coverage 100%** (`files-read.log`) is necessary but not sufficient. This gate ensures **security lenses** ran so models do not stop after interceptors-only review.

Enforced by `scripts/check_coverage_gate.py` (**G9**) when `status: complete`. Pair with **G10** `reasoning-completeness-gate.md` (synthesis, hypotheses, chains).

---

## Memory fields (in `scan-session-memory.md`)

```yaml
## Lane completeness (v4.74)
archetype_brief: pending | complete
bfla_route_matrix: pending | complete | na
egress_log_lens: pending | complete | na
credential_surface_inventory: pending | complete
trust_integrity_failopen: pending | complete | na
crypto_session_lane: pending | complete | na
module_parity_walk: pending | complete | na
ledger_structural_categories: pending | complete
rpc_authz_matrix: pending | complete | na   # gRPC/tRPC/Connect — see rpc-authz-matrix.md
```

**Rules:**

- `complete` — procedure in linked reference executed; candidates closed in ledger.
- `na` — justified in **one line** under the field (e.g. `bfla_route_matrix: na # static-only, no HTTP routes in repo`).
- `pending` — **blocks** `status: complete`.

---

## Lens → reference

| Field | Reference |
|-------|-----------|
| `archetype_brief` | `application-archetype-brief.md` |
| `bfla_route_matrix` | `per-method-auth-audit.md`, `authorization-privilege-escalation-audit.md` |
| `rpc_authz_matrix` | `rpc-authz-matrix.md` (when gRPC/tRPC/Connect present; else `na`) |
| `egress_log_lens` | `data-exfiltration-log-sink-audit.md` |
| `credential_surface_inventory` | `credential-surface-inventory.md`, `multi-profile-config-audit.md` |
| `trust_integrity_failopen` | `trust-integrity-failopen-audit.md` |
| `crypto_session_lane` | `jwt-deep-test.md` + Read cookie/JDBC/Redis TLS when archetype triggers |
| `module_parity_walk` | `module-parity-walk.md` |
| `ledger_structural_categories` | `autonomous-reasoning.md` § Structural category closure |

---

## BFLA route matrix artifact

When `bfla_route_matrix: complete`, either:

- `.security-review/bfla-route-matrix.md` exists with **one row per HTTP method** (path, session, annotation, sensitive?, verdict), or
- Scan Attestation **Per-Method Auth Audit** section states **100%** routes tabled.

**Excerpt tables are invalid** for `complete` (v4.77). Pair with `finding-recall-gate.md` G11: `http-route-inventory.md` row count must match enumerated handlers.

**Sensitive** = user/account/ACL/client/secret/payment/KYC/PDF/subscription/callback/debug/collections/freeze/waiver/limit/block/config mutation or read of others’ data.

---

## Relationship to finding count

Lane completeness does **not** require minimum finding counts. A lane can be `complete` with **0 TP** if ledger documents why (Appendix A / Residual).

---

## Report

Scan Attestation Summary must include **Lane completeness** subsection listing each field `complete` / `na` with one-line justification for `na`.