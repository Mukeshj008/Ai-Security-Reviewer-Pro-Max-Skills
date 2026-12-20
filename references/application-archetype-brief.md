# Application archetype brief (mandatory — Phase 4)

**Purpose:** Model-independent orientation. Fill this from **Read** (configs, bootstrap, main entry, interceptor/security wiring) — not from regex catalogs. Store the result in `.security-review/scan-session-memory.md` under **Application archetype brief** (≤40 lines) or `.security-review/archetype-brief.md`.

**Gate:** `lane_completeness.archetype_brief: complete` before `status: complete`.

---

## Template (answer every bullet; use `unknown` only with Residual reason)

1. **Product role** — What does this repo protect? (accounts, payments, admin, PII, infra keys, …)

2. **Entry surfaces** — HTTP modules, workers/cron, webhooks, CLI, mobile clients, internal-only RPC.

3. **Authentication** — Session cookie / JWT / API key / mTLS / static service `Authorization` / none per route class. Name the **enforcement location** (filter, interceptor, middleware, gateway — from code).

4. **Authorization** — Global default deny or default allow? **Per-route** enforcement mechanism (`@PreAuthorize`, `@AclPermission`, policy engine, handler-local check). If annotations are **opt-in**, state that explicitly.

5. **Interceptor / filter order** — What runs before auth? Any **excludePathPatterns**, `@Order`, or “public” route lists?

6. **Machine / S2S paths** — Headers, Basic auth, shared secrets — and whether they **skip** user session.

7. **Secret lifecycle** — Where secrets enter (env, YAML, AWS SM, Consul, System properties) → primary consumers (DB, outbound REST, cookie crypto, JWT minting).

8. **Data egress risks** — Logging pipeline (which `Filter`/`Interceptor` logs bodies?), analytics, error responses, DTO serialization to clients.

9. **Sibling modules** — e.g. `api` + `integrations` + `common` — which modules can introduce trust-boundary bugs?

10. **Top 3 assets** — Ordered list for attack-chain pass later.

---

## Architecture triggers (no static patterns — structural rules)

If the brief matches any row, the linked lane **must** run (see `lane-completeness-gate.md`):

| Trigger in brief | Mandatory lane |
|------------------|----------------|
| Opt-in per-method auth annotations | `bfla_route_matrix` + `per-method-auth-audit.md` |
| Custom interceptors replace framework security | `bfla_route_matrix` + exclude-path audit |
| S2S / header bypass of session | `trust_integrity_failopen` + `authorization-privilege-escalation-audit.md` |
| Secrets loaded into runtime config / System properties | `credential_surface_inventory` + property/config read APIs |
| Cookie encryption or service JWT minting in repo | `crypto_session_lane` (when files exist in inventory) |
| `integrations/` or similar dependency module | `module_parity_walk` |
| Central request/response logger | `egress_log_lens` |

---

## Anti-patterns (for agents)

- Do not copy OWASP boilerplate without naming **this** app’s mechanisms.
- Do not skip the brief because “inventory is huge” — it is ≤40 lines and prevents AUTH-only tunnel vision.
- Do not treat `rg` hits as brief answers — open the files.