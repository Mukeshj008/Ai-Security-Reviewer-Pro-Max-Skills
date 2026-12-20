# Data exfiltration & log-sink audit (mandatory — logical / both)

**Purpose:** Close misses like session tokens in logs, full HTTP bodies at INFO, and OAuth client secrets in list APIs — **without** regex sink lists. Use **Read** and **trace egress**.

**Gate:** `lane_completeness.egress_log_lens: complete` (or `na` only if inventory has **no** HTTP server and no request/response logging code).

**Not a duplicate of:** lang-pack secret rows (those are **static** standalone literals). This lane is **multi-hop**: credential → log line / JSON response.

---

## Procedure A — Logging pipeline map

1. From archetype brief, list components that can log **requests, responses, sessions, or config** (e.g. `*Filter`, `*Interceptor`, `*Logger`, startup `@PostConstruct` dumps).

2. For **each** component, Read the file and answer:
   - What is passed to `log.info/debug/trace`? (`toString()` on session objects, tokens, headers, bodies?)
   - Is there a redactor? Does it cover **Cookie**, **Authorization**, **session_token**, and **response bodies**?
   - Are “analytics” or `[ANALYTICS]` lines still **INFO** in production profiles?

3. **Candidates:** any log line that can contain **bearer tokens, panel cookies, passwords, client secrets, or full PII bodies** → ledger → G0–G5.

4. **Appendix A** only if redaction is provably effective on **all** production paths (cite code).

---

## Procedure B — API response disclosure

1. Inventory controllers/handlers that return **user**, **client**, **ACL**, or **config** DTOs.

2. For each sensitive list/detail endpoint, trace **DTO builder** (not controller annotation alone):
   - Flags like `sendSecret=false` — do other fields still copy secrets? (e.g. `clientSecrets` JSON while `clientSecret` is null.)
   - Are secrets masked only in UI but returned raw in API?

3. Record **effective permission** on the route (`@AclPermission`, role) — disclosure to **any** authenticated tier is still a finding if data exceeds role intent (document in Assumptions).

---

## Procedure C — Outbound static credentials

1. Find outbound REST/gRPC clients that set **`Authorization`** or static Basic headers from config (`AppConfigEnum`, `GlobalConfigurationProperties`, etc.).

2. Note: one leaked operator session or log line may not be needed if **panel service credential** calls backend for all operators — classify as **design risk** + **logging** chain.

---

## Deliverable (internal)

Optional artifact: `.security-review/egress-log-sink-notes.md` — table:

| Component | File | What can leak | Verdict (TP / FP / Residual) |

---

## Publication routing

| Issue type | Lane |
|------------|------|
| Secret in log / body logger | Logical — **VULN** or **LEAK** (not duplicate static YAML leak) |
| Secret in JSON response | Logical — **VULN** (over-disclosure) or **AUTH** if wrong tier |
| Standalone committed secret file | Static — **LEAK** |

Same root cause (one logger) → one ID with instances.