# OWASP API Top 10 (2023) — extra code-review signals

**Sources:** [OWASP API1 BOLA](https://github.com/OWASP/API-Security/blob/master/editions/2023/en/0xa1-broken-object-level-authorization.md), [API2 Broken Authentication](https://github.com/OWASP/API-Security/blob/master/editions/2023/en/0xa2-broken-authentication.md), API5 BFLA, API8/9/10 patterns.

Complements skill refs — focuses on **high/critical** gaps seen in BB + API Top 10 but **under-named** in scans.

| ID | API risk | Sev | Code signals |
|----|----------|-----|--------------|
| API-BB-001 | **BOLA — JWT `sub` vs object id only** | High | `if (userId.equals(jwt.sub))` but object owned by different tenant/role |
| API-BB-002 | **BFLA — admin route on same router without role check** | Critical | `/internal`, `/admin`, `/debug` beside `/api/v1`; no global `denyAll` |
| API-BB-003 | **BFLA — HTTP method tunneling** | High | Sensitive action only blocked on POST; GET `/delete?id=` works |
| API-BB-004 | **Broken auth — credentials in URL** | High | `?api_key=`, `?password=` in query logged |
| API-BB-005 | **Broken object property — mass assignment** | High | Entity/dto bind accepts `role`, `isAdmin`, `balance` from JSON |
| API-BB-006 | **Unrestricted resource consumption** | High | No pagination cap; `limit` from client unbounded; expensive graph without depth/cost |
| API-BB-007 | **Improper inventory — shadow version** | High | `/v4/` drops validator present in `/v3/` (version drift) |
| API-BB-008 | **SSRF via “URL preview” feature** | Critical | Unauthenticated link unfurl endpoint |
| API-BB-009 | **Webhook management without auth** | Critical | Register attacker webhook URL → exfiltrate events |
| API-BB-010 | **Function IDOR on batch APIs** | Critical | `POST /bulk` accepts array of ids; no per-id authz loop |

### API-BB-007 procedure

Diff `*ResourceV3*` vs `*ResourceV4*` validators, interceptors, `@RolesAllowed` — BB-common on lending/payment APIs.