# Hypothesis seeds by archetype (mandatory read — logical / both)

**Purpose:** Seed **`.security-review/hypothesis-backlog.md`** with invariant questions. Models **answer from code**; do not publish a seed as a finding without trace.

Pick the archetype matching `application-archetype-brief.md`. Copy applicable seeds as `H-NNN` rows with `Status=open`.

---

## OAuth / identity admin panel (enterprise monolith)

| Seed | Invariant to test |
|------|-------------------|
| Property API | Can anonymous caller read/write JVM props that hold live secrets? |
| Interceptor excludes | Any sensitive path excluded from session **and** lacking `@AclPermission`? |
| BFLA matrix | Any sensitive POST without permission while neighbors have `@AclPermission`? |
| KYR S2S | Machine routes trust header-only uid without session binding? |
| S2S Basic | Is client **secret** verified or only clientId parsed? |
| ACL delegate | Can `acl_*` holder grant roles above their own tier or to self? |
| ACL audit | Does audit `actorId` record operator vs target correctly? |
| Client list DTO | Are secrets nulled in **all** list/search converters? |
| RestClient query | Are outbound query params URL-encoded? |
| Static outbound auth | Does one panel credential call backend for all operators? |
| Log egress | Are tokens/cookies/bodies logged at INFO? |
| Signature verify | Any `verify*` return constant true or empty catch? |
| Risk wrapper | On exception, does policy engine default permit? |
| JWT service | Missing `exp` / `jti` on minted service tokens? |
| Cookie crypto | AES-CBC fixed IV, no integrity? |
| Redis/JDBC TLS | `useSSL=false` or verify peer disabled in prod profile? |
| X-Forwarded-For | Is client IP for risk/audit taken from untrusted header? |
| Error mapping | Internal exception messages returned to HTTP client? |
| Consul/bootstrap | Tokens in bootstrap committed to repo? |
| CI secrets | Gradle/Maven passwords on command line in pipeline? |

---

## BFF / SPA + API

| Seed | Invariant |
|------|-----------|
| Proxy abuse | Can browser reach internal URLs via BFF proxy param? |
| IDOR on proxy | Does BFF enforce object ownership on forwarded calls? |

---

## Fintech / payments (when payment code present)

Use **`trust-boundary-fraud-audit.md`** seeds first; add payment amount/status oracle rows to backlog.

---

## Generic web API

| Seed | Invariant |
|------|-----------|
| Mass assignment | DTO binding accepts privileged fields? |
| IDOR | Object id from user input without ownership check? |
| Blind SSRF | Outbound fetch uses user URL but discards body / async / worker replay? (`blind-ssrf-audit.md`) |

---

## Closure

Archetype with **&gt;10 applicable seeds** → at least **8** must leave `open` status before report (traced, killed, or confirmed).