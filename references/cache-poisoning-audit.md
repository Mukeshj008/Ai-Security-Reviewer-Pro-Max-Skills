# Web Cache Poisoning & Multi-Tenant Cache Key Audit (code-detectable — SAST-EXT-08)

**Classes:** CWE-524 (Web Cache Poisoning / Deception) and CWE-639/CWE-200 (In-App Cache Key Tenant/User Collision).  
**When:** Any HTTP server, proxy config (`nginx*.conf`, CDN/Varnish/CloudFront), or in-app cache (`redis`, `memcached`, `node-cache`, `lru-cache`, Spring `@Cacheable`, React Query/SWR with shared SSR cache) exists.

**Strict zero-FP rule:** Apply **CACHE-ADJ-01** (`precision-false-positive-adjudication.md`) to every candidate. Do not report caching alone; prove **unkeyed attacker input → shared cached response** or **shared cache key missing `tenantId`/`userId` on private data**.

---

## Part 1 — HTTP / Proxy Cache Poisoning & Deception (CWE-524)

### Detection (`rg` + Read)

```bash
# 1. Cache headers & reverse-proxy cache directives
rg -n "Cache-Control|cache-control|Vary|proxy_cache|proxy_cache_key|s-maxage|stale-while-revalidate|stale-if-error" \
  --glob '*.{conf,yml,yaml,json,js,ts,java,py,rb,go}' -g '!node_modules/**' -g '!dist/**'

# 2. Unkeyed request inputs commonly reflected in cached HTML/redirects
rg -n "X-Forwarded-Host|X-Original-URL|X-Rewrite-URL|X-Forwarded-Scheme|req\.(query|headers)|request\.(GET|headers)|getHeader" \
  --glob '*.{js,ts,java,py,php,go}' -g '!node_modules/**'
```

### Trace & Gates

- **G0 (Attacker control):** Attacker can send an unkeyed header (`X-Forwarded-Host`, `Host`, custom header) or query param that reaches a response body, `<script src>`, `Location` redirect, or link tag.
- **G2 (Shared cache without key isolation):** Response is publicly cacheable (`public`, `s-maxage`, proxy `proxy_cache` enabled, or missing `Cache-Control: private, no-store`) AND the reflected input is **absent** from `Vary` / `proxy_cache_key`.
- **G4 (Exploitability):** A second victim user hitting the same cached URL receives the poisoned payload (stored XSS, open redirect, or link hijack) or caches their authenticated response at a static-looking path (Web Cache Deception: `/profile/avatar.css` matching static extension cache rules).

### FP Traps (→ Appendix A `CACHE-ADJ-01`)

- `Cache-Control: private` or `no-store` is set on that handler/middleware path.
- `Vary` header or `proxy_cache_key` explicitly includes the reflected header/query/auth cookie.
- Input only alters an uncached API JSON endpoint (`application/json` + `nosniff`) with no XSS/redirect sink.
- Static-extension CDN rule does not route to the dynamic authenticated handler.

---

## Part 2 — In-App / Redis Cache Key Collision (Cross-Tenant / Cross-User Leak)

### Detection (`rg` + Read)

```bash
rg -n "(redis|cache|lru|memcached)\.(get|set|setex|hget|hset)|@Cacheable" \
  --glob '*.{js,ts,java,py,go,rb,cs}' -g '!node_modules/**' -A3
```

### Trace & Gates

- **G0:** Endpoint serves **user-specific or tenant-specific** private data (profile, orders, tokens, permissions).
- **G2:** Cache key is built from a non-unique or shared identifier (e.g. `` `dashboard:${page}` ``, `req.path`, `orderId` without `tenantId`) and returned directly without re-checking ownership after cache hit.
- **G4:** User/Tenant B receives User/Tenant A's cached record on the next read.

### FP Traps (→ Appendix A `CACHE-ADJ-01`)

- Data cached is **global/public** catalog, static translations, or configuration shared across all users.
- Cache key incorporates `userId`/`tenantId` from verified session/token **or** handler validates ownership on the cached object before returning it.

---

## Reporting

- **ID:** `VULN-NNN` (CWE-524 for HTTP cache poisoning/deception; CWE-639/CWE-200 for tenant cache key collision).
- **Burp PoC:** Request 1 with unkeyed poison header/param (or User A trigger); Request 2 clean victim request showing shared cache hit (`Age` / `X-Cache: HIT` or leaked User A payload).
