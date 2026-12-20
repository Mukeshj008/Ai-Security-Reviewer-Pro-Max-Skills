# Bypass-resistant remediation (v4.76 — mandatory in every Detailed Finding)

**Purpose:** Remediation must close the **exploit class**, not only the single PoC line. A fix is **bypass-resistant** when an attacker cannot reach the same sink or privilege with encoding tricks, alternate routes, header confusion, weaker code paths, or “check here / enforce there” gaps.

**When:** Phase B adjudication and Phase D report — every `VULN-*`, `AUTH-*`, `IAC-*`, `LEAK-*` Detailed Finding.

**Not in scope:** Appendix A false positives, Residual register rows, taxonomy-only “Covered” notes.

---

## Mandatory structure (under `### Remediation`)

Every Detailed Finding **must** include these subsections (headings exact for `--strict`):

```markdown
### Remediation

#### Recommended fix
… file-specific primary control + BEFORE/AFTER …

#### Bypass resistance
… 3–8 sentences: which bypasses this closes and why the fix holds at the enforcement point …

#### Verification
… regression test + **at least one negative/bypass test** that must fail pre-fix and pass post-fix …

#### Defense in depth (optional)
… secondary controls clearly separated from primary fix …
```

**`#### Bypass resistance` rules:**

1. Name **≥2 concrete bypasses** that would work against a naive fix (or the finding’s PoC variant).
2. State **where** enforcement lives (central filter, `SecurityFilterChain`, shared outbound client, DB parameter binding, vault-only secret load) so alternate handlers cannot skip it.
3. Prefer **deny-by-default / allowlist / fail-closed** over blocklist-only or client-only checks.
4. For multi-instance findings: **`#### Shared fix`** may hold the bypass paragraph when one control covers all instances; otherwise **`#### Instance N`** under Recommended fix with a shared Bypass resistance section.

Forbidden as the **whole** Bypass resistance block: “validate input,” “sanitize,” “use WAF,” “educate developers,” “monitor logs” without naming closed alternate paths.

---

## Fix-at-the-right-layer (anti-bypass principles)

| Weak pattern | Why bypassable | Bypass-resistant pattern |
|--------------|----------------|---------------------------|
| Check auth in one controller only | Shadow routes, `@RequestMapping` variants, actuator, internal controllers | Spring: `authorizeHttpRequests` / `requestMatchers` for **class of paths**; Express: mount middleware on `router` prefix, not single route file |
| Regex / contains blocklist on URL/string | Encoding, double-encoding, Unicode normalization, case, null bytes, backslashes | Parse → normalize (IDNA/punycode, path canonicalization) → **allowlist** host/path scheme; reject on parse failure |
| Trust `X-Forwarded-For` / `X-Real-IP` for auth or rate limit | Spoofed client IP | Only trust forwarded headers at **edge**; app uses `remoteAddress` or signed internal header from gateway |
| JWT “check signature” in one filter; RS256 optional elsewhere | `alg:none`, HS256 with public key, `kid` header injection | Single `JwtDecoder` bean; explicit allowed algs; no `parseClaimsJws` without verifier; reject `none` |
| ACL on resource ID in handler A only | Handler B, batch API, GraphQL field, admin export | **One** authorization service: `assertCan(user, action, resourceId)` called from every entry point |
| CORS `*` or reflect Origin without credentials rules | Credentialed cross-origin if cookies weak | Explicit `AllowedOriginPatterns` / allowlist; `Allow-Credentials` only with named origins; no `*` with credentials |
| Secret in YAML; “remove from git” only | Other profiles, env override, Consul, defaults in code | Remove from **all** profiles + bootstrap; fail startup if missing; vault/KMS reference only |
| Log redaction regex | Nested JSON, alternate field names, `toString()` on DTO | Structured logging with field allowlist; never log request/response bodies at INFO |
| SSRF: block `127.0.0.1` | `0.0.0.0`, `localhost`, metadata IP, DNS rebinding, redirect follow | Server-side fetch with **allowlisted hosts**, no redirect follow (or re-validate each hop), resolve DNS and block private ranges |
| SQL/NoSQL: escape in string concat | Second query path, ORM raw fragment, sort/order inject | Parameterized queries everywhere; ban dynamic identifier concat or use strict allowlist enum |
| “Require login” without role check | Any authenticated user = admin action | Enforce **scope/role** at enforcement point; BFLA matrix row per sensitive route |
| Rate limit in memory per instance | Rotate instances, header/body split | Central store (Redis) keyed on stable identity; fail closed when store unavailable for sensitive actions |
| Disable feature via query flag | POST body, alternate API version, feature flag service | Server-side policy only; no client-toggle for security controls |

---

## Class → typical bypasses → what to write

Use the row that matches the finding’s **root cause** (not only CWE label).

### AUTH / missing middleware / BFLA

- **Bypasses:** alternate HTTP method, trailing slash, case path, `..` segments, internal port forwarding, duplicate route registration, `@CrossOrigin` + cookie session, service-to-service header without validation.
- **Write:** matcher covers **all** methods and path patterns; default `authenticated()`; explicit `permitAll` only for health with minimal response; S2S uses signed JWT or mTLS, not bare headers.

### IDOR / BOLA

- **Bypasses:** swap ID in batch/array, nested object, `merchantId` in body vs token subject, export/report endpoints, websocket subscription.
- **Write:** bind every resource load to **token subject + tenant**; reject client-supplied owner fields on write; same check in async/worker replay.

### Injection (SQL, LDAP, command, template, SpEL)

- **Bypasses:** stacked queries, alternate param binding, second code path (admin tool), stored payload in queue.
- **Write:** parameterized API at **every** sink; remove `Runtime.exec` / shell; template strict mode + no user-controlled template paths.

### XSS / output encoding

- **Bypasses:** event handlers, `javascript:` URL, SVG/mathML, DOM sinks, JSON-in-HTML.
- **Write:** contextual encoder at sink; CSP; no `dangerouslySetInnerHTML` without sanitizer policy documented.

### SSRF / outbound HTTP (RestClient, `HttpURLConnection`)

- **Bypasses:** redirects, IPv6, decimal IP, URL parser differentials, file scheme.
- **Write:** shared **`SafeOutboundClient`** with allowlist, block private IP after resolve, timeouts, no credential forward from incoming request.

### Cryptographic / JWT / session

- **Bypasses:** algorithm confusion, weak secret in config, long-lived refresh without rotation, session fixation via query param.
- **Write:** central crypto config; minimum key length enforced at startup; rotate secrets via vault; HttpOnly/Secure/SameSite on session cookie.

### CORS / CSRF

- **Bypasses:** null origin, subdomain takeover, GET-changing state, CSRF on JSON without content-type check.
- **Write:** CSRF token or SameSite=strict + method allowlist for mutations; CORS not used as auth.

### LEAK (secrets in repo/logs)

- **Bypasses:** duplicate keys, test profile, example files, CI env, commented blocks, git history.
- **Write:** rotate credential; purge history policy; gitleaks in CI; startup fails on placeholder secrets.

### IAC (Docker, nginx, compose)

- **Bypasses:** `CAP_SYS_ADMIN`, host network, volume mount docker.sock, `allow-from` frame ancestors.
- **Write:** hardened baseline; non-root; read-only rootfs where possible; CSP `frame-ancestors 'self'`.

### Business logic (amount, state machine, webhook)

- **Bypasses:** race (check-then-act), replay webhook, negative amount, status skip via optional field.
- **Write:** idempotency keys, server-side amount from catalog, state transitions in transaction with row lock, webhook HMAC + timestamp skew window.

---

## Verification must include bypass tests

Under **`#### Verification`**, name tests that prove the bypass is closed:

```markdown
#### Verification

1. **Regression:** existing PoC returns 401/403 or sanitized output (assert status + body).
2. **Bypass negative tests:** (a) alternate path `/api/v1/foo/` and `/API/V1/FOO`; (b) IDOR with adjacent `merchantId`; (c) SSRF with `http://127.1` redirect — all must reject.
3. **Static/rule:** add arch-unit or integration test that fails CI if new route under `/admin` lacks `authorizeHttpRequests` rule.
```

---

## Agent workflow (Phase B)

When promoting a candidate to Detailed Finding:

1. Draft **Recommended fix** at the enforcement point.
2. Ask: *“If I only did this one line, how would I bypass it?”* — list answers in **Bypass resistance**.
3. Add **Verification** bypass cases tied to those answers.
4. Run mental **G3**: if bypass still works, remediation is incomplete — downgrade to Appendix A or expand fix.

---

## `--strict` HTML export

`generate_html_report.py --strict` requires:

- `#### Bypass resistance` heading present under Remediation
- ≥120 characters of prose in that subsection
- Evidence the subsection addresses alternates (not generic platitudes)

See `finding-templates.md` and `report-finding-completeness.md`.