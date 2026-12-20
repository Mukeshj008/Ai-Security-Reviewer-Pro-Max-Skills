# SSRF & outbound fetch — critical/high (code-review signals)

**Sources:** [ssrf.guide code review index](https://ssrf.guide/12-code-review/code-review-index), OWASP WSTG SSRF, Koel GHSA redirect-hop fix pattern.

**Lane:** Static primary; logical when URL built across files. Cross-ref lang packs L07, `scanner-blind-spots.md` bypass, SSRF-ADJ-01.

| ID | Issue | Sev | Code signals |
|----|-------|-----|--------------|
| SSRF-BB-001 | **Redirect hop bypass** | Critical | `followRedirects(true)`; validate URL once pre-request; no `on_redirect` re-check |
| SSRF-BB-002 | **DNS rebinding / TOCTOU** | Critical | Validate DNS then connect later without pin; no `DialContext` / connect hook |
| SSRF-BB-003 | **Alternative IP literals** | High | Blocklist only `127.0.0.1`; accepts `2130706433`, `127.1`, `0x7f000001`, `[::1]` |
| SSRF-BB-004 | **Userinfo / parser confusion** | High | `"https://evil@169.254.169.254/"` ; different parser in validator vs client |
| SSRF-BB-005 | **Stored webhook / avatar URL** | High | User sets `callbackUrl` in DB; worker fetches without re-validation |
| SSRF-BB-006 | **OIDC/JWKS `jwks_uri` / metadata URL** | Critical | Dynamic `issuer` + fetch well-known from attacker host |
| SSRF-BB-007 | **PDF/headless/browser fetch** | Critical | Chromium navigates to user URL; SSRF outside shared HttpClient |
| SSRF-BB-008 | **Cloud metadata not denied** | Critical | No block `169.254.169.254`, `100.64.0.0/10`, link-local |
| SSRF-BB-009 | **Ambient proxy env honored** | Medium–High | `HTTP_PROXY` sends request around allowlist |
| SSRF-BB-010 | **SSRF to internal base + user path** | High | `baseUrl` fixed but `path` concatenates user segment to admin routes |

### Grep hints (after Read entrypoints)

`RestTemplate`, `WebClient`, `HttpURLConnection`, `OkHttp`, `requests.get`, `fetch(`, `openStream`, `jwks_uri`, `allow_redirects`, `setFollowRedirects`.

### DAST note

Redirect and race SSRF often need live proof — code finds **missing control**; mark verification separately.