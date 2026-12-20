# SSRF & outbound fetch — critical/high (code-review signals)

**Sources:** [ssrf.guide code review index](https://ssrf.guide/12-code-review/code-review-index), OWASP WSTG SSRF, Koel GHSA redirect-hop fix pattern.

**Lane:** Static primary; logical when URL built across files. Cross-ref lang packs L09, `blind-ssrf-audit.md`, `scanner-blind-spots.md` bypass, SSRF-ADJ-01, SSRF-ADJ-01-BLIND.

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
| SSRF-BB-011 | **gRPC / Connect client dial to user target** | Critical | `ManagedChannel.forTarget(userInput)`, `grpc.Dial(addr)`, Connect client URL from request |
| SSRF-BB-012 | **Cloud SDK endpoint override** | Critical | `AWS_ENDPOINT_URL`, `endpoint_url=` from config user can write, MinIO gateway URL from tenant settings |
| SSRF-BB-013 | **Search / analytics remote import** | High | Elasticsearch `reindex` `remote`, Grafana datasource URL, Logstash `jdbc`/`http` input from DB field |
| SSRF-BB-014 | **Non-HTTP scheme accepted** | Critical | Validator allows `http` only but client uses `URL`/`URI` that accepts `file:`, `jar:`, PHP `phar://`, Ruby `open-uri` without scheme gate |
| SSRF-BB-015 | **WebSocket client to user URL** | High | `new WebSocket(userUrl)`, `socket.io-client` connect string from query param with server-side bridge |
| SSRF-BB-016 | **Blind fire-and-forget egress** | High–Critical | Outbound HTTP with user URL; `body` ignored; `@Async` / `.subscribe()` / queue consumer; only `statusCode` logged — **SSRF-ADJ-01-BLIND** |
| SSRF-BB-017 | **Blind “ping / preview / verify URL”** | High | Admin or user triggers `checkUrl`, `importPreview`, `linkUnfurl` hitting attacker host without returning content |
| SSRF-BB-018 | **Error-based blind hint** | Medium | Different exception/message for connection refused vs timeout vs TLS error — enumerate internal ports (document as blind + timing) |

### Grep hints (after Read entrypoints)

`RestTemplate`, `WebClient`, `HttpURLConnection`, `OkHttp`, `requests.get`, `fetch(`, `openStream`, `jwks_uri`, `allow_redirects`, `setFollowRedirects`, `ManagedChannel`, `forTarget`, `endpoint_url`, `AWS_ENDPOINT`, `reindex`, `remote`, `WebSocket(`, `new URL(`, `URI.open`, `file_get_contents`, `gopher://`.

### DAST note

Redirect and race SSRF often need live proof — code finds **missing control**; mark verification separately.

**Blind SSRF (SSRF-BB-016…018):** mandatory **`blind-ssrf-audit.md`**. Publish **Firm** from code when authority + egress proven; **Confirmed** after Burp Collaborator / controlled canary callback. Burp PoC must embed OOB URL even when live probe skipped.