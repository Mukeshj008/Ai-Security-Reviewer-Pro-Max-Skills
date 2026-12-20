# Host header, cache, session — critical/high (code-review signals)

**Sources:** Authorizer GHSA-m82j-rq33-qjx2 (password reset + `X-Forwarded-Host`), Litestar GHSA-3qmc-cj7q-62hv, H1 Rails #888176, `auth-flow-audit.md` CWE-640/644.

| ID | Issue | Sev | Code signals |
|----|-------|-----|--------------|
| HOST-BB-001 | **Password reset link from `Host` / `X-Forwarded-Host`** | Critical | `GetHostFromRequest`, `meta.HostURL`, `resetLink = host + "/reset"` when config URL empty |
| HOST-BB-002 | **JWT `iss` tied to request host** | Critical | Token minted with poisoned host; redeem checks `iss` against same poisonable host |
| HOST-BB-003 | **AllowedHosts trusts client `X-Forwarded-Host`** | High | Fallback to XFH when Host absent; no trusted-proxy gate |
| HOST-BB-004 | **TrustedHost validates proxy Host not client** | High | `get_header("host")` behind `ProxyHeadersMiddleware` mis-order |
| HOST-BB-005 | **Cache key includes unvalidated Host** | High | Varnish/CDN key = `Host` + path; attacker poisons cache for victims |
| HOST-BB-006 | **Password reset token in URL + open redirect** | High | Reset email link; redirect after login uses request host |

| ID | Issue | Sev | Code signals |
|----|-------|-----|--------------|
| SESS-BB-001 | **Logout does not invalidate server session/JWT** | High | Client deletes cookie; server session store unchanged |
| SESS-BB-002 | **Session fixation — pre-auth session id** | High | Login does not rotate session id after auth |
| SESS-BB-003 | **Token in query string logged/referrer** | High | `?token=` on GET; access logs, `Referer` leak |
| SESS-BB-004 | **Long-lived refresh without binding** | High | Refresh works from any IP/device; no `client_id` bind |
| SESS-BB-005 | **Concurrent session limit missing on privilege change** | Medium | Role upgrade does not invalidate old tokens |

### Fix pattern (code)

Hardcoded `app.base.url` / `issuer` from config for all emailed links and JWT `iss`; strip client `X-Forwarded-Host` except at edge; compare reset `iss` to config not request.