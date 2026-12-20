# Platform trend index (disclosed + advisories → code review)

Curated from **public** sources (2024–2026). Prioritize hypothesis backlog.

| Trend | Example sources | Code-review lead | Learning file |
|-------|-----------------|--------------|---------------|
| GraphQL `node(id)` / GID without authz | H1, GitLab, bugbounty.wiki | Relay node resolver | AUTH-BB-003, `bb-authz` |
| Attachment vs mutation split ACL | H1 #2450215 | Upload controller | AUTH-BB-004 |
| POST search org/tenant IDOR | H1 #2487889 | List JSON APIs | AUTH-BB-001 |
| PKCE downgrade (both directions) | Authentik CVE-2023-48228, GHSA-mrx3 | Token + authorize endpoints | OAUTH-BB-001/002 |
| `redirect_uri` localhost open redirect | Keycloak GHSA-w8gr | OAuth client config | OAUTH-BB-003 |
| Password reset Host/XFH poisoning | Authorizer GHSA-m82j | Forgot-password URL builder | HOST-BB-001 |
| AllowedHosts XFH bypass | Litestar GHSA-3qmc | Middleware host resolution | HOST-BB-003 |
| SSRF redirect-hop bypass | Koel, ssrf.guide | HttpClient redirect policy | SSRF-BB-001 |
| API version validator drift | Fintech BB (V4 vs V3) | Diff versioned resources | API-BB-007, H-BB-10 |
| GraphQL login batch brute force | OWASP API2 scenario | Alias/batch config | OAUTH-BB-009 |
| Header-trusted S2S | Fintech BB | Session skip + weak Basic | H-BB-07, skill fail-open |
| Webhook replay / no idempotency | WSTG payment | Handler + DB unique | PAY-BB-006 |
| Client float quantity / field omission | BB writeups | DTO binding | PAY-BB-001/002 |
| CI `pull_request_target` inject | GitHub advisory class | `.github/workflows` | CRIT-BB-008 |
| Mass assignment privilege fields | API Top 10 | Entity binding | API-BB-005 |
| Bulk API without per-id authz | API BB | `POST /bulk` | API-BB-010 |

## References

- [OWASP API Security 2023](https://github.com/OWASP/API-Security/tree/master/editions/2023/en)
- [OWASP WSTG — SSRF](https://owasp.org/www-project-web-security-testing-guide/), Payment / Business Logic chapters
- [ssrf.guide — code review](https://ssrf.guide/12-code-review/code-review-index)
- [bugbounty.wiki — GraphQL authz evolution](https://bugbounty.wiki/lessons/technique/graphql-authz/evolution)
- GitHub Security Advisories (OAuth, host header, PKCE) — cited in `bb-oauth-oidc` and `bb-host-cache-session`