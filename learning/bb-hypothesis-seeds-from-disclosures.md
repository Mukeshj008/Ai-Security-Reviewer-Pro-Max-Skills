# Hypothesis seeds from public BB disclosures

Copy into `.security-review/hypothesis-backlog.md` as `H-BB-NNN` when archetype matches. **Do not report seed as finding without trace.**

| Seed ID | Invariant question | Code hunt |
|---------|-------------------|-----------|
| H-BB-01 | Does any list/search API filter by client `organization_id` / `tenant_id` without membership? | Search controllers, POST JSON endpoints |
| H-BB-02 | Can file upload use another user's `scope_id` / `tracer` / parent UUID? | Attachment controllers vs form mutations |
| H-BB-03 | Does GraphQL `node(id)` resolve private types without auth? | Schema + `Node` data fetchers |
| H-BB-04 | Are attachment/download routes missing the same ACL as parent mutations? | Diff authorize calls between controllers |
| H-BB-05 | Can mutations link attacker-owned object to victim-owned policy/config? | Admin link/swap services |
| H-BB-06 | Are internal/ops routes (`/internal/*`, `/webhooks/*`, `/debug/*`) on the same app as customer APIs? | `Application` / `InterceptorConfig` / framework bootstrap |
| H-BB-07 | Is machine auth header-only (`X-S2S`) without secret compare? | S2S checkers, `if (header)` session skip |
| H-BB-08 | Does repay/webhook path lack checksum while refund path has one? | `AbstractTransactionResource` branches |
| H-BB-09 | Is partner callback verify hardcoded true or commented? | `verify*`, lender callback resources |
| H-BB-10 | Does V4/V{n+1} route drop validator that V3 had? | Versioned `*Resource` diff |
| H-BB-11 | Does optional query param `secret_token` exist without equality check? | Debug/ops resources |
| H-BB-12 | When `X-USER-ID` set, is SSO validation skipped? | User service impl branches |
| H-BB-13 | Is payment amount `double` or from client DTO not catalog? | Checkout DTO binding |
| H-BB-14 | Webhook handler: unique constraint on external txn id? | DAO/migration unique indexes |
| H-BB-15 | MFA/OTP execute endpoint re-read DB step-up flag? | RESP oracle per `auth-flow-audit.md` A9 |
| H-BB-16 | PKCE: token accepted without `code_verifier` after challenge sent? | OAuth token endpoint |
| H-BB-17 | PKCE: authorize without `code_challenge` still issues code? | Authorization endpoint |
| H-BB-18 | `redirect_uri` validated with prefix/`localhost` allowlist? | OAuth client config |
| H-BB-19 | Password reset URL built from `Host`/`X-Forwarded-Host`? | Forgot-password services |
| H-BB-20 | Outbound HTTP follows redirects without per-hop SSRF check? | HttpClient config |
| H-BB-21 | Webhook/callback URL stored then fetched by worker? | Async jobs, integrations |
| H-BB-22 | Email/account change without current-password confirmation? | Profile mutations |
| H-BB-23 | GraphQL login rate limit bypass via batch/alias? | GraphQL servlet config |
| H-BB-24 | Admin/bulk API authorizes array without per-element check? | `POST /bulk` handlers |
| H-BB-25 | AllowedHosts falls back to client `X-Forwarded-Host`? | Middleware order |
| H-BB-26 | Mass assignment on `role`/`balance`/`isAdmin` fields? | DTO/entity binding |
| H-BB-27 | OIDC `jwks_uri` or metadata URL user-influenceable? | OAuth client registry |
| H-BB-28 | PDF/headless/browser loads user-supplied URL? | Export/report services |
| H-BB-29 | Version N+1 resource missing interceptor on N? | Diff `*V3*` vs `*V4*` |
| H-BB-30 | CI workflow uses `pull_request_target` + PR body in script? | `.github/workflows` |
| H-BB-31 | Deserialization gadget reachable from HTTP/upload? | `readObject`, YAML import |
| H-BB-32 | Second-order SQL in scheduled job from user column? | Native queries in workers |
| H-BB-33 | Cache key or Vary includes raw Host header? | CDN/cache config in code |
| H-BB-34 | Logout/session invalidate missing on password change? | Session service |
| H-BB-35 | Webhook registration API without admin auth? | Integration settings routes |

**Closure:** Each seed → `tracing` → ≥4 hop OR `killed` with control cite OR `residual` with reason.