# OAuth / OIDC — critical & high (code-review signals)

**Sources:** OAuth 2.0 Security BCP (draft-ietf-oauth-security-topics), CVE-2023-48228 / GHSA-mrx3-gxjx-hjqj (Authentik PKCE downgrade), Keycloak GHSA-w8gr-xwp4-r9f7 (redirect_uri localhost), Glewlwyd CVE-2024-25715, `effective-controls-catalogue.md` OAUTH-01.

**Lane:** Logical (+ static for hardcoded client secrets in YAML). Cross-ref `jwt-deep-test.md`, `auth-flow-audit.md`, `deeplink-audit.md`.

| ID | Issue | Critical/High | Code signals |
|----|-------|---------------|--------------|
| OAUTH-BB-001 | **PKCE downgrade — omit `code_verifier` on token** | Critical | Token endpoint accepts auth code when authorize sent `code_challenge` but body has no verifier; `if (codeVerifier == null) skip` |
| OAUTH-BB-002 | **PKCE downgrade — omit `code_challenge` on authorize** | Critical | Server stores “PKCE optional”; token accepts verifier without matching prior challenge |
| OAUTH-BB-003 | **`redirect_uri` open redirect** | High–Critical | `startsWith`, `contains`, unvalidated user URI; localhost/127.0.0.1 allowlisted in prod config |
| OAUTH-BB-004 | **Missing `state` / CSRF on callback** | High | Authorize issues code without binding `state` to session; callback does not compare |
| OAUTH-BB-005 | **Public client without PKCE** | High | Mobile/SPA client_id with no `code_challenge` requirement in authorization server |
| OAUTH-BB-006 | **`id_token` trusted without `aud`/`iss`/`nonce`** | Critical | `parseIdToken` without signature or audience match to this client |
| OAUTH-BB-007 | **Refresh token no rotation / no reuse detection** | High | Same refresh token returned every time; no `token_family` invalidation |
| OAUTH-BB-008 | **Email/password change without re-auth** | High (ATO) | `PUT /account` email change; reset flow after email change; no `current_password` (OWASP API2 scenario) |
| OAUTH-BB-009 | **GraphQL login batch / alias brute force** | High | Array batch of `login` mutations; rate limit per HTTP request only, not per alias |
| OAUTH-BB-010 | **JWT `alg:none` / HS256 with public key** | Critical | `setSigningKeyResolver` accepts multiple algs; `jwt.decode` without verify in middleware |

### Read checklist

- Authorization server: `TokenEndpoint`, `AuthorizationEndpoint`, PKCE validators
- Resource server: only `jwt.verify` with pinned `algorithms`, `issuer`, `audience`
- Config: `redirect_uris`, `validRedirectUri`, wildcard entries
- Mobile: custom scheme redirect without App Links / universal links validation

### Residual

Runtime phishing and user consent bypass are not provable from code alone — document in register.