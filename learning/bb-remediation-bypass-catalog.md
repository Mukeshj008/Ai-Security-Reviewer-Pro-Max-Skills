# Remediation bypass catalog (from disclosed BB root causes)

Extends `references/bypass-resistant-remediation.md` — use in **`#### Bypass resistance`** paragraphs.

| ID | Naive fix | Real bypass (seen in BB) | Enforcement-layer fix |
|----|-----------|---------------------------|------------------------|
| BB-RX-01 | Hide button for private reports | Direct POST API with `organization_id` | Central `SearchService` enforces org membership on every query path |
| BB-RX-02 | Rate-limit UUID guess | UUID from another leaked endpoint / GraphQL node | Bind upload to session + server-generated parent id; one-time upload token |
| BB-RX-03 | Auth on GraphQL Query root only | `node(gid:)` field fetch | Per-type `Authorization` on `Node` resolvers or block unauthenticated `node` |
| BB-RX-04 | Check ACL on form submit | Attachment route skips check | Shared `ScopeAuthorizationService.assertWrite(scopeId, principal)` on all scope mutations + files |
| BB-RX-05 | Validate `secret_token` present | Param required but not compared | Constant-time compare to vault secret; fail closed if param missing **or** wrong |
| BB-RX-06 | Require Authorization header | Validator commented out; header optional branch | Single validator invoked at resource entry; fail startup if disabled in prod |
| BB-RX-07 | IP allowlist for webhook | App also binds customer routes on same port | Separate listener/mTLS for webhooks OR HMAC on every callback body |
| BB-RX-08 | Sanitize `customerId` string | Trust `X-USER-ID` when set | Bind identity only from verified token `sub`; ignore client user headers |
| BB-RX-09 | Add `@PreAuthorize` on one controller | V2/V3/V4 sibling without annotation | Route registry audit + global `authorizeHttpRequests` deny-by-default |
| BB-RX-10 | Enable signature verify method | `return true` stub left in prod | Test asserts verify throws on bad sig; remove bypass flags from prod profile |
| BB-RX-11 | Unique index on payment id | Index on wrong column (order id not gateway txn) | Idempotency on **provider** txn id + unique constraint |
| BB-RX-12 | CORS allow `*.example.com` | `evil-example.com` via suffix match | Exact origin allowlist; no credentials on wildcard |
| BB-RX-13 | Require PKCE on authorize only | Omit `code_verifier` on token | Reject token if authorize had challenge but verifier missing/wrong (RFC BCP) |
| BB-RX-14 | Block `127.0.0.1` in redirect_uri | Allow `http://localhost/` | Exact registered URI; no loopback in prod clients |
| BB-RX-15 | SSRF blocklist loopback | Public URL 302 to metadata | Disable redirects or re-validate every hop + connect-time pin |
| BB-RX-16 | Validate `Host` in middleware | Omit Host, set `X-Forwarded-Host` evil | Trusted proxy strips XFH; app uses config base URL for links |
| BB-RX-17 | `@PreAuthorize` on V3 controller | V4 sibling without annotation | Deny-by-default + version registry test |
| BB-RX-18 | Rate limit login per IP | GraphQL batch 100 logins | Per-operation counter inside resolver |
| BB-RX-19 | Mass-assignment denylist | Bind to JPA entity with `role` column | DTO + immutable command objects; ignore unknown fields |
| BB-RX-20 | Compare JWT sub to path user id | BOLA on tenant-scoped object | `authorize(user, action, objectId)` loads ownership row |

**Verification pattern (BB-derived):** For each RX row, write one **negative test** that attempts the bypass column and must return 403/401 or no state change.