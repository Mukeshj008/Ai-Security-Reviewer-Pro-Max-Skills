# Authentication Flow Audit (code-detectable — SAST-EXT-14)

**Classes:** CWE-640 (weak password recovery), CWE-644/CWE-20 (Host header poisoning of reset links), CWE-204/CWE-203 (user enumeration via response/timing discrepancy), CWE-208 (timing-unsafe secret comparison), CWE-620 (unverified password/email change), CWE-308/CWE-287 (MFA bypass), CWE-613 (insufficient session expiration).
**When:** Any repo with login, signup, password reset, email/phone change, OTP/MFA, magic link, or API-key/HMAC verification code. Runs **regardless of active language pack**; deepens lang-pack L15/L16.

**Strict zero-FP rule:** Apply **AUTHFLOW-ADJ-01**, **ENUM-ADJ-01**, **TIMING-ADJ-01** (`precision-false-positive-adjudication.md`). Read the full handler for each flow (request → token creation → storage → verification → invalidation). Report only gaps visible in code.

---

## A1 — Password reset / magic link poisoning

| Vulnerable | Safe |
|------------|------|
| Reset/magic/verify link built from request host: `` `${req.protocol}://${req.get('host')}/reset?t=` ``, `req.headers.host`, `X-Forwarded-Host`, Django `request.build_absolute_uri()` / `get_host()` with permissive `ALLOWED_HOSTS = ['*']`, Spring `ServletUriComponentsBuilder.fromCurrentRequest()`, Laravel `url()` without fixed `APP_URL`, Rails `request.host` | Base URL from config (`process.env.APP_URL`, `settings.SITE_URL`) or strict host allow-list |

**Impact:** attacker triggers reset for victim with `Host: evil.com` → victim clicks emailed link → token sent to attacker → **ATO** (High/Critical).

## A2 — Reset / verification token lifecycle

Check every row; each failure is a separate instance only if the token grants account access.

| # | Check | Vulnerable signal |
|---|-------|-------------------|
| T1 | Entropy | `Math.random`, `uuid.v1`, `Date.now()`, `md5(email+time)`, `random.randint`, `new Random()`, ≤6-digit code without attempt limit |
| T2 | Expiry | No `expiresAt` set or not compared at verify time |
| T3 | Single use | Token not deleted/marked used after success |
| T4 | Binding | Verify looks up token alone but resets the account from **request body** `email`/`userId` (token for A resets B) |
| T5 | Storage | Plaintext token stored in DB (only report if DB read is already a modelled threat; Low) |
| T6 | Invalidation | Existing sessions/refresh tokens and other reset tokens not revoked on password change |
| T7 | Leakage | Token returned in API response body, logged, or placed in URL to third-party resources (Referer) |
| T8 | Comparison | `==` / `===` on token/OTP/HMAC (see A5) |

## A3 — Account / identity change without re-authentication (ATO)

- Email / phone / password change endpoint does not require current password, OTP to the **old** channel, or recent-auth timestamp.
- Email change applied **before** the new address is verified, and login/reset uses the new email.
- OAuth/SSO account linking by **unverified** email claim (`email_verified` not checked) → pre-account-takeover.
- Signup allows registering an email that already exists as an SSO identity, or merges accounts on email match.

## A4 — MFA / OTP bypass

- Session marked authenticated (`req.session.user = user`, JWT issued) **before** the second factor is verified; MFA step only enforced in UI routing.
- OTP verify endpoint trusts a client flag (`mfaVerified: true`, `skipOtp`), or the response code is checked client-side only.
- OTP not bound to user + purpose (login OTP accepted for payment/withdrawal).
- No attempt counter / lockout on OTP verify (6 digits = 10⁶; with no limit → brute-forceable). Report only when no rate limiter is visible in route middleware, gateway config in repo, or verify function.
- **OTP not consumed on success** — OTP/code remains valid after a successful verification (no atomic invalidate/mark-used on the verify write), so the same code can be replayed for a second session or action. Verify step must consume the token in the same transaction that accepts it.
- "Remember device" cookie is predictable or not bound to user (see also BUS-12 device-binding trust in `business-logic-abuse-checklist.md`).

## A5 — Timing-unsafe secret comparison

| Language | Vulnerable | Safe |
|----------|------------|------|
| Node | `sig === expected`, `token == stored`, `Buffer.compare` used as equality | `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` with length check |
| Python | `hmac_sig == expected`, `token == stored` | `hmac.compare_digest` / `secrets.compare_digest` |
| Java | `sig.equals(expected)`, `Arrays.equals` | `MessageDigest.isEqual` |
| Go | `sig == expected`, `bytes.Equal` | `subtle.ConstantTimeCompare` / `hmac.Equal` |
| PHP | `$a == $b` / `===` | `hash_equals` |
| Ruby | `a == b` | `ActiveSupport::SecurityUtils.secure_compare` / `Rack::Utils.secure_compare` |

**Scope:** only secrets that an attacker submits and the server compares against a fixed value: webhook HMAC, API key, reset/verify token, OTP, signed cookie, bearer static token. **Not** password-hash compares through bcrypt/argon2 `verify()` (already constant-time) or DB lookups by token (`WHERE token = ?` — index lookup, not byte-wise timing).
**Severity:** Low by default (network jitter); Medium when it guards a high-value static secret (webhook signature on payments, admin API key) on a low-latency internal endpoint.

## A6 — User / account enumeration

| Vulnerable | Safe |
|------------|------|
| Login returns `"User not found"` vs `"Wrong password"`; different HTTP status (404 vs 401); reset returns `"Email not registered"`; signup returns `"Email already exists"` on an unauthenticated endpoint **without** rate limiting/CAPTCHA | Uniform message + status for both branches |
| Early `return` when user is missing before the password hash runs (`if (!user) return 401;` then `bcrypt.compare`) | Run a dummy hash on the missing-user branch |

**Severity:** Do **not** publish enumeration as a Detailed Finding unless **G4** proves a practical ATO path (e.g. password reset on enumerated identifier + weak reset flow) — apply **`RECON-ADJ-01`**. Otherwise **Appendix A** or Residual only. Do not report signup "already exists" when the product requires it and rate limiting is present.

## A7 — Session & privilege lifecycle

- No `session.regenerate()` / new session id after login (fixation) — cookie-session apps only.
- Logout only deletes client token; server-side refresh token / session not revoked.
- **Password reset, role downgrade, or account disable/delete does not revoke active sessions/refresh tokens** — attacker or downgraded user retains access via existing session, refresh token, or cached permission entry (`BL-LIFE-26`, `BL-LIFE-30`).
- **FP trap (`LIFE-ADJ-01`):** stateless short-TTL access JWT (≤15 min) with no server session is Hardening/Residual unless a refresh token or long-lived JWT (>30d) also stays valid, or middleware fails to check `user.status`/`roleVersion` on sensitive routes.
- JWT with no `exp` or `exp` far in future (> 30 days) for access tokens and no revocation list.

## A9 — Response-oracle / client-trusted auth state (v4.73)

**Classes:** CWE-287, CWE-306, CWE-602 (client-side enforcement), CWE-345 (insufficient verification of data authenticity).

**When:** Step-up, OTP verify, MFA, payment PIN, or “confirm” flows split across **send → verify → execute** endpoints, or mobile/web code in repo gates on HTTP response fields.

| Vulnerable | Safe |
|------------|------|
| Withdraw/payout/change-identity runs after client received `{ "verified": true }` but handler does **not** read `otp_verified` / `mfa_passed` from DB (or session flag set only client-side) | Execute handler loads verification row: `WHERE user_id=? AND purpose=? AND consumed_at IS NULL` inside same TX as mutation |
| Execute endpoint accepts `mfaVerified`, `otpPassed`, `verificationId` from body without server-side join to consumed verify record | Opaque server-issued challenge id bound to user+purpose; execute rejects if not consumed |
| Verify returns 200 but fails open on DB error (`catch` → still return success JSON) | Fail closed; no success body unless commit succeeded |
| App (in repo) proceeds on `response.ok` / status code only | Document server enforcement; if only client in repo → Residual unless server endpoint missing check |

**Response manipulation** (mitm, proxy, mock): treat as in-scope when **server** does not hold the authoritative state — same as trusting client JSON.

Full catalog: **`trust-boundary-fraud-audit.md` § Response-oracle (RESP-01…15)**.

**Burp PoC pattern:** `POST /withdraw` with `{"amount":100,"mfaVerified":true}` **without** prior server-side verify; or `POST /verify-otp` then **replay** `verificationToken` on second withdraw with higher amount.

## A8 — Webhook callback integrity

- **No timestamp tolerance** — signature verified but `timestamp`/`X-Request-Timestamp` not checked against a freshness window (±5 min typical): any captured valid callback is replayable forever.
- **No delivery-id nonce / idempotency** — `eventId`/delivery id not recorded-and-rejected on repeat; same signed event applied twice (double credit, double state transition — see BUS-11).
- **Signature does not cover the timestamp** — HMAC computed over raw body only, so the attacker can refresh the timestamp field freely when replaying.
- **Branch-conditional verification** — signature/checksum verification skipped for certain `eventType`, `status`, source-IP, or `mode=test` branches; one unverified branch is enough (see heuristic 2, `senior-researcher.md`).
- **FP trap:** replay protection enforced at a repo-visible queue/consumer (idempotent consumer keyed on event id) or gateway config in this repo — verify by Read, not assumption.

---

## Detection (`rg` + Read every hit in full)

```bash
G='-g !node_modules/** -g !dist/** -g !build/** -g !vendor/**'
# A1 Host-derived links
rg -n "req\.(get\(['\"]host|headers\.host|hostname|protocol)|x-forwarded-host|build_absolute_uri|get_host\(|fromCurrentRequest|request\.host|\\\$_SERVER\[['\"]HTTP_HOST" -i $G
rg -n "ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*" --glob '*.py' $G
# A2 reset/verify token flows
rg -n "reset|forgot|recover|magic.?link|verify.?email|verification.?token|resetToken|passwordToken" -i $G
# A3 identity change
rg -n "(change|update).?(email|phone|mobile|password)|email_verified|link.?account" -i $G
# A4 MFA / OTP
rg -n "otp|mfa|2fa|totp|second.?factor|mfaVerified|skipOtp|isVerified" -i $G
# A9 response oracle / execute without DB verify
rg -n "mfaVerified|otpPassed|otpVerified|verificationId|verifyToken|stepCompleted" -i $G
rg -n "withdraw|payout|transfer" -i $G | head -40
# A5 timing-unsafe compares
rg -n "(signature|sig|hmac|digest|token|apiKey|api_key|secret|otp)\w*\s*(===|==|!==|!=)\s*\w+|\.equals\(\s*\w*(sig|token|hmac|secret)" -i $G
rg -n "timingSafeEqual|compare_digest|MessageDigest\.isEqual|ConstantTimeCompare|hash_equals|secure_compare" $G
# A6 enumeration strings
rg -n "user not found|no such user|email (is )?not registered|already (exists|registered)|invalid username|incorrect password" -i $G
```

## G0–G5 gates

- **G0:** Attacker can reach the flow (unauthenticated reset/login/OTP, or authenticated change endpoint).
- **G2:** The control is missing on **this** flow (cite the handler and the absent check).
- **G3:** Not compensated elsewhere (gateway/WAF rate limit config in repo, global middleware, framework default — e.g. Django `PasswordResetTokenGenerator` handles T1–T3, Devise/`has_secure_password` reset handles expiry).
- **G4:** Concrete outcome: ATO, MFA bypass, token theft, or webhook replay with financial/state impact — not recon-only enumeration (`RECON-ADJ-01`).

## FP traps

**AUTHFLOW-ADJ-01:** reset link base comes from config/env even though `req.get('host')` appears elsewhere in the file; framework built-in reset/MFA used unmodified (Django auth views, Devise, Spring Security, Laravel `Password::broker`, Firebase/Cognito/Auth0 hosted flows — the flow lives off-repo); host is validated against an allow-list before use; token lookup binds user (`WHERE token=? AND user_id=?`) or token row carries the user id that is reset.
**ENUM-ADJ-01:** messages differ only in server logs, not in response; endpoint is authenticated admin search; rate limiter / CAPTCHA middleware applied on the route; signup uniqueness feedback with rate limit.
**TIMING-ADJ-01:** compared value is not secret (enum, status, user id); hash-then-compare of fixed-length digests from bcrypt/argon2 `verify`; DB lookup by token; comparison happens in test code.

## Reporting

- **ID:** `VULN-NNN`, CWE per row. ATO chains: write the full chain (A1 + T4, A4 client-flag bypass) as one finding with each step `file:line`.
- **Burp PoC:** A1 — `POST /forgot-password` with `Host: attacker.example` (and `X-Forwarded-Host` variant); A4 — verify request with `"mfaVerified": true`; A6 — two requests showing differing responses; A5 — `N/A — timing side-channel (static evidence)` plus the compare `file:line`.
