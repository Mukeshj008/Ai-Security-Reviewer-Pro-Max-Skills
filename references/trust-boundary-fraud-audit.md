# Trust-boundary, payment, and response-manipulation audit (v4.73)

**Lane:** Logical only (`scan-modes.md`). **Does not replace** `business-logic-security-pack.md`, `auth-flow-audit.md`, or `senior-researcher.md` — runs **after** routes/config Read and **deepens** payment, OTP/MFA, and client-trust fraud classes that conventional SAST and pattern grep miss.

**When (mandatory):**

| Trigger | Load |
|---------|------|
| **Logical or both** lane active | **Always** — every authenticated product has client↔server trust boundaries |
| Repo has money, wallet, checkout, payout, refund, UPI, card, billing, subscription | Run **§ Payment manipulation** + BL pack E1–E8 |
| Repo has OTP, MFA, step-up, PIN, payment password, verify/send-otp | Run **§ Response-oracle auth bypass** + `auth-flow-audit.md` A4/A9 |
| Mobile app, SPA + BFF, React Native WebView, Flutter channel | Run **§ Client-driven trust** + `spa-bff-surface-audit.md` / `mobile-sast-audit.md` when present |

**Publication:** Same bar as `business-logic-security-pack.md` — **confirmed security impact** (theft, ATO, unauthorized payout, privilege persistence, cross-tenant financial corruption). FP → Appendix A with **RESP-ADJ-01** / **PAY-ADJ-01** (below).

---

## 1. Trust boundary model (read once per HTTP module)

For each sensitive operation, draw five boxes and verify **server-side** state between them (not UI, not client storage):

```text
[Attacker client] → [API / BFF] → [Domain service] → [Ledger / PSP / DB] → [Webhook / async]
        ↑                    ↑
   untrusted input    must not trust client flags,
                      prior HTTP response bodies,
                      or "verify" endpoints without DB state
```

| Boundary | Attacker control | Server must not trust |
|----------|------------------|------------------------|
| **B1** | JSON body / form fields | `amount`, `price`, `status`, `paid`, `kycVerified`, `otpVerified`, `role`, `fee`, `currency`, `beneficiaryId` |
| **B2** | Headers | `X-User-Id`, `X-Tenant-Id`, `X-Forwarded-User`, device/risk headers, client `Authorization` carrying unsigned claims |
| **B3** | Query / deep link | `?success=1`, `?verified=true`, payment return URL params, OAuth `state` without binding |
| **B4** | **Prior API response** | Client re-sends `verificationId`, `otpSessionId`, `authToken` from step 1 without server re-checking **DB** state on step 2 |
| **B5** | **Response interpretation** | Mobile/web treats `200` + `{ "success": true }` as proof of payment/OTP **without** server holding `PAID`/`VERIFIED` in DB before next mutation |
| **B6** | WebView / JS bridge | `postMessage`, `JavascriptInterface`, ReactNative `WebView` callbacks passing “payment complete” |
| **B7** | Webhook / callback | Unverified or branch-skipped signature; client-triggered “simulate webhook” |
| **B8** | Cache / session | Stale `permissions` / `balance` / `otpPassed` flag in session after downgrade or failed payment |

Every row is a **hypothesis** while reading handlers; kill or prove with ≥3-hop trace (G2).

---

## 2. Payment manipulation (server must re-derive truth)

Cross-check **BUS-01…08** and **BL-FIN-*** / **E1–E8**. Add these **payment-specific** patterns:

| ID | Abuse | Code signals (prove at file:line) |
|----|-------|-----------------------------------|
| **PAY-01** | **Client-priced checkout** | Order total, tax, or discount taken from request DTO; catalog price read only in UI |
| **PAY-02** | **Amount type confusion** | `float`/`double` for money; string concat; mixed minor units (paise/cents) |
| **PAY-03** | **Negative / zero settlement** | Refund or transfer accepts `amount <= 0` and increases balance |
| **PAY-04** | **Status oracle from client** | `if (req.body.paymentStatus === 'SUCCESS')` marks order paid without PSP/gateway query or signed webhook |
| **PAY-05** | **Return-URL trust** | Browser/mobile return handler trusts query `?status=success` or hash fragment without server-side payment id lookup |
| **PAY-06** | **Split-tender arbitrage** | Partial pay + wallet + coupon paths each validate amount independently; sum of legs ≠ order total |
| **PAY-07** | **Beneficiary swap** | Payout uses `beneficiaryId` from body while auth is for a different account; VPA/UPI id not bound to session user |
| **PAY-08** | **Currency / FX trust** | Client sends `fxRate` or `currency`; server debits in one currency, credits in another |
| **PAY-09** | **Fee order gaming** | Discount applied after fee cap, or fee skipped when `feeWaived: true` in JSON |
| **PAY-10** | **Idempotent replay credit** | Same `paymentId`/`txnId` credits wallet twice on duplicate POST (webhook + client confirm) |
| **PAY-11** | **Pending-as-paid** | Fulfillment/shipping triggered on `INITIATED`/`PENDING` or on client “pay now” click before gateway success event |
| **PAY-12** | **Admin / internal price override** | User-accessible route sets `manualPrice` or `waivePayment` without maker-checker |
| **PAY-13** | **Gift card / wallet ladder** | Buy gift card with wallet → redeem → withdraw loop without net debit enforcement |
| **PAY-14** | **Subscription trial extension** | Client sends `trialEndsAt` or `planId` for cheaper tier after server quoted higher tier |
| **PAY-15** | **Cashback before settlement** | Points/cashback on `created` not `settled` (see **BL-FIN-07**) |

**Mandatory trace:** `initiate payment` → `store intent` → `PSP call` → `webhook/callback` → `order state` → `fulfillment`. Any step that skips backward to an earlier trust source (client flag, unauthenticated callback) is a candidate.

---

## 3. Response-oracle auth / OTP bypass

**Response manipulation** = attacker changes **HTTP response** (mitm, proxy, mock server, Frida, patched APK, browser devtools) or the **app trusts the wrong field** so step-up appears done without server state.

| ID | Abuse | Code signals |
|----|-------|----------------|
| **RESP-01** | **Client-only step-up** | OTP UI calls `onSuccess()` when status 200; **execute** endpoint does not re-query `otp_verified_at` / `mfa_passed` in DB |
| **RESP-02** | **Boolean flag in body** | Server accepts `mfaVerified`, `otpPassed`, `isAuthenticated`, `stepCompleted` from client on pay/withdraw/change-email |
| **RESP-03** | **Two-step without binding** | `/send-otp` returns `sessionId`; `/verify-otp` weak; `/transfer` trusts `sessionId` or header without joining to user + purpose + consumed flag |
| **RESP-04** | **Success without side effect** | Verify endpoint returns 200 but only sets cookie client-side; DB `otp_hash` never updated (or updated in wrong table) |
| **RESP-05** | **HTTP status as auth** | Client proceeds if `response.code == 200` while body is error or empty; server has separate “soft fail” JSON |
| **RESP-06** | **Field swap in JSON** | App reads `data.verified` but server sends `data.status: "VERIFIED"` only in logs; alternate parsers in mobile vs web |
| **RESP-07** | **OTP verify ≠ action gate** | Login OTP verified in session A; payment uses session B or no join on `user_id` + `purpose=WITHDRAWAL` |
| **RESP-08** | **Replay verify response** | Client caches last verify JSON and replays `verificationToken` on subsequent withdrawals (token not single-use / not bound to amount) |
| **RESP-09** | **GraphQL partial success** | Mutation returns `errors` + `data.otpVerify.success: true` for one field; client ignores errors array |
| **RESP-10** | **BFF normalizes failure to success** | BFF maps downstream 401/403 to 200 with `{ status: 'ok' }` for mobile compatibility |
| **RESP-11** | **PIN/biometric local only** | App unlocks sensitive API calls after local PIN; APIs lack server step-up |
| **RESP-12** | **Race: act before verify write** | Transfer handler starts before OTP verify transaction commits (read uncommitted or no row lock) |
| **RESP-13** | **Webhook mimics verify** | Attacker POSTs fake “otp_verified” or “payment_success” event shape without signature |
| **RESP-14** | **Test mock in prod path** | `if (env !== 'prod') return { verified: true }` reachable via header/flag |
| **RESP-15** | **Deep link completion** | `myapp://payment-success` or `?otp=done` handled without server poll of transaction id |

Deepen with **`auth-flow-audit.md` A4, A9** and **LOG-16…17** in `senior-researcher.md`.

**Severity:** OTP bypass on withdraw/payout/change-identity → **High/Critical**. OTP bypass on low-risk read with rate limit → adjudicate with **AUTHFLOW-ADJ-01**; often Appendix A.

---

## 4. User-driven trust boundary manipulation (fraud)

| ID | Abuse | Code signals |
|----|-------|----------------|
| **FRAUD-01** | **Risk / fraud score client trust** | `riskScore`, `fraudCheckPassed`, `deviceTrusted` from app attestation only, no server recompute |
| **FRAUD-02** | **KYC skip flag** | `kycCompleted`, `skipKyc`, `tier=3` in request; server does not load KYC table |
| **FRAUD-03** | **Device binding bypass** | `deviceId` from client; binding not tied to registration secret / IMEI hash server-side |
| **FRAUD-04** | **Referral / bonus self-dealing** | Same user two accounts; normalization bug (**BL-LIFE-29**) |
| **FRAUD-05** | **Chargeback after consume** | Digital goods delivered; refund API ignores consumption flag |
| **FRAUD-06** | **Merchant impersonation** | `merchantId` in body while JWT is consumer; split settlement wrong party |
| **FRAUD-07** | **Limit key substitution** | Daily limit keyed on `email` string client sends vs canonical `userId` |
| **FRAUD-08** | **Time travel** | Client `timestamp`/`bookingDate` resets promo window or OTP cooldown |
| **FRAUD-09** | **Trust elevation via profile PATCH** | User sets `accountType: MERCHANT` or `creditLimit` via mass assignment |
| **FRAUD-10** | **Confused deputy at BFF** | BFF adds service token and calls admin API using user-controlled `targetUserId` |

---

## 5. Review protocol (per payment / OTP / withdraw module)

1. **List flows** — send OTP, verify OTP, initiate pay, confirm pay, refund, withdraw, change phone, disable 2FA.
2. For each flow, answer:
   - What **DB column / ledger row** must be true before the mutating handler runs?
   - Is that checked **in the same transaction** as the debit/credit?
   - Can a **different endpoint** perform the mutation without that check?
   - Does **mobile/web** code (in repo) gate on response JSON only? (If client source in repo → cite; if not → Residual “client behavior not in repo”).
3. Run **E3 Cross-Endpoint Consistency** — `/v1/withdraw` vs `/v2/withdraw`, app vs web, admin vs user.
4. Run **E4 Data Lineage** on `amount`, `status`, `verified` flags from HTTP to SQL.
5. Ledger: Finding (Firm/Confirmed) / Appendix A (**PAY-ADJ-01**, **RESP-ADJ-01**) / Residual.

---

## 6. Detection hints (after Read — not coverage)

```bash
G='-g !node_modules/** -g !dist/** -g !vendor/** -g !build/**'
# Payment trust
rg -n "req\.(body|query)\.(amount|price|total|paid|paymentStatus|status|currency|beneficiary|vpa|upi)" $G
rg -n "SUCCESS|PENDING|markAsPaid|setPaid|payment_success|isPaid" $G
# Client flags
rg -n "mfaVerified|otpVerified|otpPassed|skipOtp|kycVerified|fraudCheck|deviceTrusted|stepCompleted" -i $G
# Response/session oracles
rg -n "session\.(otp|mfa|verified)|otpSession|verificationId|verifyToken" -i $G
# Return URL
rg -n "returnUrl|callbackUrl|redirect.*success|payment.*return" -i $G
```

Zero hits ≠ PASS — document files Read in Completeness register.

---

## 7. Precision gates

| Gate | False positive → Appendix A |
|------|------------------------------|
| **PAY-ADJ-01** | Server recomputes amount from catalog/order row; PSP webhook HMAC verified and status read from PSP API in same handler; test-only mock behind `NODE_ENV=test` with no prod route |
| **RESP-ADJ-01** | Execute endpoint re-reads `mfa_verified` from DB; OTP consumed in same TX; verify token bound to `userId+purpose+amount` and single-use; client check is UX only and server enforces (prove server `file:line`) |

---

## 8. Reporting

- **Lane:** Logical · **Discovery:** Researcher or Checklist (cite **PAY-** / **RESP-** / **FRAUD-** / **BUS-** / **BL-**)
- Required: **`### Why conventional SAST misses this`** — names invariant (“server must not mark PAID until webhook”, “withdraw must read `otp_verified` from DB”).
- **Burp PoC:** Step 1 legit send-otp; Step 2 skip verify or forged body with `mfaVerified:true`; Step 3 withdraw — or payment confirm without webhook.
- **Attestation:** In Scan Attestation Summary add row: `Trust-boundary fraud audit (PAY/RESP/FRAUD): Covered | N/A (no payments/auth) | Residual (client-only, not in repo)`.

Cross-reference: `business-logic-security-pack.md`, `auth-flow-audit.md` A9, `spa-bff-surface-audit.md`, `mobile-sast-audit.md` § client-only auth.