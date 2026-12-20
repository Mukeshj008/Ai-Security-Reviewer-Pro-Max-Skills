# Business Logic & Abuse-Case Checklist (additive)

**When:** **Every** review considers logic via `senior-researcher.md` LOG-01…15.

**Also run this BUS matrix** when the repo is e-commerce, payments, wallet, loyalty, catalog, storefront, or marketplace.

**Always run with logical lane:** `trust-boundary-fraud-audit.md` (payment manipulation, response-oracle OTP bypass, client trust boundaries) — not optional for fintech.

**Does not replace** G1–G5 or `senior-researcher.md` — adds money-specific abuse where generic LOG-* is not enough.

---

## Abuse-case matrix (review each — PASS / FINDING / N/A)

| ID | Abuse case | What to look for | Typical sink |
|----|------------|------------------|--------------|
| BUS-01 | **Price / amount tampering** | Client-supplied `amount`, `price`, `discount` trusted server-side | Payment handler |
| BUS-02 | **Quantity / inventory negative** | `-1` qty, integer overflow, race on stock decrement | Order/cart service |
| BUS-03 | **Coupon / promo stacking** | Multiple codes, expired code, reuse after burn | Promo engine |
| BUS-04 | **Payment status bypass** | Skip callback; mark paid without gateway confirm | Webhook handler |
| BUS-05 | **Refund / chargeback abuse** | Double refund, refund > paid, idempotent replay | Refund API |
| BUS-06 | **Wallet / balance manipulation** | Transfer without debit, concurrent double-spend | Ledger service |
| BUS-07 | **IDOR on orders/accounts** | Cross-user order/wallet read-write | See `idor-bola-audit.md` |
| BUS-08 | **Workflow skip** | Jump state machine (SHIPPED without PAID) | State transition |
| BUS-09 | **Rate limit / OTP brute force** | No lockout on OTP/login/payment PIN | Auth endpoints |
| BUS-10 | **Test/debug in prod** | `/test`, `debug=true`, mock payment flags | Controllers, filters |
| BUS-11 | **Payment return / deep link oracle** | Paid on `?status=success`, app scheme, or client parsing redirect — no server PSP lookup | Return handler, mobile router |
| BUS-12 | **Response-only step-up** | Withdraw/payout after OTP UI success; server never re-reads verify row | POST /withdraw, /payout |
| BUS-13 | **Client MFA / KYC flags** | `mfaVerified`, `kycVerified`, `deviceTrusted` in JSON trusted on money routes | Payment / onboard handlers |
| BUS-14 | **Rounding / FX client trust** | Client `fxRate`, fee order, minor-unit field (see **BL-FIN-03**) | Conversion service |
| BUS-15 | **Cashback before settle** | Loyalty on `PENDING` / `INITIATED` (see **BL-FIN-07**) | Reward listeners |
| BUS-16 | **Terminal state rollback** | `SUCCESS` → `PENDING` replay capture (see **BL-SM-12**) | Admin/callback |
| BUS-17 | **Maker-checker bypass** | Self-approve payout/config (see **BL-SM-18**) | Approval service |
| BUS-18 | **Suspended merchant transact** | `DISABLED` merchant/user still debits (see **BL-LIFE-21**) | Auth filter |
| BUS-19 | **Identity normalization fraud** | Bonus/referral duplicate via email/phone variant (see **BL-LIFE-29**) | Signup / reward |
| BUS-20 | **Cancel after fulfillment** | Refund after `SHIPPED`/`REDEEMED` (see **BL-RES-43**) | Cancel API |

Full narrative + RESP/PAY/FRAUD IDs: **`trust-boundary-fraud-audit.md`**.

```bash
rg -n "amount|price|discount|quantity|refund|wallet|coupon|promo|debug_panel|/test" \
  src --glob "!*test*" | head -80
```

---

## G1–G5 for business logic

- **G1:** Can attacker control workflow input (JSON field, header, replay)?
- **G2:** Trace to state change or financial sink without server validation?
- **G3:** Idempotency keys, server-side price lookup, signed callbacks?
- **G4:** Exploitable on staging/production path (not test-only)?
- **G5:** Assumptions (e.g. "payment gateway always called first") — list in `### Assumptions`

---

## User report (optional section)

Add after **Top Structural Risks** when commerce/fintech detected:

```markdown
### Business Logic Review Summary

| ID | Status | Finding ref | Notes |
|----|--------|-------------|-------|
| BUS-01 | PASS | — | Server recalculates price from catalog |
| BUS-10 | FINDING | VULN-004 | TestController in prod profile |
```

Full matrix stays internal if space limited — summary table is enough.

---

## Platform checklist link

Maps to **TAX-LOGIC** in `platform-coverage-checklist.md` and **SAST-BUS-01** in coverage matrix.
