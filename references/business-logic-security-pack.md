# Exploitable Business Logic & Semantic Rule Pack (BL-001…BL-070)

**No-noise rule (v4.68):** If you cannot write a concrete attacker story (who, which request, which field, which missing check, which harm) with **file:line** on the failing check, the row stays **Appendix A** or **Residual** — not Detailed Findings. Keyword hits (`refund`, `status=`, `getAmount`) are never sufficient.

**Scope rule (strict confirmed-security only):** Publish **only** flaws that cause a **confirmed exploitable security impact** — financial theft/loss, authentication/authorization/maker-checker bypass, account takeover (ATO), privilege persistence, cross-tenant data corruption, or unauthenticated/cost-amplifying DoS. **Never** report operational reliability bugs, UX edge cases, or pure compliance gaps as Findings (see **Explicitly Excluded** below).

**When (Logical lane):** Load alongside `business-logic-abuse-checklist.md` and `senior-researcher.md` whenever the repo implements money, wallet, payouts, refunds, rewards, bookings/reservations, multi-step approvals, user/merchant lifecycle, or bulk imports. Also run **`business-logic-threat-scenarios.md`** (numbered `BL-SCEN-*` → `hypothesis-backlog.md`; does not relax BL-ADJ or G0–G5).

---

## 1. Eight Semantic Detection Analyzers (repo-wide cross-file protocol)

Never treat a keyword (`getAmount()`, `refund()`, `status =`) as a finding. Trace the **entire chain** across controller → service → helper → repository/DB → event consumer → alternate routes before adjudicating via **BL-ADJ-01** / **LIFE-ADJ-01** (`precision-false-positive-adjudication.md`):

| # | Analyzer | What it traces across files | Mandatory proof before publishing |
|---|----------|-----------------------------|-----------------------------------|
| **E1** | **State Transition Analyzer** | Every status write across all controllers, services, webhooks, and cron jobs | Prove an attacker-reachable endpoint/event moves an entity from an invalid prior state, rolls back `COMPLETED` → `PENDING`, mutates a terminal state (`SUCCESS`/`CANCELLED`/`REFUNDED`), or skips a prerequisite check |
| **E2** | **Business Invariant Analyzer** | Mathematical & ledger invariants (`paid >= sum(refunds)`, `amount > 0`, `debit == credit`, rounding direction) | Trace arithmetic, DTO types (`double`/`float` vs `BigDecimal`), and cumulative checks down to the SQL `UPDATE`/`INSERT` |
| **E3** | **Cross-Endpoint Consistency Analyzer** | Compare guards on sibling routes (`/v1` vs `/v2`, web vs mobile, single vs `/bulk`, REST vs GraphQL/admin) | Cite both the guarded route (`file:line`) and the unprotected sibling (`file:line`) |
| **E4** | **Data Lineage Analyzer** | Request body/params/headers → DTO → service → DB/payment call | Confirm sensitive field (`amount`, `status`, `fee`, `deviceId`, `rate`, `tenantId`) is neither overridden nor signature-verified downstream |
| **E5** | **Object Mutation Analyzer** | DTO binding, `PATCH` mappers, `BeanUtils.copyProperties`, `Object.assign`, CSV/bulk importers | Prove protected fields (`role`, `kycStatus`, `ownerId`, `verified`, `balance`) can be overwritten or reset to default/null |
| **E6** | **Event & Callback Analyzer** | Webhook receivers, Kafka/SQS/Rabbit consumers, saga compensations | Prove duplicate delivery replays credit/points, event fires before final settlement, or failed step leaves committed credit unreversed |
| **E7** | **Limit & Quota Analyzer** | Daily caps, coupon/promo limits, OTP attempts, cost-amplifying APIs (SMS/LLM/PDF) | Prove check is non-atomic (SELECT-then-act), skipped on `/bulk`, or uses client-supplied TZ/date/device key |
| **E8** | **Exception & Rollback Analyzer** | `try/catch`, `@Transactional` boundaries, `catch` fallbacks, remote-call error handlers | Prove exception causes fail-open approval/authz OR commits credit/grant before a downstream step the attacker can force to fail |

---

## 2. Confirmed-Security Gap Rules (beyond BUS-01…13 & LOG-01…15)

| ID | Rule | What to prove in code (all must hold) | FP trap (→ Appendix A `BL-ADJ-01` / `LIFE-ADJ-01`) |
|----|------|---------------------------------------|--------------------------------------------------|
| **BL-FIN-03** | **Rounding divergence arbitrage** | Payment, fee, currency conversion, or refund uses inconsistent rounding modes (e.g., `HALF_UP` on charge vs `FLOOR`/`TRUNCATE` on refund/fee) across two flows, allowing net gain via split/micro transactions | Same `BigDecimal` scale + deterministic rounding mode favoring issuer/platform on all legs |
| **BL-FIN-07** | **Cashback / reward theft & missing reversal** | Cashback/loyalty points credited **before** final settlement (on `INITIATED`/`PENDING`), on ineligible/cancelled orders, or **not reversed/clawed back** in refund/chargeback handlers | Credit triggered only on settled webhook/event AND refund handler atomically claws back or deducts remaining balance |
| **BL-SM-12** | **State rollback abuse** | Endpoint or webhook transitions a settled/terminal entity (`SUCCESS`, `SETTLED`, `REFUNDED`, `CANCELLED`) back to `PENDING`, `INITIATED`, or `FAILED`, enabling replay of payout/refund/capture | Conditional update `WHERE id = ? AND status IN (...)` or state-machine enum transition map rejects backward transitions |
| **BL-SM-13** | **Missing terminal-state protection** | Order/payout/refund in `SUCCESS`, `COMPLETED`, or `CANCELLED` state still accepts edits to amount, beneficiary, address, or status | Guard or DB constraint blocks all mutations once status is terminal |
| **BL-SM-15** | **Out-of-order execution** | Confirmation/fulfillment/payout runs before verification (OTP, 3DS, signature, fraud check, gateway query) completes, or verifies only on a client-skippable step | Server enforces prerequisite state column in DB inside the confirming transaction |
| **BL-SM-16** | **Exploitable partial-commit / compensation failure** | Non-transactional multi-step flow commits **value out** (wallet credit, voucher, payout, role upgrade) first, then performs a validation/debit/external call that the attacker can cause to fail with **no compensating reversal** (excluding non-exploitable cleanup bugs) | Wrapped in single DB `@Transactional` rollback OR saga orchestrator schedules durable idempotent reversal on failure |
| **BL-SM-18** | **Approval / maker-checker bypass & double-approval** | Sensitive payout/config/admin action executes without required maker-checker approvals, maker can self-approve (`approverId == creatorId`), or same approver submits N parallel requests to satisfy N-of-M quorum | Unique constraint `(request_id, approver_id)` + `approver_id != creator_id` + execution checks `approved_count >= required` atomically |
| **BL-SM-19** | **Stale object execution** | Service reads entity, checks status/balance in memory, and writes update without `@Version` optimistic lock, `SELECT FOR UPDATE`, or `WHERE status = expected` — parallel or interleaved state change is overwritten | Optimistic `@Version` column, pessimistic row lock, or conditional `UPDATE` checking expected version/state |
| **BL-LIFE-21** | **Disabled account / suspended merchant bypass** | Account or merchant marked `DISABLED`/`SUSPENDED`/`BLOCKED` in DB can still transact, call refresh/API-key endpoints, or execute webhooks because auth filter/service checks token signature only without status check | Auth filter/interceptor checks `user.status == ACTIVE` and `merchant.status == ACTIVE` from DB/replicated cache on every request |
| **BL-LIFE-23** | **Missing server-side KYC / eligibility gate** | Financial limit, payout, or onboarding step checks `kycVerified` only in UI/request payload or skips KYC status verification on an alternate API | Server loads verified `kyc_status` from DB before payout/high-tier action |
| **BL-LIFE-24** | **Limit / promo expiry reset via TZ or client clock** | Daily/monthly cap or promotion expiry reads client-supplied `timezone`/`date`/`timestamp` header/param or compares UTC vs local date inconsistently across endpoints | Server computes window purely in canonical UTC (or merchant's fixed DB timezone) using server clock |
| **BL-LIFE-26** | **Privilege / cached-authz persistence after downgrade** | Role downgrade, permission revocation, or account disable leaves stateful session, refresh token, or long-lived JWT (>30d or no version check) valid, or caches permissions without invalidation on role change | Session/refresh tokens revoked on role/password/status change; permission cache evicted on write or `tokenVersion` checked |
| **BL-LIFE-29** | **Identity normalization collision (ATO / bonus bypass)** | Registration, login, or bonus-uniqueness check normalizes email (`+tag`, case, unicode), phone (`+91`/`0`/spaces), or identifier differently from lookup/unique-index, allowing duplicate bonus claims or pre-auth account collision | Canonical normalization runs before both uniqueness check and DB lookup + unique index on normalized column |
| **BL-LIFE-30** | **Deleted account resurrection** | Soft-deleted account (`deleted_at IS NOT NULL`) can still authenticate via old token/OAuth/magic link or re-register and inherit old user ID/wallet/history | Auth rejects `deleted_at != null`; re-signup creates a new entity with fresh keys/roles |
| **BL-REW-31** | **Self-referral / circular referral / reward farming** | Referral credits reward without `referrerId != refereeId`, allows A→B→A cycles, credits gift-card/loyalty points without atomic balance reconciliation, or duplicates points across multiple event listeners | Graph/pair uniqueness + cycle check + atomic single-event idempotency key + reconciliation |
| **BL-RES-43** | **Cancel-after-fulfillment & expired reservation reuse** | Booking/order can be cancelled and refunded after `SHIPPED`/`REDEEMED`/`CONSUMED`, or an expired hold (`expires_at < now`) is still accepted at checkout/confirm | Terminal/fulfilled state blocks cancellation; confirm checks `expires_at > now` inside DB lock |
| **BL-RES-44** | **Bulk / batch capacity & quota bypass** | Single-item endpoint enforces per-user quota/limit/authz, while `/bulk`, `/batch`, or array payload processes all items without cumulative cap or per-item ownership check | Batch handler loops inside transaction enforcing cumulative count/amount and per-item authz |
| **BL-DAT-57** | **PATCH resets protected fields & unvalidated bulk import** | `PATCH` DTO binds null/default values into `role`/`verified`/`kycStatus`/`ownerId`, OR CSV/bulk import writes directly to DB bypassing entity validation, authz, or tenant scoping | Explicit allowlist mapper for PATCH (`MapStruct` ignore nulls / picked fields); bulk import runs per-row validator + forces `session.tenantId` |
| **BL-DAT-60** | **Forged audit attribution (tampering only)** | Client-supplied `actorId`, `createdBy`, `approvedBy`, or audit-action fields overwrite server-derived identity in sensitive financial/admin logs (do **not** file merely for missing audit logs) | Server populates actor/timestamp exclusively from authenticated principal |
| **BL-OPS-63** | **Quota reset via alternate path** | Usage/attempt counter (OTP, promo, API quota) resets on benign action (profile update, failed retry, re-apply) or is tracked per mutable input (email case, deviceId) instead of immutable account ID | Counter keyed to immutable `userId`/`accountId` and incremented atomically |
| **BL-OPS-65** | **Recursive business loop / infinite credit (BLA4)** | User-controlled hierarchy (referral tree, bundle, org chart, split rules) lacks cycle detection and depth cap, enabling infinite reward/cashback generation or stack-overflow crash | Visited-set cycle check + explicit max depth enforced before processing |
| **BL-OPS-68** | **Cost-amplifying / state-changing notification abuse** | Unauthenticated or unbounded notification/webhook-retrigger endpoint sends paid SMS/OTP/email floods or re-fires financial side effects | Authenticated + strict per-target/per-actor cooldown and rate limit; notification never triggers state transition |
| **BL-OPS-70** | **Fail-open business validation** | `catch (Exception e)` around fraud, balance, KYC, limit, or signature check logs and returns `true` / proceeds with transaction | Catch block fails closed (rejects/aborts transaction or marks `MANUAL_REVIEW`) |
| **BL-RESP-71** | **Execute without DB step-up** | Money/identity mutation does not load `otp_verified` / `mfa_passed` / `pin_verified` row in same transaction (client flag or prior HTTP response only) | Execute joins consumed verify record `user+purpose` (`trust-boundary-fraud-audit.md` RESP-01…03) |
| **BL-RESP-72** | **Client payment status oracle** | Order/wallet marked paid on request field, return URL, or unspecific 200 JSON — no PSP id lookup or signed webhook | State transition only on webhook/gateway query (`PAY-04`, `PAY-05`) |
| **BL-RESP-73** | **Unbound verification token replay** | `verificationId` / `otpSessionId` reusable across users, amounts, or purposes | Single-use, bound fields in verify row (`RESP-08`) |

---

## 3. Explicitly Excluded (Do NOT report as Findings)

These are operational reliability, product fairness, or hardening items — **not** confirmed security vulnerabilities. Mention in **Residual Risk** or **Top Structural Risks** only if systemic, never as `VULN`/`AUTH` Findings:

- **#42 Reservation hoarding** (without unauthenticated memory/DB exhaustion) — anti-scalping / product policy.
- **#46 Queue position manipulation** — fairness bug unless it bypasses payment or authorization.
- **#49 Inventory sync failure / #50 Lock abandonment** — operational reliability / stale lock cleanup.
- **#60 Missing audit logging** (absence of log lines where nothing is forged) — compliance/hardening (A09), not an exploitable defect.
- **#16/#17 Non-exploitable rollback cleanup** — orphaned temp records where **no** money, credit, or privilege was granted.
- **#64 Generic missing rate limit on authenticated non-costly reads** — operational hardening, not a confirmed exploit.

---

## 4. BL-001…BL-070 Cross-Walk (Coverage Index)

| Range | Covered by existing rule | Covered by new pack rule (`BL-*` / `BUS-*`) | Excluded (non-security) |
|---|---|---|---|
| **A. Financial (1–10)** | 1,2 (`L30`), 4 (`BUS-02`), 5 (`blind-spots §1`), 6 (`BUS-03`), 8 (`BUS-05`), 9,10 (`§1`) | **3** (`BL-FIN-03` / `BUS-14`), **7** (`BL-FIN-07` / `BUS-15`) | — |
| **B. Workflow / State (11–20)** | 11 (`BUS-08`), 14 (`LOG-05`), 20 (`senior-researcher #4`) | **12,13** (`BL-SM-12/13` / `BUS-16`), **15** (`BL-SM-15`), **16,17** (`BL-SM-16` exploitable only), **18** (`BL-SM-18` / `BUS-17`), **19** (`BL-SM-19`) | 16,17 non-exploitable cleanup |
| **C. Lifecycle (21–30)** | 25 (`LOG-04`) | **21,22** (`BL-LIFE-21` / `BUS-18`), **23** (`BL-LIFE-23` / `BUS-18`), **24** (`BL-LIFE-24`), **26,27** (`BL-LIFE-26`, `auth-flow A7`), **28** (`BL-SM-18`), **29** (`BL-LIFE-29` / `BUS-19`), **30** (`BL-LIFE-30` / `BUS-19`) | — |
| **D. Rewards (31–40)** | 33,38 partial (`BUS-03`) | **31,32,33,34,35,36,37,39,40** (`BL-FIN-07`, `BL-REW-31`, `BL-LIFE-24/29` / `BUS-15`) | ML-only fraud heuristics |
| **E. Inventory / Booking (41–50)** | 41 (`BUS-02`), 45 (race `LOG-07` when financial/exclusive), 47 (`idor-bola`) | **43,48** (`BL-RES-43` / `BUS-20`), **44** (`BL-RES-44`) | **42,46,49,50** |
| **F. Data Integrity (51–60)** | 51,52 (`LOG-04`/`L14`), 53 (`BUS-11`), 55 (`LOG-04`), 56 (`LOG-03`) | **54** (`BL-LIFE-29`), **57,58** (`BL-DAT-57`), **59** (`BL-LIFE-26`), **60** forged actor (`BL-DAT-60`) | **60** missing logs |
| **G. Feature / Ops (61–70)** | 61 (`LOG-14`/`BUS-10`), 62 (`LOG-15`), 66 (`LOG-11`), 69 (`blind-spots §1`) | **63** (`BL-OPS-63`), **65** (`BL-OPS-65`), **67** (`BL-SM-18`), **68** (`BL-OPS-68`), **70** (`BL-OPS-70`) | **64** non-costly auth-only |
