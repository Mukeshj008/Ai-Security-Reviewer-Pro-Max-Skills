# Payment & fintech logic — code signals from BB / WSTG

**Lane:** Logical (+ static for type confusion). **Skill base:** `trust-boundary-fraud-audit.md` PAY/RESP/FRAUD.

---

## PAY-BB-001 — Non-integer or negative quantity/amount from client

| Code signals | `double`/`float` qty; missing `quantity <= 0` guard; `unitPrice * qty` in app not DB |
| Invariants | Conservation of value; quantity ∈ positive integers for countable goods |
| Disclosure echo | “0元购” fractional `skuQty`; negative cart lines |
| DAST note | Parallel requests optional; code TP if server accepts negative in DTO binding |

## PAY-BB-002 — Required field omission changes tier (free vs paid)

| Code signals | `if (prizeIdList == null \|\| empty) payType = FREE` without rejecting request |
| Invariants | Exclusivity — paid path must require validated paid selection |
| Bypass | Send `[]` vs omit field vs null |

## PAY-BB-003 — Integer overflow / precision collapse

| Code signals | `int` amount fields; `999999999` literals in tests; `BigDecimal` constructed from float |
| Invariants | Monotonicity; no wrap to negative credit |
| Skill | BL-FIN, `business-logic-security-pack.md` |

## PAY-BB-004 — Rounding asymmetry (gateway vs ledger)

| Code signals | Different `RoundingMode` for charge vs credit; wallet uses HALF_UP, PSP HALF_DOWN |
| Invariants | Conservation across PSP + internal ledger |

## PAY-BB-005 — Client-chosen FX rate or currency

| Code signals | Request DTO includes `fxRate`, `currency`; debit/credit use different fields |
| Skill | PAY-08 `trust-boundary-fraud-audit.md` |

## PAY-BB-006 — Webhook/callback without idempotency key

| Code signals | `repayToAccount` on every POST; no `paymentId` unique index; duplicate webhook + client confirm |
| Invariants | Uniqueness — one settlement per external txn id |
| Skill | PAY-10, async-second-order |

## PAY-BB-007 — Status oracle (client or return URL)

| Code signals | `if (body.status == SUCCESS)` mark paid; query `?status=success` handler |
| Skill | PAY-04, PAY-05, RESP-* |

## PAY-BB-008 — Signature verify stub

| Code signals | `return true;` after verify method; commented `verifySHA512`; non-constant-time `==` on MAC |
| Skill | SIG-01/02 in extended scans, `trust-integrity-failopen-audit.md` |

## PAY-BB-009 — Check-then-act race (TOCTOU)

| Code signals | `getBalance()` then separate `updateBalance()`; no `@Transactional` isolation; optimistic lock missing |
| Code-only limit | Prove **structural** gap; mark race **Residual** if cannot reproduce |
| Skill | `business-logic-abuse-checklist.md` BUS races |

## PAY-BB-010 — Idempotency key scoped to session not resource

| Code signals | Idempotency stored in Redis keyed by client only; replay across accounts |

## PAY-BB-011 — SKU / product_id swap at checkout

| Code signals | Client sends `product_id`; server prices from client DTO not catalog join |

## PAY-BB-012 — Drop `sign` / reorder signed fields

| Code signals | Map all params into tree except `sign`; verify uses sorted subset only |

---

## Business invariants (BB library synthesis)

Use when reading any money workflow:

| Invariant | Violation proof in code |
|-----------|-------------------------|
| Conservation | Refund credit without debit; double webhook credit |
| Uniqueness | Coupon/gift card decrement not atomic |
| Monotonicity | Status downgrade without compensating transaction |
| Exclusivity | Two holds on same inventory row |

Ref: [OWASP WSTG 14.10 Payment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/10-Test-Payment_Functionality)