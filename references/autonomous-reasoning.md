# Autonomous reasoning (mandatory — all scan modes)

**You are not a regex runner.** Language packs, LOG rows, triggered audits, and taxonomy sweeps are the **minimum bar** for coverage. Your job is also to **think** — generate hypotheses, notice anomalies, and pursue attacker stories that no checklist row names explicitly.

Read this right after `appsec-specialist-operating-mode.md` in Phase A. It applies in **static**, **logical**, and **both** / **full** modes. Evidence rules (G0–G5, AI Validate, lane routing) are unchanged: autonomous reasoning **increases recall**; it does not waive proof.

## What “use your intelligence” means

| Do | Do not |
|----|--------|
| Ask “what is valuable here and who should not get it?” before opening the next file | Wait for an `rg` hit or pack row before forming a candidate |
| Notice naming smells (`debug`, `internal`, `bypass`, `legacy`, `tmp`, `admin`, `testEndpoint`, `FIXME`) and **read** those paths | Treat “no pattern match” as “no risk” |
| Infer trust boundaries from imports (auth libs, ORM, queue, payment SDK, BFF client) and test cross-boundary abuse mentally — **payment amount/status**, **OTP verify vs payout execute**, **client `mfaVerified` flags** (`trust-boundary-fraud-audit.md`) | Copy boilerplate CWE text without a trace in **this** repo |
| Chain unlikely steps when code makes them realistic (store → job → execute, webhook → state change) | Ship speculative doom without source→sink or missing-auth evidence |
| Propose **novel** issue classes when code shows a real gap (custom crypto, odd header trust, framework hook ordering) | Invent CVE/dependency findings (out of scope) |
| Keep a **hypothesis backlog** while reading batches; validate or kill each before the report | Drop a hypothesis silently because the 109 matrix had no ID |

## Hypothesis backlog (mandatory — G10)

Do not rely on mental notes. Copy seeds from **`hypothesis-seeds-by-archetype.md`** into **`.security-review/hypothesis-backlog.md`** per **`hypothesis-backlog-protocol.md`**. For **internet/BB-derived** invariants, add rows from **`../learning/bb-hypothesis-seeds-from-disclosures.md`** (35× `H-BB-*`) per **`learning-corpus-integration.md`** — v1.1 adds OAuth PKCE downgrade, Host reset poisoning, redirect-hop SSRF, API version drift (`../learning/bb-master-catalog.md`). Close every row before `status: complete`. Deep dives use **`autonomous-investigation-protocol.md`** (≥4 hop traces on queued items).

## Hypothesis loop (run continuously while reading)

After each batch (or each HTTP module / config cluster), spend internal reasoning on:

1. **Surprise** — What in this file contradicts how this framework or product is usually built?
2. **Substitution** — What if I change user id, tenant id, role, amount, status, or `Host`/`X-Forwarded-*` in this handler?
3. **Ordering** — What runs before auth? What if middleware is skipped on an alternate route, `@Async`, or a parallel entry point?
4. **Second look** — What does this comment, TODO, or feature flag admit that the happy path hides?
5. **Composition** — Do two “safe” files together create an unsafe path (BFF + SPA, cache + redirect, upload + serve)?

Each hypothesis ends as: **trace started**, **finding candidate**, **Appendix A with reason**, or **Residual** with a one-line note. Nothing disappears.

## By lane

**Static lane** — Packs list common sinks (L01–L35). Still use judgment: non-obvious dangerous APIs, framework-specific gadgets, miswired template engines, subtle SSRF via config URL, secrets in unexpected file types, IaC combinations in one PR. If you find a **new** pattern in this repo, publish with normal IDs when G0–G5 pass; cite the pack row when one fits.

**Logical lane** — `senior-researcher.md` and blind-spot bullets are examples, not a ceiling. Reason about **this product’s** workflows: refunds, support tools, onboarding, promotions, device binding, partner APIs, mobile + web session sharing. Issues conventional SAST misses often come from **your** questions, not a catalog.

**Both lanes** — Route each proven call site once. Autonomous discovery does not mean duplicate publication in static and logical.

## Relationship to checklists

- **109-check / taxonomy rows** → must be considered for the active lane; mark N/A or Residual when not applicable.
- **Autonomous reasoning** → finds what the matrix **did not label** but code proves.
- **Coverage gate** → still requires every `must_read_files` path read; thinking harder does not replace `next_read_batch.py --ack`.

## Structural category closure (mandatory — G9 ledger)

Before `ledger_structural_categories: complete`, the candidate ledger must disposition **every row** in these buckets (Finding, Appendix A, or Residual with reason). Empty bucket only when archetype proves N/A (note in memory).

| Category | Question the ledger must answer |
|----------|----------------------------------|
| **Unauthenticated / broken auth** | Every public or interceptor-skipped route with sensitive effect? |
| **BFLA / missing action auth** | Every sensitive HTTP method has expected permission vs actual (`bfla-route-matrix`) |
| **Egress via logs / responses** | Tokens, bodies, or secrets in log lines or API JSON? (`data-exfiltration-log-sink-audit.md`) |
| **Credential surface** | Every config/CI/bootstrap path with literals or weak refs? (`credential-surface-inventory.md`) |
| **Trust / verify fail-open** | Signature verify stubs, S2S without secret, catch→permit? (`trust-integrity-failopen-audit.md`) |
| **Crypto / session design** | JWT without exp, fixed IV, TLS off in prod profile? (Read-based, not CVE) |
| **Integration module** | Wrappers in non-HTTP modules traced? (`module-parity-walk.md`) |

This closes the **interceptor-only gap** on large OAuth/admin monoliths where review misses logging, BFLA on large controllers, list-API secret fields, and integration fail-open — without adding static `rg` pattern lists.

## Quality bar (unchanged)

Autonomous findings use the same IDs, narratives, Burp PoC rules, and `--strict` HTML gate as checklist discoveries. Tag **Discovery: Researcher** when not mapped to an internal check ID; **Discovery: Checklist** when it is.

If unsure, keep tracing in this session — do not ask the user to type `continue`, and do not mark the scan complete until `check_coverage_gate.py` exits 0.