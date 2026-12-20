# Bug-bounty & internet-sourced learning corpus (code-review)

**Purpose:** High/critical issues **visible in source** from public disclosures (HackerOne, Bugcrowd/YesWeHack-class writeups), OWASP API Top 10 / WSTG, OAuth advisories (Authentik, Keycloak, Glewlwyd), GitHub GHSA, [ssrf.guide](https://ssrf.guide), and Exploit-DB **classes** — not live platform scraping.

```yaml
learning_version: 1.1.0
skill_compat: ">=4.81"
last_curated: 2026-12-20
pattern_count: ~125
```

## File map (load by archetype)

| File | When |
|------|------|
| [bb-master-catalog.md](bb-master-catalog.md) | ID index — start here |
| [bb-platform-trend-index.md](bb-platform-trend-index.md) | Priority trends 2024–2026 |
| [bb-authz-bypass-code-signals.md](bb-authz-bypass-code-signals.md) | IDOR, GraphQL node, split ACL |
| [bb-payment-fintech-code-signals.md](bb-payment-fintech-code-signals.md) | Money, webhooks, races |
| [bb-oauth-oidc-code-signals.md](bb-oauth-oidc-code-signals.md) | PKCE downgrade, redirect_uri, ATO |
| [bb-ssrf-egress-code-signals.md](bb-ssrf-egress-code-signals.md) | Redirect-hop SSRF, metadata |
| [bb-host-cache-session-code-signals.md](bb-host-cache-session-code-signals.md) | Reset poisoning, XFH, session |
| [bb-api-critical-code-signals.md](bb-api-critical-code-signals.md) | API1/2/5/6/8/10 code gaps |
| [bb-critical-static-code-signals.md](bb-critical-static-code-signals.md) | Deser, XXE, CI inject, version drift |
| [bb-hypothesis-seeds-from-disclosures.md](bb-hypothesis-seeds-from-disclosures.md) | **35** `H-BB-*` backlog rows |
| [bb-remediation-bypass-catalog.md](bb-remediation-bypass-catalog.md) | **20** `BB-RX-*` |
| [exploit-db-code-review-mapping.md](exploit-db-code-review-mapping.md) | EDB class → sink |

## Skill integration

**Mandatory** when `scan-modes.md` logical/both **and** inventory has HTTP or OAuth (see `references/learning-corpus-integration.md`):

1. Trend index → pick modules  
2. Load 2–4 signal files matching archetype  
3. Copy ≥5 `H-BB-*` into `hypothesis-backlog.md`  
4. Use `BB-RX-*` in every Detailed Finding remediation  

Does **not** replace: `trust-boundary-fraud-audit.md`, lang packs, G9–G11, full file read.

## Training

Each `*-BB-NNN` row = `{invariant, code_signal, severity, source_class}` for fine-tuning or regression prompts.

## Ethics

Disclosed reports and advisories only. No credential stuffing, no unauthorized testing instructions.