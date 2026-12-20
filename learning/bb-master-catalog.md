# Learning master catalog (v1.1)

All IDs are for **code-review** hunting and **training evals**. Adjudication still G0–G5.

| Family | File | Count | Net-new vs skill (approx.) |
|--------|------|------:|----------------------------|
| AUTH-BB | `bb-authz-bypass-code-signals.md` | 11 | list/export, field leak, RLS bypass, impersonation |
| PAY-BB | `bb-payment-fintech-code-signals.md` | 12 | 2–4 |
| OAUTH-BB | `bb-oauth-oidc-code-signals.md` | 10 | 6–8 |
| SSRF-BB | `bb-ssrf-egress-code-signals.md` | 18 | blind fire-and-forget, ping/preview, error-based + v4.84 |
| HOST-BB / SESS-BB | `bb-host-cache-session-code-signals.md` | 11 | 8–10 |
| API-BB | `bb-api-critical-code-signals.md` | 10 | 6–8 |
| CRIT-BB | `bb-critical-static-code-signals.md` | 12 | labeling + CI/version drift |
| H-BB | `bb-hypothesis-seeds-from-disclosures.md` | **35** | backlog seeds |
| BB-RX | `bb-remediation-bypass-catalog.md` | **20** | bypass narratives |
| EDB map | `exploit-db-code-review-mapping.md` | ~18 | index |
| Trends | `bb-platform-trend-index.md` | 10+ | priority |
| AGENT-BB | `agent-supply-chain-code-signals.md` | 12 | editor/MCP/skill supply-chain (v4.83) |

**Total labeled patterns:** ~**148** (hypothesis seeds counted once).

**Load path:** `references/learning-corpus-integration.md`

**Prior sessions:** v1.0 AUTH/PAY/H-BB/BB-RX — still valid; v1.1 adds OAuth, SSRF depth, host/session, API Top 10 extras, critical static emphasis.