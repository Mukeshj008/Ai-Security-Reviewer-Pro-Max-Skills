# Learning corpus integration (Phase A — v1.1)

**Path:** `../learning/README.md` · **Catalog:** `../learning/bb-master-catalog.md`

## When mandatory

| Condition | Action |
|-----------|--------|
| **Logical or both** lane active | Load learning corpus per table below |
| Inventory has **HTTP** (`http_modules` non-empty) | ≥ `bb-authz` + `bb-api-critical` + hypothesis seeds |
| OAuth/SSO in archetype or `oauth`/`jwt` in configs | Add `bb-oauth-oidc` + `bb-host-cache-session` |
| Fintech / payment / lend / collections | Add `bb-payment-fintech` |
| Outbound HTTP clients in integrations module | Add `bb-ssrf-egress` |
| `.claude/`, `.cursor/`, or multiple `SKILL.md` / `CLAUDE.md` in repo | `agent-supply-chain-code-signals.md` + `untrusted-target-repo-policy.md` |
| **Static** lane (any) | `bb-critical-static` + `exploit-db-code-review-mapping` after lang packs |

**Static-only** without HTTP: only `bb-critical-static` + EDB map (optional).

## Load order (token-efficient)

1. `bb-platform-trend-index.md` — select 3–5 trend rows  
2. Archetype modules (min 2 files):  
   - API: `bb-authz-bypass-code-signals.md`, `bb-api-critical-code-signals.md`  
   - Fintech: + `bb-payment-fintech-code-signals.md`  
   - Identity: + `bb-oauth-oidc-code-signals.md`, `bb-host-cache-session-code-signals.md`  
   - Integrations: + `bb-ssrf-egress-code-signals.md`  
3. Copy **≥5** rows from `bb-hypothesis-seeds-from-disclosures.md` → `.security-review/hypothesis-backlog.md`  
4. Phase B: `bb-remediation-bypass-catalog.md` for **Bypass resistance**  
5. Record in scan attestation: `Learning corpus: v1.1 — modules loaded: …`

## Relationship to core skill

| Corpus | Core skill |
|--------|------------|
| AUTH-BB / API-BB | `idor-bola-audit.md`, `authorization-privilege-escalation-audit.md`, **`policy-engine-authz-audit.md`** (AUTH-BB-008…011) |
| PAY-BB | `trust-boundary-fraud-audit.md`, `business-logic-security-pack.md` |
| OAUTH-BB | `effective-controls-catalogue.md` OAUTH-01, `jwt-deep-test.md`, `auth-flow-audit.md` |
| SSRF-BB | Lang L09, SSRF-ADJ-01, **SSRF-ADJ-01-BLIND**, **`blind-ssrf-audit.md`**, **`bb-ssrf-egress`** SSRF-BB-001…018 |
| RPC stacks | **`rpc-authz-matrix.md`** + `protocol-scans-graphql-ws-grpc.md` |
| CRIT-BB | Lang packs L01–L35, `iac-misconfig-scan.md` CI-01 |

**Not a replacement** for G0–G5 or 100% `must_read_files` coverage.

## Training use

Export `bb-master-catalog.md` IDs into JSONL: `{"id":"OAUTH-BB-001","signal":"...","invariant":"..."}` for eval/fine-tune.