# Scan modes

This file is the only mode switch. Read it once before Phase A. Publication lists live in the lane files, not in the portal prompt.

## How a mode is chosen

| Caller says | Active lanes |
|---|---|
| Nothing (the skill is invoked directly) | **both** |
| `both` or `full` | **both** |
| `static` | **static** only |
| `logical` or `scanner_gaps` | **logical** only |

An unknown mode name is **both**. Do not invent a third publication list in the task text. If the task and this file disagree, this file wins.

## One pass, then route

Inventory, the file walk, and the coverage gate run **once** in every mode. `check_coverage_gate.py` still requires every `must_read_files` path. A mode filters what you publish. It does not mean a second read of the repo.

For each call site, pick **one** lane before G0–G5, adjudicate **once**, and emit **one** ID or one Appendix A row:

| What the code shows | Lane |
|---|---|
| Direct first-order sink, dangerous API, standalone secret, generic weak algorithm, handler-local missing auth, or a single-file header/CORS/TLS/IaC/mobile-manifest issue | **static** |
| Business, identity, ownership, state, trust-boundary, second-order, or multi-file issue, or a High/Critical control that a pattern scanner would treat as safe but a reachable path defeats | **logical** |
| A control is present and the reachable paths do not defeat it | Appendix A once. Do not reopen it in the other lane |

The same root cause is never both a static finding and a logical finding. A bypass is logical only; do not also publish the unprotected-sink version of that same path.

## What to load

Load a reference only when its lane is active. In **both**, load each file once and route candidates with the table above. Do not run a lang-pack sweep and then a second researcher sweep over those same sinks. Triggered audits below are mandatory for their owning lane; language-pack activation never suppresses them.

**Static lane** — read `references/scanner-static.md`. Also load, once:

- `lane-completeness-gate.md` + `application-archetype-brief.md` + `credential-surface-inventory.md` (G9 — set non-applicable lanes to `na`)
- active `lang-packs/<pack>.md` (the sink list)
- `secrets-patterns.md` and `secret-type-labels.md`
- `iac-misconfig-scan.md` for **single-file** rules only
- `mobile-sast-manifest.md` for a flag that is visible in one manifest entry
- `xml-security-audit.md` for an unprotected parser or direct XML injection
- `iframe-postmessage-audit.md` when `postMessage` or iframe code exists
- `cache-poisoning-audit.md` when cache, CDN, or Redis configuration exists
- `jsbridge-audit.md` when `dsbridge`, `addJavascriptInterface`, or a WebView bridge exists
- `llm-ai-security-audit.md` when an LLM SDK or vector database exists
- `file-upload-path-traversal-audit.md` for every L10/L11 hit, upload, file-serve, archive, image, or document processor
- `output-generation-injection-audit.md` for CSV/XLSX export, server PDF/headless rendering, mail, LaTeX, or backend query-string construction
- `spa-bff-surface-audit.md` when the repo has **no in-repo HTTP server** but `src/**` contains `httpFetch` / `getApiUrl` (mandatory for React/Vue SPAs)
- `deeplink-audit.md` when inventory lists `DeeplinkWrapper`, `OpenDeeplinkFromUrl`, `featuretype=openlink`, or `deeplink-audit.md` grep triggers — **static lane** may publish open-redirect/openlink; logical lane pairs with session-in-URL rows
- **`learning/bb-critical-static-code-signals.md`** + **`learning/exploit-db-code-review-mapping.md`** after active lang packs (v4.81 — critical emphasis)
- **`blind-ssrf-audit.md`** when outbound HTTP clients exist in first-party code (mandatory with `bb-ssrf-egress` on logical/both; static lane runs blind pass on all SSRF sinks)

**Logical lane** — read `references/scanner-blind-spots.md`. Also load, once, only when the repo triggers them:

- `senior-researcher.md` LOG-01…15
- `lane-completeness-gate.md` + `application-archetype-brief.md` (always — G9 before complete)
- `reasoning-completeness-gate.md` + hypothesis/chain/synthesis refs (always — G10 before complete)
- **`learning-corpus-integration.md`** + **`../learning/`** signal files per archetype (mandatory when inventory lists HTTP modules — v4.81)
- `credential-surface-inventory.md` (always)
- `data-exfiltration-log-sink-audit.md`, `trust-integrity-failopen-audit.md`, `module-parity-walk.md` when triggered (see archetype brief table)
- `idor-bola-audit.md`, `authorization-privilege-escalation-audit.md`, `per-method-auth-audit.md` (effective route, not a missing local annotation)
- **`policy-engine-authz-audit.md`** when Casbin/Oso/Cerbos/Cedar/Pundit/DRF/SpiceDB/RLS migrations detected
- **`rpc-authz-matrix.md`** when gRPC, tRPC, or Connect detected (with `protocol-scans-graphql-ws-grpc.md`)
- `business-logic-abuse-checklist.md` (BUS-01…20), `business-logic-security-pack.md` (confirmed-security BL-001…BL-070 & 8 semantic analyzers when financial/workflow/reward/lifecycle logic exists), **`business-logic-threat-scenarios.md`** (same trigger — numbered app-specific scenarios → hypothesis backlog; **single agent only**), **`trust-boundary-fraud-audit.md`** (mandatory on **every** logical/both walk — payment manipulation, response-oracle OTP bypass, client trust / fraud boundaries), `async-second-order-audit.md`, `jwt-deep-test.md`, `protocol-scans-graphql-ws-grpc.md`
- `auth-flow-audit.md` for login, reset, OTP/MFA, identity-change, response-oracle step-up (**A9**), or HMAC/API-key verification flows
- `cloud-storage-baas-audit.md` for S3/GCS/Azure storage, presigned/SAS URL, Firebase, or Supabase code/rules
- `protocol-scans-graphql-ws-grpc.md` for GraphQL alias/batch brute-force when sensitive mutations exist
- `mobile-sast-audit.md` and `deeplink-audit.md` when the finding needs the manifest plus the handler (or web deeplink handler such as `openlink` / `params.url`)
- `spa-bff-surface-audit.md` when BOLA, refund, or proxy URL abuse needs a client→BFF table (same trigger as static lane)
- `iac-misconfig-scan.md` only for the multi-file cases named in `scanner-blind-spots.md`

Do not load the other lane’s files. In **logical**, do not publish from a lang-pack row; use a pack only as a hint that a control exists, then test item 5 in `scanner-blind-spots.md`. In **static**, do not load the logical audits above.

`senior-researcher.md` in **both**: static defects that match a lang-pack row stay static. Do not record them again as researcher findings.

## Report

One report. On each finding’s Classification line add `Lane: Static` or `Lane: Logical`. Logical findings also include `### Why conventional SAST misses this`. Static findings do not.

Phase C PoCs are only for findings the active lane will publish. Do not write a Burp request for a candidate this mode drops.

In the Completeness & Residual Risk Register, mark classes that belong to a lane you did not run as `N/A — other scan lane not selected`. Do not mark them PASS, and do not sweep them anyway.
