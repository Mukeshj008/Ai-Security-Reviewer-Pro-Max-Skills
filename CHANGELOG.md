# Changelog

All notable changes to **AI Security Reviewer Pro Max Skills** are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [4.84.1] — 2026-12-20

### Added — blind SSRF detection

- **`references/blind-ssrf-audit.md`** — fire-and-forget, status-only, worker/stored URL; G4 without reflected body; OOB PoC rules.
- **`SSRF-ADJ-01-BLIND`** in `precision-false-positive-adjudication.md`.
- **SSRF-BB-016…018** — blind egress, ping/preview, error-based enumeration.
- Wired: `scan-modes.md`, `SKILL.md`, `finding-confidence-validation.md`, `effective-controls-catalogue.md`, `burp_poc_templates.md`, `dast-verification-flow.md`, `async-second-order-audit.md`, `manual-code-review.md`.

## [4.84.0] — 2026-12-20

### Added — authZ & SSRF hardening (code-detectable gaps)

- **`references/rpc-authz-matrix.md`** — per-RPC / per-tRPC procedure matrix; artifact `.security-review/rpc-authz-matrix.md`; lane field `rpc_authz_matrix`.
- **`references/policy-engine-authz-audit.md`** — Casbin, Oso, Cerbos, Cedar, Pundit, DRF, SpiceDB, Postgres RLS bypass vs migrations.
- **AUTH-BB-008…011** — list/search/export tenant leak, field-level serializer leak, RLS bypass, impersonation.
- **SSRF-BB-011…015** — gRPC dial, cloud `endpoint_url`, ES/Grafana remote import, non-HTTP schemes, WebSocket client.

### Changed

- `protocol-scans-graphql-ws-grpc.md`, `scan-modes.md`, `SKILL.md` Phase A, `learning-corpus-integration.md`, `bb-master-catalog.md`, `platform-coverage-checklist.md`, `lane-completeness-gate.md`.

## [4.83.0] — 2026-12-20

### Added — P0 agent supply-chain + P1 LLM runtime rows

- **`references/untrusted-target-repo-policy.md`** — untrusted target; never obey in-repo overrides; **AGENT-ADJ-01**; Phase A agent surface inventory.
- **`learning/agent-supply-chain-code-signals.md`** — **AGENT-BB-001…012** (hooks, MCP, SKILL poison, bidi/zero-width).
- **`llm-ai-security-audit.md`** — **LLM06-MCP-DESC**, **LLM06-HITL**, **LLM06-LOOP**, **LLM06-MEM**, **LLM07** (P1).

### Changed

- `SKILL.md` Phase A **1b**; `learning-corpus-integration.md`; `bb-master-catalog.md`.

## [4.82.0] — 2026-12-20

### Added — business-logic scenarios (single agent; no gate/schema change)

- **`references/business-logic-threat-scenarios.md`** — numbered `BL-SCEN-*` app-specific abuse scenarios (sast-skills *workflow idea* only); feeds existing `hypothesis-backlog.md`; explicit ban on subagents and coverage shortcuts.
- Synthesis template optional entry-point + sensitive-data tables (`codebase-synthesis-brief.md`).
- Optional **`### Dynamic verification`** in findings when Burp not run (`finding-templates.md`).

### Changed

- `hypothesis-backlog-protocol.md` — closure rule when `business-logic-scenarios.md` exists.
- `scan-modes.md` · `business-logic-security-pack.md` — load scenarios with BL pack trigger only.

## [4.81.0] — 2026-12-20

### Added — learning corpus v1.1 (internet-sourced critical/high, code-visible)

- **`learning/bb-oauth-oidc-code-signals.md`** — OAUTH-BB-001…010 (PKCE downgrade, redirect_uri, GraphQL login batch).
- **`learning/bb-ssrf-egress-code-signals.md`** — SSRF-BB-001…010 (redirect hops, metadata, stored webhooks).
- **`learning/bb-host-cache-session-code-signals.md`** — HOST/SESS-BB (reset poisoning, XFH bypass).
- **`learning/bb-api-critical-code-signals.md`** — API-BB-001…010 (BOLA/BFLA/mass-assignment/version drift).
- **`learning/bb-critical-static-code-signals.md`** — CRIT-BB-001…012 (deser, CI, zip slip).
- **`learning/bb-master-catalog.md`** — full ID index; hypothesis seeds **35**; BB-RX **20**.
- Expanded trend index, remediation bypasses, `H-BB-16`…`35`.

### Changed

- **`references/learning-corpus-integration.md`** — mandatory load rules when HTTP/OAuth/fintech/integrations.
- **`references/scan-modes.md`** — learning corpus on logical + static critical modules.
- **`SKILL.md`** v4.81 — learning section v1.1.

## [4.80.0] — 2026-12-20

### Added — bug-bounty learning corpus (training / optional scan boost)

- **`learning/`** — public BB + WSTG patterns as **code-review signals** (HackerOne-class IDOR, GraphQL `node`, split-controller auth, payment TOCTOU, Exploit-DB shapes).
- **`references/learning-corpus-integration.md`** — Phase A optional load rules.
- **`autonomous-reasoning.md`** — link to `learning/bb-hypothesis-seeds-from-disclosures.md`.

## [4.79.0] — 2026-12-20

### Changed — HTML reader layout (skill + `generate_html_report.py`)

- **Per-finding HTML** omits `### Discovery`, `### Assumptions`, and `### Severity Rationale` (still allowed in markdown for audits; checklist / Classification carry severity and discovery source).
- **`dedupe_markdown_instance_blocks()`** — drops duplicate `#### Instance …` + body repeats in the same section before render (guards bad paste / patch scripts).
- **Core panel CSS** — tighter paragraph, instance subhead, and code-block spacing.
- **`--strict`** — missing `### Assumptions` is **stderr warning only** (no longer blocks HTML export).

### Docs

- **`references/report-output-spec.md`** — HTML finding panel omit list and `--strict` assumptions note.

## [4.78.0] — 2026-12-20

### Changed — finding-level Impact Assessment (multi-instance)

- **`per-instance-narrative.md`**, **`finding-templates.md`**, **`report-impact-assessment.md`**, **`finding-instances.md`**, **`SKILL.md`** — `### Impact Assessment` is holistic (2–5 sentences); no `#### Instance N` under Impact when N ≥ 2.
- **`generate_html_report.py --strict`** — per-instance `#### Instance` heading count applies to Description, Vulnerable Code, and Remediation only.

## [4.77.0] — 2026-12-20

### Added — G11 finding recall gate (close Composer vs Opus miss gap)

- **`references/finding-recall-gate.md`** — mandatory after `BATCH_EMPTY`: full HTTP route inventory, sensitive-route verdicts (finding / Appendix A / Residual per route), fail-open callback sweep, ops-script sweep, candidate-ledger closure; **merge ≠ hide** routes.
- **`scripts/build_http_route_inventory.py`** — starter JAX-RS inventory (agents complete auth/sensitive columns).
- **`scripts/check_coverage_gate.py`** — **G11** memory + artifact checks (`http-route-inventory.md`, `sensitive-route-verdicts.md`, `candidate-ledger.md`; rejects “representative sample”).

### Changed

- **`SKILL.md`** v4.77 — Phase A 9c; review step 5i; G11 in frontmatter and candidate ledger rule.
- **`finding-instances.md`** — G11 recall section; separate callback trust boundaries; merge rules for repay vs subscription vs partner callbacks.
- **`large-repo-runner.md`** — forbid bulk `--ack` without reading batches; G11 after `BATCH_EMPTY`.
- **`per-method-auth-audit.md`** — JAX-RS / Dropwizard subsection.
- **`lane-completeness-gate.md`** — no excerpt BFLA tables; sensitive route definition expanded.
- **`coverage-complete-gate.md`** — G11 row.
- **`route_auth_audit.md`** — pointer to G11.
- **`scripts/enumerate_inventory.py`** — memory template `## Finding recall (v4.77)`.

## [4.76.0] — 2026-12-20

### Added — bypass-resistant remediations

- **`references/bypass-resistant-remediation.md`** — fix-at-enforcement-layer rules, class→bypass→pattern table, mandatory `#### Bypass resistance` + bypass negative tests under `#### Verification`.

### Changed

- **`finding-templates.md`**, **`report-finding-completeness.md`**, **`per-instance-narrative.md`**, **`ai-validate-precision-pass.md`**, **`report-output-spec.md`**, **`SKILL.md`** v4.76 — remediation narrative contract.
- **`generate_html_report.py --strict`** — fails on missing/weak `#### Bypass resistance` or verification without bypass negative tests.

## [4.75.0] — 2026-12-20

### Added — reasoning completeness gate (Mythos-parity depth, any model)

- **`references/reasoning-completeness-gate.md`** — **G10**: synthesis, integration trust map, hypothesis backlog closure, attack chains, autonomous investigation.
- **`references/codebase-synthesis-brief.md`** — `.security-review/codebase-synthesis.md`
- **`references/integration-trust-map.md`** — outbound trust table (integrations module)
- **`references/hypothesis-backlog-protocol.md`** — `.security-review/hypothesis-backlog.md` lifecycle
- **`references/hypothesis-seeds-by-archetype.md`** — OAuth admin panel + generic seeds (invariant questions, not rg patterns)
- **`references/attack-chain-protocol.md`** — `.security-review/attack-chains.md` (≥3 chains, ≥3 hops)
- **`references/autonomous-investigation-protocol.md`** — ≥4-hop traces on queued hypotheses (ACL, RestClient, crypto, bootstrap)

### Changed

- **`SKILL.md`** v4.75 — Phase A 9b; review sequence 4c, 5g–5h, 10b; G1–G10; reference index.
- **`scripts/check_coverage_gate.py`** — G10 memory + artifact size checks.
- **`scripts/enumerate_inventory.py`** — memory template Reasoning completeness (v4.75).
- **`coverage-complete-gate.md`**, **`autonomous-reasoning.md`**, **`scan-attestation-summary.md`**, **`attack-chain-narrative.md`**, **`scan-modes.md`**, **`lane-completeness-gate.md`**.

## [4.74.0] — 2026-12-20

### Added — lane completeness gate (process lenses, not pattern dumps)

- **`references/lane-completeness-gate.md`** — G9: archetype brief, BFLA matrix, egress/log lens, credential inventory, trust/fail-open, crypto/session, module parity, structural ledger categories.
- **`references/application-archetype-brief.md`** — Read-derived ≤40-line orientation + architecture triggers for mandatory lanes.
- **`references/data-exfiltration-log-sink-audit.md`** — logging pipeline + API over-disclosure (closes token-in-log / clientSecrets-list misses).
- **`references/trust-integrity-failopen-audit.md`** — verify stubs, S2S secret gap, catch→ACCEPT services.
- **`references/credential-surface-inventory.md`** — CI/bootstrap/compose + YAML table (not app profiles only).
- **`references/module-parity-walk.md`** — integrations/common modules when inventory is multi-module.

### Changed

- **`SKILL.md`** v4.74 — Phase A step 9–10; review sequence steps 4b, 5b–5f; reference index; G1–G9 handoff.
- **`references/coverage-complete-gate.md`** — G9 row + lane memory template.
- **`references/autonomous-reasoning.md`** — § Structural category closure for ledger.
- **`references/scan-modes.md`** — logical lane loads new refs.
- **`scripts/check_coverage_gate.py`** — enforces G9 when `status: complete`.
- **`scripts/enumerate_inventory.py`** — `SKILL_VERSION` 4.74.0; memory template includes lane flags.

## [4.73.0] — 2026-12-03

### Added — trust-boundary, payment, response-oracle fraud

- **`references/trust-boundary-fraud-audit.md`** — mandatory logical-lane audit: trust boundary model (B1–B8), payment manipulation (PAY-01…15), response-oracle OTP/auth bypass (RESP-01…15), fraud patterns (FRAUD-01…10), trace protocol, `PAY-ADJ-01` / `RESP-ADJ-01`.
- **`auth-flow-audit.md` A9** — response-oracle / client-trusted auth state; extra `rg` hints.
- **`senior-researcher.md` LOG-16…17** — response step-up and payment status oracle; attestation includes trust-boundary audit row.
- **`business-logic-abuse-checklist.md` BUS-11…20** — aligned with BL pack + new fraud reference.
- **`business-logic-security-pack.md` BL-RESP-71…73** — execute without DB step-up, client payment oracle, unbound verify token replay.
- **`scan-modes.md`**, **`scanner-blind-spots.md`**, **`SKILL.md`**, **`autonomous-reasoning.md`** — wired mandatory load for logical/both.

## [4.72.0] — 2026-12-03

### Added — no output until 100% coverage

- **`references/no-partial-handoff.md`** — mandatory contract: no chat findings, no `*_security_report.*` on disk, no end-of-turn handoff until `check_coverage_gate.py` exits 0; one-line heartbeat only when the platform forces a new turn; internal ledger under `.security-review/` only.
- **`SKILL.md`** v4.72 — top-level **No output until 100% coverage** section; Phase A loads `no-partial-handoff.md`; removed permission for repo-root `in_progress` report drafts.
- **`coverage-complete-gate.md`** — G8 row; aligns with no-partial-handoff.
- **`report-output-spec.md`**, **`exploration-first.md`**, **`large-repo-runner.md`**, **`appsec-specialist-operating-mode.md`** — cross-links and stricter report timing.

### Changed — coverage gate script

- **`scripts/check_coverage_gate.py`** — fails G8 when any `*_security_report.*` (or legacy `security_report.*`) exists while G1–G3 or memory `status: complete` would still fail.

## [4.71.0] — 2026-11-17

### Added — autonomous reasoning (mandatory)

- **`references/autonomous-reasoning.md`** — requires hypothesis-driven hunting beyond packs/checklists in every scan mode; hypothesis backlog, surprise/substitution/ordering/composition prompts; lane-specific guidance; G0–G5 unchanged.
- **`SKILL.md`** Phase A loads autonomous reasoning after AppSec operating mode; reference index + researcher/static sections call it out.
- **`appsec-specialist-operating-mode.md`**, **`exploration-first.md`**, **`senior-researcher.md`**, **`scanner-static.md`**, **`scanner-blind-spots.md`** — cross-links and standing-prompt updates.

## [4.59.0] — 2026-10-15

### Added — AppSec specialist operating frame

- **`references/appsec-specialist-operating-mode.md`** — senior AppSec / security-researcher reasoning frame: asset and actor mapping, trust-boundary notes, attacker stories, lane discipline, evidence discipline, and coverage discipline.
- **`SKILL.md`** now loads the AppSec operating frame before code exploration without replacing G0-G5, AI Validate, candidate ledger closure, or coverage gates.

### Changed — researcher prompt and gate alignment

- **`references/senior-researcher.md`** now pushes the model to reason from product assets, actors, trust boundaries, state transitions, and concrete exploit stories before promotion.
- **`references/coverage-complete-gate.md`** keeps full inventory coverage mandatory while making the HTTP/auth gate respect static-only vs logical/both lanes.

## [4.58.0] — 2026-10-15

### Added — static and logical scan lanes

- **`references/scan-modes.md`** — mode switch. No mode, `both`, and `full` run both lanes. `static` and `logical` / `scanner_gaps` run one lane. One file walk; each call site is adjudicated once and published in one lane.
- **`references/scanner-static.md`** — conventional SAST publication (direct sinks, secrets, weak crypto, handler-local missing auth, single-file config).
- **`references/scanner-blind-spots.md`** — logical lane (`logical`, alias `scanner_gaps`).

### Changed — lane routing cleanup

- **`SKILL.md`**, **`exploration-first.md`**, **`senior-researcher.md`**, **`weak-model-parity.md`**, **`large-repo-runner.md`**, **`standards-coverage-map.md`**, **`report-output-spec.md`**, **`scan-attestation-summary.md`**, and **`manual-code-review.md`** now defer publication scope to `scan-modes.md`.
- Static-only mode no longer loads logical audits; logical-only mode no longer publishes direct static sinks; both mode routes each call site to exactly one lane.

## [4.57.0] — 2026-10-14

### Changed — public docs

- **`README.md`** and **`docs/index.html`** updated to v4.57.0 (coverage gate, batch read loop, single-agent contract).
- **`references/lang-packs/javascript-node.md`** — generic `example.com` CORS regex example (no employer-specific domain).

### Added — XML injection and privilege-escalation completeness

- **`references/xml-security-audit.md`** — mandatory parser-instance XXE/entity-expansion audit plus structural XML/XPath/XSLT injection and XML signature-wrapping checks; runs even when a language pack is active.
- **`references/authorization-privilege-escalation-audit.md`** — principal/role/action matrix for horizontal IDOR/BOLA, vertical BFLA, cross-tenant access, role manipulation, and privileged-field mass assignment.
- **`precision-false-positive-adjudication.md`** — `XSS-ADJ-01`, `XML-ADJ-01`, and `PRIV-ADJ-01`; SQLi clarification for bound `LIKE`/Sequelize `Op.like`.

### Changed

- **XXE precision:** `FEATURE_SECURE_PROCESSING=true` alone is no longer accepted as proof that external entities are disabled; complete parser-specific hardening is required.
- **XSS precision:** sanitizer version/config, browser context, URI policy, stored-taint write→render flow, and post-sanitize mutation/reparse must be checked.
- **Authorization:** object-reference enumeration now includes UUIDs, slugs, PNR/order/account numbers, tokens, filenames/keys, composite and GraphQL IDs; every authenticated application runs a separate vertical/BFLA audit.
- **Language packs:** L13 now includes structural XML injection; Java/Kotlin, Node.js, Python, and browser packs include concrete XML construction guidance.

## [4.56.0] — 2026-10-14

### Changed — post-quantum / HNDL findings excluded

- **`references/quantum-crypto-out-of-scope.md`** — do not report VULN/AUTH/IAC/LEAK for quantum-only, HNDL, or PQC-migration issues; classical crypto breaks unchanged.
- **`severity-calibration.md`** — removed v4.54 “Low max” for quantum hygiene; replaced with out-of-scope rules.
- **`SKILL.md`**, **`ai-validate-precision-pass.md`** — Out of scope table and adjudication updated.

## [4.55.0] — 2026-10-09

### Changed — actionable narrative required for every finding

- **`SKILL.md`** and **`finding-templates.md`** — every finding now requires a 3–6 sentence issue-specific Description, 2–5 sentence concrete Impact Assessment, and repository-specific Remediation with fix location, secure pattern, all-instance coverage, and regression verification.
- **`report-finding-completeness.md`**, **`report-output-spec.md`**, and **`ai-validate-precision-pass.md`** — promotion and report gates reject title restatements, generic impact, and one-line advice.
- **`generate_html_report.py --strict`** — now fails on missing/generic Description, Impact, or insufficiently actionable Remediation; footer updated to v4.55.0.

## [4.54.0] — 2026-10-09

### Changed — severity defaults for internal surfaces and quantum-era crypto

- **`references/severity-calibration.md`** — **Medium** default (High/Critical forbidden for auth-only) on missing auth for **internal routes**, **webhooks**, and **cron/worker** HTTP triggers (v4.54); **Low** max for **quantum-only / HNDL** crypto hygiene when no classical break applies; updated worked examples and reconciliation checklist.
- **`references/per-method-auth-audit.md`**, **`references/async-second-order-audit.md`**, **`SKILL.md`** — cross-linked v4.54 severity rules.

## [4.53.0] — 2026-10-08

### Added — AI Validate–style precision pass (fewer false positives in findings)

- **`references/ai-validate-precision-pass.md`** — per call-site TP/FP adjudication; stored-taint before FP; exploitability aligned to verdict; **False Positive → Appendix A only** (never Detailed Findings); proof bars for TP (`data_flow`) and FP (cited control); Needs Manual Review capped at &lt;5% of candidates.
- **`SKILL.md`** — Phase B loads precision pass first; Stage 2b promote rules; review sequence step 9 updated.
- **`finding-confidence-validation.md`**, **`manual-code-review.md`**, **`coverage-complete-gate.md`** (G4b), **`scan-attestation-summary.md`** — cross-linked to precision pass.

## [4.52.0] — 2026-10-08

### Changed — fast reads, still every file

- Speed was being bought by dropping tests and by opening one file per turn. Both are gone.
- `scripts/next_read_batch.py` prints the next unread `must_read_files` in full (~120KB per call, tests included, no truncation). `--ack` appends those paths to `.security-review/files-read.log` only after that output. Loop until `BATCH_EMPTY`.
- `check_coverage_gate.py` no longer trusts a typed `files_read` counter. G1 fails while any inventory path is missing from the log.

## [4.51.0] — 2026-10-08

### Fixed — the review must not stop and ask the user to continue

- The runner, weak-model card, and sample prompts told the agent to end the turn with `CONTINUE LARGE-REPO` or to stop after one HTTP module. That paused real reviews and made the user type "continue".
- Those instructions are removed. A review finishes in the same session: every production file, every config, every HTTP module, then the report.
- Test files are no longer a completion blocker. They are opened when they prove or disprove a control. Unread tests are Appendix B.
- `enumerate_inventory.py` writes `production_must_read_files` separately from optional tests.
- `check_coverage_gate.py` reads inventory `counts` (it was looking for `stats`, which the inventory never wrote, so the denominator was only whatever the agent typed). G1 now compares `production_files_read` to that production count.

## [4.50.0] — 2026-10-08

### Added — 100% inventory coverage before “scan complete”

- **`references/coverage-complete-gate.md`** — G1–G7 checklist; forbidden “scan complete” phrases until gates pass; no P0-only handoff; clarifies inventory 100% vs “zero vulnerabilities.”
- **`scripts/check_coverage_gate.py`** — exits non-zero until session memory counters match inventory (`files_read`, `configs_read`, `http_modules_walked`, `status: complete`).

### Changed

- **`SKILL.md`** — Phase D requires gate script; usage prompts updated; final HTML only after gate passes.
- **`exploration-first.md`**, **`large-repo-runner.md`**, **`scan-attestation-summary.md`**, **`report-output-spec.md`** — aligned with v4.50 gate.

## [4.49.0] — 2026-10-08

### Changed — do not skip code files

- `enumerate_inventory.py` writes `must_read_files` (every first-party code file, tests included), `huge_file_ranges` (read every line range), and `secret_files_metadata_only` (name and type, do not open). File lists are no longer truncated.
- A review is not `complete` while any must-read path is unread. Naming a code file in the Residual Register does not replace reading it. Residual is only a pause when the context window is full.

## [4.47.0] — 2026-10-08

### Changed — single agent, no parallel workers

- Removed shard workers again. Do not use the Task tool or `parallel-shard-review.md`. Ignore `inventory.json` `parallel`.
- A large repo is still finished in one session: `large-repo-runner.md` now says keep walking the next route file. Do not stop after one module and wait for CONTINUE. CONTINUE is only when the context window is actually full. The HTML report is written when Residual is empty, or when the user says stop.
- Kept from 4.45: REACH-ADJ-01, route-exposure severity, huge-file `read_ranges` (a reading list for this agent), test configs excluded from the production config list.

## [4.48.0] — 2026-10-08

### Removed — dead / contradictory instructions

- **parallel-shard-review.md**, **agent-execution.md**, **model-proof-operating-contract.md** reduced to deprecation pointers; canonical contract is `SKILL.md` only.
- **SKILL.md** — dropped duplicate “read agent-execution” / parallel-ignore noise; removed worker-row wording; trimmed stale version bullets.
- **enumerate_inventory.py** — stdout no longer says `PARALLEL recommended` or prints shard waves; `skill_version` 4.48.0.
- **README.md** aligned with single-agent + no SCA.

## [4.46.0] — 2026-10-08

### Removed — SCA / dependency CVE mode

- **No optional SCA mode.** Do not run `npm audit`, OSV, SBOM, KEV, or container CVE scanners as part of this skill — even when the user asks.
- Reports: no `## Software Composition Analysis (SCA)` section and no `SCA-NNN` IDs. Attestation line: dependency/CVE analysis is out of skill scope.
- Deprecated reference files (do not load): `sca-dependency-audit.md`, `osv-sca-scan.md`, `maven-sca-scan.md`, `sbom-export.md`, `kev-prioritization.md`, `cve-exploitability.md`, `container-image-scan.md` (stub or skip list in `SKILL.md`).
- Updated: `SKILL.md`, `report-output-spec.md`, `scan-attestation-summary.md`, `agent-execution.md`.

## [4.45.0] — 2026-10-07

### Changed — finish large repos, fewer false positives, exposure-based severity

- Restored parallel shard workers for `parallel_recommended` repos. `large-repo-runner.md` (one route file per turn, then stop) is only the fallback when the Task tool cannot be used. A partial HTML report is not a finished scan.
- Workers still return candidates only. The coordinator must apply **REACH-ADJ-01** before promoting one: the sink is unreachable when an earlier middleware returns or calls `next(status)` on every attacker input; dead code after `return` is not a finding; `pipeline.exec` / `.exec(callback)` are not command execution; a second route with the same path is not "never reached" until `next()` semantics are read.
- **Route exposure** in `severity-calibration.md`: external, internal-named-but-proxied, internal-gated, non-prod-only, loopback, needs-network-position. A path containing `/internal` is not Internal exposure until a gate that runs before the handler is cited. Non-prod-only and network-position bugs are Medium max. Production credentials in source stay High under the LEAK cap.
- `enumerate_inventory.py`: files over 4,000 lines are sliced into `read_ranges`; test-tree configs are not listed as production configs; an existing `scan-session-memory.md` gets its `skill_version` refreshed.

## [4.44.0] — 2026-10-07

### Changed — single agent only

- **Removed subagent / parallel shard execution** from the active contract. Do not use Task workers, explore agents, or `parallel-shard-review.md` workers.
- Large repos: **`large-repo-runner.md`** only — config batches of 8, **one HTTP module per turn**, `scan-session-memory.md`, CONTINUE. Same agent performs every Read, flow walk, AUTH, G0–G5, and the report.
- `parallel-shard-review.md` replaced with a deprecation stub; `inventory.json` `parallel` block is metadata only (ignore for routing).
- Updated: `exploration-first.md`, `large-repo-runner.md`, `weak-model-parity.md`, `agent-execution.md`, `report-scan-matrices-agent.md`, `large-repo-playbook.md`.

## [4.42.0] — 2026-10-07

### Changed — faster, fewer duplicate reads

- `SKILL.md` description cut from ~2.4k to ~460 chars (paid in every chat that lists skills).
- Quick start is phase-gated: A explore/find, B adjudicate, C DAST, D report. References load only in their phase instead of a 22-file up-front list (~half of ~58k tokens avoided).
- One AUTH walk, one config/secrets read, one sink-pattern source (lang packs). Single deduplicated Reference index; review sequence rewritten as 12 steps that each run once; duplicate Forbidden-table header removed.
- `patterns.md`, `sast_scan_manifest.md`, `injection-deep-scan.md`, `extended-category-scans.md`: banner — superseded by lang packs for covered languages; never run on the same file as a pack.
- `vuln-class-matrix.md` marked human-only (never loaded during a scan).

### Added — parallel shard workers

- `references/parallel-shard-review.md`: coordinator vs worker ownership, coordinator loop, worker card, budgets. Workers return CANDIDATES / LEADS / KILLED only; the coordinator owns flow walk, AUTH/IDOR/logic/races, cross-shard flows, G0–G5, severity, dedupe and the report.
- `enumerate_inventory.py` shard planner (`--max-workers N`, default 4): every production file in exactly one shard; packs split by directory (400KB / 80 files); waves; `shared_context_files` (auth/middleware/guards/entrypoints); `unassigned_files`; `parallel_recommended` only for ≥500 files, ≥3 production packs or ~100k LOC.
- Routing: HTML and template-dir files follow their module's server engine (Thymeleaf→java, Jinja→python, EJS→node); key/cert/keystore/ini/credential files and CI/build configs (`CMakeLists.txt`, `.npmrc`, `settings.xml`, `.github/`…) go to the config shard by name, never opened by the planner.
- Worker card rules: final message must contain all tables in full; every read scoped to the scan root.
- Subagent model policy: Composer first, then Grok; `inherit` only when neither is available (logged in Residual). Never chosen for quality reasons, never a guessed slug.

### Benchmarks

- `logic-flows/` (new, cross-file logic): baseline 7/7, parallel with forced worst-case split 7/7; 6/6 safe rejected both ways. LV2/LV4 surfaced by workers only as leads and promoted by the coordinator.
- `lang-classes/`: parallel 20/20, 0 FP (corpus v2 makes V16/V19 reachable).
- `lang-context/`: parallel 11/11 + C1, 12/12 safe/decoys rejected.

## [4.41.0] — 2026-10-07

### Added — every vulnerability class language-aware

- 35 canonical classes **L01–L35** (XSS, SSTI, code/SQL/NoSQL/command/LDAP-XPath/CRLF injection, SSRF, traversal, upload, deserialization, XML, mass assignment, AuthN, JWT/OAuth/SAML, AuthZ, CSRF, CORS, headers/cookies, redirect, crypto, randomness, TLS, secrets, errors, logging/PII, DoS, races, business logic, memory/unsafe/FFI, supply chain, GraphQL/WS/gRPC, reflection, language pitfalls) defined in `lang-packs/README.md`.
- Every pack has a `## Class coverage index`: one row per class with the vulnerable form, safe equivalent and FP trap for that language, or `N/A — reason`.
- New packs: `scala.md` (Play/Twirl, Slick, Doobie, Spark, Akka), `elixir.md` (Phoenix/LiveView, Ecto, atoms, `binary_to_term`), `shell.md` (bash/sh/zsh/PowerShell), `mobile-native.md` (Swift/ObjC, Android Kotlin/Java, Flutter, React Native), `other-languages.md` (Perl, Lua/OpenResty, Groovy/Grails, Solidity).
- `scripts/check_lang_packs.py`: fails if any pack misses an ID or has a thin row; `--write-matrix` regenerates `lang-packs/vuln-class-matrix.md` (per-class table across all packs).
- Additional scoped hint `rg` lines in the existing 11 packs for LDAP/XPath, unsafe/FFI, locks, reflection, GraphQL/WS/gRPC and build-script supply chain.

### Changed

- `enumerate_inventory.py` 4.41.0: detects Scala, Elixir (+ templates), Erlang, shell/PowerShell, Perl, Lua, Groovy/GSP, Solidity, ObjC++; `build.sbt` / `mix.exs` / `pubspec.yaml` frameworks; mobile manifests activate `mobile-native.md` plus `mobile-sast-audit.md`.

### Validated

- Workspace benchmark `test/security-skill-eval/lang-classes/` (Go, Rust, C++, Python, Java, Node, shell; 20 vulns, 8 safe twins, 5 language decoys): blind run 20/20 found, 0 false positives.

## [4.40.0] — 2026-10-07

### Added — language-aware review

- `references/lang-packs/README.md` router: stack detection, file→pack mapping, **G0 language-context gate**, cross-language boundary tracing, scoped hint `rg` rules.
- 11 packs (`javascript-node`, `frontend-browser`, `python`, `java-kotlin`, `go`, `php`, `dotnet`, `ruby`, `rust`, `c-cpp`, `iac-ci`). Each lists framework sources and, per class, **vulnerable sink | safe equivalent | FP trap**, for example: EJS `<%-` vs `<%=`; Jinja2 `Environment()` autoescape off by default; JSP `${}` unescaped vs `<c:out>`; Thymeleaf `th:utext` vs `th:text`; Go `text/template` vs `html/template`; Razor `Html.Raw`; EF `FromSqlRaw` vs `FromSqlInterpolated`; Go/Rust `regex` linear-time (no ReDoS).
- `references/taxonomy-master-checklist.md`: 30-category rollup mapped to pack sections and default register status.

### Changed

- `scripts/enumerate_inventory.py`: emits `languages`, `frameworks` (from package.json / requirements / pom / gradle / go.mod / composer / Gemfile / csproj / Cargo), `lang_packs`, CI, compose, Terraform, K8s, Ansible, mobile, and schema files. Walks `.github/`. Detects Node configs (`config-*.js`, `configs/` dirs) and route dirs (`routes/`, `controllers/`, `urls.py`, `views.py`). Ansible `.j2` maps to IaC, not Python. Packs triggered only from test/docs/fixture dirs are flagged `test_fixtures_only`. Refreshes the memory `## Language packs` section.
- `SKILL.md`: `0lang` quick-start, G0 gate row, `−1lang` step, 2b.1 now uses active lang packs only.
- `extended-category-scans.md` §19: points to lang-packs as canonical.

## [4.39.0] — 2026-10-06

### Changed — reader HTML report

HTML export is limited to **Contents**, scan facts (repo, branch, agent, files, LOC, date), Executive Summary with **severity and OWASP pie charts + tables**, **standards/coverage**, a **findings table**, then **Detailed Findings**. Impact is **prose**, not a CIA table (legacy tables are flattened). Attestation, residual register, matrices, appendices, and remediation-priority lists stay in markdown only.

## [4.38.1] — 2026-10-06

### Changed — multi-instance HTTP findings must list Affected endpoints

When the same root cause hits more than one call site, **`### Affected endpoints`** (method, path, auth today, **Instance**) sits next to **`### Instances`**. Ticket/Jira consumers copy both tables into the issue description.

## [4.38.0] — 2026-10-06

### Added — large-repo runner (finish a monorepo across turns)

One chat cannot deep-trace every service. The skill now **queues** the tree instead of stopping after P0.

- **`scripts/enumerate_inventory.py`** — allowed inventory (paths only) → `.security-review/inventory.json` + memory skeleton
- **`large-repo-runner.md`** — config batches of 8, up to 4 HTTP modules/turn (parent + 3 explore subagents), **CONTINUE LARGE-REPO** every turn, `status: complete` only when Residual empty
- **`--strict`** — `Checks executed: 109` while AUTH-walked < enumerated **fails**, even if Residual is named
- Playbook stop-condition no longer treats “P0 done” as complete

User prompt: `Follow large-repo-runner.md. Say CONTINUE for the next batch.`

## [4.37.0] — 2026-10-06

### Added — senior researcher: static **and** logical issues

Pattern catalogs miss IDOR, workflow skip, mass assignment, races, tenant mix-up, and trusted client fields. Agents must **read handlers** and ask abuse questions.

- **`senior-researcher.md`** — principal-researcher standing prompt; static table; LOG-01…15 logic abuses for **every** app; AI reasoning rules; Researcher Discovery + abuse-case PoCs
- **`exploration-first.md`**, **`SKILL.md`**, **`business-logic-abuse-checklist.md`** — logic hunt is mandatory; BUS-01…10 remains extra for commerce
- Session / weak-model: after opening a module, apply LOG-* to its routes; unread sensitive ops are Residual

User prompt includes: `Find static defects AND logical abuse (IDOR, workflow skip, mass assignment, race).`

## [4.36.0] — 2026-10-06

### Changed — exploration-first (stop scanning by regex catalog)

Large-repo reviews were finishing a 109-check `rg` pack (or a 5-app P0 slice) and missing unquoted `.properties` secrets and whole modules.

- **`exploration-first.md`** — standing prompt: map the repo, **Read** configs/routes, hunt issues as a human reviewer. Pattern files are optional hints. Zero `rg` hits is not coverage.
- **`SKILL.md` / `agent-execution.md` / `model-proof-operating-contract.md`** — explore-then-hint; subagents may return `path:line` only; parent owns G1–G5 and the report.
- **`weak-model-parity.md`** — one HTTP module per turn still; `rg` pack is backup after Read.
- **`large-repo-playbook.md`** — configs/secrets are P0 Read; no top-15 sampling as the secret review.
- **`scan-session-memory.md`** — `configs_read` vs enumerated; unread configs are Residual.
- **`scan-scope-metrics.md`** — count `*.properties` and `.env*`.
- **`secrets-patterns.md`** — second-pass hints; unquoted Java properties must be found by Read.

User prompt: `Follow references/exploration-first.md. Read configs and routes; do not treat regex catalogs as coverage.`

## [4.35.3] — 2026-09-29

### Changed — finding narrative and slimmer HTML

Titles and IDs were drifting across reports, and the HTML repeated the checklist, Appendix D, and scanner metadata next to Detailed Findings.

- **`finding-templates.md`** — title = root cause + component; Description, **Affected endpoints** (method/path/auth/instance), concrete Impact, concrete Remediation
- **`report-output-spec.md`** — markdown keeps the full agent pack; HTML omits attribution, matrices, coverage overview, verification checklist, 109-check toggle, Appendices B/C/D/F
- **`generate_html_report.py`** — those sections are not rendered

## [4.35.2] — 2026-09-29

### Added — weak-model parity card (Mythos-class AUTH without a frontier model)

Small models skip glob/`TestSSO`/fail-open/Spring-no-filter because they optimize for finishing 109 on P0. Quality is restored by **mechanical `rg` + one module per turn**, not a longer SKILL.md.

- **`weak-model-parity.md`** — skip/fail table, scoped parity `rg`, hard stops, pasteable user prompt
- **`SKILL.md` 0b / −1w**, **`model-proof-operating-contract.md`**, **`agent-execution.md`**, **`large-repo-playbook.md`**

## [4.35.1] — 2026-09-28

### Added — repo-local scan session memory (resume after context compact)

A compacted chat used to re-run whole-repo `find`/`rg` and lose Residual. The agent now **writes** walk state into the **cloned workspace**.

- **`scan-session-memory.md`** — canonical path `.security-review/scan-session-memory.md`; Read first; rewrite after each HTTP module; stale rules vs `git_head` / skill version; no secrets; ~200 line cap
- **`SKILL.md`**, **`agent-execution.md`**, **`model-proof-operating-contract.md`**, **`large-repo-playbook.md`**, **`multi-module-enumeration.md`**, **`internal-scan-log.md`**, **`scan-attestation-summary.md`**

Default: gitignore `.security-review/` in the **target** repo (still works in the same clone). Commit a redacted copy only if resume on a fresh clone is required.

## [4.35.0] — 2026-09-28

### Added — Express AUTH audit, fail-open tokens, large-repo honesty, `--strict` Critical

Dogfood on a 27-service Bus monorepo: Composer without the skill missed glob/`TestSSO`/webhooks; Composer *with* the skill still claimed 109 checks after five apps and labeled book-service **Critical**; Grok skipped IMS/OD admin; Opus found fail-open empty `access_token`.

- **`express-auth-audit.md`** — mandatory `rg` for `app.all` vs later routes, `next('route')`, no-op `restricted`, `TestSSO`, Host/`X-Forwarded-Host` as API-key skip, inbound webhooks vs outbound `VerifyKey`
- **`precision-false-positive-adjudication.md` AUTH-ADJ-04** — empty header → config secret / skip-if-unset is AUTH, not G3
- **`large-repo-playbook.md` + `multi-module-enumeration.md` Step 2b + `scan-attestation-summary.md`** — P3 shallow AUTH required; `### HTTP module walk`; no fake `Checks executed: 109`
- **`per-method-auth-audit.md` Step 3b** — Spring module with no `SecurityFilterChain` → one AUTH + instances; **High max** without cited Ingress
- **`generate_html_report.py --strict`** — fail LEAK/CWE-321 Critical, Local-exposure Critical, no-Spring-Security Critical without public bind, 109-without-module-walk
- **`severity-calibration.md`**, **`manual-code-review.md`**, **`route_auth_audit.md`**, **`model-proof-operating-contract.md`**, **`extended-category-scans.md` §19.1–19.2**, **`SKILL.md`**, **`agent-execution.md`**

### Why

Skill text already required per-method AUTH; models still skipped modules and inflated Critical. Gates must be **rg + `--strict`**, not memory.

## [4.34.0] — 2026-09-28

### Changed — hardcoded secret severity cap (never Critical)

Committed credentials (`LEAK-NNN`, `SAST-SECRET-01…12`, `SAST-OG-10`) must not be rated **Critical**. Calibrate **High** (production deploy path) or **Medium** (local/staging/dev); impact may still be Severe in Impact Assessment.

- **`severity-calibration.md`** — Step 1 cap + **§ Hardcoded credentials severity cap**; IAC/LEAK table and reconciliation gate updated
- **`secrets-patterns.md`**, **`secret-type-labels.md`**, **`finding-templates.md`**, **`patterns.md`** — aligned severity guidance (pattern tables: typical max **High**, not Critical)

## [4.33.1] — 2026-08-18

### Added — public docs site so Google can find the GitHub repo

GitHub `github.com` pages are slow to rank for generic “security reviewer skill” queries. This release adds a crawlable GitHub Pages landing page that names the product and links the canonical repository in visible text, sitemap, and JSON-LD.

- **`docs/index.html`** — official page: https://mukeshj008.github.io/Ai-Security-Reviewer-Pro-Max-Skills/
- **`docs/robots.txt`**, **`docs/sitemap.xml`** — allow crawl; include the GitHub repo URL
- **`README.md`** — Official GitHub + docs site links above the fold
- After push: enable Pages on `main` / `docs` and add repo Topics (`cursor-skill`, `claude-skill`, `sast`, `owasp`, `appsec`)

## [4.33.0] — 2026-08-18

### Strengthened — G3 false-positive and G4 not-exploitable gates

Dogfooding on post-booking APIs promoted **empty `200 []`**, **token-bound `userId`**, **health/status `OK`**, and **dummy SSO + dead next-hop** to Confirmed Critical IDOR. Those are now hard exclusions or AUTH-only.

- **`precision-false-positive-adjudication.md`**
  - **IDOR-ADJ-01** — unused / token-bound request IDs → Appendix A **G3**
  - **AUTH-ADJ-02** — `200 []`, missing-param `500` ≠ Confirmed BOLA or Confirmed unauth success
  - **AUTH-ADJ-03** — probe-safe `/health` `/status` never standalone High/Critical
  - **EXPLOIT-ADJ-01** — dead sink, rejected dummy token, unused `order_id`
  - **CORS-ADJ-01** — exact allowlist ≠ substring `contains(origin)`
- **`manual-code-review.md`** — G3/G4 hard-gate table; forbidden reasons for empty-200 BOLA and "no Spring Security = every route Critical IDOR"
- **`effective-controls-catalogue.md`** — IDOR effective-control row; §2 data-leak vs unused-ID preconditions
- **`finding-confidence-validation.md`** — Confirmed requires claimed effect; CWE-639 addendum
- **`idor-bola-audit.md`** — DAST table: empty body / token-bound / missing SSO
- **`SKILL.md`**, **`model-proof-operating-contract.md`**, **`scan-attestation-summary.md`** — v4.33 compliance hooks

### Why

G3/G4 were strong for SSRF/LDAP pattern noise but weak for **access-control** false positives: live `200` was treated as Confirmed exploit even when the body had no victim object or the ID never reached the query.

## [4.32.1] — 2026-08-05

### Fixed — false-positive / exploitability gate precision (audit follow-up)

- **`precision-false-positive-adjudication.md`** — SSRF Appendix A exclusions now cite **failed gate G3** (not G4); trace until authority found (no hop cap; untraced → Tentative); **G1+G3 both-pass** documented; **`.path()` vs `.pathSegment()`**; **SSRF-ADJ-01-F** redirect chain → Tentative/Low; **runtime-writable config** on question B; **Feign `@Url`**; LDAP **callee chain**; all `*-ADJ-*` marked mandatory when matching candidates exist.
- **`effective-controls-catalogue.md` §2** — SSRF preconditions split into **authority control** (→ Appendix A G3), **blind egress**, and **redirect chain** rows.
- **`finding-confidence-validation.md`**, **`manual-code-review.md`**, **`agent-execution.md`**, **`model-proof-operating-contract.md`**, **`scan-attestation-summary.md`**, **`sast_scan_manifest.md`**, **`extended-category-scans.md` §19.1**, **`patterns.md`** — aligned with v4.32.1 gates.
- **`SKILL.md`** — v4.32.1; Phase 2a covers all `*-ADJ-*` gates.
- **Org-neutral examples** — removed engagement-specific repo/class names from CHANGELOG, precision adjudication, manual review, patterns, and deeplink audit.

### Why

Internal audit of v4.32 found G3/G4 mislabeling on config-base RestTemplate SSRF exclusions, missing §2 authority precondition, `.path()` false-negative risk, and incomplete coverage (Feign, redirects, runtime config).

## [4.32] — 2026-08-05

### Added — precision false-positive adjudication (SSRF + LDAP namesakes)

- **`references/precision-false-positive-adjudication.md`** — mandatory Stage-2 gates before CWE-918/CWE-90 findings:
  - **SSRF-ADJ-01** — authority analysis (who controls scheme/host/port); config-fixed base + `UriComponentsBuilder.pathSegment` / query params → Appendix A; merge safe `buildUrl()` call sites into one finding with instances.
  - **LDAP-ADJ-01** — disambiguate `.search()` (JMESPath `Expression.search`, Elasticsearch, Python `re.search`) from real LDAP sinks; require LDAP imports before CWE-90.
  - Additional gates: INJ-ADJ-01 (ORM/prepared), DESER-ADJ-01 (JSON DTO), LOG-ADJ-01, AUTH-ADJ-01.
- **`effective-controls-catalogue.md`** — expanded SSRF row with Java Spring safe patterns; new LDAP injection row; §3 **SSRF-ADJ-01** / **LDAP-ADJ-01** scan blocks.
- **`sast_scan_manifest.md`** — SAST-OG-26 and SAST-OG-18 rewritten with two-stage queries + mandatory adjudication pointers (removed bare `.search(` LDAP pattern).
- **`patterns.md`** — Java SSRF safe/unsafe examples; JMESPath vs LDAP distinction.
- **`manual-code-review.md`** — forbidden exclusion reasons for "HTTP client present → SSRF" and "`.search(` → LDAP"; worked Appendix A examples (Spring RestTemplate + JMESPath class).
- **`finding-confidence-validation.md`** — CWE-918 and CWE-90 micro-rubric addenda.
- **`model-proof-operating-contract.md`** + **`agent-execution.md`** — compliance gates for SSRF-ADJ-01 / LDAP-ADJ-01 on every hit.
- **`extended-category-scans.md` §19.1** — Spring RestTemplate/WebClient candidate + builder trace patterns.

### Why

Dogfooding on a Spring microservice (risk/rule engine) produced systematic false positives: ten `restTemplate.exchange(buildUrl(domain), …)` hits flagged as SSRF where `buildUrl()` fixed authority from config, and a JMESPath utility's `.search()` misclassified as LDAP. Pattern-only Stage-1 hits were reported without authority/sink-type analysis.

## [4.31.1] — 2026-08-04

### Added — XXE control row + XXE-01 pattern (found by dogfooding v4.31)

- **`effective-controls-catalogue.md`** — new **XXE / XML external entities** row in §1. Explicitly rejects the anti-pattern *"typed/JAXB unmarshal, so XXE is residual/low"*: type binding constrains object mapping, not parser entity resolution. `Unmarshaller.unmarshal(Reader|String|InputStream)` builds a default entity-resolving parser and is **not** a control.
- **Trust-boundary rule** — a third-party **response** is attacker-controlled whenever the transport is unauthenticated (trust-all `TrustStrategy`, `NoopHostnameVerifier`, cleartext HTTP, compromisable proxy). "It comes from the bank/partner" is not a control unless TLS validation is verified; chain the two findings instead.
- **§3 `XXE-01`** — parser inventory + hardening-flag scan (`disallow-doctype-decl`, `FEATURE_SECURE_PROCESSING`, `SUPPORT_DTD`, …); hardening must be on the same factory instance.

### Why

Re-running the review of a Spring/SOAP bank-integration service surfaced a **false negative in the prior baseline report**, which had PASSed injection with "JAXB XXE residual low (typed unmarshal)" while that same report proved the outbound TLS client used trust-all + `NoopHostnameVerifier` — making the parsed bank response attacker-controlled. v4.31's §1 had rows for deserialization but none for XXE, so the incorrect reasoning was not explicitly blocked.

## [4.31] — 2026-08-04

### Added — evidence-based false-positive control

- **`references/effective-controls-catalogue.md`** — §1 what genuinely neutralizes each class (bound params vs concat, framework auto-escaping vs `raw`/`utext`, canonicalize+confine vs strip-`../`, post-DNS allowlist vs blocklist, DTO deserialization vs default typing, header-auth vs cookie-auth for CSRF) with an explicit **NOT effective** column; §2 **exploitability preconditions** per class (e.g. JSON+nosniff response ⇒ no reflected XSS; Bearer-only auth ⇒ no CSRF) plus forbidden FP excuses ("needs rooted device", "needs an account"); §3 precision patterns; §4 reporting hooks.
- **§3 new pattern classes:** `SIG-01` non-constant-time MAC/webhook-signature comparison (auth bypass, near-zero FP), `SIG-02` skipped signature verification, `SAML-01` (unsigned assertion, signature wrapping, missing `InResponseTo`/`Recipient`/`Destination`), `OAUTH-01` (prefix-matched `redirect_uri`, missing `state`, no PKCE, unvalidated `id_token`), `CI-01` GitHub Actions workflow injection (`pull_request_target` + PR-head checkout / `github.event.*` in `run:`, unpinned actions, self-hosted runners), `ARCHIVE-01` ZipSlip/zip bomb, `RAND-01` predictable tokens/OTP.

### Added — missing language/stack packs

- **`extended-category-scans.md` §19.8–§19.12** — **Go** (Gin/Echo/Fiber, `text/template` XSS, `math/rand` tokens, `InsecureSkipVerify`, per-route middleware gaps), **Ruby/Rails** (`skip_before_action`, `html_safe`, `permit!`, `Marshal.load`), **Rust** (`unsafe`, `&format!` into query, `danger_accept_invalid_certs`), **C/C++** (format string, `strcpy`/`gets`, unchecked `memcpy`), and **Elixir/Phoenix, Scala/Play, Salesforce Apex, shell/entrypoint scripts**. Previously only Spring/Node/PHP/Python/Java/.NET/mobile had blocks.

### Fixed — internal contradictions that degraded precision

- **Single canonical confidence enum.** `manual-code-review.md` had a second High/Medium/Low confidence scale conflicting with `Confirmed`/`Firm`/`Tentative` used by the report spec, register, and internal log — a `--strict` field-consistency hazard. Legacy scale removed; High/Medium/Low now unambiguously means **Severity**.
- **Default posture reconciled.** "When in doubt, do not report" contradicted the mandatory fail-open policy; replaced with "report precisely, not sparsely" — exclusions require a cited control or unmet precondition, unknown preconditions stay Tentative.
- **G3/G4 now have an evidence base** instead of unaided judgement.

### Why

Skill audit found: no per-CWE control/precondition knowledge (largest false-positive source for LLM adjudication), several high-yield exploitable classes with zero patterns (constant-time MAC compare, SAML, CI workflow injection), five widely deployed languages with no sink patterns, and two contradictory internal rules.

## [4.30] — 2026-08-04

### Added — full static mobile SAST (ATS, exported IPC, on-device storage)

- **`references/mobile-sast-audit.md`** — mandatory when Android/iOS/RN/Flutter present: inventory manifests; exploitable exported **Activities / BroadcastReceivers / ContentProviders / Services**; PendingIntent; **ATS / cleartext / network_security_config**; sensitive data in prefs/DB/files/AsyncStorage; backup/debuggable chains; WebView; crypto; logs; permissions; RN/Flutter bridges. **Static only** — Frida/MITM = Residual.
- **`mobile-sast-manifest.md`** expanded to **MOB-01…26**; **`extended-category-scans.md` §19.7**; taxonomy §16 Full for static classes.
- Wired into SKILL (M1), model-proof, attestation, finding-templates (`### Mobile Component PoC`), platform-coverage, report-output-spec.

### Why

Bug-bounty and internal reviews need systematic static detection of mobile issues (ATS exceptions, exported components, plaintext tokens on device) without requiring dynamic instrumentation.

## [4.29] — 2026-08-04

### Added — deep-link / Universal Link / App Link session-theft audit

- **`references/deeplink-audit.md`** — mandatory when mobile or deeplink minting/handling is present: inventory handlers; session/OTP/token in URL; unvalidated `redirect`/`url`; custom-scheme hijack; App Links `autoVerify` / AASA gaps; backend BFF minting; G1–G5; severity bands; `### Mobile Deep Link PoC` (`adb` / `simctl`); attestation block.
- **MOB-09…11** in `mobile-sast-manifest.md`; **§6.8b** in `extended-category-scans.md`; **SAST-OG-22** expanded for deeplink triggers.
- Coverage routing in `model-proof-operating-contract.md`; taxonomy + ASVS V7/V10 / OWASP A07; finding-templates + scan-attestation deep-link gate.

### Why

Bug-bounty programs frequently report **deeplink stealing user session** when apps accept auth tokens in deep-link query params or navigate without allowlists — previously only partially covered via open-redirect / mobile Partial rows.

## [4.28] — 2026-08-04

### Added — multi-instance findings (no duplicate IDs)

- **`references/finding-instances.md`** — merge rule (same CWE + root cause + remediation → one finding); mandatory `### Instances` table with **per-instance Source and Sink**; AUTH/Appendix D Finding+Inst columns; secrets/TLS/CORS examples.
- **`report-finding-completeness.md`**, **`finding-templates.md`** — Instances section required when N>1.

### Changed — AUTH coverage without ID spam

- **`report-output-spec.md`**, **`route_auth_audit.md`**, **`per-method-auth-audit.md`**, **`model-proof-operating-contract.md`**, **`scan-attestation-summary.md`**, **`report-findings-verification-register.md`** — every unauthenticated endpoint still covered; same root cause → **one AUTH-NNN** with instances; completion gate = Appendix D rows == sum(instances), not finding count.
- **`SKILL.md`** — v4.28.

## [4.27] — 2026-08-04

### Added — Spring/Vault/TLS/CORS/Kafka/secret-log pattern pack

- **`secrets-patterns.md` SAST-SECRET-12** — HashiCorp Vault `hvs.*`, `spring.cloud.vault.token`, cloud SM literals.
- **`secret-type-labels.md`** — Vault / KMS secret type labels.
- **`sast_scan_manifest.md`** — Java `NoopHostnameVerifier` / `TrustStrategy`; format-string Bearer/password logging; Spring CORS `setAllowedOrigins(*)` + credentials; header trust (`uid`/`tenantId`); Jackson mass-assignment.
- **`extended-category-scans.md` §19.1** — expanded Spring Boot mandatory `rg` (TLS trust-all, CORS, Kafka `trusted.packages`, ddl-auto/H2/actuator, Vault HTTP, permitAll, secret logging, header impersonation).
- **`multi-profile-config-audit.md`** — Vault token + cleartext Vault URI patterns.

### Changed — every unauthenticated endpoint is an AUTH finding

- **`report-output-spec.md`**, **`route_auth_audit.md`**, **`per-method-auth-audit.md`**, **`severity-calibration.md`**, **`finding-templates.md`**, **`report-findings-verification-register.md`**, **`model-proof-operating-contract.md`**, **`scan-attestation-summary.md`** — Appendix D inventory-only paths removed; **AUTH-NNN 1:1** with checklist + Detailed Findings (including Low `/health`); missing-auth + sensitive data keeps AUTH (optional separate VULN only for distinct CWE); global `permitAll` still emits per-method AUTH findings.

## [4.26] — 2026-07-30

### Added — IDOR/BOLA PII / PHI / PFI sensitivity

- **`references/idor-bola-audit.md`** — Step 1b mandatory data-sensitivity labels (**PII** / **PHI** / **PFI** / **None**) on every object-ID candidate; object map + dual-session reporting carry labels.
- **`report-impact-assessment.md`** — IDOR/BOLA impact guidance requiring sensitivity labels.
- **`extended-category-scans.md` §4.3**, **`route_auth_audit.md`**, **`security-architect.md` ARCH-04** — aligned to the same taxonomy.

## [4.25] — 2026-07-21

### Changed — severity independent of verification status

- **`references/severity-calibration.md`** — removed Step 1 cap tying **Not Verified** / skipped DAST to Medium max; DAST sets Verification Status and may upgrade Confidence only; worked example now **High** + Not Verified.
- **`finding-confidence-validation.md`**, **`finding-templates.md`**, **`manual-code-review.md`**, **`report-finding-field-consistency.md`**, **`report-impact-assessment.md`**, **`model-proof-operating-contract.md`** — severity from four factors only.
- **`dast-verification-flow.md`**, **`curl-dast-fallback.md`**, **`dast_scan_manifest.md`**, **`burp_poc_templates.md`**, **`route_auth_audit.md`**, **`report-finding-completeness.md`** — verdict matrices are verification-status only; removed AUTH severity columns.
- **`SKILL.md`** — v4.25; Stage 2 adjudication explicitly separates severity from DAST.

### Why

Users reported that capping or defaulting to Medium when live probes were Not Verified understated real code-confirmed issues (e.g. fail-open webhooks with High impact). Severity should reflect impact and exploit conditions; verification status remains a separate, honest field.

## [4.24] — 2026-07-21

### Added — mandatory severity calibration (Impact × Exploitability × Exposure × Complexity)

- **`references/severity-calibration.md`** — canonical severity decision matrix: four factors, Step 1 caps (~~AUTH Not Verified → Medium max~~ **removed in v4.25**; Local exposure → Medium max for IAC), Critical gate, mandatory **`### Severity Rationale`**, anti-pattern table, worked webhook example.
- **C3** reference row in `SKILL.md` quick-start and reference stack.

### Changed

- **`SKILL.md`** — v4.24; Stage 2 adjudication + review sequence step **9a** include severity calibration; required finding sections add Severity Rationale.
- **`finding-confidence-validation.md`** — severity step after CWE rubric; extended candidate ledger fields.
- **`manual-code-review.md`** — AUTH verdict rules + senior notes link to calibration; forbid Critical on code-only missing auth.
- **`finding-templates.md`** — AUTH severity table expanded; points to calibration before DAST table.
- **`report-impact-assessment.md`** — Impact vs Severity vs Exploitable mapping; Severity Rationale gate.
- **`report-finding-field-consistency.md`** — severity derivation workflow; forbidden Critical inflation patterns.
- **`risk-score-rubric.md`** — severities must be calibrated before score aggregation.
- **`model-proof-operating-contract.md`** — compliance gate + finding format example.

### Why

Field reviews (including webhook fail-open hubs) assigned **Critical** from pattern type alone without accounting for exposure (local compose), verification status (Not Verified), or complexity (optional header bypass). Risk score then hit 100/100 from inflated severities. v4.24 separates **Confidence** from **Severity** and makes severity reproducible.

## [4.23] — 2026-07-13

### Added — DAST verification with user consent + mandatory Burp PoC

- **`references/dast-verification-flow.md`** — canonical Phase 7 decision tree: craft Burp PoC first → Burp MCP → **ask user permission** → curl only if approved → Burp PoC still mandatory when both skipped.
- **User permission gate for curl** — agents must not run network probes silently; explicit Approve/Deny/Skip before any `curl` (`curl-dast-fallback.md`, `SKILL.md`).

### Changed

- **`SKILL.md`** — v4.23; Burp/DAST section rewritten; quick-start reads `dast-verification-flow.md`; reference stack adds **D4**; Phase 7/10 sequence updated.
- **`curl-dast-fallback.md`** — curl is opt-in via user approval; user decline = `Not Verified (live probe skipped — user declined)` + mandatory Burp PoC.
- **`burp_poc_templates.md`** — rule #10: always include `Live status` in PoC metadata; PoC required when verification skipped.
- **`finding-templates.md`** — Burp PoC section strengthened; AUTH severity table adds user-declined row.
- **`dast_scan_manifest.md`**, **`agent-execution.md`**, **`model-proof-operating-contract.md`** — aligned with permission flow and PoC-always rule.
- **`scan-attestation-summary.md`**, **`report-findings-verification-register.md`**, **`report-output-spec.md`** — DAST backend enum + PoC column guidance.

### Why

Field reviews often skipped live verification when Burp MCP was unavailable or rejected, leaving findings without reproducible HTTP evidence. v4.23 ensures every HTTP finding ships a Burp Repeater-ready request while respecting user consent for outbound curl probes.

## [4.21] — 2026-06-30

### Changed — vendor-neutral examples

- Removed org-specific naming from docs, prefix blocklists, and examples; replaced with generic `acme` / `acmeteam` placeholders.
- CORS bypass example in `extended-category-scans.md` §14.8 now uses `evil-example.com` / `example.com`.
- Use `--extra-prefix` on `derive_report_name.py` to strip your organisation's folder prefixes.

## [4.20] — 2026-06-30

### Added — mandatory report-file naming convention

- **`references/report-naming-convention.md`** — single-source spec for the report filename. Derives a clean repo slug from the workspace folder by stripping a default blocklist of org/team prefixes (`acmeteam-`, `acme-`, `acmelabs-`, `acme-internal-`, `team-`, `org-`, `internal-`, `corp-`, `eng-`, `engineering-`, `infra-`, `platform-`, `dev-`, `prod-`, `staging-`, `qa-`, `uat-`, `gh-`, `github-`, `gitlab-`, `bitbucket-`, `bb-`, `customer-`, `client-`) and trailing tokens that match `[-_]?[0-9a-f]{6,40}` (git short-hash/SHA), `[-_]?\d{6,}` (timestamps/dates), `[-_]?v?\d+(\.\d+){1,3}` (semver), or `[-_]?(main|master|develop|release)`. Outputs `<repo>_security_report.md` / `<repo>_security_report.html` (and `<repo>_security_report_gap_analysis.md` / `_delta.md` when applicable). Includes a migration snippet that renames any pre-existing bare `security_report.*` on workspace entry.
- **`scripts/derive_report_name.py`** — reference implementation; CLI flags `--workdir`, `--project` (user override), `--extra-prefix` (additional org prefix), `--suffix`, `--ext`, `--print-debug`. Self-tested against 12 cases (`acmeteam-oauth-user-mgmt-service-48e5b67f7489` → `oauth-user-mgmt-service`, `acmeteam-acme-checkout-v1.4.2-3f9a1b2c-main` → `checkout`, `react_native_app` → `react-native-app`, etc.). Underscores in the source name are normalised to hyphens for filename consistency.
- **`SKILL.md`** Phase 4 — adds the derive + migrate + render snippet next to the `generate_html_report.py` invocation and a new **N1** mandatory row in the reference stack.
- **`references/report-output-spec.md`** — bumped to v4.20; new top-of-spec **Report filenames** section makes the convention canonical.
- **`references/agent-execution.md`** — new mandatory Phase 0b (derive slug, migrate legacy files) and updated HTML-export snippet that uses `$REPO`.
- **`scripts/generate_html_report.py`** — emits a stderr Recommendation when the input filename does not follow `*_security_report.md`; still accepts legacy filenames so the gate is non-breaking.

### Why

Field reviewers reported that running the skill against multiple workspaces under `~/Downloads/` produced a sprawl of identically-named `security_report.md` files; the renamed convention also makes Jira/Slack attachments self-identifying (e.g. `oauth-user-mgmt-service_security_report.md` vs. `wallet-service_security_report.md`).

## [4.19] — 2026-06-30

### Added — scope completeness (prevents the biggest class of silent misses observed in field reviews)

- **`multi-module-enumeration.md`** — mandatory Phase −1c for multi-module repos (Gradle/Maven/pnpm/Cargo/Go workspaces). Forces enumeration of **every** module's controllers, configs, and Dockerfiles before SAST. Prevents the "scan only the main `api/` module and ignore the 14 sibling modules" miss.
- **`multi-profile-config-audit.md`** — mandatory Phase −1d when configs exist. Requires reading **every** `application-*.{yml,properties}`/`appsettings*.json`/`.env*` profile, not a sample. Adds cross-profile credential-reuse diff and internal-admin-token regex (catches admin Bearer tokens baked into config and used by controllers to bypass auth).
- **`per-method-auth-audit.md`** — mandatory Phase 6a for annotation-based frameworks (Spring, ASP.NET, Quarkus, NestJS). Builds a per-endpoint-method worksheet so unauthenticated `v1`/`v2`/`v3` variants are not masked by their annotated `v4` peers in the same controller. Includes Spring-specific pitfalls (custom interceptor that only checks method-level annotation, header-override patterns).

### Added — new mandatory pattern classes in `extended-category-scans.md`

- **§3.11** — controller rewrites caller's `Authorization` header from server config (Critical AUTH bypass pattern).
- **§3.12** — JWT minted without `exp` claim (High; catches `Jwts.builder().compact()` and `JWT.create().sign()` without `setExpiration`/`withExpiresAt`, plus Node `jwt.sign` without `expiresIn`).
- **§6.10** — plaintext token / credential logging (`log.info("... Authorization: " + getHeader("Authorization"))`, accessToken values logged on delete).
- **§6.11** — full request `@RequestHeader Map<String,String>` / `@RequestBody` logging at INFO level (PII leak; was missed in 20+ controllers in past reviews).
- **§6.12** — sensitive field logging (password, OTP, PAN, Aadhaar, CVV, mobile, email).
- **§14.8** — CORS allow-list bypass via `endsWith()` / `contains()` / `startsWith()` (Critical when combined with `Allow-Credentials: true`).
- **§14.9** — overly permissive CORS allow-list (size + raw-IP + wildcard audit).

### Added — Appendix A discipline (`manual-code-review.md`)

- **Forbidden exclusion reasons** table — bans unverified "trust the gateway", "internal-only network", "mutual TLS", "test code only", "annotation on class", "other endpoints on same controller are protected", and "same DB password is dev/test" dismissals unless cited with explicit evidence (gateway manifest file:line, K8s `NetworkPolicy`, mesh policy, etc.). Default posture for uncertain cases: keep as Tentative in Detailed Findings, never silent-drop.

### Changed

- **`SKILL.md`** — bumped to v4.19; reference stack adds S1/S2/S3 mandatory rows; review sequence inserts Phase −1c, −1d, 6a; final-gate step references the forbidden-exclusion table.
- **`agent-execution.md`** — review-order list expanded with Phase −1c, −1d, 6a, and explicit "every module / every profile / every Dockerfile" scoping.
- **`route_auth_audit.md`** — header note pointing to per-method audit + module enumeration prerequisites.
- **`report-output-spec.md`** — Scan Attestation Summary must include `### Module & Profile Enumeration`, `### Config / Profile Audit`, and `### Per-Method Auth Audit` blocks when their triggers fire; `--strict` recommends these in stderr.

### Why (lessons from an enterprise OAuth UMS gap analysis, 2026-06-30)

A skill-free re-scan turned up 12 additional findings (5 Critical) that the v4.18 run missed. Root causes were structural, not pattern-coverage: module scope narrowed to one directory, profiles sampled instead of enumerated, per-controller annotation counting, blanket "trust the gateway" Appendix A dismissals, and 5 specific pattern classes the manifests did not cover. v4.19 addresses each cause directly.

## [4.18] — 2026-06-30

### Added

- **`standards-coverage-map.md`** — mandatory completeness sweep against OWASP Top 10 2021, OWASP API Security Top 10 2023, CWE Top 25 2024, OWASP ASVS 5.0 (17 chapters), and OWASP Top 10 for LLM Apps 2025.
- **Completeness & Residual Risk Register** — mandatory report section; every taxonomy area gets Covered / N/A / Residual. Dependency-CVE classes (A06, API10, ASVS V15, LLM03) recorded **Residual — not assessed** in code-only mode so nothing is silently missed.
- **`finding-confidence-validation.md`** — two-stage (wide-net + adjudication) model, CWE-specific micro-rubrics, **confidence levels** (Confirmed/Firm/Tentative), **fail-open policy** (never silently drop uncertain candidates), and known-active-CVE override guard. Based on current hybrid SAST+LLM verification research.
- **Confidence** + **Discovery** columns added to the Security Verification Checklist.
- **Scope & honesty statement** in `SKILL.md` — no "zero-miss/100%" claims; report what was assessed, at what confidence, and what is residual.

### Changed / fixed

- Reconciled `vulnerability-coverage-overview.md` and `internal-scan-log.md` with code-only mode (SCA/CVE/DEPS = N/A; ~89 active of 109 defined) — removes the prior contradiction that implied SCA was performed.
- Bumped canonical `report-output-spec.md` to v4.18; fixed lingering "v4.16" references in `SKILL.md`.

## [4.17] — 2026-06-28

### Added

- **Security-researcher discovery layer** — agent must hunt for issues outside the 109-check matrix; validate with G1–G5; report as first-class VULN/AUTH/IAC/LEAK with `Discovery: Researcher`.
- **DAST tool lock** — Burp MCP when present; **curl only** when Burp absent (no Playwright/requests/other HTTP clients for verification).

### Changed

- **`SKILL.md`**, **`agent-execution.md`**, **`manual-code-review.md`**, **`curl-dast-fallback.md`**, **`report-output-spec.md`**, **`scan-attestation-summary.md`** — researcher pass + Discovery column + curl-only fallback.

## [4.16] — 2026-06-28

### Changed

- **Code-only review mode** — third-party dependency scanning removed from workflow and report.
- **Out of scope:** OSV API, `npm audit`, Maven/Gradle SCA, trivy/grype, SBOM, KEV, CVE-NNN / SCA-NNN from advisory databases.
- **In scope unchanged:** SAST (`rg`/`Read`), DAST (Burp/curl), IaC misconfig from source files, auth/IDOR/JWT/business-logic review.
- **`report-output-spec.md`** — SCA section excluded; attestation notes code-only mode.
- **`agent-execution.md`** — removed npm/OSV/Maven from agent tool list.

## [4.15] — 2026-06-26

### Added (all additive — v4.14 behavior preserved)

- **`scan-attestation-summary.md`** — user-facing 109-check accountability (no full Appendix E).
- **`idor-bola-audit.md`** — systematic BOLA/IDOR + dual-session curl.
- **`jwt-deep-test.md`** — JWT static + DAST probes.
- **`business-logic-abuse-checklist.md`** — fintech/commerce abuse cases (BUS-01…10).
- **`protocol-scans-graphql-ws-grpc.md`** — when GraphQL/WebSocket/gRPC detected.
- **`git-history-secrets-scan.md`** — gitleaks/git-log historical secrets.
- **`container-image-scan.md`** — trivy/grype image CVE layer.
- **`kev-prioritization.md`** — CISA KEV column in SCA + remediation.
- **`risk-score-rubric.md`** — reproducible Executive Summary risk score.
- **`attack-chain-narrative.md`** — optional multi-finding kill chains.
- **`baseline-delta-report.md`** — delta vs prior report.
- **`sbom-export.md`** — optional CycloneDX SBOM.
- **`mobile-sast-manifest.md`** — MOB-01…08 when android/ios present.
- **`large-repo-playbook.md`** — triage for monorepos.

### Changed

- **`SKILL.md`** v4.15 — extended review sequence; all v4.14 steps retained.
- **`report-output-spec.md`** v4.15 — Scan Attestation mandatory; recommended additive sections table.
- **`generate_html_report.py`** — `--strict` also checks Assumptions + Remediation; attestation/rubric recommendations on stderr.
- Stale refs updated **additively** (v4.15 notes in coverage-overview, manual-code-review, security-architect, platform-checklist).

## [4.14] — 2026-06-26

### Added

- **`references/report-output-spec.md`** — single canonical report contract (sections, forbidden appendices, AUTH/VULN dedup, SCA footer).
- **`references/internal-scan-log.md`** — agent-only 109-check worksheet (replaces Appendix E in user report).
- **`references/finding-templates.md`** — VULN/AUTH/CVE/IAC formats extracted from SKILL.md.
- **`generate_html_report.py --strict`** — exit non-zero on missing Classification Source/Sink, field inconsistencies, or register backfill.

### Changed

- **`SKILL.md`** v4.14 — lean orchestration (~200 lines); points to `report-output-spec.md`; no duplicate templates/changelog.
- **`agent-execution.md`**, **`coverage-checklist.md`**, **`report-scan-matrices-agent.md`**, **`report-unified-findings-table.md`** — aligned with internal scan log + Security Verification Checklist (no Appendix E/G/I in user report).
- **`report-findings-verification-register.md`** — AUTH/VULN dedup rules; Top Structural Risks; strict HTML gate note.
- **`curl-dast-fallback.md`** — mandatory read-only VULN probes when host exists.
- **`osv-sca-scan.md`** — Moderate/Low advisories scanned count footer.
- **`generate_html_report.py`** — backfill emits stderr warnings; `--strict` fails before HTML write.

## [4.13] — 2026-06-26

### Changed

- **`generate_html_report.py`** — verification checklist auto-wrapped in `<details>` toggle; scan-layer checklist via markdown `<details>`; removed duplicate Source/Sink classification chips (banner only); finding card overflow fix; suppress Appendix G in HTML.
- **`SKILL.md`** v4.13 — Appendix G internal only; **Security Verification Checklist** with collapsible status tables.

## [4.12] — 2026-06-26

### Added

- **`references/report-findings-verification-register.md`** — user-facing findings list with Source, Sink, Verification Status, DAST Status; replaces Appendix E + Appendix I in reports.

### Changed

- **`SKILL.md`** v4.12 — 109 checks remain **internal agent workflow**; user report uses **Security Findings Verification Register** only (no 109-row matrix, no platform checklist appendix).
- **`generate_html_report.py`** — suppress Appendix E/I in HTML; mandatory Source/Sink banner on every finding card; compact verification table; backfill Source/Sink from register when Classification omits them.
- **`references/report-finding-completeness.md`** — Verification Register replaces Master Register as primary table.

### Removed (from user-facing report)

- **Appendix E** (109-check coverage matrix) — still executed by agent, not emitted in `security_report.md`.
- **Appendix I** (platform checklist attestation) — internal only.

## [4.11] — 2026-06-26

### Added

- **`references/report-impact-assessment.md`** — mandatory CIA + Business Impact table per finding; category-specific guidance; bans generic one-liners.
- **`references/report-finding-field-consistency.md`** — Exploitable enum (`Yes`/`No`/`Hardening` only); Register ↔ Classification sync gate.

### Changed

- **`generate_html_report.py`** — table scroll wrappers; master register column CSS; Exploitable normalization; Impact panel uses `### Impact Assessment` only (no generic fallback); Simplified Flow rendering; suppress duplicate Risk/Severity blocks; field consistency stderr warnings; footer v4.11.
- **`references/report-finding-completeness.md`** — Impact + Exploitable gates.
- **`references/report-html-design.md`** — v4.11 layout rules.
- **`SKILL.md`** v4.11 — new references in stack + completion gates.

## [4.10] — 2026-06-26

### Changed

- **`generate_html_report.py`** — **deduped Executive Summary**: each metric renders once (scope bar → risk → outcome KPIs → static framework strip). Suppresses duplicate `### Scan Metrics` and Coverage Overview summary tables in HTML.
- **`references/report-html-design.md`** — v4.10 layout rules; anti-pattern for repeated scope/KPI/strip/table.
- **`SKILL.md`** v4.10 — HTML dedup note in report-html-design reference.

## [4.9] — 2026-06-26

### Added

- **`references/vulnerability-coverage-overview.md`** — human-readable coverage stats: **109 checks**, **85+ classes**, **750+ patterns**, scan layers, report section template.
- **`references/scan-scope-metrics.md`** — mandatory **Files Analyzed** and **Lines of Code** counting commands and report fields.

### Changed

- **Removed Appendix H / MX-H taxonomy attestation** — coverage proven by Appendix E + **`## Vulnerability Coverage Overview`** section.
- **`generate_html_report.py`** — modern colourful HTML: gradient hero, scan-scope bar, coverage strip, coloured KPI cards, gradient table headers.
- **`SKILL.md`** v4.9 — scan scope phase (−1b), Coverage Overview in report, Phase 1f optional extended scans.
- **`agent-execution.md`**, **`report-scan-matrices-agent.md`**, **`report-html-design.md`** — aligned with v4.9 (MX-COV replaces MX-H).

### Removed

- Mandatory **Appendix H** (19 TAX-* domain groups) from report workflow.

## [4.8] — 2026-06-26

### Added

- **Mandatory terminal curl DAST** when Burp MCP absent — do not install Burp Suite; execute curl in Shell for every AUTH candidate.

### Changed

- **`generate_html_report.py`** — skip markdown header metadata after hero render (fixes duplicate Report ID / Scan Agent block in HTML).
- **`curl-dast-fallback.md`** — mandatory execution requirement, FAIL gate if curl not run when host exists.
- **`dependency-install-policy.md`** — Burp MCP exception (like Graphify); install curl only for DAST.
- **`SKILL.md`** v4.8 — Burp/curl DAST rule, Phase 1b completion gate, DAST Backend header values.
- **`route_auth_audit.md`**, **`dast_scan_manifest.md`**, **`agent-execution.md`**, **`report-scan-matrices-agent.md`** — aligned with terminal curl policy.

## [4.7] — 2026-06-26

### Added

- **`references/dependency-install-policy.md`** — mandatory install-first for scan CLIs (`npm`, `mvn`, `gradle`, `python3`, `curl`, `rg`); **Graphify explicitly excluded** from auto-install; manual `rg` + Read traces when graph absent.

### Changed

- **`SKILL.md`** v4.7 — Phase 0a tool bootstrap; Prerequisites table; Graphify optional; fallback without install.
- **`agent-execution.md`** — Phase 0a bootstrap; install before SKIP; manual reachability when no graphify.
- **`osv-sca-scan.md`** / **`maven-sca-scan.md`** — install Maven/npm before pom.xml-only fallback.
- **`report-scan-matrices-agent.md`** — Dependency bootstrap row in Scan Agent attribution table.

## [4.6] — 2026-06-26

### Added

- **`references/maven-sca-scan.md`** — Maven/Gradle SCA (`SCA-MAVEN-01…05`): `pom.xml` discovery, `mvn dependency:list`, OSV `Maven` ecosystem (`groupId:artifactId`), Java import reachability, exploitability.
- **`references/report-scan-matrices-agent.md`** — scan matrices inventory + Scan Agent / AI Validation Agent attribution in reports.
- **`references/report-unified-findings-table.md`** — Master Findings Register (one table, Severity · AI Verdict · Exploitable · full paths).
- **`references/platform-coverage-checklist.md`** — API/Web/Android/iOS checklist → Appendix I.
- **Appendix E rows** — `SCA-MAVEN-01…05` when Java build manifests present.

### Changed

- **`osv-sca-scan.md`** — Maven/Gradle inventory commands; OSV Maven query examples; links to `maven-sca-scan.md`.
- **`cve-exploitability.md`** — `CVE-REACH-04` Java/Maven import reachability.
- **`SKILL.md`** v4.6 — Master Findings Register, no charts, scan agent header, Maven SCA in Phase 1c.
- **`generate_html_report.py`** — IBM Plex Sans, verdict pills, master register styling; Scan Agent in hero.

## [4.5] — 2026-06-26

### Added

- **`references/osv-sca-scan.md`** — inventory all production third-party libraries; OSV API batch lookup; reachability + exploitability; dedicated **`## Software Composition Analysis (SCA)`** report section (**Critical/High exploitable only**).
- **`references/secret-type-labels.md`** — mandatory **Secret Type** labels (GitHub PAT, AWS Access Key, RabbitMQ password, MapMyIndia API key, Strapi token, etc.).
- **Supplemental Appendix E rows** — `SCA-OSV-01…05` (114 checks when OSV SCA runs).

### Changed

- **`SKILL.md`** v4.5 — Phase 1c expanded (OSV + npm audit); AUTH validate-all; mandatory Burp PoC for every AUTH-NNN including Not Verified/Medium; hardcoded secret finding format with Secret Type field.
- **`route_auth_audit.md`** — live test every AUTH candidate; mandatory PoC when Not Verified.
- **`cve-exploitability.md`** — OSV as primary advisory source; SCA section placement rules.
- **`secrets-patterns.md`** — reporting requires `secret-type-labels.md`.
- **`report-finding-completeness.md`** — AUTH PoC mandatory; SCA/CVE section rules; Secret Type in Classification.

## [4.4] — 2026-06-26

### Added

- **Mandatory `### Vulnerable Code Snippet`** per finding — real source + sink code copied from the target repo (not paraphrased).
- **Mandatory `### Data Flow Trace`** per finding — full ASCII taint path or step table plus simplified flow diagram.
- **`references/report-vulnerable-code-dataflow.md`** — templates, rules, and completion gate (findings = snippets = traces = remediations).
- **HTML report panels** — `generate_html_report.py` renders dedicated **Vulnerable Code** and **Data Flow Trace** sections; warns when sections are missing.
- **Completion gate** in `report-finding-completeness.md` — count of finding headers must match snippet, trace, and remediation sections before HTML export.

### Changed

- **`SKILL.md`** — bumped to v4.4; finding templates (VULN, AUTH, CVE, IAC) now require snippet + trace; workflow step 11 explicitly lists all three mandatory sections.
- **`references/agent-execution.md`** — pre-HTML gate includes snippet and trace counts.
- **`references/manual-code-review.md`** — Phase 4 report generation requires vulnerable code and data-flow documentation.
- **`scripts/generate_html_report.py`** — parses and styles new sections; improved finding panel layout.
- **SSRF example** in SKILL.md generalized (`routes/catalog-proxy.js` / `/fetchResource`) — no engagement-specific filenames.

### Unchanged from v4.3

- 109-check Appendix E matrix + Appendix H taxonomy attestation (19 domain groups).
- Senior manual review with pre-report gates G1–G5.
- Mandatory `### Remediation` with BEFORE/AFTER code (v4.2).
- curl DAST fallback when Burp MCP unavailable (v4.2).
- Agent-only execution model — no scan scripts for analysis (v4.0).

---

## [4.3] — 2026-06-23

### Added

- **Full vulnerability taxonomy** — `vulnerability-taxonomy-coverage.md` maps all issue classes to check IDs.
- **Extended category scans** — `extended-category-scans.md` supplemental `rg` for Partial taxonomy rows.
- **Appendix H attestation** — 19 domain groups (TAX-INJ … TAX-FW) mandatory in every report.
- **Expanded injection manifest** — NoSQL, CRLF, header, SSTI, EL, log injection in `injection-deep-scan.md`.

---

## [4.2] — 2026-06-22

### Added

- **Mandatory `### Remediation`** per finding with BEFORE/AFTER code blocks.
- **`references/curl-dast-fallback.md`** — live verification when Burp MCP is unavailable.
- **`references/report-finding-completeness.md`** — finding completeness gate before HTML export.

### Changed

- HTML generator improved Remediation Priority inference as fallback.

---

## [4.1] — 2026-06-21

### Added

- **Senior manual code review** — `manual-code-review.md` with context-first analysis.
- **Pre-report gates G1–G5** — mandatory before any VULN/AUTH/CVE/IAC finding.
- **Phase −1** — application context before broad scanning; feeds Appendix G.

---

## [4.0] — 2026-06-20

### Changed

- **Agent-only execution** — manifests are cookbooks; agent runs `rg`, `graphify`, `npm audit`, Burp MCP directly.
- Scan scripts deprecated for agents (CI-only).
- **`graphify path`** mandatory for injection/CVE/SSRF reachability proof.

---

## [3.9] — 2026-06-18

### Added

- Exploitable CVE analysis (CVE-NNN with import + reachability proof).
- IaC misconfiguration scan (IAC-NNN — Docker, K8s, Terraform, Nginx, CI).
- Security architect lens (ARCH-01…07 + Appendix G).
- 109-check Appendix E matrix.

---

## [3.8] — 2026-06-15

### Added

- Full Appendix E/F coverage matrices in every report.
- Complete SAST manifest runner coverage (LEAK, SECRET, EXT checks).
- DAST manifest for Burp probe rules.

---

## [3.7] — 2026-06-12

### Added

- Frontend stack trace leak checks (SAST-LEAK-01…08).
- Full secrets catalog (SAST-SECRET-01…11).
- Deep injection scan manifest.
- Code-derived Burp host discovery rules.

---

## [3.6] — 2026-06-10

### Added

- Unauthenticated endpoint audit (AUTH-NNN).
- Burp MCP live verification.
- Burp Suite PoC templates per finding.
- HTML report export via `generate_html_report.py`.
- Graphify-first discovery workflow.
- Checkmarx-style natural language descriptions and full stack traces.
