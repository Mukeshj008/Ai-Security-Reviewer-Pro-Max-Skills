# Reasoning completeness gate (v4.75 — mandatory with G9)

**Purpose:** Make **deep reasoning, investigation, synthesis, and hypothesis closure** model-agnostic by requiring **artifacts + memory flags**, not “smarter model” prompts. Closes the gap vs tools that excel at multi-hop chains (property → secrets → downstream abuse) and logic classes (ACL scope, RestClient encoding, crypto/JWT).

Enforced by `scripts/check_coverage_gate.py` (**G10**) when `status: complete`.

**Relationship to G9:** G9 = *which lenses ran*. G10 = *whether the agent synthesized the repo and closed investigative reasoning*.

---

## Memory fields (in `scan-session-memory.md`)

```yaml
## Reasoning completeness (v4.75)
codebase_synthesis: pending | complete
integration_trust_map: pending | complete | na
hypothesis_backlog: pending | complete
attack_chains: pending | complete | na
autonomous_investigation: pending | complete | na
```

**Rules:**

- `complete` — linked reference procedure done; artifact exists under `.security-review/` (see below).
- `na` — one-line justification on the next line (`# reason`).
- `pending` — blocks `status: complete`.

| Field | Artifact (required when `complete`) | Reference |
|-------|-------------------------------------|-----------|
| `codebase_synthesis` | `.security-review/codebase-synthesis.md` | `codebase-synthesis-brief.md` |
| `integration_trust_map` | `.security-review/integration-trust-map.md` | `integration-trust-map.md` |
| `hypothesis_backlog` | `.security-review/hypothesis-backlog.md` | `hypothesis-backlog-protocol.md` |
| `attack_chains` | `.security-review/attack-chains.md` | `attack-chain-protocol.md` |
| `autonomous_investigation` | rows in `hypothesis-backlog.md` with `trace_depth ≥ 4` OR `.security-review/investigation-queue.md` | `autonomous-investigation-protocol.md` |

---

## `integration_trust_map: na`

Allowed only when archetype brief states **no outbound HTTP/RPC** from repo (e.g. pure library with no integrations module and no RestTemplate/Feign in inventory).

---

## `attack_chains: na`

Allowed only when **zero** published Detailed Findings are Critical/High **or** report documents in Residual that no two findings share a composable precondition (rare).

---

## `autonomous_investigation: na`

Allowed only for **static-only** scans with no `integrations/` module and no multi-file trust sites in archetype brief.

---

## Report (user-facing)

When `attack_chains: complete`, publish **`## Attack Chain Analysis`** in the markdown report per `attack-chain-narrative.md` (copy from `.security-review/attack-chains.md`).

Scan Attestation Summary must include **Reasoning completeness (G10)** table mirroring memory.

---

## Model parity note

Weak models must still **fill templates** during reading batches; strong models must not skip templates because they “already know.” G10 fails if flags are `complete` but artifacts are empty stubs (&lt;3 lines).