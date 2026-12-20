# Integration trust map (mandatory when outbound calls exist)

**Purpose:** **Codebase-wide** view of every **trust decision** on egress — where Mythos-class misses hide (RestClient, verify stubs, static Authorization).

**Gate:** `integration_trust_map: complete` or `na` (see `reasoning-completeness-gate.md`)  
**Artifact:** `.security-review/integration-trust-map.md`

---

## Table (one row per outbound integration or wrapper)

| External system | Caller (file) | Auth mechanism | Payload trust | Verify / integrity | Fail mode on error |
|-----------------|---------------|----------------|---------------|-------------------|-------------------|
| OAuth user API | AdminOauthHelper | static header from config | JSON body | none | error to client |
| Maquette risk | MaquetteServiceWrapperImpl | none | full JSON | N/A | **ACCEPT** |
| P+ / Alipay | SignatureUtil | signed requests | signed response | **verify disabled** | trust response |
| ACL / KYR | KyrService*, AssignAcl* | service JWT | user ids | JWT exp? | … |

Fill **Verify** and **Fail mode** by **Reading** callee — not guessing.

---

## Minimum rows (multi-module Java/Spring)

When inventory lists `integrations/` or `*RestClient*`:

- ≥1 **HTTP client builder** row (`RestClient`, `RestTemplate`, Feign, OkHttp wrapper).
- ≥1 **risk/fraud/policy** wrapper row if present.
- ≥1 **signature/HMAC** util row if present.

---

## Ledger link

Any row with weak verify or fail-open → hypothesis backlog → `trust-integrity-failopen-audit.md` or `autonomous-investigation-protocol.md`.