# Autonomous investigation protocol (mandatory — logical / both)

**Purpose:** **Autonomous vulnerability investigation** — vertical dives on queued hypotheses, not more checklist rows.

**Gate:** `autonomous_investigation: complete` or `na`  
Tied to backlog: every hypothesis with `Status=tracing` must reach ≥**4 hop** trace before close.

---

## Investigation queue (optional file)

`.security-review/investigation-queue.md` — copy of backlog rows where `trace_depth` target is 4+.

---

## Trace protocol (per hypothesis)

1. **Entry** — named file:line (route, service method, config key).
2. **Hop 1→2→3→4** — each hop: `caller → callee → data/store/external` with file:line.
3. **Invariant** — what security property should hold?
4. **Violation** — what breaks it?
5. **Verdict** — TP candidate / killed (control cite) / residual (why unproven).

Minimum **4 hops** for:

- ACL grant/remove/addRole flows  
- Any `RestClient` / URL string build  
- JWT mint/parse, cookie encrypt, AES utils  
- `addRoleToUser`, bulk ACL, privilege delegation  
- bootstrap / Consul / Redis / JDBC TLS flags  
- Exception → response mapping (info leak)

---

## Structural triggers (enqueue without waiting for rg)

After reading archetype + synthesis, **must enqueue** investigation if code exists:

| Trigger | Read first |
|---------|------------|
| `AclManagementServiceImpl` | addRole / removeRole validators |
| `RestClient` or `getWithoutErrorHandling` | param map loop |
| `KyrJwtUtil` / wallet JWT util | exp, jti, signing key source |
| `AesEncryptor` / cookie crypto | IV, mode, integrity |
| `bootstrap-*.yml` | consul token, spring.cloud |
| `application-prod.yml` | datasource URL, redis ssl |

---

## Relationship to lanes

- **G9 lenses** = horizontal coverage.  
- **This protocol** = depth on high-signal hypotheses (Mythos-style ACL/RestClient/crypto).

Finding publication still one lane, one ID, G0–G5.