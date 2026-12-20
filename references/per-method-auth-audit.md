# Per-Method Auth Audit (MANDATORY — not per-controller)

**Purpose:** prevent the "controller has `@ValidateAuthorization` somewhere, so all its endpoints look protected" silent miss. A single controller can mix authenticated v4 endpoints with unauthenticated v1/v2/v3 variants — counting annotations per **file** hides this.

**Rule:** every HTTP endpoint method must be evaluated **individually**, not by file-level annotation presence.

**Artifact (v4.74):** when the matrix is complete, save `.security-review/bfla-route-matrix.md` (or equivalent table in Scan Attestation) and set `bfla_route_matrix: complete` in memory — see `lane-completeness-gate.md`.

This reference supplements `route_auth_audit.md` with method-level granularity for **annotation-based frameworks** (Spring, Spring Security, Quarkus, ASP.NET, NestJS, FastAPI dependencies).

**Authorization is separate from authentication:** after classifying authentication, run `authorization-privilege-escalation-audit.md` for every authenticated application. Every sensitive method needs an expected role/permission, an action-level enforcement location, and owner/tenant disposition. “Authenticated” alone does not protect admin functionality.

---

## Step 1 — Inventory every endpoint method (not file)

### JAX-RS / Jersey / Dropwizard (Java)

No global `ContainerRequestFilter` auth is common — **every `@Path` class** is a candidate.

```bash
rg -l '@Path\(' --glob '**/*Resource*.java' --glob '**/*Controller*.java'
rg -n '@(GET|POST|PUT|PATCH|DELETE)\b' --glob '**/*Resource*.java'
```

Read each HTTP handler module whose paths suggest sensitivity (`debug`, `callback`, `webhook`, `admin`, `internal`, `billing`, `account`, `user`, `audit`, `export`) **in full** for method-level auth. Then run `finding-recall-gate.md` Step 2.

### Spring / Java

```bash
# List every endpoint method with its mapping and the line just above it
rg -n -B 6 '@(Get|Post|Put|Delete|Patch|Request)Mapping' --type java \
  | rg -v '^\s*\*'   # drop javadoc noise
```

Build a worksheet (one row per **method**):

```
| Controller file | Method name | HTTP method | Path | Auth annotations on method | Required role/permission | Authorization enforcement |
|-----------------|-------------|-------------|------|----------------------------|--------------------------|---------------------------|
| SignInOTPController.java | signinValidateOtp | POST | /signin/validateOtp | (none) |
| SignInOTPController.java | v4SigninValidateOtpSv1 | POST | /signin/validateOtp/sv1 | @ClientPermission |
| ... | ... | ... | ... | ... |
```

### Node / Express

```bash
rg -n 'router\.(get|post|put|delete|patch)\(' --type js --type ts
```

For each match, **read** ±3 lines to capture the entire middleware chain. Express middleware chains are positional — record each handler in the chain, not just the last one.

### Python / FastAPI / Flask

```bash
rg -n -B 4 '@(app|router)\.(get|post|put|delete|patch)\(|@app\.route' --type py
```

FastAPI dependencies appear in the function signature (`Depends(verify_token)`) — read the whole signature.

### ASP.NET

```bash
rg -n -B 6 '\[(HttpGet|HttpPost|HttpPut|HttpDelete|Route)\]' --type cs
```

Look for `[Authorize]` and `[AllowAnonymous]` on the same method.

---

## Step 2 — Classify each method

For each row in the worksheet, mark `Auth status` as one of:

| Status | Criterion |
|--------|-----------|
| **Authenticated** | At least one effective auth/authz annotation directly on the method (or on the containing class **if** the class-level annotation actually fires for unannotated methods — read the interceptor to confirm) |
| **Auth via gateway (claimed)** | No annotation in code; relies on upstream gateway/edge populating `AUTH_STATUS`, `AUTH_DETAILS`, `X-Userinfo`, etc. → must be **verified**, not assumed (see Step 4) |
| **Inline soft check** | Reads a header inside method body (`if request.getHeader("X-Auth-Status").equals("OK")`) but does not call a verified auth library — **report as Tentative AUTH-NNN** |
| **Unauthenticated** | No annotation, no inline check |

---

## Step 3 — Apply method-level grouping rules

| Pattern | Action |
|---------|--------|
| Controller class has annotation **and** every method inherits → annotated by framework | OK (verify with framework docs) |
| Some methods annotated, others not (mixed) | **Each unannotated method is a separate AUTH-NNN candidate** — do not let the annotated peer mask it |
| `V1`/`V2`/`V3` variant unannotated, `V4_SV1` annotated | Highly suspicious — typical refactor leftover. **Report v1/v2/v3** as AUTH candidates |
| `*_INTERNAL`, `*Intenal`, `internal*` paths | Report as AUTH candidate **and** an architectural risk: internal-only routes mounted on the same servlet as public routes |
| Method named `forceX`, `adminX`, `resetX`, `flushX`, `reloadX` without annotation | High-risk admin operation — **High AUTH** (Critical only if Step 2 Critical gates in `severity-calibration.md` all pass, including cited Public/Internal exposure) |
| Method authenticates any user but lacks the required role/permission check | **Vertical privilege escalation/BFLA candidate** — apply `PRIV-ADJ-01`; do not mark protected merely because auth exists |
| Request body/query/header can set `role`, `permissions`, `isAdmin`, `tenantId`, `ownerId`, approval state, or limits | Trace mass assignment and principal override before closing authorization |

---

## Step 3b — Spring module with **no** security filter (v4.35)

If the module has `@RestController` / `@Controller` HTTP mappings **and**:

- no `SecurityFilterChain` / `WebSecurityConfigurerAdapter` / `WebSecurityCustomizer` in **that module**, **and**
- `pom.xml` / Gradle for **that module** does not depend on `spring-boot-starter-security` (or equivalent),

then **every non-health mapping is Unauthenticated**. Emit **one AUTH** with `### Instances` (do not invent N IDs).

**Severity:** **High** typical. **Critical forbidden** unless Step 2 Critical gates pass **and** Exposure is cited from **Ingress / public bind in this repo** (`severity-calibration.md` v4.35). "No Spring Security" alone is not Critical.

Health/ping → AUTH-ADJ-03 Low instances.

---

## Step 4 — "Trust the gateway" → must be **verified**, not assumed

Do **not** auto-dismiss unauthenticated handlers with "gateway in front of it" reasoning. The gap analysis showed that a single such blanket exclusion let 10+ real findings slip through.

You may only mark a finding as `Not Verified — gateway enforces auth` when **all** are true:

1. The repo contains an explicit ingress/gateway manifest that proves the route is gated (Kong/Apigee/NGINX/Spring Cloud Gateway YAML, `RouteDefinition`, helm chart) — **and** you cited its file:line.
2. The same gateway manifest does **not** route directly to the service pod IP or expose it on internal networks.
3. The gateway enforcement is for the **specific path** being audited (matching path pattern). A blanket "we have an edge" is not sufficient.

If any of the three is missing → keep the finding at **Medium / Tentative** with note `Live verification not possible; gateway protection unverified` — never drop.

---

## Step 5 — Java/Spring specific pitfalls

| Pitfall | Detection |
|---------|-----------|
| Custom annotation (e.g., `@ValidateAuthorization`) registered via `HandlerInterceptor.preHandle` that ONLY checks `getMethodAnnotation(X.class) != null` | Read the interceptor. If unannotated methods bypass the check, **all** unannotated handlers are unauth. Confirm: `rg "getMethodAnnotation\(\w+\.class\)\s*!=\s*null"` |
| `WebMvcConfigurer.addInterceptors` with `excludePathPatterns(...)` | Read every exclude. Any wildcard like `/**` or `/api/v1/**` is a red flag |
| `@PreAuthorize("permitAll")` vs `@PreAuthorize("hasRole(...)")` | List **every** `@PreAuthorize` and check if "permitAll" sneaks into sensitive paths |
| `HttpSecurity.authorizeRequests().antMatchers(...).permitAll()` | List every chain; flag overly permissive matchers |
| Controller method that **rewrites** caller's `Authorization` header from config (e.g., `headers.put("Authorization", props.getAdminToken())`) | Search: `rg "headers\.put\(.*[Aa]uthorization" --type java`. This is a **Critical** bypass — caller is silently granted admin privilege |

---

## Step 6 — Cover every unauthenticated method (instances under AUTH findings)

**Do not** invent a new AUTH-NNN for every method when they share one root cause. **Do** ensure every unauth method is visible for triage.

**v4.28:**

| Same root cause (e.g. global `permitAll`) | **One AUTH-NNN** + **`### Instances`** (one row per method; Source + Sink each) |
| Different root causes | Separate AUTH-NNNs |
| Checklist | One row per AUTH finding |
| Appendix D | One row per endpoint with `Finding` + `Inst` |

See **`finding-instances.md`**. `/health` without secrets → Low **instance**, still listed. **Forbidden:** Appendix D row without Finding ID.

**Spring Boot actuator (v4.32):** run **`actuator-sensitive-endpoints-audit.md`**. Sensitive endpoints (`/actuator/env`, `/actuator/heapdump`, …) → **VULN-NNN or IAC-NNN** with per-endpoint Instances — **not** a High AUTH instance on `/actuator/**`. Probe-safe `/actuator/health` (especially `show-details: never`) → AUTH **Low** instance only; does **not** create a separate actuator VULN.

```markdown
| Finding | Inst | Method | Path | Controller method | Code auth | Status | Severity | Impact |
|---------|------|--------|------|-------------------|-----------|--------|----------|--------|
| AUTH-001 | 1 | POST | /signin/validateOtp | SignInOTPController.signinValidateOtp:42 | None | Not Verified | Medium | Auth bypass — sign-in OTP |
| AUTH-001 | 2 | POST | /signin/validateOtp/v2 | SignInOTPController.v2SigninValidateOtp:58 | None | Not Verified | Medium | Auth bypass — sign-in OTP v2 |
| AUTH-001 | 3 | POST | /signin/validateOtp/v3 | SignInOTPController.v3SigninValidateOtp:74 | None | Not Verified | Medium | Auth bypass — sign-in OTP v3 |
| AUTH-002 | 1 | POST | /forceDebBreak | DeBBreakController.forceDebBreak:31 | None | Not Verified | **High** | Different root cause — admin force-break |
| AUTH-001 | 4 | GET | /actuator/health | (actuator) | None | Not Verified | Low | Health — same permitAll root cause |
```

\*Severity on the **finding** = worst instance (`severity-calibration.md`). Per-row Impact still documents each endpoint.

When Spring Security uses global `.anyRequest().permitAll()`, emit **one** AUTH for that filter chain with **instances for every mapped controller method** — do not emit N AUTH IDs.
---

## Step 7 — Completion gate in attestation

```markdown
### Per-Method Auth Audit
| Endpoint methods enumerated | N |
| Authenticated (annotation on method) | A |
| Authenticated (class-level annotation that actually fires) | B |
| Gateway-only (verified with manifest) | C |
| Inline soft check (tentative) | D |
| Unauthenticated | U  ← every entry covered by an AUTH finding **instance** |
| Authenticated but missing/weak action authorization (BFLA) | V ← every entry covered by a VULN/AUTH finding or Appendix A `PRIV-ADJ-01` |
| Distinct AUTH findings | F  ← checklist row count |
| `A + B + C + D + U` must equal `N` | (check) |
| `sum(instances across F) == U` | (v4.28 instance gate) |
| Privileged methods enumerated / adjudicated | `P / P` required |
```

If `A + B + C + D + U != N`, the audit is incomplete → `--strict` failure.

---

## Severity when filing AUTH findings (v4.54)

After marking a method **Unauthenticated (U)** in the worksheet, assign severity using `severity-calibration.md`:

| Method pattern | AUTH severity default |
|----------------|----------------------|
| `/internal/*`, mesh-only, loopback, or **internal-gated** edge with no app auth | **Medium** |
| Inbound **webhook** / callback (no valid signature/HMAC/token check) | **Medium** |
| **Cron** / scheduler / worker HTTP activation without auth | **Medium** |
| Internet-facing **external** API with no auth | Normal matrix (may be High/Critical) |

Tag `### Severity Rationale` with *v4.54 internal/webhook/cron missing-auth* when the Medium default applies.

---

## Common silent-miss patterns this step prevents

| Past miss | Cause | This step's prevention |
|-----------|-------|------------------------|
| `SignInOTPController` v4 has `@ClientPermission`; v1/v2/v3 don't — earlier scan counted the class as "annotated" | Per-file annotation count | Step 1 worksheet, Step 3 mixed-controller rule |
| `UserChallengeController.revokeAccount` rewrote `Authorization` from config, bypassing auth entirely | No detection for header-override pattern | Step 5 last row |
| `IosLogoutConfigUpdateController.iosLogoutConfigDrmEnable` flips global flag, no auth, but earlier scan ignored the whole module | Module not enumerated | Combined with `multi-module-enumeration.md` Step 2 |
| `DeBBreakController.FORCE_DEB_BREAK` (admin) shared a class with annotated `DEB_BREAK` | Per-class counting masked the gap | Step 3 |
