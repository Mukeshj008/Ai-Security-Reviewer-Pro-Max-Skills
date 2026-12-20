# Precision False-Positive Adjudication (MANDATORY — Stage 2)

**Purpose:** cut systematic false positives from pattern-only hits **without** silently dropping real bugs. Run **after** Stage 1 candidate generation, **before** assigning a VULN ID. **Final promote/demote:** `ai-validate-precision-pass.md` — FP never in Detailed Findings.

**Rule:** A hit on an HTTP client sink or a method named `.search()` is **never** sufficient alone for a finding. Apply the class-specific gate below and cite evidence in Appendix A or in `### Assumptions`.

**See also:** `effective-controls-catalogue.md` §1 (controls), §2 (preconditions), `finding-confidence-validation.md` (fail-open), `finding-instances.md` (merge same root cause).

---

## Universal Stage-2 gate (every outbound-HTTP / injection candidate)

Before reporting **any** candidate from `rg` alone:

1. **Read the sink ±40 lines** and the URL/query/body builder — **follow calls until the authority source is identified** (no arbitrary hop cap). If the builder is not reached, mark **Tentative** — never Appendix A without reading it.
2. **Answer authority question (SSRF):** Who controls **scheme + host + port** of the outbound request?
3. **Answer sink-type question (LDAP/XPath/etc.):** Is the sink actually the CWE class claimed, or a namesake API?
4. **Apply G3** — cite neutralizing control at `file:line` or prove absent.
5. **Apply G4** — name unmet/met preconditions from `effective-controls-catalogue.md` §2.
6. **Merge** same root cause → one finding ID with `### Instances` (`finding-instances.md`).

Forbidden: reporting because `restTemplate.exchange`, `fetch(`, `axios(`, or `.search(` appears without steps 1–5.

### G1 + G3 can both pass (normal for SSRF candidates)

Attacker input may influence a **path segment or query value** (G1 passes) while **G3 excludes** because authority is config-fixed. That is a valid **Appendix A via G3** — do not fail G1 with "input does not control URL."

---

## SSRF-ADJ-01 — Outbound HTTP authority analysis (CWE-918)

### Mandatory questions (all must be answered in trace notes)

| # | Question | If YES → |
|---|----------|----------|
| A | Does attacker input supply **scheme, host, or port** (full URL or authority)? | Proceed toward SSRF finding |
| B | Is authority **only** from config (`@Value`, env, properties), constant, or DI bean — **and that config is not writable by attackers** (no unauth admin/API mutating the property)? | **Appendix A (G3)** unless A is also true **or** config is runtime-writable by attacker |
| C | Is dynamic input limited to **path segment** or **query value** on a fixed base, built with **`.pathSegment()` / `.queryParam()`** (not `.path(userInput)`)? | **Appendix A (G3)** if safe encoder (below) |
| D | Is URL built via **string concat** of base + user text (not `pathSegment` / bound query)? | **Keep candidate** — concat can inject `@`, `#`, `//`, `%2f` |
| E | Does code call `URI.create(userInput)`, `new URL(userInput)`, `fromUriString(userInput)`, `RestTemplate.getForEntity(userUrl, …)`, or **Feign `@Url` on user input**? | **Keep candidate** |
| F | Fixed authority but **trusted backend returns 302/301 to attacker URL** and client follows redirects (default RestTemplate/WebClient)? | **Tentative or Low** — document redirect chain; not Appendix A unless redirects disabled/re-validated per hop |

### Effective patterns → Appendix A (cite builder `file:line`; failed gate **G3**)

| Pattern | Languages | Why safe (SSRF authority) |
|---------|-----------|---------------------------|
| `configBase + FIXED_ENDPOINT_CONSTANT` | Java, any | No user input in URL |
| `UriComponentsBuilder.fromHttpUrl(configBase).pathSegment(userPart)` | Java Spring | Encodes segment; cannot change host |
| `UriComponentsBuilder.fromHttpUrl(configBase).path("/fixed/").pathSegment(domain)` | Java Spring | Same — domain cannot become authority |
| `UriComponentsBuilder.fromHttpUrl(configBase).queryParam("id", sessionId)` | Java Spring | Query values cannot retarget host |
| `WebClient.builder().baseUrl(configBase).build().get().uri("/fixed/{id}", id)` | Java Spring | Template on fixed base |
| `HttpClient.newHttpClient()` + `URI.create(configBase + fixedPath)` where **fixedPath has no user concat** | Java 11+ | Authority fixed |
| `axios.create({ baseURL: process.env.API_BASE })` + relative path only | Node | baseURL from env |
| Post-DNS host allowlist with redirect re-validation per hop | Any | §1 SSRF effective control |

### NOT effective (keep finding)

| Pattern | Why |
|---------|-----|
| `baseUrl + "/" + domain` string concat | `evil.com@trusted/` or traversal |
| `UriComponentsBuilder.path(userControlled)` | Injects `/` and `..` into path — not equivalent to `pathSegment()`; may reach unintended paths (separate authz issue on trusted host) |
| Blocklist `localhost` / `169.254.169.254` only | Bypass via decimal IP, DNS rebinding |
| "Private subnet" as answer to auth/TLS questions | Network placement ≠ SSRF control |
| User URL passed to `RestTemplate.exchange(url, …)` | Classic SSRF |
| **Spring Cloud OpenFeign** `@GetMapping` + **`@Url String url`** (or dynamic URI param) with user-controlled `url` | Full URL under attacker control |
| Redirect following on client without per-hop re-validation | Open redirect on trusted server → SSRF chain → **Tentative/Low** (SSRF-ADJ-01-F) |

### Java Spring — mandatory follow-up when SAST-OG-26 hits

```bash
# Find outbound HTTP sinks (candidates only)
rg -n 'restTemplate\.(exchange|getForEntity|getForObject|postForEntity|execute)|WebClient|HttpClient\.|OkHttpClient|\.retrieve\(\)|@Url\s' --glob '**/*.{java,kt}'
rg -n 'FeignClient|@RequestLine|@GetMapping.*@Url|@PostMapping.*@Url' --glob '**/*.{java,kt}'

# For each hit: trace URL variable — do NOT report from this rg alone
rg -n 'buildUrl|UriComponentsBuilder|fromHttpUrl|fromUriString|new URL\(|URI\.create|@Value.*\.url|baseUrl|base\.url' --glob '**/*.{java,kt}' -B0 -A0
```

**Adjudication workflow:**

1. Identify the variable passed as URL to `exchange`/`getForEntity`/Feign `@Url`/etc.
2. Jump to its builder (`buildUrl`, private helper, inline) — trace until authority source found.
3. If builder uses **config field + pathSegment/queryParam only** (not `.path(userInput)`) → **Appendix A (SSRF-ADJ-01, failed gate G3)**.
4. If builder concatenates user input into host/authority or passes full user URL → **Finding**.
5. If authority fixed but redirects unvalidated → **Tentative/Low** (question F).
6. Multiple call sites sharing one safe `buildUrl()` → **one VULN ID, N instances**.

### Worked false positive (Spring RestTemplate + config base)

```
restTemplate.exchange(buildUrl(domain), …)   // sink
  → buildUrl reads service.executor.url (@Value)   // authority fixed (G3 control)
  → .pathSegment(domain) — NOT .path(domain)        // user cannot set host
G1: PASS (domain is attacker-influenced path segment)
G3: PASS — effective control (§1 SSRF fixed base + pathSegment)
Verdict: Appendix A — SSRF-ADJ-01, failed gate G3 (config-fixed authority; cite buildUrl file:line)
```

---

## SSRF-ADJ-01-BLIND — Blind / second-order SSRF (CWE-918)

Run when **SSRF-ADJ-01** keeps a candidate (authority attacker-controlled) **and** the sink does **not** return the response body to the attacker on the triggering request.

**Mandatory:** `references/blind-ssrf-audit.md` procedure executed; cite blind pattern `file:line` (discard body, async, worker, status-only).

| # | Question | Verdict hint |
|---|----------|--------------|
| 1 | Is response body (or error text with internal content) returned to the attacker? | If **yes** → not blind; normal G4 |
| 2 | Fire-and-forget, worker fetch of stored URL, or status-only handling? | **Blind class** |
| 3 | G4: Can attacker still cause **OOB** callback, hit internal TCP HTTP, or trigger side effect without reading body? | If **yes** → **Firm** allowed (G4 pass) |
| 4 | OOB or Collaborator hit in DAST? | Upgrade to **Confirmed** |
| 5 | Egress provably impossible (no network, stub client in tests only)? | Appendix A or Residual — not Firm |

**Do not reject** CWE-918 because “attacker cannot see response.” That defines **blind** SSRF, not a false positive.

**PoC:** Burp request must use Collaborator/canary URL per `burp_poc_templates.md` § SSRF OOB.

---

## LDAP-ADJ-01 — `.search()` and LDAP sink disambiguation (CWE-90)

### Problem

Broad `rg` patterns match **any** `.search(` call — JMESPath, Elasticsearch, Java streams, Python `re.search`, file search APIs — not LDAP.

### Mandatory LDAP sink evidence (require ≥1 in **file or callee chain** before CWE-90)

Trace ≤3 hops from the `.search(` call site into callees if needed.

```bash
# Real LDAP context (sink file or callee chain must use these)
rg -n 'javax\.naming|InitialDirContext|LdapContext|DirContext|SpringLdap|LdapTemplate|ldap\.|createClient\(.*ldap|UnboundId|LDAPConnection' --glob '**/*.{java,kt,js,ts,py,rb,cs}'
```

Plus **attacker-controlled data in LDAP filter/DN** with string concat/template — not bound parameters.

### Known false-positive APIs (Appendix A when no LDAP context in file **or callee chain**)

| API | Library | Actual operation |
|-----|---------|------------------|
| `Expression.search(inputNode)` | `io.burt.jmespath` | JSON query |
| `expression.search(json)` | JMESPath | JSON query |
| `index.search(query)` | Elasticsearch Java API | Search index |
| `re.search(pattern, text)` | Python | Regex |
| `Array.prototype.search` / `str.search()` | JS/Python | Built-in search |
| `client.search()` with ES transport | Elasticsearch | Not LDAP |

### Safer SAST-OG-18 candidate query

Use **LDAP context + dynamic filter** — not bare `.search(`:

```bash
rg -n 'LdapTemplate|InitialDirContext|DirContext|ldapTemplate|\.search\([^)]*(\+|String\.format|filter\s*=)' --glob '**/*.{java,kt,js,ts,py,rb,cs}'
rg -n 'filter\s*=\s*['\''"].*\+.*['\''"]|\(\&\(.*\+.*\)\)' --glob '**/*.{java,kt,js,ts,py,rb,cs}'
```

When hit is only `jmespath` / `Expression.search` / `re.search` with **no LDAP context in file or callee chain** → **Appendix A (LDAP-ADJ-01, failed gate G3 — wrong sink type)**.

---

## INJ-ADJ-01 — SQLi on ORM / prepared APIs

**Mandatory when:** SAST-OG-25 / SQL concat / `createNativeQuery` candidates.

Do not report SQLi when:

- JPA `@Query` with `:named` params + `@Param`
- `PreparedStatement` + `setString` / `setLong` on all placeholders
- Spring Data derived query methods
- Django ORM `filter(field=value)` with no raw SQL

**Keep finding:** `createNativeQuery("... "+ user)`, `@Query` with string concat, MyBatis `${}` (not `#{}`).

**Semantic distinction:** a parameterized `LIKE`, `ILIKE`, Sequelize `Op.like`, or ORM contains/search predicate remains bound SQL. Attacker-controlled `%` / `_` may broaden search semantics or create an authorization/data-volume issue, but it is **not SQL injection** unless input changes SQL syntax or an identifier/operator/raw fragment. Dynamic column/table/order names require a fixed allowlist because bind parameters cannot represent identifiers.

---

## XSS-ADJ-01 — Browser context and sanitizer validation (CWE-79)

**Mandatory when:** reflected, stored, or DOM XSS is a candidate.

1. Identify the final browser interpretation context: HTML text, quoted/unquoted attribute, URL, JavaScript string/code, CSS, SVG/MathML, or `srcdoc`.
2. Prove attacker control, including second-order data loaded from DB/cache/API.
3. Verify the response/render path is browser-interpreted; JSON with the right content type is not XSS by itself.
4. Verify encoding/sanitization is correct for that exact context.
5. For DOMPurify or another sanitizer, inspect configuration, dangerous URI handling, custom hooks/allowlists, pinned version behavior, and whether code mutates or reparses sanitized output.

**Appendix A (G0/G3):** framework auto-escaping or a matching encoder protects the exact sink; cite template/config and sink. `textContent` with attacker text is safe.

**Keep finding:** raw HTML APIs (`dangerouslySetInnerHTML`, `v-html`, `{@html}`, `innerHTML`, unescaped template tags) with unsanitized taint; bypass APIs (`bypassSecurityTrust*`, `|safe`, `mark_safe`); wrong-context encoding; user-controlled `javascript:` URL; sanitize-then-mutate/reparse.

**Stored XSS rule:** do not exclude because the current HTTP request is clean. Trace the write source and every later rendering sink. If write ownership or downstream renderer is unread, mark Tentative.

---

## DESER-ADJ-01 — JSON to typed DTO

**Mandatory when:** `readValue` / `parseObject` / `JSON.parse` candidates flagged as deserialization RCE.

`objectMapper.readValue(json, MyDto.class)` / `JSON.parseObject(json, MyDto.class)` is **not** Java deserialization RCE by itself.

**Keep finding:** `ObjectInputStream.readObject()`, `enableDefaultTyping`, `pickle.loads`, `yaml.load` (unsafe), XStream from untrusted XML.

---

## XXE-ADJ-01 — Typed JAXB/unmarshal alone

**Mandatory when:** XML parse / JAXB candidates.

See `xml-security-audit.md` and `effective-controls-catalogue.md` §1 XXE — typed unmarshal is **not** a control. Do not use DESER-ADJ-01 reasoning for XML. `FEATURE_SECURE_PROCESSING=true` alone is also not sufficient proof; verify the exact parser instance disables DTD/external entities/external DTD or schema access as applicable.

---

## XML-ADJ-01 — Structural XML injection (CWE-91)

**Mandatory when:** code constructs XML, XPath, XSLT, SOAP, SAML, SVG, or XML-DSig input from dynamic values.

- Text passed to `createTextNode`, `setTextContent`, or a serializer field with fixed schema/name is normally escaped → Appendix A G3.
- Attacker data concatenated/interpolated into markup, raw fragments, element/attribute names, namespace declarations, CDATA/comment boundaries, XPath, or XSLT remains a candidate.
- Prove the attacker can change document structure or downstream selection/meaning. Malformed XML that is rejected is not injection unless an availability impact is separately established.
- For signed XML, verify the node consumed is the same unique node whose signature was validated; duplicate-ID/signature wrapping is an auth finding.

Full workflow: `xml-security-audit.md`.

---

## PRIV-ADJ-01 — Vertical privilege escalation / BFLA (CWE-862/863)

**Mandatory when:** an authenticated user reaches admin/internal/support/finance/configuration/approval actions, or request data contains role/permission/tenant/owner fields.

1. Name the caller's lowest role and the role/permission required by the action.
2. Trace the verified principal to the action-level policy/guard.
3. Verify the check executes **before** every privileged side effect.
4. Confirm role/tenant/owner values cannot be replaced through body/query/header/JWT decode or mass assignment.
5. UI hiding, route naming, documentation, peer-method guards, and uncited gateway claims are not controls.

**Finding:** low role can invoke the privileged operation, mutate privileged fields, cross tenant, or trigger an admin worker without an effective action-level check.

**Appendix A (G3):** exact action guard/policy proves required permission and principal-derived tenant/role; cite the path. Full systematic audit: `authorization-privilege-escalation-audit.md`.

---

## LOG-ADJ-01 — Structured logging / format strings

**Mandatory when:** SAST-OG-21 / logger secret-leak candidates.

`logger.info("user={}", userId)` is not a secret leak.

**Keep finding:** `logger.info("password=" + password)`, `String.format("Bearer %s", token)` in logs, curl debug with Authorization header.

---

## AUTH-ADJ-01 — Class-level annotation ≠ method protected

**Mandatory when:** route auth / `@PreAuthorize` / interceptor candidates.

Spring custom interceptors often check **method** annotations only. Do not Appendix-A an unauth method because `@PreAuthorize` exists on the **class**. Run `per-method-auth-audit.md`.

---

## IDOR-ADJ-01 — Attacker ID unused / token-bound response (CWE-639)

**Mandatory when:** any IDOR/BOLA candidate (`userId`, `customerId`, `orderId`, `pnr` on a route that also has session/SSO/JWT).

A query/header/body ID is **not** IDOR if the handler **does not use it** to select the object, or uses it only after proving it equals the authenticated subject.

### Mandatory questions (all must be answered)

| # | Question | If YES → |
|---|----------|----------|
| A | Does the **data query / write** use the attacker-supplied ID as the object key (Mongo/SQL/cache lookup by that ID)? | Proceed toward IDOR |
| B | After auth, does the code **replace** the request ID with `token.userId` / `UserDetails.getUserId()` / session subject for the lookup **and** the response? | **Appendix A (G3)** — IDOR-ADJ-01 |
| C | Equality check `token.userId.equals(queryUserId)` then response still built from **token** subject only? | **Appendix A (G3)** for classic IDOR; missing-auth is a separate AUTH question |
| D | `v2=true` (or similar) **skips** the equality check **but** lookup/response still bind to token subject? | **Appendix A (G3)** for IDOR — skip is not BOLA if the ID is unused |
| E | Attacker ID is logged/validated only, never passed to repository? | **Appendix A (G3)** — unused parameter |

### Live DAST — do **not** treat as Confirmed BOLA

| Live result | Gate | What you may report |
|-------------|------|---------------------|
| `200` + **empty** `[]` / `{orders:[]}` with **no** victim object fields | **G4 fail for data-exfil IDOR** | AUTH unauth (if no session required) at most; IDOR stays **Tentative** until a **real victim ID** returns **foreign PII/PFI** **or** code proves the ID is the query key |
| `200` + **your own** session user's data while you sent another `userId` | **G3** | Appendix A IDOR — token-bound |
| `401`/`403` | Auth works | Not unauth IDOR |
| `500` "missing `sso_token` / Required parameter" | Auth or schema gate | Not Confirmed unauth; not IDOR |
| Dummy `sso_token=dummy` then **next hop fails** (localhost refused, 401 from SSO) | **G4** | Appendix A EXPLOIT-ADJ-01 — token not accepted as identity |

**Forbidden:** "Confirmed Critical BOLA" from `200 []` on a guessed `customer_id` with **no** foreign record in the body.

---

## AUTH-ADJ-02 — HTTP 200 is not a vulnerability

**Mandatory when:** live probe of an unauthenticated or IDOR route.

| Result | Not a Finding when | May still be |
|--------|--------------------|--------------|
| `200` + `OK` / `"status":"UP"` / empty health | Probe-safe liveness | Low AUTH **instance** only if inventory requires it — never Critical/High VULN |
| `200` + empty collection | No sensitive fields returned | AUTH (missing auth) **Firm** if handler has no auth; **not** Confirmed data leak |
| `200` + validation error JSON | App reached, no object accessed | Not BOLA |
| `500` missing required header/param | Request never entered business logic | Not Confirmed unauth **success**; code may still be AUTH Tentative |
| `404` Spring "no mapping" | Route not deployed / wrong prefix | Appendix A G2 — not reachable |

---

## AUTH-ADJ-03 — Probe-safe / non-sensitive surfaces

**Appendix A (G4)** or **Low AUTH instance only** (never standalone High/Critical VULN):

- `/status`, `/health`, `/ping`, `/ready`, `/live` returning `OK` / UP without secrets
- Public catalog / category lists with **no** PII/PFI
- Static marketing config (`getcategory` style) with no authz object

**Keep AUTH/VULN** when the same path returns env, heap, tokens, PII, or triggers privileged jobs (queue process, refund cron, mailer).

---

## AUTH-ADJ-04 — Fail-open default token / skip-if-unset (CWE-287)

**Keep AUTH (do not Appendix A as "config has a token")** when missing/empty attacker-controlled auth input is replaced with a **server default** or the check is **skipped**:

| Pattern | Example | Verdict |
|---------|---------|---------|
| Empty header → config secret | `if token == "" { token = config.App_access_token }` then compare | **Finding** — unauthenticated caller is treated as the service identity |
| Unset env → skip auth | `if (!process.env.API_KEY) return next()` | **Finding** — fail-open when secret missing |
| Missing SSO → `next()` | `if (!sso_token) return next()` in oauth middleware | **Finding** unless every downstream handler 401s (then Tentative + cite handlers) |
| Outbound partner key on a **client** call | `VerifyKey: Config.verify_key` when **calling** Bitla | **Not** G3 for an **inbound** unauthenticated `POST /callback` |

**G3 (Appendix A)** only when a **repository** gateway/ingress **rejects** empty `Authorization` / `access_token` for that exact path (cite manifest `file:line`). "ALB exists" is forbidden (same as `manual-code-review.md` gateway rule).

**G4:** still exploitable on cluster-internal HTTP (other pods). Do not drop because "not on the internet."

---

## EXPLOIT-ADJ-01 — Hard G4 fail (not practically exploitable)

**Appendix A (failed gate G4)** when **any** of these is proven with `file:line` or live evidence. Unknown → Tentative, not a silent drop.

| # | Hard fail | Evidence required |
|---|-----------|-------------------|
| 1 | Sink is **dead** — method never called from a reachable route, or `@GetMapping` commented out | Call graph or commented mapping |
| 2 | Required auth **is** enforced (filter/interceptor/gateway **in repo**) and probe got 401/403 | Cite filter + live status |
| 3 | Attacker input never reaches sink (parsed then discarded; response uses another source) | Trace |
| 4 | Dummy/forged token is **not** treated as a subject — SSO client rejects or next hop 401 | Live or SSO client code |
| 5 | "SSO param present" but value **never validated** — **keep AUTH/VULN** (this is **not** a G4 fail) | — |
| 6 | Exploit requires writing a **real** refund/cancel/PNR on prod with no test ID and user did not approve destructive DAST | Do not Confirmed-write; **Tentative** + Burp PoC only |
| 7 | Finding is "could be SSRF" solely because `RestTemplate` exists | Must pass SSRF-ADJ-01 first; else G3/G4 already covers |

Row 5 is a **keep-finding** reminder: unused dummy-token **parameter** that is never checked is still missing auth (AUTH), but is **not** IDOR and **not** Confirmed invoice theft if the outbound call never uses `order_id`.

---

## CORS-ADJ-01 — ACAO echo ≠ always High

**Appendix A or Low** when reflected `Origin` is limited to an **exact allowlist** of trusted hosts (cite the list).

**Keep High/Medium** when `allowed.origins.contains(origin)` (substring) or `*` + `Allow-Credentials: true`, or attacker-controlled origin is echoed with credentials.

---

## Candidate ledger terminal statuses (precision)

| Outcome | When |
|---------|------|
| **Finding** | G1–G5 pass; authority/sink type confirmed |
| **Tentative** | Builder not fully traced; config trust unknown; redirect chain plausible (SSRF-ADJ-01-F) |
| **Appendix A** | G3 control present (cite `file:line`) **or** G4 precondition demonstrably unmet — **name the gate** (`SSRF-ADJ-01`, `IDOR-ADJ-01`, `EXPLOIT-ADJ-01`, …) |
| **N/A** | No web/outbound surface in scope |

---

## Reporting hooks

- Tag checklist rows adjudicated with `[Adj: SSRF-ADJ-01]` in internal scan log Notes.
- Appendix A table must include **Failed Gate** column: `G3` / `G4` + adjudication ID (`SSRF-ADJ-01`, `LDAP-ADJ-01`, …).
- Scan Attestation Summary: `Precision adjudication: all *-ADJ-* gates applied (v4.35+)` including **IDOR-ADJ-01**, **AUTH-ADJ-02/03/04**, **EXPLOIT-ADJ-01**, **SSRF-ADJ-01-BLIND** when outbound HTTP exists.
- Do **not** publish "zero SSRF" — publish "N candidates adjudicated; M excluded per SSRF-ADJ-01 with cited builders"; include **blind** candidates per `blind-ssrf-audit.md`.

---

## Final compliance (add to model-proof gate)

- [ ] Every SAST-OG-26 hit has documented **authority analysis** (who controls host/scheme/port).
- [ ] Every SAST-OG-18 hit has **LDAP sink confirmation in file or callee chain** or LDAP-ADJ-01 exclusion.
- [ ] **INJ/XSS/DESER/LOG/AUTH/XXE/XML/PRIV-ADJ-*** and **IDOR-ADJ-01 / AUTH-ADJ-02 / AUTH-ADJ-03 / AUTH-ADJ-04 / EXPLOIT-ADJ-01 / CORS-ADJ-01 / BL-ADJ-01 / LIFE-ADJ-01 / RATE-ADJ-01** applied when matching candidates exist.
- [ ] Same safe `buildUrl()` / base-URL helper merged into one finding with instances, not N duplicate VULN IDs.
- [ ] Builder not traced → **Appendix A** (not Detailed Findings unless injection/AUTH exception in `finding-confidence-validation.md`).

---

## REACH-ADJ-01 — the sink must be reachable (v4.45)

A dangerous line is not a finding if attacker input never arrives there.

1. Read the route chain from the first middleware to the sink.
2. If an earlier middleware `return`s, calls `next(status)` into an error responder, or rejects every attacker-controlled input before the sink, the hit is **Appendix A**. Cite that middleware `file:line`.
3. Code after `return` in the same function is dead. Do not report it.
4. Namesake APIs are not the class: Redis `pipeline.exec` and `query.exec(callback)` are not command execution.
5. Do not drop a second route with the same path as "never reached" until you have read this framework's `next()`. `next()` with no argument can fall through; `next('route')` skips to the next match on purpose.
6. A worker table is a candidate. Promote it only after this gate. Otherwise Tentative, with the unread hop named.

---

## Precision ADJ gates for v4.62 code-detectable classes (zero-FP enforcement)

Every candidate from the new v4.61/v4.62 sweeps **must** survive its matching ADJ gate before leaving the candidate ledger; otherwise it belongs **only** in Appendix A with the gate cited:

| Gate | Class | Exclude to Appendix A (`Failed Gate: G3/G4`) unless proven |
|------|-------|-----------------------------------------------------------|
| **CACHE-ADJ-01** | Web cache poisoning / in-app cache key | HTTP: response sets `Cache-Control: private`/`no-store`, `Vary`/`proxy_cache_key` keys the reflected input, or pure JSON + `nosniff`. In-app: cached payload is public/global data OR key includes session `userId`/`tenantId`. |
| **BRIDGE-ADJ-01** | WebView / `dsbridge` / JSInterface | WebView restricts navigation to hardcoded app-owned HTTPS origins AND bridge method only triggers benign UI state (back press, analytics, screen size) or validates args against a strict enum/schema before non-dangerous use. |
| **LLM-ADJ-01** | OWASP LLM01–10 | Only report when an actual LLM SDK/prompt/tool/vector sink exists. Exclude static system prompts with no tool calls, browser proxies with server-side API keys, JSX `{text}` / schema-validated output, and public/tenant-filtered vector queries. (`OpenAI/` folder calling an internal FAQ REST backend ≠ LLM02/LLM06.) |
| **VALIDATOR-ADJ-01** | `.includes()` / `.startsWith()` / regex URL/origin check | Exclude if substring/prefix check is followed immediately by `new URL(x).hostname` exact allowlist, or if input is used only for UI analytics/telemetry rather than CORS, redirect, SSRF, or auth decisions. |
| **NAN-ADJ-01** | `parseInt` / `Number` coercion | Exclude if `!Number.isFinite(val)` / `isNaN(val)` check or strict schema validator (`z.number()`, `Joi.number()`) rejects invalid input **before** any inequality/math comparison. |
| **ASYMMETRY-ADJ-01** | Sanitizer asymmetry / `marked.parse` | Exclude if the unsanitized sibling `dangerouslySetInnerHTML` / `marked.parse` call site only receives compile-time constant strings, static i18n keys, or data already sanitized upstream on **every** write/read path. |

### v4.63 gates (`file-upload-path-traversal-audit.md`, `auth-flow-audit.md`, `cloud-storage-baas-audit.md`, `output-generation-injection-audit.md`, frontend/GraphQL additions)

| Gate | Class | Exclude to Appendix A unless proven |
|------|-------|-------------------------------------|
| **PATH-ADJ-01** | Path traversal / Zip Slip / CSPT | Filename generated or DB-mapped; strict no-dot/no-slash regex; resolve + `startsWith(base + sep)` / `safe_join` / `send_from_directory` / `toRealPath().startsWith` / `filepath.IsLocal` on the **exact** path; `basename()` + fixed dir; build-time/CLI only. CSPT: value encoded with `encodeURIComponent` or id-regex, or request is non-sensitive GET. |
| **UPLOAD-ADJ-01** | Insecure upload | Server-generated key + separate cookieless domain or `attachment` + `nosniff`; storage dir not mounted by any static route/nginx `location`; lowercase last-extension allow-list + generated name; `sharp`/Pillow without shell/user args ≠ RCE; missing size limit alone on internal admin = Low/Appendix A. |
| **AUTHFLOW-ADJ-01** | Reset poisoning / token lifecycle / MFA | Link base from config/env; framework reset/MFA used unmodified (Django, Devise, Spring Security, Laravel broker, hosted IdP); host allow-list; token row binds the user being reset. |
| **ENUM-ADJ-01** | User enumeration | Difference only in logs; authenticated admin endpoint; rate-limit/CAPTCHA on route; product-required signup uniqueness with rate limit. |
| **TIMING-ADJ-01** | Timing-unsafe compare | Value not secret; bcrypt/argon2 `verify`; DB lookup by token; test code. |
| **PRESIGN-ADJ-01** | Pre-signed URL / object key | Key from owner-filtered DB row; prefix enforced after rejecting `..`/encoded slashes; intentionally public asset; admin-only signer with role check. |
| **BAAS-ADJ-01** | Firebase rules / Supabase RLS | Emulator/test rules; intentionally public read-only collection with writes denied; client SDK unused (backend Admin SDK only); public `apiKey`/anon key alone. |
| **CSV-ADJ-01** | Formula injection | Numeric/enum/server values; cells prefixed; requester's own data only; machine-consumed output. |
| **RENDER-ADJ-01** | HTML→PDF / headless | User fields auto-escaped **and** renderer cannot fetch attacker URLs / local files; static templates; client-side PDF (jsPDF/`window.print`). |
| **MAIL-ADJ-01** | Email header/recipient | High-level mailer header setters; recipient fixed or caller's own; subject/name sanitized. |
| **HPP-ADJ-01** | Parameter pollution | `URLSearchParams`/`params=`/`queryParam`/`encodeURIComponent`; value validated as number/UUID first; only display values affected. |
| **GQL-BATCH-ADJ-01** | GraphQL alias/batch brute force | Resolver-level attempt counter/lockout; alias/cost limit plugin; non-sensitive operation. |
| **CLICKJACK-ADJ-01** | Clickjacking | XFO/`frame-ancestors` at nginx/CDN/helmet; no one-click state change; action needs typed input/OTP. |
| **ELECTRON-ADJ-01** | Electron renderer | Insecure prefs only on bundled local content with no XSS/remote source; IPC enum-only args. |

### v4.67 gates (`business-logic-security-pack.md`, `auth-flow-audit.md` A7)

| Gate | Class | Exclude to Appendix A (or Hardening) unless proven |
|------|-------|---------------------------------------------------|
| **BL-ADJ-01** | Business logic / state / rewards / bulk (`BL-*`) | Exclude if downstream DB/service enforces atomic `WHERE status = ? AND refundable >= ?`, optimistic `@Version` / `FOR UPDATE`, DB unique constraint, or server-side recalculation verified by Read. **Never** report non-security ops/reliability items (#42 hoarding, #46 queue order, #49 sync race, #50 lock leak, #60 missing audit logs without tampering). |
| **LIFE-ADJ-01** | Lifecycle / disabled account / normalization (`BL-LIFE-*`) | Exclude if auth filter/interceptor verifies `user.status == ACTIVE` / `merchant.status == ACTIVE` / `roleVersion` from DB/replicated cache on every request, canonical normalization runs before both lookup and unique constraint, or stateless access JWT has short TTL (≤15m) with refresh tokens revoked on reset/disable. |

### v4.68 — no-noise gates

| Gate | Class | Exclude to Appendix A / Residual unless proven |
|------|-------|------------------------------------------------|
| **RATE-ADJ-01** | Missing rate limit / throttling | Generic “no `express-rate-limit`” on APIs; authenticated read-only routes; gateway/WAF limit config in repo; CAPTCHA on auth. **Finding only:** short fixed OTP/PIN verify with no attempt counter and no limit in repo + G4 brute-force path (`BUS-09` + `auth-flow-audit.md` A4). |
| **HYGIENE-ADJ-01** | CI/deps hygiene (unpinned action, `npm install` in CI, missing lockfile) | No demonstrated workflow injection, secret exfiltration, or malicious install **in this repo’s** pipeline. Residual supply-chain note only (dependency CVEs already out of scope). |
| **RECON-ADJ-01** | User enumeration / timing compare | `ENUM-ADJ-01` / `TIMING-ADJ-01` apply; no Detailed Finding when impact is “recon only” without G4 path to ATO or account takeover on a **financial** identifier + no rate limit. Default **Appendix A** or Low-worthy skip. |

