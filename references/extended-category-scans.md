# Extended Category Scans (Supplemental `rg` Probes)

> **v4.42:** language-specific probes are superseded by `lang-packs/`. Use only for classes and languages no active pack covers.

Run **after** core manifests (`sast_scan_manifest.md`, `injection-deep-scan.md`, etc.) for taxonomy rows marked **Partial** in `vulnerability-taxonomy-coverage.md`.

**Rules:** Same as agent-execution — you run each `rg`; on hits → `graphify path` → G1–G5 → VULN-NNN if TRUE POSITIVE.

Exclude: `node_modules`, `vendor`, `dist`, `build`, `.git`, `coverage`, `test/fixtures` (unless test mirrors prod pattern).

---

## §1 Injection extensions

### §1.2 NoSQL Injection

```bash
rg -n "\$where|\$regex|\$gt|\$ne|\$or|findOne\s*\(|find\s*\(|aggregate\s*\(|collection\.(find|update|delete)" --glob "*.{js,ts,jsx,tsx,py,php,java}" -g '!node_modules/**' -g '!**/test/**'
rg -n "mongoose\.(find|findOne|update|aggregate)|Model\.find\(|\.where\s*\(" --glob "*.{js,ts}" -g '!node_modules/**'
rg -n "JSON\.parse\s*\(.*req\.|eval\s*\(.*req\.|new Function\s*\(.*req\." --glob "*.{js,ts}" -g '!node_modules/**'
```

**Sinks:** Mongo query objects built from `req.body` / `req.query` without schema validation.

### §1.7 CRLF Injection

```bash
rg -n "res\.(setHeader|writeHead|end)\s*\(.*req\.|res\.redirect\s*\(.*req\.|Location.*\+.*req\.|setHeader\s*\(\s*['\"]Location" --glob "*.{js,ts,py,java,php}" -g '!node_modules/**'
rg -n "\\r\\n|%0d%0a|%0a|%0d" --glob "*.{js,ts,py}" -g '!node_modules/**' -g '!**/test/**'
```

### §1.8 Header Injection

```bash
rg -n "setHeader\s*\(\s*['\"][^'\"]+['\"]\s*,\s*.*req\.(headers|query|body|params)" --glob "*.{js,ts}" -g '!node_modules/**'
rg -n "response\.addHeader|addHeader\s*\(.*request\." --glob "*.{java,php}" -g '!node_modules/**'
```

### §1.9 Email Header Injection

```bash
rg -n "nodemailer|sendmail|smtp|mail\(|MailMessage|MimeMessage|setSubject\s*\(.*req\.|setTo\s*\(.*req\.|setFrom\s*\(.*req\." --glob "*.{js,ts,py,java,php}" -g '!node_modules/**'
rg -n "headers\s*:\s*\{.*req\.|Cc:|Bcc:|Reply-To" --glob "*.{js,ts}" -g '!node_modules/**'
```

### §1.10 Template Injection (SSTI)

```bash
rg -n "renderString|render\s*\(.*req\.|compile\s*\(.*req\.|ejs\.render|pug\.render|handlebars\.compile|mustache\.render|nunjucks\.render|jinja2\.Template|render_template_string" --glob "*.{js,ts,py,jinja,j2,html}" -g '!node_modules/**'
rg -n "\{\{.*req\.|\$\{.*req\.|<%.*req\." --glob "*.{js,ts,html,jade,pug,ejs}" -g '!node_modules/**'
```

### §1.11 Expression Language Injection

```bash
rg -n "SpelExpressionParser|StandardEvaluationContext|parseExpression\s*\(|OGNL|javax\.el\.|UnifiedEL|spring\.expression" --glob "*.{java,xml}" -g '!node_modules/**'
rg -n "vm\.runInNewContext|vm\.runInContext|new Function\s*\(" --glob "*.{js,ts}" -g '!node_modules/**'
```

### §1.12 Log Injection / Log Forging

```bash
rg -n "console\.(log|info|warn|error)\s*\(.*req\.(body|query|params|headers)|logger\.(info|warn|error|debug)\s*\(.*req\." --glob "*.{js,ts,py,java}" -g '!node_modules/**'
rg -n "log\.(info|warn|error)\(.*\+.*request\.|logging\.(info|warning).*%s.*req\." --glob "*.{py,java}" -g '!node_modules/**'
```

---

## §2 XSS extensions

### §2.4 DOM XSS (static heuristics)

```bash
rg -n "document\.(write|writeln)|innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML|eval\s*\(|setTimeout\s*\(\s*['\"]|setInterval\s*\(\s*['\"]|location\s*=|location\.href\s*=" --glob "*.{js,jsx,ts,tsx}" -g '!node_modules/**' -g '!**/test/**'
rg -n "\$\(.*\)\.html\s*\(|dangerouslySetInnerHTML|ng-bind-html|v-html" --glob "*.{js,jsx,ts,tsx,vue}" -g '!node_modules/**'
rg -n "window\.location\.(search|hash)|URLSearchParams|document\.URL|location\.hash" --glob "*.{js,jsx,ts,tsx}" -g '!node_modules/**'
```

Trace: user-controlled URL fragment/search → DOM sink without encoding.

### §2.5 JavaScript Injection

```bash
rg -n "eval\s*\(|new Function\s*\(|setTimeout\s*\([^,]+req\.|setInterval\s*\([^,]+req\.|vm\.runIn" --glob "*.{js,ts}" -g '!node_modules/**'
rg -n "<script[^>]*>.*\+.*req\.|javascript:.*req\." --glob "*.{js,jade,pug,ejs,html}" -g '!node_modules/**'
```

---

## §3 Authentication extensions

### §3.5 Weak password policy

```bash
rg -n "password.*length|minLength|passwordPolicy|validatePassword|password.*regex|password.*match\s*\(" --glob "*.{js,ts,py,java,php}" -g '!node_modules/**'
rg -n "password.*===|password\s*==\s*['\"]|if\s*\(\s*password\s*\)" --glob "*.{js,ts}" -g '!node_modules/**' -g '!**/test/**'
```

**Manual:** Read login/register handlers — check min length, complexity, breach list, rate limit.

### §3.6 Weak session generation

```bash
rg -n "Math\.random\s*\(\s*\).*session|uuid\.v1\s*\(|Date\.now\s*\(\s*\).*session|sessionId\s*=.*\+|token\s*=.*Math\.random" --glob "*.{js,ts,py}" -g '!node_modules/**'
rg -n "session\.id\s*=|genRandomString|randomBytes" --glob "*.{js,ts}" -g '!node_modules/**'
```

### §3.7 Insecure remember-me

```bash
rg -n "rememberMe|remember_me|persistentLogin|stayLoggedIn|longLivedToken|remember.*cookie" --glob "*.{js,ts,java,php}" -g '!node_modules/**'
rg -n "maxAge:\s*31536000|expires.*365|permanent:\s*true" --glob "*.{js,ts}" -g '!node_modules/**'
```

Read: token stored in cookie without rotation/signature/user binding.

### §3.8 Missing / weak password hashing

```bash
rg -n "md5\s*\(.*password|sha1\s*\(.*password|createHash\s*\(\s*['\"]md5|createHash\s*\(\s*['\"]sha1|password.*===|compareSync\s*\(.*plain" --glob "*.{js,ts,py,php,java}" -g '!node_modules/**'
rg -n "bcrypt|scrypt|argon2|pbkdf2" --glob "*.{js,ts,py,php,java}" -g '!node_modules/**'
```

Missing bcrypt/argon2 near password write = candidate FINDING.

### §3.10 Authentication bypass logic

```bash
rg -n "login_not_required|skipAuth|bypassAuth|isAdmin\s*=\s*true|role\s*=\s*['\"]admin|req\.session\.(role|admin)\s*=" --glob "*.{js,ts}" -g '!node_modules/**'
rg -n "if\s*\(\s*!.*password|return\s+true.*auth|authenticate\s*\(\s*\)\s*\{|verify.*\|\|\s*true" --glob "*.{js,ts,py}" -g '!node_modules/**'
```

### §3.11 Controller rewrites caller's Authorization header (MANDATORY — Critical pattern)

A handler that **overwrites** the inbound `Authorization` header with a value from server config (e.g., a baked-in admin Bearer token), then uses that to populate the auth context, silently grants every unauthenticated caller the configured privilege.

```bash
# Java / Spring
rg -n 'headers\.put\s*\(\s*[^,]*[Aa]uthorization[^,]*,\s*[^)]*(props|properties|getAuthorization|getAdminToken|getBearer)' --type java -B 2 -A 1
rg -n 'request\.setHeader\s*\(\s*[^,]*[Aa]uthorization' --type java

# JS/Node
rg -n '(req|request)\.headers\[?["\']?[Aa]uthorization["\']?\]?\s*=' --type js --type ts
rg -n 'axios\.defaults\.headers\.common\[["\']Authorization["\']\]\s*=\s*config\.' --type js --type ts
```

Each hit on a handler path → **Critical AUTH-NNN** unless the substitution is *adding* auth to an outbound client call (not the inbound servletRequest/req object).

### §3.12 JWT minted without `exp` (expiration) claim (MANDATORY)

JWTs without an `exp` claim never expire — capture once, replay forever.

```bash
# auth0 java-jwt
rg -n 'JWT\.create\(\)' --type java -A 12 | rg -B 6 'sign\(' | rg -L 'withExpiresAt'

# jjwt
rg -n 'Jwts\.builder\(\)' --type java -A 12 | rg -B 6 '\.compact\(\)' | rg -L 'setExpiration|expiration\('

# Node jsonwebtoken
rg -n 'jwt\.sign\(' --type js --type ts -A 3 | rg -L 'expiresIn|exp:'

# PyJWT
rg -n 'jwt\.encode\(' --type py -A 3 | rg -L "'exp'|\"exp\""
```

Manual confirmation required: open the builder call and verify no `withExpiresAt`/`setExpiration`/`expiresIn`/`exp` is set. **High** finding per minting site.

Also flag custom JWT util methods like `generateToken(...)` whose callers omit the expiry parameter even when the util supports it.

---

## §4 Authorization extensions

### §4.2 Missing role validation

```bash
rg -n "isAdmin|isSeller|hasRole|checkRole|authorize|requireRole|req\.session\.(role|userType)" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
rg -n "router\.(get|post|put|delete|patch)\s*\([^)]+(?!verifySso|auth|Auth)" --glob "routes/**/*.{js,ts}" -g '!node_modules/**'
```

Cross-check with `route_auth_audit.md`.

### §4.3 BOLA / IDOR patterns

```bash
rg -n "req\.(params|query|body)\.(id|userId|orderId|merchantId|sellerId|accountId)" --glob "*.{js,ts,py,java}" -g '!node_modules/**' -g '!**/test/**'
rg -n "findById\s*\(.*req\.|getUser\s*\(.*req\.|WHERE.*req\." --glob "*.{js,ts,py,java}" -g '!node_modules/**'
```

**Mandatory:** `graphify path` from param → DB/API fetch; verify ownership check in handler.

**Mandatory data sensitivity:** for each IDOR candidate, classify exposed assets as **PII / PHI / PFI / None** (see `idor-bola-audit.md` Step 1b) and carry labels into Impact Assessment.

### §4.4 Privilege escalation

```bash
rg -n "req\.body\.(role|isAdmin|permissions|privileges|userType)|Object\.assign\s*\(.*req\.body|spread.*req\.body|\.\.\.req\.body" --glob "*.{js,ts,py}" -g '!node_modules/**'
rg -n "session\.(role|admin)\s*=.*req\.|setAttribute\s*\(\s*['\"]role" --glob "*.{js,ts,java}" -g '!node_modules/**'
```

---

## §5 Cryptography extensions

### §5.3 Static / predictable IV

```bash
rg -n "createCipheriv\s*\([^,]+,\s*[^,]+,\s*['\"][^'\"]{1,32}['\"]|iv\s*:\s*Buffer\.alloc\(0\)|iv\s*=\s*['\"][0]+|new Uint8Array\s*\(\s*16\s*\)" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
rg -n "AES.*ECB|mode:\s*['\"]ecb['\"]" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
```

### §5.5 Predictable salt

```bash
rg -n "salt\s*=\s*['\"]|fixedSalt|STATIC_SALT|salt:\s*['\"][^'\"]+['\"]" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
```

### §5.7 Insecure RNG

```bash
rg -n "Math\.random\s*\(\s*\).*(token|key|secret|session|TOKEN|KEY|SECRET|IV|salt|nonce)" --glob "*.{js,ts,py}" -g '!node_modules/**' -i
rg -n "random\.random\s*\(|rand\s*\(\s*\)|java\.util\.Random\s*\(\s*\)" --glob "*.{py,java}" -g '!node_modules/**'
```

---

## §6 Sensitive data extensions

### §6.8 Sensitive data in URLs

```bash
rg -n "res\.redirect\s*\(.*(token|password|secret|apiKey|session)|Location.*\?.*(token|password|key)=" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
rg -n "window\.location.*(token|password|secret)|href=.*password=" --glob "*.{js,jsx,html}" -g '!node_modules/**'
```

### §6.8b Deep links / universal links / session theft (MANDATORY when triggered)

**Full procedure:** `deeplink-audit.md` (inventory → session params → unvalidated destinations → App Links/AASA → backend minting).

```bash
rg -n -i "deeplink|deep_link|universalLink|appLink|intent://|getInitialURL|Linking\.|CFBundleURLSchemes|android:scheme|autoVerify|applinks:" --glob '**/*.{java,kt,js,ts,swift,xml,plist,yml,json,dart}' -g '!node_modules/**' | head -80
rg -n -i "getQueryParameter\s*\(\s*[\"'](token|session|sid|auth|otp|code|url|redirect|next)" --glob '**/*.{java,kt,js,ts,swift,dart}'
```

**Typical FINDING:** session/OTP/token in deep-link query without one-time binding → **VULN-NNN** (ATO); unvalidated `redirect`/`url` from deep link → **VULN-NNN** (CWE-601).

### §6.9 Client-side secrets

```bash
rg -n "(apiKey|api_key|secret|password|token|privateKey)\s*[:=]\s*['\"][^'\"]{8,}" --glob "public/**/*.{js,jsx,ts,tsx,html}" -g '!node_modules/**'
rg -n "process\.env\.(SECRET|KEY|TOKEN|PASSWORD)" --glob "public/**/*.{js,jsx}" -g '!node_modules/**'
```

### §6.10 Plaintext token / credential logging (MANDATORY)

Bearer tokens, session tokens, Authorization headers, OTPs, and passwords written to logs are immediate **Critical** findings — log aggregators are typically less hardened than databases.

```bash
# Authorization / Bearer / session tokens logged
rg -n 'log(ger)?\.(info|debug|warn|error)\s*\([^)]*\b(Authorization|Bearer|sessionToken|ssoToken|accessToken|refreshToken|idToken|jwt|api[_-]?key)\b' --type java --type kotlin --type js --type ts --type py -i

# Logging the literal header value
rg -n 'log[^"\n]*"[^"]*Authorization[^"]*"[^)]*request\.(getHeader|headers)' --type java
rg -n 'log[^"\n]*Authorization[^"]*\+[^)]*getHeader' --type java
rg -n 'console\.(log|info)\([^)]*req\.headers\.(authorization|cookie)' --type js --type ts

# Logging access token values from DTOs/models on delete/create paths
rg -n 'log\.(info|debug)\([^)]*"[^"]*token[^"]*\{\}[^"]*"[^)]*\.(getToken|getAccessToken|getRefreshToken)' --type java -i
```

Any hit on a non-test path = **Critical LEAK-NNN** finding.

### §6.11 Full request header / body map logged (MANDATORY)

Controllers that log the entire `@RequestHeader Map<String,String> headers` or full `@RequestBody` at INFO level leak Authorization, Cookie, OTPs, and PII. Earlier scans missed 20+ such occurrences.

```bash
# Spring controllers logging the whole headers map
rg -n 'log\.(info|debug)\([^)]*\bheaders\b[^)]*\)' --type java -B 1 \
  | rg -B 1 '@RequestHeader\s+Map'

# Logging full request body in controllers
rg -n 'log\.(info|debug)\([^)]*\b(BODY|REQUEST|requestBody|body)\b[^)]*\{\}[^)]*\)' --type java

# Express equivalent
rg -n 'console\.(log|info)\([^)]*req\.(headers|body)\)' --type js --type ts

# Python
rg -n 'log(ger|ging)?\.(info|debug)\([^)]*(request\.headers|request\.json|request\.form)' --type py
```

Each hit on a controller serving real traffic → **High LEAK-NNN** unless headers/body are demonstrably redacted (search for a redaction helper).

### §6.12 Sensitive field logging (passwords, OTPs, PII / PHI / PFI)

Classify leaked fields: **PII** (identity), **PHI** (health), **PFI** (financial/payment).

```bash
rg -n 'log\.(info|debug|warn)\([^)]*(password|otp|pan|aadhaar|aadhar|cvv|pin|mobile|phone|email|ssn|dob|patient|diagnosis|prescription|balance|iban|card|vpa|upi|utr)\b' --type java --type kotlin -i \
  -g '!**/test/**'
rg -n 'console\.(log|info|warn)\([^)]*(password|otp|cvv|ssn|creditCard|patient|diagnosis|pan|balance|vpa|upi|utr)' --type js --type ts -i
```

---

## §7 Path / file handling extensions

### §7.2 Arbitrary file read

```bash
rg -n "readFile(Sync)?\s*\(.*req\.|createReadStream\s*\(.*req\.|fs\.read\s*\(.*req\.|sendFile\s*\(.*req\." --glob "*.{js,ts,py,java,php}" -g '!node_modules/**'
rg -n "path\.join\s*\(.*req\.|path\.resolve\s*\(.*req\." --glob "*.{js,ts}" -g '!node_modules/**'
```

### §7.3 Arbitrary file write

```bash
rg -n "writeFile(Sync)?\s*\(.*req\.|createWriteStream\s*\(.*req\.|fs\.appendFile\s*\(.*req\." --glob "*.{js,ts,py,java,php}" -g '!node_modules/**'
```

### §7.4 Unsafe file upload

```bash
rg -n "multer|busboy|formidable|upload\.|multipart|req\.files|fileFilter|destination\s*:" --glob "*.{js,ts,py,php}" -g '!node_modules/**'
rg -n "\.originalname|\.filename|mimetype|file\.name" --glob "*.{js,ts,py,php}" -g '!node_modules/**'
```

Read: extension whitelist, path traversal on filename, executable MIME, size limits.

### §7.5 File inclusion (PHP / Java)

```bash
rg -n "include\s*\(\s*\$|require\s*\(\s*\$|include_once\s*\(\s*\$_|readResource\s*\(.*req\." --glob "*.{php,java,jsp}" -g '!node_modules/**'
```

### §7.6 Symlink abuse

```bash
rg -n "fs\.symlink|followSymlinks|preservePaths|extractAllTo|unzip|adm-zip|tar\.extract" --glob "*.{js,ts,py}" -g '!node_modules/**'
```

### §7.7 Unsafe temp files

```bash
rg -n "tmp\.file|mkstemp|tempnam|os\.tmpnam|/tmp/.*req\.|writeFileSync\s*\(\s*['\"]/tmp" --glob "*.{js,ts,py,java,php}" -g '!node_modules/**'
```

---

## §8 Deserialization extensions

### §8.2 Framework-specific unsafe deserialize

```bash
rg -n "pickle\.loads|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|readObject\s*\(|JSON\.parse\s*\(.*req\.|deserialize\s*\(.*req\." --glob "*.{js,ts,py,php,java}" -g '!node_modules/**'
rg -n "node-serialize|serialize-javascript|flatted\.parse|bson\.deserialize" --glob "*.{js,ts}" -g '!node_modules/**'
```

---

## §9 Memory (native code only)

Run only if repo contains `.c`, `.cpp`, `.h`, `.rs`, or native `binding.gyp` / `node-addon-api`:

```bash
rg -n "strcpy|strcat|sprintf|gets\s*\(|scanf\s*\(\s*[^,]+,\s*[^\"]" --glob "*.{c,cpp,h}" 
rg -n "malloc\s*\(.*\*.*req|memcpy\s*\(.*req\.|buffer overflow" --glob "*.{c,cpp,rs}" 
```

For Node-only projects → Appendix H **TAX-MEM** = **N/A**.

---

## §10 API security extensions

### §10.5 Missing rate limiting (v4.68 — no finding without brute-force proof)

```bash
rg -n "rateLimit|rate-limit|express-rate-limit|slowDown|throttle|TooManyRequests|429" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
rg -n "router\.(post|put|delete|patch)\s*\(\s*['\"]/(login|auth|register|otp|reset|password)" --glob "routes/**/*.{js,ts}" -g '!node_modules/**'
```

**Do not** create `VULN-*` / `AUTH-*` for “no rate-limit middleware” alone. Apply **`RATE-ADJ-01`** (`precision-false-positive-adjudication.md`):

- **Residual / Top Structural Risks (one line):** generic absence of rate limiting on non-auth routes, or rate limiting exists only at an undocumented gateway.
- **Detailed Finding only when:** OTP/PIN/login verify has **no** attempt counter in code **and** no rate-limit middleware/gateway config in the repo on that route **and** G4 proves practical brute-force/credential-stuffing against a **short fixed secret** (e.g. 6-digit OTP) — not “missing best practice.”

---

## §13 Session extensions

### §13.2 Predictable session IDs

```bash
rg -n "sessionId\s*=|genid|uid\s*\(|uuid\.v1|increment|session\.id\s*=" --glob "*.{js,ts,py}" -g '!node_modules/**'
```

### §13.3 Session timeout

```bash
rg -n "cookie:\s*\{[^}]*maxAge|rolling:\s*false|resave:\s*true|saveUninitialized:\s*true|session\.maxAge|expiresIn" --glob "*.{js,ts}" -g '!node_modules/**'
```

---

## §14 Configuration extensions

### §14.2 Insecure defaults

```bash
rg -n "trust proxy|trustProxy|X-Forwarded-For|secure:\s*false|httpOnly:\s*false|sameSite:\s*false|csrf.*false|helmet\s*\(\s*\{\s*contentSecurityPolicy:\s*false" --glob "*.{js,ts}" -g '!node_modules/**'
```

### §14.7 Missing security headers

```bash
rg -n "helmet|contentSecurityPolicy|X-Frame-Options|Strict-Transport-Security|X-Content-Type-Options|Referrer-Policy" --glob "*.{js,ts,py}" -g '!node_modules/**'
rg -n "add_header\s+(X-Frame|Strict-Transport|Content-Security)" --glob "**/*.{conf,nginx}" 
```

If app is internet-facing and no helmet/nginx headers → IAC or CONFIG finding.

### §14.8 CORS allow-list bypass — `endsWith()` / `contains()` / `startsWith()` (MANDATORY)

Custom CORS allow-list filters that match the request `Origin` or `Referer` with `endsWith(allowedDomain)`, `contains(allowedDomain)`, or `startsWith(allowedDomain)` are **bypassable** — `evil-example.com` matches `example.com`.

```bash
# Java / Kotlin custom CORS filters
rg -n '(origin|referer|host)[A-Za-z]*\.(endsWith|contains|startsWith)\s*\(' --type java --type kotlin -B 2 \
  | rg -B 2 '(cors|Cors|CORS|Origin|origin|allow.{0,5}list)'

# JS/Node custom CORS handlers
rg -n '(origin|req\.headers\.origin)[^=]*\.(endsWith|startsWith|includes)\s*\(' --type js --type ts -B 2 \
  | rg -B 2 -i 'cors|allow|origin'

# Python
rg -n 'request\.headers\.get\(["\']?Origin["\']?\)[^.]*\.(endswith|startswith|find)' --type py
```

**Safe pattern** (do not flag): exact equality (`==`, `equals`) or strict suffix-with-dot (`origin.equals(d) || origin.endsWith("." + d)`).

Combine with check for `Access-Control-Allow-Credentials: true` — if credentials are allowed **and** the allow-list is bypassable, severity = **Critical**.

### §14.9 Permissive CORS allow-lists (size + content audit)

```bash
# Spring-style YAML
rg -n 'cross[_-]?domain[_-]?allow[_-]?access[_-]?list|cors[_-]?allowed[_-]?origins|allow[_-]?origins' \
  -g '*.{yml,yaml,properties,json}' -A 1
```

Count the entries. Allow-list with >15 entries, or entries with raw IPs / wildcards, → **High** IAC finding.

---

## §15 Concurrency / logic (manual + heuristics)

### §15.1 TOCTOU / race heuristics

```bash
rg -n "fs\.existsSync.*writeFile|if\s*\(.*exists.*\).*(unlink|write|delete)|check-then-act" --glob "*.{js,ts,py}" -g '!node_modules/**'
rg -n "SELECT.*FOR UPDATE|transaction|beginTransaction|mutex|lock\s*\(" --glob "*.{js,ts,py,java}" -g '!node_modules/**'
```

Most business logic flaws require **manual** review per `manual-code-review.md` SAST-BUS-01.

---

## §16 Mobile (conditional)

Run if `android/`, `ios/`, `*.apk`, `ReactNative`, or `capacitor` present:

```bash
rg -n "AsyncStorage\.setItem.*(token|password|secret)|localStorage\.setItem.*(token|password)" --glob "*.{js,jsx,ts,tsx,java,kt,swift}" 
rg -n "WebView|setJavaScriptEnabled\s*\(\s*true|loadUrl\s*\(.*javascript:" --glob "*.{java,kt,swift,m,jsx,tsx}" 
rg -n "http://|cleartextTrafficPermitted|NSAllowsArbitraryLoads" --glob "**/*.{xml,plist,gradle}" 
```

---

## §18 Supply chain extensions

### §18.4 Dependency confusion

```bash
rg -n "\"[^\"]+\"\s*:\s*\"(file:|http://|git\+http)" --glob "package.json"
rg -n "registry\.npmjs\.org|nexus|artifactory|@scope/" --glob "{package.json,.npmrc,yarn.lock,package-lock.json}" 
```

### §18.5 Unsafe package sources

```bash
rg -n "git\+|bitbucket:|github:.*#|resolved.*http://" --glob "package-lock.json" | head -50
rg -n "pip install.*--index-url|extra-index-url|trusted-host" --glob "{requirements.txt,pyproject.toml,Pipfile}" 
```

---

## §19 Framework-specific stacks

> **v4.40:** the canonical per-language rules are `lang-packs/<pack>.md` (router: `lang-packs/README.md`). Use this section only for stacks without a pack (§19.7 mobile, Elixir, Scala, Apex) or as extra hints for an **active** pack. Never run a subsection for a language the inventory did not detect.

Detect stack from manifests, then run applicable subsection only.

### §19.1 Spring Boot (Java)

```bash
rg -n "actuator|/env|/heapdump|management\.endpoints|spring\.security\.csrf\.disable|@CrossOrigin\s*\(\s*\*|SpelExpressionParser|ObjectMapper.*enableDefaultTyping|readValue\s*\(.*HttpServletRequest" --glob "*.{java,xml,yml,yaml,properties}" -g '!node_modules/**'
rg -n "jwt\.decode|parseClaimsJws|setSigningKey\s*\(\s*['\"]|verify\s*\(\s*false" --glob "*.{java,kt}" -g '!node_modules/**'
# TLS trust-all on outbound clients
rg -n "NoopHostnameVerifier|TrustAllStrategy|InsecureTrustManagerFactory|TrustStrategy|loadTrustMaterial" --glob "*.{java,kt}"
# CORS wildcard + credentials
rg -n "setAllowedOrigins\s*\(|setAllowCredentials\s*\(\s*true|allowedOriginPatterns\s*\(|CorsConfiguration" --glob "*.{java,kt}"
# Kafka / Jackson polymorphic deser
rg -n "trusted\.packages\s*:\s*['\"]?\*|enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo" --glob "*.{java,yml,yaml,properties}"
# Config footguns
rg -n "ddl-auto:\s*(update|create)|h2\.console|management\.endpoints\.web\.exposure\.include:\s*[\"']?\*" --glob "*.{yml,yaml,properties}"
# Vault cleartext + hardcoded token
rg -n "spring\.cloud\.vault\.(uri|token)|hvs\.[A-Za-z0-9_-]{20,}|uri:\s*http://[^\s]*vault" --glob "*.{yml,yaml,properties}"
# Global permitAll / SecurityFilterChain
rg -n "permitAll\s*\(|authorizeHttpRequests|SecurityFilterChain|csrf\(.*disable" --glob "*.{java,kt}"
# Secret logging (format / curl)
rg -n "String\.format\([^)]*(password|Bearer|accessToken)|Authorization:\s*Bearer\s*%s|CURL:.*Bearer" --glob "*.{java,kt}" -i
# Header impersonation
rg -n "getHeader\s*\(\s*[\"'](uid|userId|customerId|merchantId|X-Tenant|tenantId)" --glob "*.{java,kt}" -i
# Outbound HTTP (SSRF candidates — adjudicate with SSRF-ADJ-01; do NOT report from rg alone)
rg -n "restTemplate\.(exchange|getForEntity|getForObject|postForEntity|execute)|WebClient\.|\.retrieve\(\)|HttpClient\.|OkHttpClient" --glob "*.{java,kt}"
rg -n "@Url\s|FeignClient|@RequestLine" --glob "*.{java,kt}"
rg -n "buildUrl|UriComponentsBuilder|fromHttpUrl|fromUriString|new URL\(|URI\.create|@Value.*\.url" --glob "*.{java,kt}"
# JMESPath / namesake .search (exclude from LDAP — LDAP-ADJ-01)
rg -n "io\.burt\.jmespath|Expression\.search" --glob "*.{java,kt}"
```

If `@RestController` exists in a module **and** the SecurityFilterChain `rg` is empty **and** that module's POM/Gradle has no `spring-boot-starter-security` → **one AUTH + instances** (`per-method-auth-audit.md` Step 3b). Not default Critical.

**Mandatory when Spring detected:** every hit above that reaches a reachable HTTP path or secret store → candidate ledger entry (Finding / Tentative / Appendix A). Do not skip because "gateway protects it."

**SSRF hits:** trace URL builder until authority source found (or **Tentative**). Config base + **`pathSegment`/`queryParam` only** (not `.path(userInput)`) → Appendix A **G3**. Feign `@Url` user URL → Finding. Redirect chain → Tentative/Low (SSRF-ADJ-01-F). Response body discarded → **`blind-ssrf-audit.md`** + **SSRF-ADJ-01-BLIND** (still **Firm** when egress proven).

### §19.2 Node.js

```bash
rg -n "eval\s*\(|new Function\s*\(|child_process\.(exec|execSync|spawn)\s*\([^)]*\+|require\s*\(\s*req\.|__proto__|constructor\.prototype" --glob "*.{js,ts}" -g '!node_modules/**'
rg -n "merge\s*\(|deepmerge|lodash\.merge|extend\s*\(\s*true.*req\.body" --glob "*.{js,ts}" -g '!node_modules/**'
```

**When `app.` / `router.` HTTP exists:** also run **`express-auth-audit.md`** (mandatory `rg` block). Do not skip because "internal API."

### §19.3 PHP

```bash
rg -n "include\s*\(\s*\$_|require\s*\(\s*\$_|unserialize\s*\(\s*\$_|eval\s*\(\s*\$_|preg_replace\s*\(.*/e|create_function\s*\(" --glob "*.php" -g '!vendor/**'
```

### §19.4 Python

```bash
rg -n "pickle\.loads|yaml\.load\s*\([^)]*\)|subprocess\.(call|Popen|run)\([^)]*shell\s*=\s*True|eval\s*\(|exec\s*\(" --glob "*.py" -g '!venv/**' -g '!**/test/**'
```

### §19.5 Java (general)

```bash
rg -n "Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(|Class\.forName\s*\(.*req\.|readObject\s*\(|ObjectInputStream|ScriptEngineManager|InitialContext\.lookup" --glob "*.{java,jsp}" -g '!node_modules/**'
```

### §19.6 .NET

```bash
rg -n "BinaryFormatter|LosFormatter|ObjectStateFormatter|JavaScriptSerializer|ViewState|validateRequest\s*=\s*false|Request\.ValidateInput\s*\(\s*false" --glob "*.{cs,cshtml,vb}" 
rg -n "TypeNameHandling\.All|JsonConvert\.DeserializeObject.*Type" --glob "*.cs" 
```

### §19.7 Android / iOS / RN / Flutter (STATIC mobile — MANDATORY when triggered)

**Full procedure:** `mobile-sast-audit.md` + checklist `mobile-sast-manifest.md` (MOB-01…26) + `deeplink-audit.md` when links present.  
Do **not** require Frida/MITM; mark runtime Residual.

```bash
# Exported IPC
rg -n 'android:exported\s*=\s*"true"|<activity|<receiver|<provider|<service|intent-filter|android:permission|grantUriPermissions' --glob '**/AndroidManifest.xml'
rg -n 'startActivity\s*\(\s*getIntent|onReceive\s*\(|openFile\s*\(|PendingIntent\.(getActivity|getBroadcast)|FLAG_MUTABLE' --glob '**/*.{java,kt}'

# ATS / cleartext
rg -n 'usesCleartextTraffic|cleartextTrafficPermitted|NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|networkSecurityConfig' --glob '**/*.{xml,plist}'
rg -n 'TrustAll|HostnameVerifier|checkServerTrusted|ServerTrustPolicy\.disable|AFSecurityPolicy' --glob '**/*.{java,kt,swift,m}'

# On-device sensitive storage
rg -n 'getSharedPreferences|EncryptedSharedPreferences|MODE_WORLD_|UserDefaults|NSUserDefaults|SecItemAdd|AsyncStorage|FlutterSecureStorage|shared_preferences' --glob '**/*.{java,kt,swift,ts,tsx,dart}'
rg -n -i 'putString.*(token|session|password|otp|auth)|UserDefaults.*(token|password)|AsyncStorage\.setItem' --glob '**/*.{java,kt,swift,ts,tsx,dart}'

# Backup / debug / WebView
rg -n 'android:debuggable|android:allowBackup|addJavascriptInterface|setAllowUniversalAccessFromFileURLs|setJavaScriptEnabled\s*\(\s*true' --glob '**/*.{xml,java,kt}'
rg -n 'Log\.[dviwe]\s*\([^)]*(token|password|otp|Bearer)' --glob '**/*.{java,kt}' -i
```

**Mandatory when mobile detected:** every exported component and every ATS/storage hit enters the candidate ledger (Finding / Tentative / Appendix A). Same IPC root cause → instances.

### §19.8 Go (Gin / Echo / Fiber / net-http / gRPC)

```bash
# Injection sinks
rg -n 'fmt\.Sprintf\([^)]*(SELECT|INSERT|UPDATE|DELETE|WHERE)|db\.(Query|Exec|Raw)\([^)]*\+|gorm.*\.Raw\(|\.Where\([^?)]*\+' --glob '*.go'
rg -n 'exec\.Command\((\s*"(sh|bash|cmd)"|[^)]*\+)|exec\.CommandContext\([^)]*\+' --glob '*.go'
# Template context (text/template in HTML = XSS)
rg -n 'text/template|template\.HTML\(|template\.JS\(|template\.URL\(' --glob '*.go'
# SSRF / path traversal
rg -n 'http\.(Get|Post|NewRequest)\([^)]*(r\.|req\.|c\.Query|c\.Param|vars\[)|url\.Parse\([^)]*r\.' --glob '*.go'
rg -n 'os\.(Open|ReadFile|Create|WriteFile)\([^)]*(r\.|c\.Param|vars\[|filepath\.Join\([^)]*r\.)' --glob '*.go'
# TLS / crypto / randomness
rg -n 'InsecureSkipVerify\s*:\s*true|tls\.Config\{[^}]*MinVersion' --glob '*.go'
rg -n 'math/rand|rand\.Intn|rand\.Seed' --glob '*.go'
rg -n 'hmac\.Equal|subtle\.ConstantTimeCompare|==\s*expectedMAC|bytes\.Equal\([^)]*(sig|mac|hmac)' --glob '*.go' -i
# Auth middleware gaps (route registered without middleware group)
rg -n '\.(GET|POST|PUT|DELETE|PATCH)\(\s*"' --glob '*.go' | head -60
rg -n 'Use\(|Group\(|middleware\.|AuthRequired|RequireAuth|jwt\.' --glob '*.go' | head -40
# Deserialization / SSTI-ish / unsafe
rg -n 'gob\.NewDecoder|yaml\.Unmarshal\([^)]*&(map|interface)|json\.Unmarshal\([^)]*&(map\[string\]interface|interface)' --glob '*.go'
rg -n 'unsafe\.Pointer|reflect\.' --glob '*.go' | head -20
```

**Go notes:** `html/template` auto-escapes — `text/template` for HTML output is a finding. `math/rand` for tokens is a finding (`crypto/rand` required). Per-route middleware is easy to omit on one route in a group — walk every registration (`per-method-auth-audit.md`).

### §19.9 Ruby / Rails

```bash
rg -n '\.where\([^)]*#\{|find_by_sql|execute\(|\.order\([^)]*params|\.pluck\([^)]*params' --glob '*.{rb,erb}'
rg -n 'system\(|`[^`]*#\{|%x\(|Open3\.|exec\(|eval\(|send\(\s*params|public_send\(\s*params|constantize|instance_eval' --glob '*.rb'
rg -n 'html_safe|raw\(|<%==|sanitize\(' --glob '*.{rb,erb,haml,slim}'
rg -n 'Marshal\.load|YAML\.load\b|Psych\.load\b|to_yaml.*load' --glob '*.rb'
rg -n 'protect_from_forgery|skip_before_action\s*:verify_authenticity_token|skip_before_action\s*:authenticate' --glob '*.rb'
rg -n 'permit!|params\.permit\(|attr_accessible|update_attributes\(\s*params' --glob '*.rb'
rg -n 'render\s+(file|inline|text)\s*:|redirect_to\s+params|send_file\s*[^,]*params' --glob '*.rb'
rg -n 'secure_compare|==\s*.*(token|signature|digest)' --glob '*.rb' -i
```

**Ruby notes:** `skip_before_action :authenticate` / `:verify_authenticity_token` are the highest-yield auth findings. `permit!` = mass assignment. ERB `<%= %>` escapes; `html_safe`/`raw` do not.

### §19.10 Rust

```bash
rg -n 'unsafe\s*\{|from_utf8_unchecked|get_unchecked|transmute|static mut' --glob '*.rs'
rg -n 'format!\([^)]*(SELECT|INSERT|UPDATE|DELETE)|query\(&format!|sqlx::query\(&' --glob '*.rs'
rg -n 'Command::new\((\s*"(sh|bash)"|[^)]*format!)' --glob '*.rs'
rg -n 'danger_accept_invalid_certs|danger_accept_invalid_hostnames|ClientConfig.*dangerous' --glob '*.rs'
rg -n '\.unwrap\(\)|\.expect\(' --glob '*.rs' | head -20   # DoS-only; report solely on reachable request path
```

**Rust notes:** `sqlx::query!` (macro, compile-checked) and bound `.bind()` are safe; `&format!` into `query()` is not. `.unwrap()` is a finding only when a request-path panic causes DoS in a single-threaded/critical service — otherwise Appendix A.

### §19.11 C / C++ (only when native code is in scope)

```bash
rg -n '\b(strcpy|strcat|sprintf|vsprintf|gets|scanf|alloca)\s*\(' --glob '*.{c,cc,cpp,h,hpp}'
rg -n 'memcpy\s*\([^)]*\b(len|size|count|n)\b|\[\s*i\s*\]\s*=|malloc\s*\([^)]*[\+\*]' --glob '*.{c,cc,cpp}'
rg -n 'printf\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)|fprintf\s*\([^,]+,\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)' --glob '*.{c,cc,cpp}'
rg -n 'free\s*\(|delete\s+|use.?after.?free|double free' --glob '*.{c,cc,cpp}' | head -20
rg -n 'system\s*\(|popen\s*\(|execl?p?\s*\([^)]*\+' --glob '*.{c,cc,cpp}'
```

Format-string (`printf(user)`) and `strcpy`/`gets` on attacker-length input are the reliable static findings; heap-lifetime bugs usually need Tentative confidence unless the flow is short and clear.

### §19.12 Other stacks (run when detected)

```bash
# Elixir / Phoenix
rg -n 'Code\.eval|:erlang\.binary_to_term|String\.to_atom\(|Ecto\.Adapters\.SQL\.query\([^)]*#\{|raw\(' --glob '*.{ex,exs,eex,heex}'
# Scala / Play / Akka
rg -n 'sql"|SQL\(|\.as\(|Http\(\)\.singleRequest\([^)]*request|scala\.util\.Random' --glob '*.{scala,sbt}'
# Salesforce Apex
rg -n 'Database\.query\(|\[SELECT[^\]]*:\s*\w+|without sharing|WITHOUT SECURITY_ENFORCED|escapeSingleQuotes' --glob '*.{cls,trigger}'
# Shell scripts in repo (deploy/entrypoint)
rg -n 'eval\s+\$|\$\(\s*curl|curl[^|]*\|\s*(sh|bash)|chmod\s+777|--no-check-certificate|-k\b' --glob '*.{sh,bash}'
```

Apex: `without sharing` + dynamic SOQL built from input = record-level authz bypass + SOQL injection. Entrypoint scripts piping `curl | sh` are supply-chain findings (`IAC-NNN`).

---

## Completion

After running applicable sections:

1. Record hits in working notes with file:line.
2. Update **Appendix H** domain rows (PASS / FINDING / N/A).
3. Link supplemental FINDINGs to taxonomy row in finding **Classification** table (`Taxonomy: §1.2 NoSQL Injection`).
