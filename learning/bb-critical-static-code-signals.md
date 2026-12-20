# Critical static patterns (disclosed + Exploit-DB class)

**Lane:** Static (+ logical second-order). Maps to lang packs; these are **high/critical** emphasis rows from internet/disclosure corpus.

| ID | Class | Sev | Code signals |
|----|-------|-----|--------------|
| CRIT-BB-001 | **Unsafe deserialization** | Critical | `ObjectInputStream`, `readValue` on user bytes, `pickle.loads`, YAML `Loader=unsafe` |
| CRIT-BB-002 | **SQLi second-order** | Critical | Store user input → later `nativeQuery` concat in job/report |
| CRIT-BB-003 | **SSTI in email/PDF** | Critical | `Template.process(userName)` server-side |
| CRIT-BB-004 | **XXE in upload/import** | Critical | `DocumentBuilderFactory` external entities on for SVG/Office/XML import |
| CRIT-BB-005 | **RCE command injection** | Critical | Shell one-liner with user param; `Runtime.exec` string format |
| CRIT-BB-006 | **Path traversal write** | Critical | `transferTo`, `Files.copy` with user filename |
| CRIT-BB-007 | **JWT/key confusion** | Critical | Multiple `JwtParser` beans different rules |
| CRIT-BB-008 | **CI workflow injection** | Critical | `pull_request_target` + `github.event.issue.title` in `run:` |
| CRIT-BB-009 | **Secrets in jar/resources** | High | `application-prod.yml` keys committed; keys in `src/main/resources` |
| CRIT-BB-010 | **Log4j-style JNDI** | Critical | `logger.info(userInput)` with lookup-enabled legacy log4j (if present in repo) |
| CRIT-BB-011 | **Zip slip** | High | `ZipInputStream` extract without canonical path check |
| CRIT-BB-012 | **Hardcoded HMAC key for webhooks** | Critical | Same secret all tenants; in source |

Use lang-pack L-rows for adjudication; CRIT-BB-* triggers **mandatory Read** of sink ±30 lines.