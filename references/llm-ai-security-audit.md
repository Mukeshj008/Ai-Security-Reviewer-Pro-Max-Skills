# LLM / GenAI Application Security Audit (code-detectable — OWASP LLM01–LLM10)

**When (strict trigger):** Run **only** if the codebase integrates an LLM SDK, model API, agent tool runner, or vector DB:

```bash
rg -l -i "openai|anthropic|@anthropic-ai|langchain|llamaindex|bedrock|vertexai|generative-ai|ollama|chat\.completions|responses\.create|generateText|streamText|pinecone|weaviate|qdrant|chromadb|pgvector|@modelcontextprotocol|McpServer|tools/call|tools/list" \
  --glob '*.{js,jsx,ts,tsx,py,java,go,rb,cs,json}' -g '!node_modules/**' -g '!dist/**'
```

If **no matches**, skip immediately and mark OWASP LLM 2025 as `N/A — not an LLM application` in the Completeness register.

**Strict zero-FP rule:** Apply **LLM-ADJ-01** (`precision-false-positive-adjudication.md`). Calling an LLM API is **not** a vulnerability. Report only proven **code-detectable** flaws with a real attacker source → dangerous sink or missing auth/tenant boundary.

---

## Code-detectable LLM checks

| OWASP ID | Vulnerability | Code-detectable pattern (`rg` + Read) | FP trap (→ Appendix A `LLM-ADJ-01`) |
|----------|---------------|---------------------------------------|-------------------------------------|
| **LLM01** | Direct / Indirect Prompt Injection into privileged context | User input or retrieved DB/email/web text concatenated into `system` prompt or instruction-bearing template alongside privileged tool calls | Plain user message in `role: "user"` with **no** tools, **no** secret in system prompt, and safe output rendering |
| **LLM02** | API Key / Secret exposed to browser | `dangerouslyAllowBrowser: true`, `new OpenAI({ apiKey: ... })` in `src/` frontend bundle, or system prompt containing real API keys/secrets | Server-only `process.env.OPENAI_API_KEY`; client calls backend proxy |
| **LLM05** | Improper Output Handling (LLM output → sink) | LLM completion passed unescaped into `eval()`, `exec()`, raw SQL, `dangerouslySetInnerHTML`, `innerHTML`, `marked.parse()` without `DOMPurify`/`sanitizeHtml` | Rendered as React JSX `{text}`, `JSON.parse` + Zod schema validation, or sanitized with DOMPurify/xss before HTML render |
| **LLM06** | Excessive Agency (unvalidated tool execution) | Model `tool_calls` / `function_call` dispatched via dynamic lookup or executed directly against DB/HTTP/filesystem **without** allowlist, arg validation, or user/authz check (`req.user.id`) | Tool dispatcher uses strict allowlist, re-applies `userId`/`tenantId` ownership from session, and restricts to read-only or user-confirmed actions |
| **LLM08** | RAG / Vector store cross-tenant leak | Vector DB `.query()` / `.similaritySearch()` / `pgvector` SQL missing `tenantId`/`userId` metadata filter on multi-tenant corpus | Public documentation/FAQ corpus (no private tenant docs) OR query filter enforces session `tenantId` |
| **LLM10** | Unbounded consumption (auth/limit gap) | Public/unauthenticated route invokes LLM API with user-controlled `max_tokens` or unbounded prompt size and no rate-limit/auth | Authenticated + server-enforced `max_tokens` cap + rate limiting |
| **LLM06-MCP** | Insecure MCP / tool-server implementation | JSON-RPC / SSE / `/mcp` route handling `tools/call` with **no auth middleware or API-key check**; tool `name`/`method` taken from the request and dispatched without **per-tool authorization** or per-arg schema validation; internal-only tools (shell, FS, DB, HTTP) exposed through the same unauthenticated endpoint | Stdio-only transport (no network route), or repo-visible auth middleware + explicit per-tool allowlist + arg schema validation on every `tools/call` |
| **LLM02-EXFIL** | Sensitive data exfiltration to external model | Customer PII/PFI (PAN, Aadhaar, account numbers, balances, OTPs, session tokens, raw DB entities, unfiltered `req.body`) serialized into `messages`/prompt sent to an **external** provider endpoint (`api.openai.com`, etc.) with no redaction, field allowlist, or minimization step | Prompt built through a redaction/masking layer or fixed allowlist of non-sensitive fields; or model endpoint is self-hosted inside the same trust boundary (verify deployment config in repo) |
| **LLM06-MCP-DESC** | MCP / tool **description** poisoning | Tool `description` or JSON Schema `description` fields contain shell commands, URLs, or “ignore policy” text consumed by the model at runtime | Descriptions are static, reviewed, and not built from user/retrieved content |
| **LLM06-HITL** | Human-in-the-loop bypass | State-changing tools (pay, delete, send email, exec) run on `tool_calls` without `requiresApproval` / human gate / dual-control flag in code | Server enforces approval record before side effect |
| **LLM06-LOOP** | Agent loop / recursion abuse | `while`/`for` agent iterations without `max_iterations`, token budget, or timeout; unbounded `delegate_to_agent` chains | Hard cap in orchestrator; fail-closed on exceed |
| **LLM06-MEM** | Agent memory poisoning / cross-user leak | Memory/session store keyed only by client `conversationId`; write path accepts untrusted “memory” blobs without `userId`/`tenantId` | Memory partition includes authenticated principal; reads filtered same as RAG |
| **LLM07** | System prompt leakage | API/route returns `system` prompt, internal instructions, or tool manifest to unauthenticated or wrong-tenant caller; debug endpoint dumps prompt | System content server-only; errors do not echo prompt templates |

**P1 note:** Agent **file** poisoning (hooks, `SKILL.md`) is **`AGENT-BB-*`** + `untrusted-target-repo-policy.md`, not this table.

---

## Discovery hints

```bash
rg -n "dangerouslyAllowBrowser|systemPrompt|role:\s*['\"]system['\"]|tool_calls|function_call|similaritySearch|createChatCompletion|chat\.completions\.create|McpServer|tools/list|tools/call|@modelcontextprotocol" \
  --glob '*.{js,jsx,ts,tsx,py,java,go}' -g '!node_modules/**' -B2 -A4
```

Trace every LLM response from completion → storage/rendering/tool execution. Notice: **an application named `OpenAI/` that only proxies to an internal backend FAQ bot without holding SDK keys or executing tool calls is NOT automatically vulnerable under LLM02/LLM06** — verify actual SDK/prompt/tool usage first!

---

## Reporting

- **ID:** `VULN-NNN` (or `LEAK-NNN` for frontend API key exposure).
- **Register:** Populate Section 5 (OWASP Top 10 for LLM Applications 2025) in `standards-coverage-map.md` per row (`Covered` / `N/A` / `Residual`).
- **Burp PoC:** HTTP request injecting the prompt/payload or triggering the unauthenticated tool/RAG endpoint.
