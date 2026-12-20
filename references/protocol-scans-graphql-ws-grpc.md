# GraphQL / WebSocket / gRPC Protocol Scans (additive — run when stack detected)

**Trigger detection:**

```bash
rg -l "graphql|GraphQL|apollo-server|@nestjs/graphql" --glob "**/*.{js,ts,java,graphql}"
rg -l "WebSocket|@ServerEndpoint|socket\.io|ws\.|STOMP" --glob "**/*.{js,ts,java}"
rg -l "grpc|@GrpcService|protobuf|\.proto" --glob "**/*.{java,go,py,proto}"
```

Skip section if no matches — mark N/A in scan attestation.

---

## GraphQL (SAST-PROTO-GL-01…04)

| Check | rg / probe |
|-------|------------|
| Introspection enabled in prod | `rg "graphiql|playground|introspection"` |
| Depth / complexity limits | `rg "maxDepth|complexity|queryDepth"` |
| Batching abuse | curl POST `{"query":"{ __schema { types { name } } }"}` |
| Auth on resolver layer | `rg "@PreAuthorize|@RolesAllowed" resolvers/` |
| **Alias / array batching brute force (SAST-PROTO-GL-05)** | `rg -n "allowBatchedHttpRequests|batch\s*:\s*true|maxAliases|graphql-armor|costLimit|max-aliases|rateLimitDirective"` |

**SAST-PROTO-GL-05 — alias / batch abuse of sensitive mutations (code-detectable):** a `login`, `verifyOtp`, `redeemCoupon`, `resetPassword`, `applyPromo` mutation/query is rate-limited **per HTTP request** (express-rate-limit, gateway) but the server accepts aliases (`a1: verifyOtp(code:"000000") a2: verifyOtp(code:"000001") …`) or array batching (`allowBatchedHttpRequests: true`, Apollo `batch`) with no alias cap (`graphql-armor` `maxAliases`, cost limit) and no per-operation counter inside the resolver → one request = thousands of attempts. **GQL-BATCH-ADJ-01 (Appendix A):** resolver itself enforces attempt counter / lockout keyed by user/phone; alias or cost limit plugin configured; the operation is non-sensitive read. Burp PoC: single POST with 100 aliased `verifyOtp` fields.

```bash
curl -sS -X POST -H "Content-Type: application/json" \
  -d '{"query":"{ __typename }"}' \
  "https://[HOST]/graphql"
```

---

## WebSocket (SAST-PROTO-WS-01…03)

| Check | Action |
|-------|--------|
| Origin validation | `rg "setAllowedOrigins|checkOrigin"` |
| Auth on connect / subscribe | Read `@OnOpen`, `HandshakeInterceptor` |
| Message injection | Manual: send untrusted JSON frame if test env allows |

```bash
rg -n "WebSocket|ServerEndpoint|Handshake|STOMP" --glob "**/*.java"
```

---

## gRPC (SAST-PROTO-GRPC-01…03)

| Check | Action |
|-------|--------|
| Reflection enabled | `rg "ServerReflection|protoReflection"` |
| TLS / mTLS | `rg "usePlaintext|InsecureChannel"` |
| Auth interceptors | `rg "ServerInterceptor|Metadata.*authorization"` |
| **Per-RPC authZ matrix** | Run **`rpc-authz-matrix.md`** — one row per `rpc` / handler; artifact `.security-review/rpc-authz-matrix.md` |

**Client-side egress (SSRF):** user-controlled `ManagedChannel.forTarget` / dial address → **SSRF-BB-011** + SSRF-ADJ-01.

---

## tRPC / Connect (SAST-PROTO-TRPC-01…02)

| Check | Action |
|-------|--------|
| `publicProcedure` on sensitive mutations | Read router; trace session + ownership inside procedure |
| **Procedure authZ matrix** | **`rpc-authz-matrix.md`** — dot-path per procedure |

---

## Report

- FINDING → **VULN-NNN** with protocol-specific category.
- N/A → note in **Scan Attestation Summary** N/A row.
- Counts roll into extended scans — **do not** add new Appendix E rows unless using full internal matrix.
