# RPC authorization matrix (gRPC · tRPC · Connect) — mandatory when triggered

**Purpose:** Close the gap where **HTTP** gets `bfla-route-matrix` + G11 but **gRPC services** and **tRPC routers** only get interceptor grep. Hidden authZ bugs often live on **one RPC** with auth on the service class but not on a sibling method.

**Pair with:** `per-method-auth-audit.md`, `authorization-privilege-escalation-audit.md`, `protocol-scans-graphql-ws-grpc.md`, `idor-bola-audit.md`.

---

## Triggers (any match → run this file)

```bash
rg -l "grpc|@GrpcService|io\.grpc|grpc\.|protobuf|\.proto" --glob "**/*.{java,kt,go,py,ts,proto}" -g '!node_modules/**'
rg -l "createTRPCRouter|publicProcedure|protectedProcedure|tRPC|@trpc/server" --glob "**/*.{ts,tsx,js}" -g '!node_modules/**'
rg -l "connectrpc|@connectrpc" --glob "**/*.{ts,go}" -g '!node_modules/**'
```

No matches → mark **N/A** in scan attestation (`rpc_authz_matrix: na`).

---

## Artifact

When complete, write **`.security-review/rpc-authz-matrix.md`** (or equivalent full table in Scan Attestation — no excerpts).

Set in session memory:

```yaml
rpc_authz_matrix: pending | complete | na
```

---

## Step 1 — Enumerate every RPC / procedure

### gRPC (Java / Kotlin / Go / Python)

```bash
rg -n "@GrpcService|extends.*ImplBase|RegisterService|grpc\.server" --glob "**/*.{java,kt,go,py}"
rg -n "rpc\s+\w+|service\s+\w+" --glob "**/*.proto"
```

One row per **RPC method** (proto `rpc` name + implementing handler).

### tRPC / Connect

```bash
rg -n "createTRPCRouter|\.(query|mutation|subscription)\s*\(" --glob "**/*.{ts,tsx}"
rg -n "publicProcedure|protectedProcedure|adminProcedure" --glob "**/*.{ts,tsx}"
```

One row per **procedure** (dot path: `user.update`, `admin.export`).

---

## Step 2 — Matrix columns

| Service / router | RPC or procedure | Sensitive? | AuthN (interceptor / middleware / context) | AuthZ (role / permission / ownership) | Object/tenant check at data op | Verdict |
|------------------|------------------|------------|--------------------------------------------|---------------------------------------|--------------------------------|---------|

**Sensitive** = read/write another user’s data, admin/config, payment, PII export, impersonation, signing, webhook registration, presign, role grant.

**Rules:**

- **Interceptor-only auth** does not prove **per-RPC** permission — trace into handler for `hasRole`, policy `enforce`, owner filter.
- **`publicProcedure` / unsecured `@GrpcService` method** on sensitive operation → BFLA candidate (**PRIV-ADJ-01**).
- **User id / tenant id from metadata or request message** without binding to verified principal → AUTH-BB-007 class.
- **Streaming RPC** — auth on first message only; later messages trusted → hypothesis + trace.

---

## Step 3 — Cross-check HTTP parity

When the same repo exposes **HTTP and gRPC** for the same resource:

| Question | Finding when |
|----------|--------------|
| HTTP route requires role R but gRPC sibling does not? | Vertical escalation / inconsistent authZ |
| HTTP uses ownership filter; gRPC passes raw id from message? | IDOR on RPC path |

Document in matrix **Notes** column or `integration-trust-map.md`.

---

## Step 4 — Metadata and context traps (code)

| Pattern | Risk |
|---------|------|
| `Metadata` / `context` key `x-user-id`, `tenant`, `role` set from client without mTLS/service mesh proof | Spoofed principal |
| `ServerInterceptor` copies metadata to `Context` without validation | AUTH-BB-007 |
| gRPC **reflection** + sensitive RPCs without auth | Recon + call surface (also `protocol-scans`) |
| tRPC **batched** procedures without per-procedure auth | One batch, mixed sensitivity |

---

## Step 5 — Closure

Every sensitive row → **finding**, **Appendix A** (with adj ID), or **Residual** (e.g. authZ only in external mesh — cite gap, not Appendix A G3 without manifest).

Pair with **G11**: HTTP `http-route-inventory.md` and RPC matrix are **separate** inventories; do not drop RPCs because HTTP was walked.