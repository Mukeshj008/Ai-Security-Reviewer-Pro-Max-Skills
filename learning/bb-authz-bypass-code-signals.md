# AuthZ & IDOR bypass — code signals from disclosed BB

**Lane:** Logical. **Bar:** G0–G5 + confirmed impact. Map to existing `AUTH-*` / extend hypotheses.

---

## AUTH-BB-001 — Tenant/org parameter without membership check

| Field | Detail |
|-------|--------|
| **Disclosure class** | H1-style POST search (`/bugs.json`) — `organization_id` changes result set across private data |
| **Code signals** | Controller accepts `organization_id` / `tenantId` / `account_id` from body; service queries DB with param only; no `assertMember(session.user, org)` |
| **Read locations** | List/search handlers, admin export, reporting JSON APIs |
| **Bypass of naive fix** | Hiding UI field but keeping API param; checking org on GET but not POST |
| **Skill** | `idor-bola-audit.md`, `authorization-privilege-escalation-audit.md` |

---

## AUTH-BB-002 — Opaque ID / UUID as sole capability

| Field | Detail |
|-------|--------|
| **Disclosure class** | Attachment upload with `tracer` = foreign `scope_id` / form UUID |
| **Code signals** | `POST /attachments` resolves parent by client-supplied UUID; no join to `user_id` / org membership table |
| **Read locations** | Multipart parsers, `context_type` + foreign key string params |
| **Bypass** | Rate-limit only; “obscure UUID” as security |
| **Skill** | LOG-03 `senior-researcher.md`, AUTH-BB-004 |

---

## AUTH-BB-003 — GraphQL generic `node(id:)` resolver leak

| Field | Detail |
|-------|--------|
| **Disclosure class** | `gid://.../PolicyPageAssetGroup/{id}` returns private program fields unauthenticated |
| **Code signals** | `DataFetcher` on `node` / `node(id)` without type-specific auth; inline fragments expose `name`, policy fields |
| **Read locations** | `GraphQLProvider`, `Node` interface impls, schema `node` query |
| **Bypass** | Auth on root queries but not on global ID lookup; batch alias limits only |
| **Skill** | `protocol-scans-graphql-ws-grpc.md` |

---

## AUTH-BB-004 — Split authorization between related features

| Field | Detail |
|-------|--------|
| **Disclosure class** | Pentest scoping **form** gated but **attachment** controller reused without same policy |
| **Code signals** | Two controllers share model ID; mutations check ACL; upload/download does not call same `authorize(scopeId, user)` |
| **Read locations** | Compare `@Controller` / resource classes for same `foreign_id` param name |
| **Bypass** | Fix upload only; leave download or presigned URL path open |
| **Skill** | `module-parity-walk.md`, `autonomous-reasoning.md` structural closure |

---

## AUTH-BB-005 — Cross-object attach / swap (policy, project, role)

| Field | Detail |
|-------|--------|
| **Disclosure class** | GitLab `securityPolicyProjectAssign` — guest attaches victim policy project |
| **Code signals** | Mutation accepts `project_id` + `policy_project_id`; validates actor on first id only |
| **Read locations** | GraphQL mutations, admin “link X to Y” services |
| **Skill** | `business-logic-security-pack.md` BL workflow skips |

---

## AUTH-BB-006 — Optional auth param declared but not verified

| Field | Detail |
|-------|--------|
| **Disclosure class** | Debug `secret_token` query param required in signature but never compared |
| **Code signals** | `@QueryParam("secret_token") String secret` present; method body never `equals` constant; or compare to wrong variable |
| **Read locations** | Ops/debug resources, internal admin routes |
| **Skill** | `trust-integrity-failopen-audit.md` T2/T3 |

---

## AUTH-BB-007 — Header identity overrides token subject

| Field | Detail |
|-------|--------|
| **Disclosure class** | Fintech BB — `X-USER-ID` / `customer_id` trusted when non-empty |
| **Code signals** | `if (header != null) return header; else validateSso()` — SSO branch skipped |
| **Read locations** | User profile, EMI, migration OTP flows |
| **Skill** | `trust-boundary-fraud-audit.md` B2, OAuth/admin-panel hypothesis seeds |

---

## AUTH-BB-008 — List / search / export without tenant scope

| Field | Detail |
|-------|--------|
| **Disclosure class** | POST `/search`, `/export`, `/reports` accepts `organization_id` / `tenantId` / filter object; query runs without membership join |
| **Code signals** | `findAllByOrganizationId(param)` where `param` from body; Elasticsearch `match` on user-supplied index; raw SQL `WHERE org = :org` with `:org` from client |
| **Read locations** | Search controllers, admin exports, analytics, `GET` list with optional `?accountId=` |
| **Bypass** | Fix GET-by-id IDOR only; leave list API open |
| **Skill** | `policy-engine-authz-audit.md` Step 2 Q4, `authorization-privilege-escalation-audit.md` §3 |

---

## AUTH-BB-009 — Field-level leak (serializer / DTO / GraphQL)

| Field | Detail |
|-------|--------|
| **Disclosure class** | Same 200 for all roles but response includes `ssn`, `internalCost`, `merchantSecret` for low-privilege callers |
| **Code signals** | Shared `UserSerializer` with `fields = '__all__'`; GraphQL type lists admin-only columns; `@JsonView` not applied on one controller |
| **Read locations** | Serializers, OpenAPI-generated DTOs, gRPC `message` used for both public and admin RPCs |
| **Bypass** | Hide field in UI; API still returns it |
| **Skill** | `policy-engine-authz-audit.md` Step 4, `data-exfiltration-log-sink-audit.md` |

---

## AUTH-BB-010 — RLS / policy in DB but app bypasses

| Field | Detail |
|-------|--------|
| **Disclosure class** | Supabase/Postgres RLS on `orders` but server uses **service role** or `postgres` superuser for all queries |
| **Code signals** | `SUPABASE_SERVICE_ROLE`, `BYPASSRLS`, migration `ENABLE ROW LEVEL SECURITY` + app `execute('SET ROLE bypass')` |
| **Read locations** | `database.yml`, Prisma datasource, connection pool config, serverless env |
| **Bypass** | RLS enabled in staging only; prod app user is superuser |
| **Skill** | `policy-engine-authz-audit.md` Step 3, `cloud-storage-baas-audit.md` |

---

## AUTH-BB-011 — Admin impersonation / act-as without scope

| Field | Detail |
|-------|--------|
| **Disclosure class** | Support “login as user” sets session to victim without audit or without checking support role |
| **Code signals** | `impersonate(userId)`, `sudo`, `X-Impersonate-User`, `switchAccount` with target id from request |
| **Read locations** | Admin tools, internal APIs, CS dashboards |
| **Bypass** | Audit log only; no role check; impersonation token long-lived |
| **Skill** | `authorization-privilege-escalation-audit.md` §4, `auth-flow-audit.md` |

---

## Detection workflow (agent)

1. Inventory routes with **foreign keys in input** (org, scope, project, account, gid).
2. For each, trace **one** shared `authorize*` service — if missing, enqueue hypothesis.
3. For GraphQL, separate **root Query** auth from **`node`** / **`mutation`** field auth.
4. For **list/search/export**, trace tenant/org filter — AUTH-BB-008.
5. Policy engines: run `policy-engine-authz-audit.md` when Casbin/Oso/DRF/Pundit/RLS present.
6. gRPC/tRPC: run `rpc-authz-matrix.md` — do not assume interceptor covers every RPC.
7. Grep hints after Read: `organization_id`, `node(id`, `tracer`, `scope_id`, `secret_token`, `impersonate`, `get_queryset` — never grep-only TP.