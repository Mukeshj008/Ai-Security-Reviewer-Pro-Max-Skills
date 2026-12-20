# Policy-engine & framework authZ audit (Casbin · Oso · Cerbos · Cedar · DRF · Pundit)

**Purpose:** Detect **hidden authorization** when apps delegate to a policy engine or framework helper but **skip `enforce` / `authorize!` on one code path**, attach the wrong model, or use a connection/role that bypasses DB RLS.

**When:** Logical or both lane, and inventory or grep shows any trigger below.

**Does not replace:** `authorization-privilege-escalation-audit.md`, `idor-bola-audit.md` — **extends** them for policy-centric stacks.

---

## Triggers

```bash
rg -l "casbin|CasbinEnforcer|newEnforcer" --glob "**/*.{go,java,py,js,ts}" -g '!node_modules/**'
rg -l "oso\.|Oso\(|polar\.|@osohq" --glob "**/*.{py,ts,js,java}" -g '!node_modules/**'
rg -l "cerbos|CerbosClient|proto\.cerbos" --glob "**/*.{go,java,py,ts}" -g '!node_modules/**'
rg -l "cedar_policy|is_authorized|AVP|VerifiedPermissions" --glob "**/*.{java,py,ts,go}" -g '!node_modules/**'
rg -l "pundit|authorize!|policy_scope" --glob "**/*.{rb,erb}" 
rg -l "HasObjectPermission|get_queryset|permission_classes" --glob "**/*.py"
rg -l "SpiceDB|authzed|CheckPermission" --glob "**/*.{go,py,ts,java}" -g '!node_modules/**'
rg -n "ENABLE ROW LEVEL SECURITY|BYPASSRLS|FORCE ROW LEVEL SECURITY" --glob "**/*.{sql,migration*}"
```

No triggers → **N/A** in attestation.

---

## Step 1 — Map policy surface

| Engine | Read first |
|--------|------------|
| Casbin | Model CSV/conf, adapter, every `enforce(subject, object, action)` call site |
| Oso | `*.polar`, `Oso.authorize`, allowed classes in app bootstrap |
| Cerbos | policy YAML under `cerbos/`, gRPC `Check` / SDK `isAllowed` |
| Cedar/AVP | policy store id, `is_authorized` principal/action/resource |
| Pundit | `app/policies/**`, `authorize` / `policy_scope` in controllers |
| DRF | `permission_classes`, `get_queryset()`, object-level `has_object_permission` |
| SpiceDB | schema, `CheckPermission` / `LookupResources` |

Record **subject**, **object**, **action** tuple sources — all must come from **verified** principal + loaded resource, not raw request fields.

---

## Step 2 — Mandatory questions (every sensitive handler)

| # | Question | Finding when |
|---|----------|--------------|
| 1 | Is `enforce` / `authorize!` / `Check` invoked on **this** handler path? | Handler performs sensitive op with no policy call |
| 2 | Is the **object** loaded under caller’s tenant/owner before policy? | Policy checks id from URL only (`AUTH-BB-002`) |
| 3 | Does **fail-open** exist on policy errors? | `catch` → allow; `enforce` return ignored |
| 4 | Are **list/search** endpoints using `policy_scope` / filtered queryset? | `Model.objects.all()` / unscoped `find` on collections (**AUTH-BB-008**) |
| 5 | **Mass assignment** into role/tenant fields bypass policy? | Body updates `role` before policy runs |
| 6 | **Postgres RLS** enabled in migrations but app uses superuser / `BYPASSRLS`? | Code connection string or `SET ROLE` defeats RLS (**AUTH-BB-010**) |

---

## Step 3 — Postgres RLS consistency (when SQL migrations present)

```bash
rg -n "ROW LEVEL SECURITY|CREATE POLICY|BYPASSRLS" --glob "**/*.{sql,prisma,migration*}"
rg -n "jdbc:.*postgres|DATABASE_URL|sslmode" --glob "**/*.{yml,yaml,env*,properties}"
```

| Signal | Action |
|--------|--------|
| RLS policies on tenant tables | Confirm app role is **not** superuser; queries use tenant session var if required |
| ORM raw SQL / `execute()` | Trace bypass of scoped queryset |
| Supabase service role key in server code | **Critical** LEAK + bypasses RLS — `cloud-storage-baas-audit.md` |

---

## Step 4 — Field-level exposure (serializer / GraphQL)

When policy engine protects **route** but response still leaks fields:

```bash
rg -n "Serializer|@Expose|fields\s*=\s*\(|GraphQLObjectType|selection_set" --glob "**/*.{py,ts,java}"
```

| Signal | Risk |
|--------|------|
| Admin-only fields in default serializer used by user route | **AUTH-BB-009** |
| GraphQL type exposes nested object without field resolver auth | Split auth between root and `node` (**AUTH-BB-003**) |

---

## Step 5 — Artifact & closure

Add rows to **BFLA matrix** or **`.security-review/policy-authz-notes.md`**:

| Handler | Engine | Tuple source | enforce called? | Verdict |

Every gap → hypothesis backlog → finding or Appendix A with **PRIV-ADJ-01** / **IDOR-ADJ-01**.

**Platform map:** updates `platform-coverage-checklist.md` **ABAC** row from Manual → **Partial** when this audit runs.