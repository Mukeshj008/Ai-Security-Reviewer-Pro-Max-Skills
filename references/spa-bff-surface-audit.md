# SPA / BFF client surface audit (MANDATORY when no in-repo HTTP server)

**Purpose:** Close the gap where **G3 HTTP module walk** counts React `routes` but **authorization, BOLA, and SSRF-enabler logic** live in client `httpFetch` / Redux thunks calling an **out-of-repo BFF**.

**Trigger (run when any match):**

```bash
# No first-party Express/Spring/FastAPI route tree in repo — typical React/Vue/Angular SPA
! rg -l "@(GetMapping|PostMapping|app\.(get|post)|router\.(get|post)|@RequestMapping)" \
  --glob '!**/node_modules/**' --glob '!**/__tests__/**' . 2>/dev/null | head -1

# Client API surface present
rg -l "httpFetch|getApiUrl|axios\.|fetch\(" --glob '!**/node_modules/**' --glob 'src/**' . | head -5
```

If the repo **has** in-repo controllers → still run this audit **when** ≥30% of sensitive calls use `getApiUrl` / proxy wrappers (hybrid repos).

---

## Step 1 — Catalog client-originated API calls (mandatory table)

Build a table (internal ledger or report Residual appendix) with **one row per distinct backend path or proxy key**:

| Client call site (`path:line`) | Method | URL builder (`getApiUrl`, literal, `genericProxy`) | Auth headers / query (`getAuthData`, `custId`, body IDs) | BFF validation |
|--------------------------------|--------|-----------------------------------------------------|----------------------------------------------------------|----------------|
| | | | | **Unknown** until BFF reviewed |

Minimum grep:

```bash
rg -n "getApiUrl\(|httpFetch\(|genericProxy|encodeURIComponent\([^)]*url" \
  src --glob "!*test*" | head -120
```

**G3 SPA pass rule:** `http_modules_walked` counts React modules **and** this catalog must list **every** file under `src/store/` (or equivalent) that performs `httpFetch` on money/ticket/order/refund/upload/proxy paths — not N/A because "no server routes."

---

## Step 2 — BOLA / client-supplied object IDs (LOG-01 / API1)

For each row where the client sends `custId`, `userId`, `walletTxnGuid`, `ticketId`, `orderId`, `merchantId` in body or query:

1. Cite **source** field read (`path:line`) and **sink** `httpFetch` (`path:line`).
2. If no server code proves binding to session subject → **Residual** with exact client lines (do not invent BOLA Finding).
3. If two thunks use the same endpoint with **different** ID sources (URL vs body) → flag for dual-session DAST in Residual.

---

## Step 3 — BFF URL / generic proxy (SSRF-ADJ-01 enabler)

When the client passes a **fully qualified URL** or encoded URL to a proxy:

```bash
rg -n "genericProxy|proxyUrl|url:\s*encodeURIComponent|addParamToUrl\([^,]+,\s*\{\s*url" \
  src --glob "!*test*"
```

| Proof required | Disposition |
|----------------|-------------|
| Client builds `url=` from **order/API response** (`actions[].urlParams.url`) with no allowlist in-repo | **Finding** only if attacker can influence that response without BFF compromise; else **Residual — BFF must validate URL host/scheme** citing `actions.js:1301` style lines |
| Client builds `url=` from **deeplink/query** user input | Trace to navigation; pair with `deeplink-audit.md` + open redirect (SAST-OG-22) |

Always publish Residual row: **`genericProxy` / download proxy SSRF** with client `path:line` and note "server-side allowlist not in this repo."

---

## Step 4 — Channel / deputy abuse (static lane hints)

Hardcoded `x-auth-ump`, API keys, or bot hashes in `Constants.js` / webpack bundle → **LEAK** lane, not this file.

Deputy model: stolen user SSO + extracted channel key → document in Impact of LEAK findings; reference this audit table for which APIs attach the header (`path:line`).

---

## Step 5 — Register (mandatory)

In **Completeness & Residual Risk Register**, include:

| Row | Verdict |
|-----|---------|
| Client API surface catalog | Covered — N endpoints/files cited **or** Residual — catalog incomplete |
| BOLA on BFF | Residual unless dual-session DAST or BFF in repo |
| `genericProxy` / URL-forwarding SSRF | Residual with `path:line` unless in-repo validation found |

Pair with `business-logic-abuse-checklist.md` (BUS-01 amount fields in thunks) and `idor-bola-audit.md`.