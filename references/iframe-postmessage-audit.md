# Iframe / postMessage audit (mandatory for embedded WebView / CST panels)

**When:** `frontend-browser` pack is active **and** any of:

```bash
rg -l "postMessage|contentWindow|iframe|vibeBotFlow|isIframeMode" --glob '!**/node_modules/**' src
```

Also load when `IFRAME_INTEGRATION_README.md` or `iframeCommunication.js` exists.

**Why:** Prior scans missed **outbound** `postMessage(..., '*')` while **inbound** checks used `allowedOrigins` — asymmetric trust causes session/metadata disclosure (bug-bounty class).

---

## Threat model

| Direction | Risk |
|-----------|------|
| **Child → parent** | `targetOrigin '*'` leaks `sessionId`, tokens, PII to malicious embedding page |
| **Parent → child** | Missing `event.origin` check → drive victim UI / steal typed input |
| **Session bridge** | `REQUEST_SESSION_DATA` / `sessionValue` in localStorage without binding to parent origin |

---

## Step 1 — Inventory all postMessage call sites

```bash
rg -n "postMessage\(|addEventListener\(['\"]message" --glob '!**/*test*' src
```

For **each** outbound `postMessage(data, targetOrigin)`:

1. Record `targetOrigin` literal — `'*'` is a **candidate** unless data is public.
2. Read payload: `sessionId`, `token`, `custId`, `merchantId`, ticket IDs → sensitive.
3. Cross-check `utils/iframeUtils.js` / `allowedOrigins` — inbound allowlist **does not** remediate outbound `'*'`.

For **each** inbound `message` handler:

1. First line must validate `event.origin` against allowlist (same as or stricter than `allowedOrigins`).
2. Validate `event.data.type` before acting.

---

## Step 2 — Correlate iframe modes

- URL params: `vibeBotFlow`, query flags enabling `isIframeMode()`
- WebSocket `onConnect` hooks that postMessage on connect (common leak of `sessionId`)

---

## G0–G5 (iframe-specific)

| Gate | Question |
|------|----------|
| G0 | Can victim load CST in attacker-controlled parent iframe (or attacker embeds prod CST URL)? |
| G1 | Does sensitive data leave child via `postMessage`? |
| G2 | Is `targetOrigin` explicit allowlist entry, not `'*'`? |
| G4 | Impact: session riding, bot abuse, correlation with MGW APIs |

**FP:** `postMessage` to `window` same-origin only, or payload is non-sensitive UI chrome with no session identifiers.

---

## Report

- **VULN-*`:** title mentions outbound origin wildcard + component (`OpenAI` bot load).
- **Burp:** `N/A — browser postMessage`; document reproduction with evil parent HTML in Description.
- **Business Logic Summary:** cross-link if session enables payment/refund APIs.

---

## Attestation (Scan Attestation Summary)

```
### Iframe / postMessage Audit
| Metric | Value |
|--------|-------|
| Outbound postMessage sites | N |
| Inbound message listeners | N |
| Wildcard targetOrigin | count or 0 |
| Residual | none / list |
```