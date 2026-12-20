# JS-Bridge / WebView Native Bridge Audit (code-detectable — SAST-EXT-09)

**Classes:** CWE-749 (Exposed Dangerous Method) + CWE-20 (Improper Input Validation) + CWE-79 / CWE-94 on WebView JS bridges.  
**When:** Repository uses mobile WebView bridges (`dsbridge`, `addJavascriptInterface`, `@JavascriptInterface`, `WKScriptMessageHandler`, `ReactNativeWebView.postMessage`, `window.<bridge>`).

**Strict zero-FP rule:** Apply **BRIDGE-ADJ-01** (`precision-false-positive-adjudication.md`). Never report a bridge merely because `dsbridge` is imported. Prove **untrusted input crosses the bridge → dangerous sink without origin/schema/allowlist validation**.

---

## Detection (`rg` + Read)

```bash
# Native-side bridge registration (Android / iOS)
rg -n "addJavascriptInterface|@JavascriptInterface|WKScriptMessageHandler|userContentController\.add|evaluateJavaScript" \
  --glob '*.{java,kt,swift,m,mm}' -g '!node_modules/**'

# Web-side bridge callers & registered JS handlers (dsbridge / custom window bridge)
rg -n "dsbridge|DSBridge|registerAsyn|registerHandler|callHandler|window\.\w+Bridge|ReactNativeWebView|webkit\.messageHandlers" \
  --glob '*.{js,jsx,ts,tsx}' -g '!node_modules/**' -A4
```

Read every flagged bridge handler in full (both registration and invocation sides when present).

---

## What to trace (both directions)

| Direction | Source | Dangerous Sink | Validation Required |
|-----------|--------|----------------|---------------------|
| **Web → Native** | Untrusted URL/H5 page loaded in WebView | Native file access, `openUrl`, payment/token mint, `exec`, intent launch | Origin/host allowlist on WebView URL **before** exposing sensitive methods; strict arg validation |
| **Native / URL → Web (`register` / `evaluateJavaScript`)** | Deep link / push / native string forwarded to JS handler | `eval`, `new Function`, `innerHTML`, `dangerouslySetInnerHTML`, `window.location`, `fetch` with auth headers | JSON schema / type allowlist; JSX text or `DOMPurify` instead of HTML/eval sinks; URL allowlist for navigation |

---

## G0–G5 Gates

- **G0 (Attacker control):** Either an untrusted/third-party page can load in the WebView (e.g. openlink / unvalidated `loadUrl`) and call the bridge, **or** untrusted deep-link/API data reaches a JS `register` handler.
- **G2 (Missing control):** No host/origin check on the WebView or bridge caller, and no schema/allowlist check before the sink.
- **G4 (Exploitability):** Attacker achieves JS execution in privileged app/WebView origin, steals SSO token/bridge secret, or triggers unintended native action.

---

## FP Traps (→ Appendix A `BRIDGE-ADJ-01`)

- WebView only loads **hardcoded HTTPS app-owned origins** with strict navigation override (`shouldOverrideUrlLoading` rejects third-party hosts, `javascript:`, `file:`) AND bridge payload is not attacker-influenced.
- Bridge handler only toggles **benign UI state** (e.g. `hardwareBackPressed`, spinner hide/show, analytics event with fixed enum).
- Bridge method returns non-sensitive device chrome (screen width, app version) with no privileged action or token disclosure.
- `dsbridge` is imported in a shared utility, but the exposed method validates input strictly against a fixed enum/regex before use.

---

## Reporting

- **ID:** `VULN-NNN` (CWE-749 or CWE-79/CWE-601 depending on sink).
- **Burp PoC:** `N/A — WebView JS-bridge execution` (provide HTML/JS snippet or `deeplink` URL reproducing the bridge call; note `adb` / Frida as live-verification path in Residual).
