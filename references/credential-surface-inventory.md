# Credential surface inventory (mandatory)

**Purpose:** One **Read-based** table for every place credentials can live — not only `application-*.yml`. Prevents missing CI, bootstrap, and compose leaks.

**Gate:** `lane_completeness.credential_surface_inventory: complete`

---

## Step 1 — Build the path list from inventory

Include **all** that exist in repo (from `inventory.json` configs + manual list):

- `application-*.yml` / `.properties`
- `bootstrap-*.yml`
- `.env`, `.env.*` (example files count; do not require opening ignored secrets)
- `bitbucket-pipelines.yml`, `.github/workflows/*`, Jenkinsfile, GitLab CI
- `docker-compose*.yml`, Helm values, K8s secrets manifests
- `Dockerfile` / `ENTRYPOINT` env and build-args
- Any path in `secret_files_metadata_only` (name/type only per skill rules)

---

## Step 2 — One row per path (Read once)

| Path | Literal secret? | `${ENV}` / SM ref? | Consumer (service/CI) | Ledger |
|------|-----------------|--------------------|------------------------|--------|
| … | yes/no | yes/no | short | LEAK candidate / clean |

**Literal secret** = password, token, private key, Basic auth blob, API key in clear text.

---

## Step 3 — Closure

- Each literal → **LEAK-*** finding (group by root cause) or Appendix A with rotation evidence if placeholder-only.
- CI HTTP + credentials → note **integrity** risk (build tampering) in Impact.
- No row may stay empty: unread path → Residual naming path.

---

## Artifact

Write `.security-review/credential-surface-inventory.md` (copy of table). Set memory flag `credential_surface_inventory: complete`.