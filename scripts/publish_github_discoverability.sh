#!/usr/bin/env bash
# Enable GitHub Pages (/docs) and set repo Topics + homepage (maintainer tooling).
# Requires:
#   GITHUB_REPOSITORY — owner/repo (or set REPO_URL and derive owner/repo)
#   GH_TOKEN or GITHUB_TOKEN — Administration + Contents on the repo
# Optional:
#   GITHUB_PAGES_URL — public site URL (default: https://<owner>.github.io/<repo>/)
#   GITHUB_PAGES_BRANCH — default main
set -euo pipefail

TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [[ -z "$TOKEN" ]]; then
  echo "Set GH_TOKEN or GITHUB_TOKEN first." >&2
  exit 1
fi

REPO="${GITHUB_REPOSITORY:-}"
if [[ -z "$REPO" && -n "${REPO_URL:-}" ]]; then
  REPO="$(printf '%s' "$REPO_URL" | sed -E 's#https?://github\\.com/([^/]+)/([^/.]+)(\\.git)?#\\1/\\2#')"
fi
if [[ -z "$REPO" ]]; then
  echo "Set GITHUB_REPOSITORY (owner/repo) or REPO_URL." >&2
  exit 1
fi

OWNER="${REPO%%/*}"
NAME="${REPO##*/}"
PAGES_BRANCH="${GITHUB_PAGES_BRANCH:-main}"
DEFAULT_PAGES="https://$(printf '%s' "$OWNER" | tr '[:upper:]' '[:lower:]').github.io/${NAME}/"
PAGES_URL="${GITHUB_PAGES_URL:-$DEFAULT_PAGES}"

API="https://api.github.com/repos/${REPO}"
AUTH=( -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" )

curl -sS "${AUTH[@]}" -X PATCH "$API" \
  -d "$(printf '{"homepage":"%s"}' "$PAGES_URL")" >/dev/null

TOPICS='[
  "ai-security-reviewer",
  "cursor",
  "cursor-skills",
  "cursor-skill",
  "claude-code",
  "claude-skills",
  "claude-skill",
  "agent-skills",
  "sast",
  "dast",
  "owasp",
  "appsec",
  "security-review",
  "security-audit",
  "static-analysis",
  "code-review",
  "vulnerability-assessment",
  "false-positives",
  "idor",
  "bola",
  "mukeshj008"
]'
curl -sS "${AUTH[@]}" -X PUT "$API/topics" \
  -d "$(printf '{"names":%s}' "$TOPICS")" >/dev/null

pages_code="$(curl -sS -o /tmp/gh-pages-enable.json -w '%{http_code}' "${AUTH[@]}" -X POST "$API/pages" \
  -d "$(printf '{"source":{"branch":"%s","path":"/docs"}}' "$PAGES_BRANCH")")"
if [[ "$pages_code" != "201" && "$pages_code" != "409" ]]; then
  echo "Pages enable returned HTTP ${pages_code}:" >&2
  cat /tmp/gh-pages-enable.json >&2
  exit 1
fi

echo "Homepage, topics, and GitHub Pages (${PAGES_BRANCH} /docs) are set."
echo "Site: ${PAGES_URL}"
echo "Repo: https://github.com/${REPO}"