#!/usr/bin/env bash
# Push ai-security-reviewer to a GitHub remote (maintainer tooling — not used by agents).
# Requires:
#   REPO_URL — e.g. https://github.com/OWNER/REPO.git
#   GITHUB_TOKEN — PAT with Contents: read and write on that repo
# Optional:
#   GITHUB_USERNAME — defaults to owner segment of REPO_URL
#   BRANCH — default main
set -euo pipefail

REPO_URL="${REPO_URL:-}"
BRANCH="${BRANCH:-main}"
SKILL_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [[ -z "$REPO_URL" ]]; then
  echo "Set REPO_URL (https://github.com/OWNER/REPO.git)." >&2
  exit 1
fi

if [[ -z "${GITHUB_TOKEN:-}" ]]; then
  echo "Set GITHUB_TOKEN (fine-grained PAT with Contents: Read and write)." >&2
  exit 1
fi

GITHUB_USERNAME="${GITHUB_USERNAME:-}"
if [[ -z "$GITHUB_USERNAME" ]]; then
  GITHUB_USERNAME="$(printf '%s' "$REPO_URL" | sed -E 's#https?://github\\.com/([^/]+)/.*#\\1#')"
fi

export GIT_TERMINAL_PROMPT=0
export GIT_ASKPASS
GIT_ASKPASS="$(mktemp)"
chmod +x "$GIT_ASKPASS"
cat > "$GIT_ASKPASS" << EOF
#!/bin/sh
case "\$1" in
  *[Uu]sername*) echo "${GITHUB_USERNAME}" ;;
  *[Pp]assword*) echo "\$GITHUB_TOKEN" ;;
  *) echo "\$GITHUB_TOKEN" ;;
esac
EOF

cd "$SKILL_DIR"
git remote remove origin 2>/dev/null || true
git remote add origin "$REPO_URL"
git -c credential.helper= push -u origin "$BRANCH"
rm -f "$GIT_ASKPASS"
echo "Pushed to $REPO_URL ($BRANCH)"