#!/usr/bin/env bash
# Zero-leak gate for public open-source releases of smsforge.
# Fails closed on private keys, local secret files, absolute home paths,
# personal emails, compiled binaries, non-noreply git authors, and optional
# local out-of-repo denylist patterns (OSS_DENYLIST_FILE).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

failures=0

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  failures=$((failures + 1))
}

# 1. Forbidden files and directories
while IFS= read -r bad_path; do
  [ -n "$bad_path" ] || continue
  fail "forbidden file/directory present: $bad_path"
done < <(
  find . \
    \( -path './.git' -o -path './.git/*' -o -path './vendor' -o -path './vendor/*' -o -path './node_modules' -o -path './node_modules/*' -o -path './apps/web/node_modules' -o -path './apps/web/node_modules/*' -o -path './.cache' -o -path './.cache/*' -o -path './.pnpm-store' -o -path './.pnpm-store/*' -o -path './.corepack' -o -path './.corepack/*' \) -prune -o \
    \( \
      -name '*.pem' -o -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.jks' \
      -o -name '*.pdf' -o -name '*.orig' -o -name '*.rej' \
      -o \( -name '.env' -o \( -name '*.env' -a ! -name '*.env.example' -a ! -name '*.env.sample' \) \) \
      -o -path '*/.local*' \
    \) -print
)

# 2. Forbidden root compiled binaries
for bin in control-api integration-gateway message-api pipeline-worker provider-gateway smpp-server smsforge-cli; do
  if [ -e "$ROOT/$bin" ]; then
    fail "root compiled binary must not be present: $bin"
  fi
done

# 3. Private key headers & local developer home paths
SENSITIVE_PATTERN='-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|/home/[a-zA-Z0-9._-]+/|/Users/[a-zA-Z0-9._-]+/'
matches=$(
  grep -rnIE "$SENSITIVE_PATTERN" . \
    --exclude-dir=.git \
    --exclude-dir=vendor \
    --exclude-dir=node_modules \
    --exclude-dir=.cache \
    --exclude-dir=.pnpm-store \
    --exclude-dir=.corepack \
    --exclude-dir=dist \
    --exclude-dir=__pycache__ \
    --exclude='oss-leak-check.sh' \
    2>/dev/null || true
)
if [ -n "$matches" ]; then
  printf '%s\n' "$matches" | head -n 40 >&2
  fail "private key or local developer home path detected above"
fi

# 4. Personal email providers (use example.com / example.invalid / users.noreply.github.com)
EMAIL_MATCHES=$(
  grep -rnIE '[A-Za-z0-9._%+-]+@(gmail|outlook|hotmail|yahoo|icloud|protonmail)\.[A-Za-z]{2,}' . \
    --exclude-dir=.git \
    --exclude-dir=vendor \
    --exclude-dir=node_modules \
    --exclude-dir=.cache \
    --exclude-dir=.pnpm-store \
    --exclude-dir=.corepack \
    --exclude-dir=dist \
    --exclude-dir=__pycache__ \
    --exclude='oss-leak-check.sh' \
    2>/dev/null || true
)
if [ -n "$EMAIL_MATCHES" ]; then
  printf '%s\n' "$EMAIL_MATCHES" | head -n 20 >&2
  fail "personal email address detected above"
fi

# 5. Optional out-of-repo private denylist (never committed to git)
DENYLIST_FILE="${OSS_DENYLIST_FILE:-}"
if [ -n "$DENYLIST_FILE" ] && [ -f "$DENYLIST_FILE" ]; then
  deny_matches=$(
    grep -rnIFf "$DENYLIST_FILE" . \
      --exclude-dir=.git \
      --exclude-dir=vendor \
      --exclude-dir=node_modules \
      --exclude-dir=.cache \
      --exclude-dir=dist \
      --exclude-dir=__pycache__ \
      2>/dev/null || true
  )
  if [ -n "$deny_matches" ]; then
    printf '%s\n' "$deny_matches" | head -n 40 >&2
    fail "out-of-repo denylist pattern matched above"
  fi
fi

# 6. Git author & history identity check (must use GitHub noreply or kosmazlabs.com email)
if [ -d "$ROOT/.git" ]; then
  configured_email="$(git config --local user.email 2>/dev/null || true)"
  if [ -n "$configured_email" ] && [[ "$configured_email" != *@users.noreply.github.com ]] && [[ "$configured_email" != *@kosmazlabs.com ]]; then
    fail "local git user.email must end with @users.noreply.github.com or @kosmazlabs.com (got: $configured_email)"
  elif [ -z "${CI:-}" ] && [ -z "$configured_email" ]; then
    fail "local git user.email is not configured; set a @users.noreply.github.com or @kosmazlabs.com address"
  fi

  if git rev-parse --verify HEAD >/dev/null 2>&1; then
    bad_commits=$(
      git log --all --format='%H %an <%ae> | %cn <%ce>' \
        | grep -iEv '<[^<>]+@(users\.noreply\.github\.com|kosmazlabs\.com)> \| [^<>]+<[^<>]+@(users\.noreply\.github\.com|kosmazlabs\.com)>$' || true
    )
    if [ -n "$bad_commits" ]; then
      printf '%s\n' "$bad_commits" | head -n 10 >&2
      fail "git history contains commit(s) without @users.noreply.github.com or @kosmazlabs.com author/committer"
    fi
  fi
fi

# 7. Optional Gitleaks check if installed
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source "$ROOT" --no-git --config "$ROOT/.gitleaks.toml" --redact --exit-code 1 \
    || fail "gitleaks detected potential secrets"
fi

if [ "$failures" -ne 0 ]; then
  printf 'oss-leak-check: FAILED (%d check(s) failed)\n' "$failures" >&2
  exit 1
fi

printf 'oss-leak-check: PASSED (0 leaks, clean OSS hygiene)\n'
