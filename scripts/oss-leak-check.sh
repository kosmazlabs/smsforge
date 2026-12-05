#!/usr/bin/env bash
# Zero-leak gate for public open-source releases of smsforge.
# Fails closed on tracked/unignored private keys, secret files, absolute home
# paths, personal emails in source files, compiled binaries, and optional
# local out-of-repo denylist patterns (OSS_DENYLIST_FILE).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

failures=0

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  failures=$((failures + 1))
}

in_git_repo=false
if [ -d "$ROOT/.git" ] && command -v git >/dev/null 2>&1; then
  in_git_repo=true
fi

# Detect an untracked, gitignored local Quickstart .env so `make leak-check`
# continues to work after `./scripts/quickstart.sh up` without weakening CI or
# allowing a tracked `.env` to slip through.
local_ignored_dotenv=false
if [ "$in_git_repo" = true ] && [ -z "${CI:-}" ] && [ -f "$ROOT/.env" ]; then
  if ! git ls-files --error-unmatch .env >/dev/null 2>&1 && git check-ignore -q .env 2>/dev/null; then
    local_ignored_dotenv=true
  fi
fi

# 1. Forbidden files and directories
if [ "$in_git_repo" = true ]; then
  while IFS= read -r bad_path; do
    [ -n "$bad_path" ] || continue
    fail "forbidden tracked or unignored file present: $bad_path"
  done < <(
    {
      git ls-files
      git ls-files --others --exclude-standard
    } | grep -E '(^|/)(\.env|[^/]+\.env|[^/]+\.(pem|key|p12|pfx|jks|pdf|orig|rej)|\.local(/.*)?)$' \
      | grep -Ev '(^|/)(vendor|node_modules|apps/web/node_modules|\.cache|\.pnpm-store|\.corepack)/' \
      | grep -Ev '\.env\.(example|sample)$' || true
  )
else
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
fi

# 2. Forbidden root compiled binaries
for bin in control-api integration-gateway message-api pipeline-worker provider-gateway smpp-server smsforge-cli; do
  if [ -e "$ROOT/$bin" ]; then
    fail "root compiled binary must not be present: $bin"
  fi
done

grep_extra_excludes=()
if [ "$local_ignored_dotenv" = true ]; then
  grep_extra_excludes+=(--exclude='.env')
fi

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
    --exclude-dir=.local \
    --exclude='oss-leak-check.sh' \
    "${grep_extra_excludes[@]}" \
    2>/dev/null || true
)
if [ -n "$matches" ]; then
  printf '%s\n' "$matches" | head -n 40 >&2
  fail "private key or local developer home path detected above"
fi

# 4. Personal email providers in source files (use example.com / example.invalid / users.noreply.github.com)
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
    --exclude-dir=.local \
    --exclude='oss-leak-check.sh' \
    "${grep_extra_excludes[@]}" \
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
      --exclude-dir=.local \
      "${grep_extra_excludes[@]}" \
      2>/dev/null || true
  )
  if [ -n "$deny_matches" ]; then
    printf '%s\n' "$deny_matches" | head -n 40 >&2
    fail "out-of-repo denylist pattern matched above"
  fi
  if [ "$in_git_repo" = true ] && git rev-parse --verify HEAD >/dev/null 2>&1; then
    history_deny=$(
      git log --all --format='%H %an <%ae> | %cn <%ce>' \
        | grep -iFf "$DENYLIST_FILE" || true
    )
    if [ -n "$history_deny" ]; then
      printf '%s\n' "$history_deny" | head -n 10 >&2
      fail "git history author/committer matched out-of-repo denylist"
    fi
  fi
fi

# 6. Optional strict maintainer author check (opt-in via OSS_STRICT_AUTHOR_CHECK=1).
# Public PRs from external contributors and GitHub merge commits (noreply@github.com)
# are always allowed in standard CI and local contributor runs.
if [ "${OSS_STRICT_AUTHOR_CHECK:-0}" = "1" ] && [ "$in_git_repo" = true ] && git rev-parse --verify HEAD >/dev/null 2>&1; then
  bad_commits=$(
    git log --all --format='%H %an <%ae> | %cn <%ce>' \
      | grep -iEv '<(noreply@github\.com|[^<>]+@(users\.noreply\.github\.com|kosmazlabs\.com))> \| [^<>]+<(noreply@github\.com|[^<>]+@(users\.noreply\.github\.com|kosmazlabs\.com))>$' || true
  )
  if [ -n "$bad_commits" ]; then
    printf '%s\n' "$bad_commits" | head -n 10 >&2
    fail "git history contains commit(s) outside strict maintainer author allowlist"
  fi
fi

# 7. Optional Gitleaks check if installed
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks_cfg="$ROOT/.gitleaks.toml"
  tmp_gitleaks_cfg=""
  if [ "$local_ignored_dotenv" = true ]; then
    tmp_gitleaks_cfg="$(mktemp)"
    trap 'rm -f "$tmp_gitleaks_cfg"' EXIT
    cat "$ROOT/.gitleaks.toml" >"$tmp_gitleaks_cfg"
    cat >>"$tmp_gitleaks_cfg" <<'EOF'

[[allowlists]]
description = "Local untracked gitignored quickstart .env (never allowlisted in CI or if tracked)"
paths = [
  '''^\.env$'''
]
EOF
    gitleaks_cfg="$tmp_gitleaks_cfg"
    printf 'oss-leak-check: note: skipping untracked gitignored local .env during local gitleaks scan\n'
  fi
  gitleaks detect --source "$ROOT" --no-git --config "$gitleaks_cfg" --redact --exit-code 1 \
    || fail "gitleaks detected potential secrets"
fi

if [ "$failures" -ne 0 ]; then
  printf 'oss-leak-check: FAILED (%d check(s) failed)\n' "$failures" >&2
  exit 1
fi

printf 'oss-leak-check: PASSED (0 leaks, clean OSS hygiene)\n'
