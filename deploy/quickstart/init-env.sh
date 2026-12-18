#!/usr/bin/env bash
# WordYeah v0.9.3 All-in-One Quickstart Environment Generator
# Generates high-entropy 32-byte (64-hex) secrets and writes a 0600 .env file.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORCE=0
OUT_FILE=""

usage() {
  cat <<'EOF'
Usage: bash init-env.sh [--force|-f] [output-env-path]

Options:
  -f, --force   Overwrite an existing .env file atomically
  -h, --help    Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -f|--force)
      FORCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      printf 'init-env.sh: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [[ -n "$OUT_FILE" ]]; then
        printf 'init-env.sh: unexpected extra argument: %s\n' "$1" >&2
        usage >&2
        exit 2
      fi
      OUT_FILE="$1"
      shift
      ;;
  esac
done

if [[ -z "$OUT_FILE" ]]; then
  OUT_FILE="${SCRIPT_DIR}/.env"
fi

if [[ -L "$OUT_FILE" ]]; then
  printf 'init-env.sh: refusing to write through symlink: %s\n' "$OUT_FILE" >&2
  exit 1
fi

if [[ -e "$OUT_FILE" && "$FORCE" -ne 1 ]]; then
  printf 'init-env.sh: %s already exists (pass --force to overwrite)\n' "$OUT_FILE" >&2
  exit 1
fi

gen_hex32() {
  local hex=""
  if command -v openssl >/dev/null 2>&1; then
    hex="$(openssl rand -hex 32 2>/dev/null | tr -d ' \r\n\t' || true)"
  fi
  if [[ ${#hex} -ne 64 && -r /dev/urandom ]]; then
    hex="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \r\n\t')"
  fi
  hex="$(printf '%s' "$hex" | tr 'A-F' 'a-f')"
  if [[ ! "$hex" =~ ^[0-9a-f]{64}$ ]]; then
    printf 'init-env.sh: failed to generate 32-byte CSPRNG secret\n' >&2
    exit 1
  fi
  printf '%s' "$hex"
}

SESSION_SECRET="$(gen_hex32)"
SYNC_TOKEN="$(gen_hex32)"
SYNC_HMAC_SECRET="$(gen_hex32)"
CAPTCHA_HMAC_SECRET="$(gen_hex32)"

PARENT_DIR="$(dirname "$OUT_FILE")"
mkdir -p "$PARENT_DIR"

TMP_FILE="$(mktemp "${PARENT_DIR}/.wordyeah-env.tmp.XXXXXX")"
cleanup() {
  rm -f "$TMP_FILE"
}
trap cleanup EXIT

chmod 0600 "$TMP_FILE"

cat > "$TMP_FILE" <<EOF
# WordYeah v0.9.3 Self-Hosted Quickstart Environment (mode 0600)
# Generated at $(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Public URL and transport flags (set WORDYEAH_COOKIE_SECURE=true behind HTTPS)
WORDYEAH_PUBLIC_URL=http://localhost:8081
WORDYEAH_COOKIE_SECURE=false
WORDYEAH_CONSOLE_PORT=8081
WORDYEAH_CAPTCHA_PORT=8080

# Control-plane and edge cryptographic secrets (32 random bytes, 64 hex chars)
WORDYEAH_SESSION_SECRET=${SESSION_SECRET}
WORDYEAH_SYNC_TOKEN=${SYNC_TOKEN}
WORDYEAH_SYNC_HMAC_SECRET=${SYNC_HMAC_SECRET}
WORDYEAH_CAPTCHA_HMAC_SECRET=${CAPTCHA_HMAC_SECRET}

# Self-hosted administrator account (no default password is set).
# Generate a PBKDF2-HMAC-SHA256 hash and keep single quotes around the value:
#   printf 'YourStrongPassword!' | docker compose run --rm --no-deps wordyeah-console -hash-password
# Or with a local binary:
#   printf 'YourStrongPassword!' | wordyeah-console -hash-password
WORDYEAH_ADMIN_EMAIL=admin@example.com
WORDYEAH_ADMIN_PASSWORD_HASH=''

# Optional Redis replay store (use with: docker compose --profile redis up -d)
WORDYEAH_REDIS_ADDR=
WORDYEAH_REDIS_PASSWORD=
EOF

chmod 0600 "$TMP_FILE"

if [[ "$FORCE" -eq 1 ]]; then
  mv -f "$TMP_FILE" "$OUT_FILE"
else
  if [[ -e "$OUT_FILE" || -L "$OUT_FILE" ]]; then
    printf 'init-env.sh: %s already exists (pass --force to overwrite)\n' "$OUT_FILE" >&2
    exit 1
  fi
  mv -n "$TMP_FILE" "$OUT_FILE"
  if [[ -e "$TMP_FILE" ]]; then
    printf 'init-env.sh: %s already exists (pass --force to overwrite)\n' "$OUT_FILE" >&2
    exit 1
  fi
fi

chmod 0600 "$OUT_FILE"
trap - EXIT

cat <<EOF
Initialized ${OUT_FILE} (permissions: 0600).
Next steps:
  1. Set WORDYEAH_ADMIN_PASSWORD_HASH in ${OUT_FILE} (keep single quotes around the hash):
     printf 'YourStrongPassword!' | wordyeah-console -hash-password
     (or: printf 'YourStrongPassword!' | docker compose run --rm --no-deps wordyeah-console -hash-password)
  2. Start the paired stack:
     docker compose up -d
EOF
