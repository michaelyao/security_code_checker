#!/usr/bin/env bash
# Manage admin-console users stored (hashed) in .env as ADMIN_USERS.
#
# Usage:
#   ./manage_users.sh list
#   ./manage_users.sh set <username>       # add a user or change their password (prompts twice)
#   ./manage_users.sh delete <username>
# Options:
#   --env PATH          .env file to edit (default: .env next to this script)
#   --password-stdin    (set only) read the password from stdin instead of prompting
#
# Stored format (no '$', so docker compose won't interpolate it):
#   ADMIN_USERS=alice:pbkdf2_sha256.600000.<salt_b64url>.<hash_b64url>,bob:...
# Apply changes with: docker compose up -d
#
# Requires: bash, openssl 3 (for 'openssl kdf'), xxd, awk.
set -euo pipefail

ITERATIONS=600000
KEY=ADMIN_USERS
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE="$SCRIPT_DIR/.env"
PW_STDIN=0

die() { echo "Error: $*" >&2; exit 1; }
usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

b64url() { xxd -r -p | base64 -w0 | tr '+/' '-_' | tr -d '='; }

hash_password() {
  local pw=$1 salt_hex pw_hex dk_hex
  salt_hex=$(openssl rand -hex 16)
  pw_hex=$(printf '%s' "$pw" | od -An -v -tx1 | tr -d ' \n')
  dk_hex=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexpass:$pw_hex" \
             -kdfopt "hexsalt:$salt_hex" -kdfopt "iter:$ITERATIONS" PBKDF2 | tr -d ':\n')
  [[ ${#dk_hex} -eq 64 ]] || die "openssl kdf failed (OpenSSL 3 is required)"
  printf 'pbkdf2_sha256.%s.%s.%s' "$ITERATIONS" \
    "$(printf '%s' "$salt_hex" | b64url)" "$(printf '%s' "$dk_hex" | b64url)"
}

# Prints "user<TAB>hash" lines from the current ADMIN_USERS value.
read_users() {
  [[ -f $ENV_FILE ]] || return 0
  local raw
  raw=$(grep -m1 "^$KEY=" "$ENV_FILE" | cut -d= -f2- | tr -d "\"'" || true)
  [[ -n $raw ]] || return 0
  tr ',' '\n' <<<"$raw" | awk -F: 'NF>=2 && $1!="" {print $1 "\t" substr($0, length($1)+2)}'
}

# Rewrites .env with ADMIN_USERS built from "user<TAB>hash" lines on stdin.
# Drops legacy plaintext ADMIN_USER / ADMIN_PASSWORD lines.
write_users() {
  local value tmp
  value=$(sort | awk -F'\t' 'NF==2 {printf "%s%s:%s", (n++ ? "," : ""), $1, $2}')
  tmp=$(mktemp "$SCRIPT_DIR/.env.tmp.XXXXXX")
  chmod 600 "$tmp"
  if [[ -f $ENV_FILE ]] && grep -q "^$KEY=" "$ENV_FILE"; then
    awk -v key="$KEY" -v val="$value" '
      /^ADMIN_USER=|^ADMIN_PASSWORD=/ { next }
      index($0, key "=") == 1 { if (!done) { print key "=" val; done = 1 } next }
      { print }' "$ENV_FILE" > "$tmp"
  else
    {
      echo "# Admin console users (manage with: ./manage_users.sh)"
      echo "$KEY=$value"
      [[ -f $ENV_FILE ]] && grep -v -E '^ADMIN_USER=|^ADMIN_PASSWORD=' "$ENV_FILE" || true
    } > "$tmp"
  fi
  mv "$tmp" "$ENV_FILE"
}

valid_username() { [[ $1 =~ ^[A-Za-z0-9_.@-]{1,64}$ ]] || die "username may only contain letters, digits and . _ @ - (max 64)"; }

# ---- argument parsing
args=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --env) [[ $# -ge 2 ]] || die "--env needs a path"; ENV_FILE=$2; shift 2 ;;
    --password-stdin) PW_STDIN=1; shift ;;
    -h|--help) usage 0 ;;
    -*) die "unknown option $1" ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]+"${args[@]}"}"
[[ $# -ge 1 ]] || usage 1
CMD=$1; shift

case $CMD in
  list)
    users=$(read_users | cut -f1 | sort)
    [[ -n $users ]] && echo "$users" || echo "(no admin users)"
    ;;

  set)
    [[ $# -eq 1 ]] || usage 1
    user=$1; valid_username "$user"
    if [[ $PW_STDIN -eq 1 ]]; then
      IFS= read -r pw || true
    else
      IFS= read -rsp "New password for '$user': " pw; echo
      IFS= read -rsp "Repeat password: " pw2; echo
      [[ $pw == "$pw2" ]] || die "passwords do not match"
    fi
    [[ ${#pw} -ge 8 ]] || die "password must be at least 8 characters"
    [[ $pw != *$'\n'* ]] || die "password must not contain newlines"
    h=$(hash_password "$pw"); unset pw pw2
    existing=$(read_users)
    if cut -f1 <<<"$existing" | grep -qxF "$user"; then action="Updated password for"; else action="Added"; fi
    { awk -F'\t' -v u="$user" '$1 != u' <<<"$existing" | grep -v '^$' || true
      printf '%s\t%s\n' "$user" "$h"; } | write_users
    echo "$action user '$user'."
    echo "Apply with: docker compose up -d"
    ;;

  delete)
    [[ $# -eq 1 ]] || usage 1
    user=$1; valid_username "$user"
    existing=$(read_users)
    cut -f1 <<<"$existing" | grep -qxF "$user" || die "no such user '$user'"
    [[ $(grep -c . <<<"$existing") -gt 1 ]] || die "refusing to delete the last admin user"
    awk -F'\t' -v u="$user" '$1 != u' <<<"$existing" | write_users
    echo "Deleted user '$user'."
    echo "Apply with: docker compose up -d"
    ;;

  *)
    echo "Error: unknown command '$CMD' (expected: list, set, delete)." >&2
    if [[ $# -eq 0 && $CMD =~ ^[A-Za-z0-9_.@-]{1,64}$ ]]; then
      echo "To add or change user '$CMD', run:  $0 set $CMD" >&2
    fi
    exit 1 ;;
esac
