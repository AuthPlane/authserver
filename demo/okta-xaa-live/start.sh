#!/usr/bin/env bash
# Start a throwaway AuthPlane for the live Okta Cross App Access check.
#
#   demo/okta-xaa-live/start.sh sqlite|postgres
#
# Builds the server from this checkout, opens a cloudflared quick tunnel
# (Okta reads the issuer's metadata when the Cross App Access form is
# saved, so the issuer must be public https), writes a config whose issuer
# is the tunnel URL, and starts AuthPlane on 127.0.0.1. Everything it makes
# lives in $STATE_DIR; stop.sh removes it.
#
# Environment: STATE_DIR (default ./okta-xaa-state), PUBLIC_PORT (19000),
# ADMIN_PORT (19001), PG_PORT (55432, postgres mode only).
set -euo pipefail

MODE="${1:-sqlite}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STATE_DIR="$(mkdir -p "${STATE_DIR:-./okta-xaa-state}" && cd "${STATE_DIR:-./okta-xaa-state}" && pwd)"
PUBLIC_PORT="${PUBLIC_PORT:-19000}"
ADMIN_PORT="${ADMIN_PORT:-19001}"
PG_PORT="${PG_PORT:-55432}"
chmod 700 "$STATE_DIR"
umask 077

for port in "$PUBLIC_PORT" "$ADMIN_PORT"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "127.0.0.1:$port is already in use; set PUBLIC_PORT / ADMIN_PORT to free ports" >&2
    exit 1
  fi
done

echo "building authserver"
(cd "$ROOT" && go build -o "$STATE_DIR/authserver" ./cmd/authserver)

echo "opening a cloudflared quick tunnel to 127.0.0.1:$PUBLIC_PORT"
cloudflared tunnel --no-autoupdate --url "http://127.0.0.1:$PUBLIC_PORT" >"$STATE_DIR/tunnel.log" 2>&1 &
echo $! >"$STATE_DIR/tunnel.pid"
ISSUER=""
for _ in $(seq 1 60); do
  ISSUER="$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$STATE_DIR/tunnel.log" | head -1 || true)"
  [ -n "$ISSUER" ] && break
  sleep 1
done
[ -n "$ISSUER" ] || { echo "no tunnel URL after 60 s; see $STATE_DIR/tunnel.log" >&2; exit 1; }

ADMIN_KEY="$(openssl rand -hex 24)"
printf '%s' "$ADMIN_KEY" >"$STATE_DIR/admin.key"
openssl rand -hex 32 >"$STATE_DIR/encryption.key"

if [ "$MODE" = postgres ]; then
  PG_PASS="$(openssl rand -hex 16)"
  docker run -d --name okta-xaa-pg -e POSTGRES_PASSWORD="$PG_PASS" -e POSTGRES_DB=authserver \
    -p "127.0.0.1:$PG_PORT:5432" postgres:17-alpine >/dev/null
  for i in $(seq 1 60); do
    docker exec okta-xaa-pg pg_isready -U postgres -d authserver >/dev/null 2>&1 && break
    [ "$i" = 60 ] && { echo "PostgreSQL did not start; run stop.sh" >&2; exit 1; }
    sleep 1
  done
  STORAGE="storage: { driver: postgres, postgres: { dsn: \"postgres://postgres:$PG_PASS@127.0.0.1:$PG_PORT/authserver?sslmode=disable\" } }"
else
  STORAGE="storage: { driver: sqlite, sqlite: { path: \"$STATE_DIR/authserver.db\", wal: true } }"
fi

cat >"$STATE_DIR/authserver.yaml" <<EOF
server: { issuer: "$ISSUER", address: "127.0.0.1:$PUBLIC_PORT" }
$STORAGE
signing: { algorithm: ES256, key_path: "$STATE_DIR/keys" }
session: { cookie_name: session, max_age: 24h, secret: "$(openssl rand -hex 32)", secure: true, same_site: lax }
admin: { enabled: true, address: "127.0.0.1:$ADMIN_PORT", api_key: "$ADMIN_KEY" }
data_encryption: { driver: aes_master, aes_master: { key_env: AUTHPLANE_ENCRYPTION_KEY } }
xaa: { enabled: true, token_expiry: 1h, max_assertion_age: 5m, require_resource: false, subject_mode: auto_map, jwks_cache_ttl: 1h }
EOF

AUTHPLANE_ENCRYPTION_KEY="$(cat "$STATE_DIR/encryption.key")" \
  "$STATE_DIR/authserver" serve --config "$STATE_DIR/authserver.yaml" >"$STATE_DIR/authserver.log" 2>&1 &
echo $! >"$STATE_DIR/authserver.pid"
wait_for() { # url tries
  for _ in $(seq 1 "$2"); do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    kill -0 "$(cat "$STATE_DIR/authserver.pid")" 2>/dev/null || break
    sleep 2
  done
  echo "AuthPlane did not answer at $1; last log lines:" >&2
  tail -n 20 "$STATE_DIR/authserver.log" >&2
  echo "run stop.sh to clean up" >&2
  exit 1
}
wait_for "http://127.0.0.1:$PUBLIC_PORT/.well-known/oauth-authorization-server" 30
wait_for "$ISSUER/.well-known/oauth-authorization-server" 60

cat >"$STATE_DIR/authplane.env" <<EOF
export AUTHPLANE_ISSUER="$ISSUER"
export AUTHPLANE_URL="http://127.0.0.1:$PUBLIC_PORT"
export AUTHPLANE_ADMIN_URL="http://127.0.0.1:$ADMIN_PORT"
export AUTHPLANE_ADMIN_KEY="\$(cat "$STATE_DIR/admin.key")"
export STATE_DIR="$STATE_DIR"
EOF
echo "AuthPlane is up ($MODE). Public issuer: $ISSUER"
echo "Next: source $STATE_DIR/authplane.env, then go run ./demo/okta-xaa-live setup"
