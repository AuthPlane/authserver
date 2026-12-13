#!/usr/bin/env bash
# Stop what start.sh started and remove $STATE_DIR.
set -uo pipefail
STATE_DIR="${STATE_DIR:-./okta-xaa-state}"
for p in authserver tunnel; do
  [ -f "$STATE_DIR/$p.pid" ] && kill "$(cat "$STATE_DIR/$p.pid")" 2>/dev/null
done
docker rm -f okta-xaa-pg >/dev/null 2>&1
rm -rf "$STATE_DIR"
echo "stopped and removed $STATE_DIR"
