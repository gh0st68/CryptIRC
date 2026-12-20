#!/usr/bin/env bash
# Runs every Electron smoke mode against disposable loopback fixtures.
# Usage: test/run-smoke.sh [mode ...]   (Linux: needs xvfb-run; no network needed)
set -euo pipefail
cd "$(dirname "$0")/.."
ELECTRON=node_modules/.bin/electron
fix=$(mktemp -d)
trap 'rm -rf "$fix"' EXIT
for n in a b; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" -keyout "$fix/$n.key" -out "$fix/$n.crt" 2>/dev/null
done
modes=("$@")
if [ ${#modes[@]} -eq 0 ]; then
  modes=(http corrupt blocked tls-decline tls-trust tls-save-fails tls-store-recovery tls-stale-review layout
         features dnd retry proxy wipe update)
  case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) modes+=(session-end) ;; esac
fi
run=()
[ "$(uname -s)" = Linux ] && run=(xvfb-run -a)
failed=0
for m in "${modes[@]}"; do
  # Exit 0 alone is not enough: the mode must also report its own checks
  # (a quit before the checks ran used to count as a pass).
  if "${run[@]}" "$ELECTRON" test/smoke.js "$m" "$fix/a.key" "$fix/a.crt" "$fix/b.crt" >"$fix/$m.log" 2>&1 &&
     grep -q "^PASS $m:" "$fix/$m.log"; then
    if [ -n "${SMOKE_VERBOSE:-}" ]; then grep "PASS" "$fix/$m.log" | sed "s/^/    /" || true; fi
    echo "PASS $m"
  else
    echo "FAIL $m"; sed 's/^/    /' "$fix/$m.log" | tail -25; failed=1
  fi
done
exit $failed
