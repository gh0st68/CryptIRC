#!/usr/bin/env bash
set -euo pipefail

source "${CRYPTIRC_TEST_DATA_FLOOR:-$(dirname -- "$0")/../deploy/data-floor.sh}"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
mkdir "$fixture/data" "$fixture/bin"
printf '%s\n' 'fixture note' > "$fixture/data/note"

# Run the real find and tar under the current user, with a controllable exit
# from the scan. No system users, services, or installed data are changed.
cat > "$fixture/bin/runuser" <<'SH'
#!/usr/bin/env bash
while [[ "$1" != find && "$1" != tar ]]; do shift; done
if [[ "$1" == find ]] && (( SCAN_STATUS != 0 )); then
    exit "$SCAN_STATUS"
fi
exec "$@"
SH
chmod +x "$fixture/bin/runuser"
export PATH="$fixture/bin:$PATH"

export SCAN_STATUS=0
_backup_data "$fixture/data" "$fixture/valid.tar.gz" "$fixture/messages"
[[ $(tar xOzf "$fixture/valid.tar.gz" data/note) == 'fixture note' ]]
echo 'ok a completed preflight archives the data'

failed=0
for SCAN_STATUS in 124 1; do
    rc=0
    _backup_data "$fixture/data" "$fixture/refused-$SCAN_STATUS.tar.gz" "$fixture/messages" || rc=$?
    expected=3
    if (( SCAN_STATUS == 124 )); then expected=124; fi
    if [[ "$rc" == "$expected" && ! -e "$fixture/refused-$SCAN_STATUS.tar.gz" && -s "$fixture/messages" ]]; then
        echo "ok failed preflight ($SCAN_STATUS) stops before writing an archive"
    else
        echo "FAIL failed preflight ($SCAN_STATUS) returned $rc (expected $expected)"
        failed=1
    fi
done

SCAN_STATUS=0
mkfifo "$fixture/data/pipe"
rc=0
_backup_data "$fixture/data" "$fixture/refused-pipe.tar.gz" "$fixture/messages" || rc=$?
if [[ "$rc" == 3 && ! -e "$fixture/refused-pipe.tar.gz" && -s "$fixture/messages" ]]; then
    echo 'ok preflight still refuses a FIFO before writing an archive'
else
    echo "FAIL FIFO preflight returned $rc (expected 3)"
    failed=1
fi
exit "$failed"
