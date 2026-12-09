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

# 0.5.31 floor: the vault records (users/<name>/*.enc: preferences.enc, notepad.enc, passwords.enc,
# stats.enc, ai_keys.enc; certs/<id>/key.enc) count as changed user data, whatever changed them: a
# conversion to v1, and also an ordinary save (an open browser saves stats.enc every 30 s), which
# only ever withholds an automatic rollback. The plain files in users/ (the login record
# users/<name>.json, appearance.json, reaction-receipts.json, …) are not fingerprinted.
snapdir="$fixture/snapdata"
mkdir -p "$snapdir/users/alice" "$snapdir/certs/c1"
printf 'a' > "$snapdir/users/alice/preferences.enc"; printf 's' > "$snapdir/users/alice/stats.enc"
printf 'k' > "$snapdir/certs/c1/key.enc"
printf '{}' > "$snapdir/users/alice.json"; printf '{}' > "$snapdir/users/alice/appearance.json"
printf '[]' > "$snapdir/users/alice/reaction-receipts.json"
snap0=$(_user_data_snapshot "$snapdir")
printf '{"login":1}' > "$snapdir/users/alice.json"; printf '{"x":1}' > "$snapdir/users/alice/appearance.json"
printf '[1]' > "$snapdir/users/alice/reaction-receipts.json"
[[ -z $(_user_data_changed "$snap0" "$snapdir") ]]
echo 'ok a login record or a plain per-user .json file changing is not a data change'
printf 'stats-saved' > "$snapdir/users/alice/stats.enc"
[[ $(_user_data_changed "$snap0" "$snapdir") == users ]]
echo 'ok a stats.enc save counts (an open browser withholds the automatic rollback: the safe side)'
snap1=$(_user_data_snapshot "$snapdir"); printf 'vault:v1:record' > "$snapdir/users/alice/preferences.enc"
[[ $(_user_data_changed "$snap1" "$snapdir") == users ]]
snap2=$(_user_data_snapshot "$snapdir"); printf 'v1-key' > "$snapdir/certs/c1/key.enc"
[[ $(_user_data_changed "$snap2" "$snapdir") == certs ]]
echo 'ok re-sealed vault records and certificate keys withhold an automatic rollback'
_floor_crossed 0.5.30 0.5.47 && ! _floor_crossed 0.5.31 0.5.47 && ! _floor_crossed 0.5.46 0.5.47
echo 'ok the floor is 0.5.31'
exit "$failed"
