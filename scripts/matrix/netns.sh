#!/bin/bash
# Run a command in a private network + PID namespace where IRC_HOST (11.22.33.44) and
# 127.0.0.1 reach the given IRC ports of this machine (the IRC core refuses loopback/LAN
# destinations by design, so CryptIRC dials 11.22.33.44). Nothing else is reachable.
# Each namespace has its own loopback, so CryptIRC web ports, Chromium DevTools ports and
# unix sockets of two namespaces can never collide. When the command ends, every process
# started inside is killed (PID namespace).
# Usage: netns.sh "<port> <port> …" <workdir> <command…>
set -u
PORTS=$1; WD=$2; shift 2
NS_IP=${NS_IP:-11.22.33.44}
B=$(mktemp -d "${MATRIX_SOCK_DIR:-${TMPDIR:-/tmp}}/tns.XXXX")
pids=()
upid=
cleanup() { [ -n "$upid" ] && kill -KILL "$upid" 2>/dev/null; kill "${pids[@]}" 2>/dev/null; rm -rf "$B"; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
for p in $PORTS; do socat UNIX-LISTEN:$B/$p.sock,fork,mode=600 TCP:127.0.0.1:$p 2>/dev/null & pids+=($!); done
for p in $PORTS; do for _ in $(seq 50); do [ -S $B/$p.sock ] && break; sleep 0.1; done; done
printf '%q ' "$@" > $B/cmd
cat > $B/inner.sh <<INNER
set -u
ip link set lo up; ip addr add $NS_IP/32 dev lo
for p in $PORTS; do socat TCP-LISTEN:\$p,bind=0.0.0.0,fork,reuseaddr UNIX-CONNECT:$B/\$p.sock 2>/dev/null & done
for p in $PORTS; do for _ in \$(seq 50); do [ -n "\$(ss -Hltn "sport = :\$p" 2>/dev/null)" ] && break; sleep 0.1; done; done
cd "$WD"
eval "\$(cat $B/cmd)"
INNER
# In the background + wait, so a TERM (timeout, Ctrl-C) reaches the trap at once; killing
# unshare kills the namespace's first process and with it everything inside.
unshare -rnpf --kill-child bash $B/inner.sh <&0 & upid=$!
wait $upid; rc=$?
upid=
exit $rc
