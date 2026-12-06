#!/usr/bin/env bash
# Exercise pieces of the installers (deploy/deploy.sh, deploy/deploy-arch.sh) and
# deploy/update.sh against throwaway fixtures. Never touches the host: the firewall
# cases run inside a private user + network namespace (`unshare -rn`), everything else
# in a temp directory.
#
# Run: bash scripts/test-deploy-installers.sh
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLERS=(deploy.sh deploy-arch.sh)

# ── Inside the namespace: one firewall scenario, results as "R <key> <value>" lines ──
if [[ "${1:-}" == --netns ]]; then
    installer=$2; scenario=$3
    ok()   { echo "  OK: $*"; }
    warn() { echo "  WARN: $*"; }
    DIM=''; NC=''
    eval "$(sed -n '/^open_firewall() {/,/^}/p' "$REPO/deploy/$installer")"
    ip link set lo up
    python3 -I -c '
import socket, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 443)); s.listen(16)
def loop():
    while True:
        c, _ = s.accept(); c.close()
threading.Thread(target=loop, daemon=True).start()
time.sleep(60)' &
    srv=$!
    sleep 0.4
    probe() {   # probe <source address> → open | closed
        python3 -I -c '
import socket, sys
c = socket.socket(); c.settimeout(1); c.bind((sys.argv[1], 0))
try:
    c.connect(("127.0.0.1", 443)); print("open")
except Exception:
    print("closed")' "$1"
    }
    nft_ours() { nft -a list ruleset 2>/dev/null | grep -c 'cryptirc-web'; }
    ipt_ours() { iptables -S INPUT 2>/dev/null | grep -c 'cryptirc-web'; }
    # Rule position (1-based, in listing order) of the first line matching $2 in chain $1.
    nft_pos() { nft list chain $1 2>/dev/null | grep -E '^\s+[a-z@]' | grep -nE -- "$2" | head -n1 | cut -d: -f1; }
    ipt_pos() { iptables -S INPUT | grep '^-A' | grep -nE -- "$1" | head -n1 | cut -d: -f1; }
    CROWDSEC='table ip crowdsec {
  set crowdsec-blacklists { type ipv4_addr; elements = { 127.0.0.2 } }
  chain crowdsec-chain {
    type filter hook input priority filter; policy accept;
    ip saddr @crowdsec-blacklists drop
  }
}'
    # Arch Linux's stock /etc/nftables.conf input chain (minus "iifname lo accept", so the
    # loopback probes below go through the real decision).
    ARCH='table inet filter {
  chain input {
    type filter hook input priority filter
    policy drop
    ct state invalid drop comment "early drop of invalid connections"
    ct state {established, related} accept comment "allow tracked connections"
    ip protocol icmp accept comment "allow icmp"
    meta l4proto ipv6-icmp accept comment "allow icmp v6"
    tcp dport ssh accept comment "allow sshd"
    pkttype host limit rate 5/second counter reject with icmpx type admin-prohibited
    counter
  }
}'
    INCHAIN='table inet filter {
  set ban { type ipv4_addr; elements = { 127.0.0.2 } }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state invalid drop
    ct state established,related accept
    ip saddr @ban counter drop
    tcp dport 22 accept
    udp dport 53 drop
    counter reject
  }
}'
    # The input chain hands everything to a chain that holds the ban and the general reject.
    DELEG='table inet filter {
  set ban { type ipv4_addr; elements = { 127.0.0.2 } }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    jump wan
  }
  chain wan {
    ip saddr @ban drop
    tcp dport 22 accept
    reject
  }
}'
    # Nested: input → a (bans 127.0.0.2, then jumps on) → b (bans 127.0.0.4, then rejects).
    NESTED='table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    jump a
  }
  chain a {
    ip saddr 127.0.0.2 drop
    tcp dport 22 accept
    jump b
  }
  chain b {
    ip saddr 127.0.0.4 drop
    reject
  }
}'
    # The jumped-to chain has no ban: the ban sits in the input chain, before the jump.
    NOBAN='table inet filter {
  set ban { type ipv4_addr; elements = { 127.0.0.2 } }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    ip saddr @ban drop
    jump wan
  }
  chain wan {
    tcp dport 22 accept
    reject
  }
}'
    # The jumped-to chain sends 127.0.0.4 back (return) to the input chain, which rejects too.
    RETURN='table inet filter {
  set ban { type ipv4_addr; elements = { 127.0.0.2 } }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    jump wan
    reject
  }
  chain wan {
    ip saddr @ban drop
    ip saddr 127.0.0.4 return
    reject
  }
}'
    # A verdict map keyed by protocol (VM), then a ban and the general reject in the input chain.
    VMAP='table inet filter {
  set ban { type ipv4_addr; elements = { 127.0.0.2 } }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    VM
    ip saddr @ban drop
    reject
  }
  chain t {
    ip saddr @ban drop
    reject
  }
  chain u {
    reject
  }
}'
    SHARE_NFT() { nft add chain inet filter forward '{ type filter hook forward priority 0; policy accept; }'; nft add rule inet filter forward jump wan; }
    OLD_NFT() { nft insert rule "$@" tcp dport '{ 80, 443 }' ct state new accept comment '"cryptirc-web"'; }
    SPEC=(-p tcp -m multiport --dports 80,443 -m comment --comment cryptirc-web -j ACCEPT)
    # INPUT hands everything to MYFILTER, which holds the ban and the general REJECT.
    MYF() {
        iptables -N MYFILTER
        iptables -A MYFILTER -s 127.0.0.2/32 -j DROP
        iptables -A MYFILTER -p tcp --dport 22 -j ACCEPT
        iptables -A MYFILTER -j REJECT
        iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A INPUT -j MYFILTER
    }
    nft_in()  { nft list chain $1 2>/dev/null | grep -c 'cryptirc-web'; }
    ipt_in()  { iptables -S "$1" 2>/dev/null | grep -c 'cryptirc-web'; }
    ipt_all() { iptables -S 2>/dev/null | grep -c 'cryptirc-web'; }
    ipt_at()  { iptables -S "$1" | grep '^-A' | grep -nE -- "$2" | head -n1 | cut -d: -f1; }
    nft_snap() { nft -a -s list ruleset; }
    ipt_snap() { iptables -S; ip6tables -S; }
    x4() { echo "R $1_x4 $(probe 127.0.0.4)"; }
    F2B() {
        iptables -N f2b-web; iptables -A f2b-web -s 127.0.0.2 -j REJECT; iptables -A f2b-web -j RETURN
        iptables -A INPUT -p tcp -m multiport --dports 80,443 -j f2b-web
        iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A INPUT -p tcp --dport 22 -j ACCEPT
        iptables -P INPUT DROP
    }
    before() { echo "R before_banned $(probe 127.0.0.2)"; echo "R before_other $(probe 127.0.0.3)"; }
    after()  { echo "R banned $(probe 127.0.0.2)"; echo "R other $(probe 127.0.0.3)"; }
    # Under the installers' own shell options; the exit status is reported (fw_rc).
    FWLOG="$(mktemp)"
    run_fw() { ( set -euo pipefail; open_firewall ) >"$FWLOG" 2>&1; echo "R fw_rc $?"; sed 's/^/    | /' "$FWLOG"; }
    # again <snapshot> [<key prefix>]: one more run — its status, whether it changed anything,
    # whether it moved anything, and the warnings it gave about shared chains.
    again() {
        local a b p="${2:-}"; a="$($1)"
        ( set -euo pipefail; open_firewall ) >"$FWLOG" 2>&1; echo "R ${p}fw_rc2 $?"
        b="$($1)"; echo "R ${p}same $([[ "$a" == "$b" ]] && echo yes || echo no)"
        echo "R ${p}moved2 $(grep -c 'Moved' "$FWLOG")"
        echo "R ${p}left $(grep -c 'was left as it is' "$FWLOG")"
        echo "R ${p}note $(grep -c 'do NOT cover' "$FWLOG")"
    }
    # manual: run the commands the last run's warning gave, as the operator would ("R manual <failed> <run>").
    manual() {
        local l n=0 f=0
        while read -r l; do n=$((n + 1)); eval "$l" || f=$((f + 1)); done \
            < <(grep -E '^\s+(nft (insert|delete) rule|ip6?tables -[ID] )' "$FWLOG")
        echo "R manual $f $n"
    }
    case "$scenario" in
        nft-bantable)        nft -f - <<<"$CROWDSEC"; before; run_fw; after
                             echo "R ours $(nft_ours)" ;;
        nft-bantable-old)    nft -f - <<<"$CROWDSEC"; OLD_NFT ip crowdsec crowdsec-chain; before; run_fw; after
                             echo "R ours $(nft_ours)" ;;
        nft-arch)            nft -f - <<<"$CROWDSEC"; nft -f - <<<"$ARCH"; before; run_fw; after
                             echo "R ours $(nft_ours)"
                             echo "R in_bantable $(nft list table ip crowdsec | grep -c cryptirc-web)"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R ssh_pos $(nft_pos 'inet filter input' 'dport 22 accept')"
                             echo "R reject_pos $(nft_pos 'inet filter input' 'reject')" ;;
        nft-inchain)         nft -f - <<<"$INCHAIN"; before; run_fw; after; run_fw >/dev/null; after
                             echo "R ours $(nft_ours)"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter input' '@ban')"
                             echo "R reject_pos $(nft_pos 'inet filter input' 'counter packets [0-9]+ bytes [0-9]+ reject')" ;;
        nft-inchain-old)     nft -f - <<<"$INCHAIN"; OLD_NFT inet filter input; before; run_fw; after
                             echo "R ours $(nft_ours)"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter input' '@ban')" ;;
        nft-jump)            nft -f - <<<'table inet filter {
  chain input { type filter hook input priority 0; policy accept; ct state established,related accept; jump wan; }
  chain wan { tcp dport 22 accept; counter drop; }
}'
                             before; run_fw; after; echo "R ours $(nft_ours)" ;;
        nft-open)            nft -f - <<<'table inet filter { chain input { type filter hook input priority 0; policy accept; tcp dport 25 drop; } }'
                             before; run_fw; after; echo "R ours $(nft_ours)" ;;
        ipt-f2b)             F2B; before; run_fw; after; run_fw >/dev/null; after
                             echo "R ours $(ipt_ours)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R f2b_pos $(ipt_pos 'f2b-web')" ;;
        ipt-f2b-old)         F2B; iptables -I INPUT 1 "${SPEC[@]}"; before; run_fw; after
                             echo "R ours $(ipt_ours)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R f2b_pos $(ipt_pos 'f2b-web')" ;;
        ipt-reject)          iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
                             iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                             iptables -A INPUT -s 127.0.0.2/32 -j DROP
                             iptables -A INPUT -p tcp --dport 22 -j ACCEPT
                             iptables -A INPUT -p udp --dport 53 -j DROP
                             iptables -A INPUT -j REJECT --reject-with icmp-port-unreachable
                             before; run_fw; after
                             echo "R ours $(ipt_ours)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R ban_pos $(ipt_pos '127.0.0.2')"
                             echo "R reject_pos $(ipt_pos '-j REJECT')" ;;
        nft-deleg)           nft -f - <<<"$DELEG"; before; run_fw; after; again nft_snap
                             echo "R ours $(nft_ours)"
                             echo "R ours_sub $(nft_in 'inet filter wan')"
                             echo "R ours_pos $(nft_pos 'inet filter wan' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter wan' '@ban')"
                             echo "R reject_pos $(nft_pos 'inet filter wan' '^\s+reject')" ;;
        nft-deleg-nested)    nft -f - <<<"$NESTED"; before; x4 before; run_fw; after; x4 after; again nft_snap
                             echo "R ours $(nft_ours)"
                             echo "R ours_b $(nft_in 'inet filter b')"
                             echo "R ours_pos $(nft_pos 'inet filter b' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter b' '127.0.0.4')"
                             echo "R reject_pos $(nft_pos 'inet filter b' '^\s+reject')" ;;
        nft-deleg-shared)    nft -f - <<<"$DELEG"; SHARE_NFT; before; run_fw; after; again nft_snap
                             echo "R ours $(nft_ours)"
                             echo "R ours_sub $(nft_in 'inet filter wan')"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R jump_pos $(nft_pos 'inet filter input' 'jump wan')"
                             manual   # the steps the warning gives
                             echo "R m_banned $(probe 127.0.0.2)"; echo "R m_other $(probe 127.0.0.3)"
                             echo "R m_ours_sub $(nft_in 'inet filter wan')"; echo "R m_ours_input $(nft_in 'inet filter input')"
                             again nft_snap m_ ;;
        nft-deleg-shared-old) nft -f - <<<"${DELEG/jump wan/ip saddr 127.0.0.4 drop; jump wan}"; SHARE_NFT; OLD_NFT inet filter input
                             before; x4 before; run_fw; after; x4 after
                             echo "R ours $(nft_ours)"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter input' '127.0.0.4')"
                             echo "R jump_pos $(nft_pos 'inet filter input' 'jump wan')" ;;
        nft-deleg-noban)     nft -f - <<<"$NOBAN"; before; run_fw; after; again nft_snap
                             echo "R ours $(nft_ours)"
                             echo "R ours_sub $(nft_in 'inet filter wan')"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter input' '@ban')"
                             echo "R jump_pos $(nft_pos 'inet filter input' 'jump wan')" ;;
        nft-deleg-old)       nft -f - <<<"$DELEG"; OLD_NFT inet filter input; before; run_fw; after; again nft_snap
                             echo "R ours $(nft_ours)"
                             echo "R ours_input $(nft_in 'inet filter input')"
                             echo "R ours_sub $(nft_in 'inet filter wan')"
                             echo "R ours_pos $(nft_pos 'inet filter wan' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter wan' '@ban')" ;;
        nft-deleg-return)    nft -f - <<<"$RETURN"; before; x4 before; run_fw; after; x4 after; again nft_snap
                             echo "R ours_sub $(nft_in 'inet filter wan')"
                             echo "R ours_input $(nft_in 'inet filter input')"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R jump_pos $(nft_pos 'inet filter input' 'jump wan')"
                             echo "R reject_pos $(nft_pos 'inet filter input' '^\s+reject')" ;;
        nft-deleg-sshban)    nft -f - <<<"${DELEG/ip saddr @ban drop/ip saddr @ban tcp dport 22 drop}"; SHARE_NFT; before; run_fw; after
                             echo "R ours $(nft_ours)"
                             echo "R ours_sub $(nft_in 'inet filter wan')"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R jump_pos $(nft_pos 'inet filter input' 'jump wan')" ;;
        ipt-deleg)           MYF; before; run_fw; after; again ipt_snap
                             echo "R ours $(ipt_all)"
                             echo "R ours_sub $(ipt_in MYFILTER)"
                             echo "R ours_pos $(ipt_at MYFILTER cryptirc-web)"
                             echo "R ban_pos $(ipt_at MYFILTER '127.0.0.2')"
                             echo "R reject_pos $(ipt_at MYFILTER '-j REJECT')" ;;
        ipt-deleg-nested)    iptables -N A; iptables -N B
                             iptables -A B -s 127.0.0.4/32 -j DROP; iptables -A B -j REJECT
                             iptables -A A -s 127.0.0.2/32 -j DROP; iptables -A A -p tcp --dport 22 -j ACCEPT; iptables -A A -j B
                             iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; iptables -A INPUT -j A
                             iptables -P INPUT DROP
                             before; x4 before; run_fw; after; x4 after; again ipt_snap
                             echo "R ours $(ipt_all)"
                             echo "R ours_b $(ipt_in B)"
                             echo "R ours_pos $(ipt_at B cryptirc-web)"
                             echo "R ban_pos $(ipt_at B '127.0.0.4')"
                             echo "R reject_pos $(ipt_at B '-j REJECT')" ;;
        ipt-deleg-shared)    MYF; iptables -A FORWARD -j MYFILTER; before; run_fw; after; again ipt_snap
                             echo "R ours $(ipt_all)"
                             echo "R ours_sub $(ipt_in MYFILTER)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R jump_pos $(ipt_pos '-j MYFILTER')"
                             manual   # the steps the warning gives
                             echo "R m_banned $(probe 127.0.0.2)"; echo "R m_other $(probe 127.0.0.3)"
                             echo "R m_ours_sub $(ipt_in MYFILTER)"; echo "R m_ours_input $(ipt_in INPUT)"
                             again ipt_snap m_ ;;
        ipt-deleg-shared-old) MYF; iptables -A FORWARD -j MYFILTER; iptables -I INPUT 2 -s 127.0.0.4/32 -j DROP; iptables -I INPUT 1 "${SPEC[@]}"
                             before; x4 before; run_fw; after; x4 after
                             echo "R ours $(ipt_all)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R ban_pos $(ipt_pos '127.0.0.4')"
                             echo "R jump_pos $(ipt_pos '-j MYFILTER')" ;;
        ipt-deleg-noban)     iptables -N MYFILTER; iptables -A MYFILTER -p tcp --dport 22 -j ACCEPT; iptables -A MYFILTER -j REJECT
                             iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                             iptables -A INPUT -s 127.0.0.2/32 -j DROP; iptables -A INPUT -j MYFILTER
                             before; run_fw; after; again ipt_snap
                             echo "R ours $(ipt_all)"
                             echo "R ours_sub $(ipt_in MYFILTER)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R ban_pos $(ipt_pos '127.0.0.2')"
                             echo "R jump_pos $(ipt_pos '-j MYFILTER')" ;;
        ipt-deleg-old)       MYF; iptables -I INPUT 1 "${SPEC[@]}"; before; run_fw; after; again ipt_snap
                             echo "R ours $(ipt_all)"
                             echo "R ours_input $(ipt_in INPUT)"
                             echo "R ours_sub $(ipt_in MYFILTER)"
                             echo "R ours_pos $(ipt_at MYFILTER cryptirc-web)"
                             echo "R ban_pos $(ipt_at MYFILTER '127.0.0.2')" ;;
        ipt-deleg-return)    iptables -N MYFILTER
                             iptables -A MYFILTER -s 127.0.0.2/32 -j DROP; iptables -A MYFILTER -s 127.0.0.4/32 -j RETURN; iptables -A MYFILTER -j REJECT
                             iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                             iptables -A INPUT -j MYFILTER; iptables -A INPUT -j REJECT
                             before; x4 before; run_fw; after; x4 after; again ipt_snap
                             echo "R ours_sub $(ipt_in MYFILTER)"
                             echo "R ours_input $(ipt_in INPUT)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R jump_pos $(ipt_pos '-j MYFILTER')"
                             echo "R reject_pos $(ipt_pos '-j REJECT')" ;;
        ipt-deleg-sshban)    iptables -N MYFILTER
                             iptables -A MYFILTER -s 127.0.0.2/32 -p tcp --dport 22 -j DROP; iptables -A MYFILTER -j REJECT
                             iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; iptables -A INPUT -j MYFILTER
                             iptables -A FORWARD -j MYFILTER
                             before; run_fw; after
                             echo "R ours $(ipt_all)"
                             echo "R ours_sub $(ipt_in MYFILTER)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R jump_pos $(ipt_pos '-j MYFILTER')" ;;
        nft-vmap-tcp)        nft -f - <<<"${VMAP/VM/meta l4proto vmap { tcp : jump t, udp : jump u \}}"; before; run_fw; after
                             echo "R ours_sub $(nft_in 'inet filter t')"
                             echo "R ours_pos $(nft_pos 'inet filter t' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter t' '@ban')"
                             echo "R reject_pos $(nft_pos 'inet filter t' '^\s+reject')" ;;
        nft-vmap-*)          case ${scenario#nft-vmap-} in
                                 l4proto) vm='meta l4proto vmap { udp : jump u }' ;;
                                 ipproto) vm='ip protocol vmap { 17 : jump u }' ;;
                                 nexthdr) vm='ip6 nexthdr vmap { udp : jump u }' ;;
                             esac
                             nft -f - <<<"${VMAP/VM/$vm}"; before; run_fw; after
                             echo "R ours $(nft_ours)"
                             echo "R ours_pos $(nft_pos 'inet filter input' cryptirc-web)"
                             echo "R ban_pos $(nft_pos 'inet filter input' '@ban')"
                             echo "R reject_pos $(nft_pos 'inet filter input' '^\s+reject')" ;;
        ipt-protodispatch)   iptables -N U; iptables -A U -j REJECT
                             iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                             iptables -A INPUT -p udp -j U; iptables -A INPUT -s 127.0.0.2/32 -j DROP; iptables -A INPUT -j REJECT
                             before; run_fw; after
                             echo "R ours $(ipt_all)"
                             echo "R ours_pos $(ipt_pos cryptirc-web)"
                             echo "R ban_pos $(ipt_pos '127.0.0.2')"
                             echo "R reject_pos $(ipt_pos '-j REJECT')" ;;
    esac
    kill "$srv" 2>/dev/null; rm -f "$FWLOG"
    exit 0
fi

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s\n     %s\n' "$1" "${2:-}"; }
check(){ if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2] want [$3]"; fi; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

echo "── open_firewall: ban rules keep applying to 80/443 ───────────────"
fw_one="$(sed -n '/^open_firewall() {/,/^}/p' "$REPO/deploy/deploy.sh")"
check "both installers carry the same open_firewall" "$(sed -n '/^open_firewall() {/,/^}/p' "$REPO/deploy/deploy-arch.sh")" "$fw_one"

# Test the installer against captured listing shapes with no firewall tools on PATH.
mkdir "$TMP/fw-bin"
for tool in python3 cat; do ln -s "$(command -v "$tool")" "$TMP/fw-bin/$tool"; done
cat > "$TMP/nft-listing" <<'EOF'
{"nftables":[
  {"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"drop"}},
  {"chain":{"family":"inet","table":"filter","name":"policy"}},
  {"rule":{"family":"inet","table":"filter","chain":"input","handle":1,"comment":"cryptirc-web","expr":[{"accept":null}]}},
  {"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"jump":{"target":"policy"}}]}},
  {"rule":{"family":"inet","table":"filter","chain":"policy","handle":3,"expr":[{"match":{"left":{"payload":{"protocol":"ip","field":"saddr"}},"op":"==","right":"192.0.2.1"}},{"drop":null}]}},
  {"rule":{"family":"inet","table":"filter","chain":"policy","handle":4,"expr":[{"reject":null}]}}
]}
EOF
cat > "$TMP/ipt-listing" <<'EOF'
-P INPUT DROP
-N policy
-A INPUT -p tcp -m multiport --dports 80,443 -m comment --comment cryptirc-web -j ACCEPT
-A INPUT -j policy
-A policy -s 192.0.2.1/32 -j DROP
-A policy -j REJECT
EOF
cat > "$TMP/mock-firewall" <<'EOF'
#!/bin/bash
case "$1" in
    -j) cat "$NFT_LISTING" ;;
    -S) cat "$IPT_LISTING" ;;
    *)
        printf '%s\n' "$*" >> "$MUTATIONS"
        case "$1" in
            -e|-I|-A)
                if [[ "$INSERT_FAIL" == true ]]; then exit 1; fi
                if [[ "$1" == -e ]]; then printf '%s\n' '# handle 999'; fi ;;
        esac ;;
esac
EOF
chmod +x "$TMP/mock-firewall"
mock_firewall() {
    local backend=$1 failed=$2
    : > "$TMP/mutations"
    ln -s "$TMP/mock-firewall" "$TMP/fw-bin/$backend"
    MOCK_OUT="$(
        set -e
        export PATH="$TMP/fw-bin" NFT_LISTING="$TMP/nft-listing" IPT_LISTING="$TMP/ipt-listing"
        export MUTATIONS="$TMP/mutations" INSERT_FAIL="$failed"
        DIM='' NC=''
        ok() { printf '%s\n' "$*"; }
        warn() { printf '%s\n' "$*"; }
        eval "$fw_one"
        open_firewall
    )"
    unlink "$TMP/fw-bin/$backend"
    MOCK_MUTATIONS=$(cat "$TMP/mutations")
}
mock_firewall nft true
expected_nft='-e -a insert rule inet filter policy position 4 tcp dport { 80, 443 } ct state new accept comment "cryptirc-web"'
check "nft: a rejected child insertion leaves the existing opening in place" "$MOCK_MUTATIONS" "$expected_nft"
if [[ "$MOCK_OUT" == *"could not install"* && "$MOCK_OUT" != *"nothing to open"* ]]; then
    ok "nft: the installer reports the failed opening"
else
    bad "nft: the installer reports the failed opening" "$MOCK_OUT"
fi
mock_firewall iptables true
expected_ipt='-I policy 2 -p tcp -m multiport --dports 80,443 -m comment --comment cryptirc-web -j ACCEPT'
check "iptables: a rejected child insertion leaves the existing opening in place" "$MOCK_MUTATIONS" "$expected_ipt"
if [[ "$MOCK_OUT" == *"could not install"* && "$MOCK_OUT" != *"nothing to open"* ]]; then
    ok "iptables: the installer reports the failed opening"
else
    bad "iptables: the installer reports the failed opening" "$MOCK_OUT"
fi
mock_firewall nft false
check "nft: successful replacement precedes removal" "$MOCK_MUTATIONS" "$expected_nft"$'\ndelete rule inet filter input handle 1'
mock_firewall iptables false
check "iptables: successful replacement precedes removal" "$MOCK_MUTATIONS" "$expected_ipt"$'\n-D INPUT -p tcp -m multiport --dports 80,443 -m comment --comment cryptirc-web -j ACCEPT'

python3 -I - "$TMP/nft-listing" <<'PY'
import json
from pathlib import Path
import sys

listing = Path(sys.argv[1])
data = json.loads(listing.read_text())
data["nftables"].extend([
    {"chain": {"family": "inet", "table": "filter", "name": "forward", "hook": "forward"}},
    {"rule": {"family": "inet", "table": "filter", "chain": "forward", "handle": 5,
              "expr": [{"jump": {"target": "policy"}}]}},
])
listing.write_text(json.dumps(data))
PY
printf '%s\n' '-P FORWARD ACCEPT' '-A FORWARD -j policy' >> "$TMP/ipt-listing"
mock_firewall nft false
check "nft: an existing opening before a shared chain stays in place" "$MOCK_MUTATIONS" ""
if [[ "$MOCK_OUT" == *"nft insert rule inet filter policy position 4 "* &&
      "$MOCK_OUT" == *"nft delete rule inet filter input handle 1"* ]]; then
    ok "nft: shared-chain warning identifies both manual operations"
else
    bad "nft: shared-chain warning identifies both manual operations" "$MOCK_OUT"
fi
mock_firewall iptables false
check "iptables: an existing opening before a shared chain stays in place" "$MOCK_MUTATIONS" ""
if [[ "$MOCK_OUT" == *"iptables $expected_ipt"* && "$MOCK_OUT" == *"iptables -D INPUT -p tcp "* ]]; then
    ok "iptables: shared-chain warning identifies both manual operations"
else
    bad "iptables: shared-chain warning identifies both manual operations" "$MOCK_OUT"
fi

cat > "$TMP/nft-listing" <<'EOF'
{"nftables":[
  {"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"drop"}},
  {"chain":{"family":"inet","table":"filter","name":"dns"}},
  {"rule":{"family":"inet","table":"filter","chain":"input","handle":1,"expr":[{"vmap":{"key":{"payload":{"protocol":"udp","field":"dport"}},"data":{"set":[[443,{"jump":{"target":"dns"}}]]}}}]}},
  {"rule":{"family":"inet","table":"filter","chain":"input","handle":2,"expr":[{"match":{"left":{"payload":{"protocol":"ip","field":"saddr"}},"op":"==","right":"192.0.2.1"}},{"drop":null}]}},
  {"rule":{"family":"inet","table":"filter","chain":"input","handle":3,"expr":[{"reject":null}]}},
  {"rule":{"family":"inet","table":"filter","chain":"dns","handle":4,"expr":[{"reject":null}]}}
]}
EOF
mock_firewall nft false
check "nft: an unrelated UDP port map leaves the input policy ahead of the TCP opening" "$MOCK_MUTATIONS" \
    '-e -a insert rule inet filter input position 3 tcp dport { 80, 443 } ct state new accept comment "cryptirc-web"'

if ! command -v unshare >/dev/null || ! command -v nft >/dev/null || ! command -v iptables >/dev/null \
   || ! unshare -rn true 2>/dev/null; then
    echo "  SKIP firewall cases: needs unshare (unprivileged user namespaces), nft and iptables"
else
    for inst in "${INSTALLERS[@]}"; do
        declare -A R=()
        scen() {   # scen <scenario>: run it, fill R[]
            local out k v
            R=()
            out="$(timeout 120 unshare -rn bash "$REPO/scripts/test-deploy-installers.sh" --netns "$inst" "$1" 2>&1)"
            while read -r _ k v; do R[$k]="$v"; done < <(grep '^R ' <<<"$out")
            LAST_OUT="$out"
            check "$inst $1: open_firewall finishes under set -euo pipefail" "${R[fw_rc]:-}" 0
        }
        scen nft-bantable
        check "$inst nft: CrowdSec-style ban table — banned address stays blocked" "${R[banned]:-}" closed
        check "$inst nft: CrowdSec-style ban table — no rule added to the ban table" "${R[ours]:-}" 0
        [[ "$LAST_OUT" == *"nothing to open"* ]] && ok "$inst nft: ban table alone needs no opening" || bad "$inst nft: ban table alone" "$LAST_OUT"
        scen nft-bantable-old
        check "$inst nft: an older installer's accept in the ban table — bypass reproduced first" "${R[before_banned]:-}" open
        check "$inst nft: … and removed again: banned address blocked" "${R[banned]:-}" closed
        check "$inst nft: … no CryptIRC rule left in the ban table" "${R[ours]:-}" 0
        scen nft-arch
        check "$inst nft: Arch default-deny + CrowdSec — 443 was closed" "${R[before_other]:-}" closed
        check "$inst nft: Arch default-deny + CrowdSec — 443 open for everyone else" "${R[other]:-}" open
        check "$inst nft: Arch default-deny + CrowdSec — banned address still blocked" "${R[banned]:-}" closed
        check "$inst nft: Arch default-deny — nothing added to the CrowdSec table" "${R[in_bantable]:-}" 0
        check "$inst nft: Arch default-deny — exactly one CryptIRC rule" "${R[ours]:-}" 1
        (( ${R[ours_pos]:-0} > ${R[ssh_pos]:-99} && ${R[ours_pos]:-99} < ${R[reject_pos]:-0} )) \
            && ok "$inst nft: Arch default-deny — accept sits right before the rate-limited reject" \
            || bad "$inst nft: Arch accept placement" "ours=${R[ours_pos]:-} ssh=${R[ssh_pos]:-} reject=${R[reject_pos]:-}"
        scen nft-inchain
        check "$inst nft: in-chain ban set + final reject — 443 open for everyone else" "${R[other]:-}" open
        check "$inst nft: in-chain ban set + final reject — banned address still blocked" "${R[banned]:-}" closed
        check "$inst nft: run twice — still exactly one CryptIRC rule" "${R[ours]:-}" 1
        (( ${R[ours_pos]:-0} > ${R[ban_pos]:-99} && ${R[ours_pos]:-99} < ${R[reject_pos]:-0} )) \
            && ok "$inst nft: in-chain — accept between the ban and the final reject" \
            || bad "$inst nft: in-chain placement" "ours=${R[ours_pos]:-} ban=${R[ban_pos]:-} reject=${R[reject_pos]:-}"
        scen nft-inchain-old
        check "$inst nft: older top-of-chain accept — bypass reproduced first" "${R[before_banned]:-}" open
        check "$inst nft: … moved below the ban: banned address blocked" "${R[banned]:-}" closed
        check "$inst nft: … 443 still open for everyone else" "${R[other]:-}" open
        check "$inst nft: … one CryptIRC rule left" "${R[ours]:-}" 1
        (( ${R[ours_pos]:-0} > ${R[ban_pos]:-99} )) && ok "$inst nft: … and it is below the ban" || bad "$inst nft: moved below the ban" "ours=${R[ours_pos]:-} ban=${R[ban_pos]:-}"
        [[ "$LAST_OUT" == *"Moved CryptIRC's earlier 80/443 rule"* ]] && ok "$inst nft: the move is reported" || bad "$inst nft: the move is reported" "$LAST_OUT"
        scen nft-jump
        check "$inst nft: catch-all drop in a jumped-to chain — 443 was closed" "${R[before_other]:-}" closed
        check "$inst nft: catch-all drop in a jumped-to chain — 443 opened" "${R[other]:-}" open
        scen nft-open
        check "$inst nft: chain that only drops port 25 — 443 already open" "${R[before_other]:-}" open
        check "$inst nft: chain that only drops port 25 — nothing added" "${R[ours]:-}" 0
        scen ipt-f2b
        check "$inst iptables: fail2ban jump + policy DROP — 443 was closed" "${R[before_other]:-}" closed
        check "$inst iptables: fail2ban jump + policy DROP — 443 open for everyone else" "${R[other]:-}" open
        check "$inst iptables: fail2ban jump + policy DROP — banned address still rejected" "${R[banned]:-}" closed
        check "$inst iptables: run twice — still exactly one CryptIRC rule" "${R[ours]:-}" 1
        (( ${R[ours_pos]:-0} > ${R[f2b_pos]:-99} )) && ok "$inst iptables: accept comes after the fail2ban jump" || bad "$inst iptables: placement after f2b" "ours=${R[ours_pos]:-} f2b=${R[f2b_pos]:-}"
        scen ipt-f2b-old
        check "$inst iptables: older INPUT-1 accept — bypass reproduced first" "${R[before_banned]:-}" open
        check "$inst iptables: … moved: banned address rejected again" "${R[banned]:-}" closed
        check "$inst iptables: … 443 still open for everyone else" "${R[other]:-}" open
        check "$inst iptables: … one CryptIRC rule left" "${R[ours]:-}" 1
        (( ${R[ours_pos]:-0} > ${R[f2b_pos]:-99} )) && ok "$inst iptables: … after the fail2ban jump" || bad "$inst iptables: moved after f2b" "ours=${R[ours_pos]:-} f2b=${R[f2b_pos]:-}"
        scen ipt-reject
        check "$inst iptables: ban + final REJECT — 443 was closed" "${R[before_other]:-}" closed
        check "$inst iptables: ban + final REJECT — 443 open for everyone else" "${R[other]:-}" open
        check "$inst iptables: ban + final REJECT — banned address still dropped" "${R[banned]:-}" closed
        (( ${R[ours_pos]:-0} > ${R[ban_pos]:-99} && ${R[ours_pos]:-99} < ${R[reject_pos]:-0} )) \
            && ok "$inst iptables: accept between the ban and the final REJECT" \
            || bad "$inst iptables: placement before REJECT" "ours=${R[ours_pos]:-} ban=${R[ban_pos]:-} reject=${R[reject_pos]:-}"
        # Jumped-to chains holding ban rules and the general reject (R3-10).
        between() {   # between <label> <what is before>: ours_pos after R[<what>] and before reject_pos
            (( ${R[ours_pos]:-0} > ${R[$2]:-99} && ${R[ours_pos]:-99} < ${R[reject_pos]:-0} )) && ok "$1" \
                || bad "$1" "ours=${R[ours_pos]:-} $2=${R[$2]:-} reject=${R[reject_pos]:-}"
        }
        rerun() {     # rerun <label>: the second run changed nothing
            check "$1 — run again: finishes under set -euo pipefail" "${R[fw_rc2]:-}" 0
            check "$1 — run again: ruleset unchanged" "${R[same]:-}" yes
            check "$1 — run again: nothing moved" "${R[moved2]:-}" 0
        }
        for fw in nft ipt; do
            [[ $fw == nft ]] && L="$inst nft" || L="$inst iptables"
            [[ $fw == nft ]] && MY=wan || MY=MYFILTER
            scen $fw-deleg
            check "$L: ban + reject in a jumped-to chain — 443 was closed" "${R[before_other]:-}" closed
            check "$L: ban + reject in a jumped-to chain — 443 open for everyone else" "${R[other]:-}" open
            check "$L: ban + reject in a jumped-to chain — banned address still blocked" "${R[banned]:-}" closed
            check "$L: … exactly one CryptIRC rule, in $MY" "${R[ours]:-}/${R[ours_sub]:-}" 1/1
            between "$L: … between the ban and the reject in $MY" ban_pos
            rerun "$L: jumped-to chain"
            scen $fw-deleg-nested
            check "$L: nested jumps — 443 was closed" "${R[before_other]:-}" closed
            check "$L: nested jumps — 443 open for everyone else" "${R[other]:-}" open
            check "$L: nested jumps — address banned in the middle chain still blocked" "${R[banned]:-}" closed
            check "$L: nested jumps — address banned in the innermost chain still blocked" "${R[after_x4]:-}" closed
            check "$L: … exactly one CryptIRC rule, in the innermost chain" "${R[ours]:-}/${R[ours_b]:-}" 1/1
            between "$L: … between its ban and its reject" ban_pos
            rerun "$L: nested jumps"
            scen $fw-deleg-shared
            check "$L: jumped-to chain also used by another hook — 443 still opened" "${R[other]:-}" open
            check "$L: … one CryptIRC rule, before the jump, none in $MY" "${R[ours]:-}/${R[ours_sub]:-}" 1/0
            (( ${R[ours_pos]:-99} < ${R[jump_pos]:-0} )) && ok "$L: … right before the jump, as before this fix" \
                || bad "$L: shared placement" "ours=${R[ours_pos]:-} jump=${R[jump_pos]:-}"
            check "$L: … so, as before this fix, the bans in $MY do not cover 443 (the warning says so)" "${R[banned]:-}" open
            if [[ $fw == nft ]]; then
                want='nftables inet filter input: ban rules behind its jump do NOT cover ports 80/443 — chain forward (hook forward) also jumps to wan'
                cmds="nft insert rule inet filter wan position [0-9]+ tcp dport '\{ 80, 443 \}' ct state new accept comment '\"cryptirc-web\"'.*nft delete rule inet filter input handle [0-9]+"
                listed='Opened ports 80 and 443 (nftables inet filter input)'
            else
                want='iptables INPUT: ban rules behind its jump do NOT cover ports 80/443 — FORWARD also jumps to MYFILTER'
                cmds='iptables -I MYFILTER 3 -p tcp -m multiport --dports 80,443 -m comment --comment cryptirc-web -j ACCEPT.*iptables -D INPUT -p tcp -m multiport --dports 80,443 -m comment --comment cryptirc-web -j ACCEPT'
                listed='Opened ports 80 and 443 (iptables INPUT)'
            fi
            [[ "$LAST_OUT" == *"$want"* ]] && ok "$L: … warning names the chains and why the bans there do not cover 80/443" || bad "$L: shared-chain warning" "$LAST_OUT"
            [[ "$(tr '\n' ' ' <<<"$LAST_OUT")" =~ $cmds ]] && ok "$L: … and gives the rule to add (with its position) and the delete command" || bad "$L: manual steps" "$LAST_OUT"
            [[ "$LAST_OUT" == *"$listed"* ]] && ok "$L: … the path is listed as opened" || bad "$L: shared: opened summary" "$LAST_OUT"
            rerun "$L: shared jumped-to chain"
            check "$L: … following the warning's steps: both commands succeed" "${R[manual]:-}" "0 2"
            check "$L: … then the banned address is blocked" "${R[m_banned]:-}" closed
            check "$L: … then 443 is open for everyone else" "${R[m_other]:-}" open
            check "$L: … then the rule is in $MY, none before the jump" "${R[m_ours_sub]:-}/${R[m_ours_input]:-}" 1/0
            check "$L: … run again after that: finishes under set -euo pipefail" "${R[m_fw_rc2]:-}" 0
            check "$L: … run again after that: ruleset unchanged" "${R[m_same]:-}" yes
            check "$L: … run again after that: the rule in the shared chain kept, with its warning, no other" "${R[m_left]:-}/${R[m_note]:-}" 1/0
            scen $fw-deleg-shared-old
            check "$L: shared jumped-to chain + older accept above a ban in the calling chain — bypass reproduced first" "${R[before_x4]:-}" open
            check "$L: … moved below that ban: it blocks again" "${R[after_x4]:-}" closed
            check "$L: … 443 still open for everyone else" "${R[other]:-}" open
            check "$L: … one CryptIRC rule" "${R[ours]:-}" 1
            (( ${R[ours_pos]:-0} > ${R[ban_pos]:-99} && ${R[ours_pos]:-99} < ${R[jump_pos]:-0} )) \
                && ok "$L: … between that ban and the jump" \
                || bad "$L: shared-old placement" "ours=${R[ours_pos]:-} ban=${R[ban_pos]:-} jump=${R[jump_pos]:-}"
            [[ "$LAST_OUT" == *"Moved CryptIRC's earlier 80/443 rule"* && "$LAST_OUT" == *"do NOT cover ports 80/443"* ]] \
                && ok "$L: … the move and the uncovered bans both reported" || bad "$L: shared-old report" "$LAST_OUT"
            scen $fw-deleg-noban
            check "$L: jumped-to chain without bans — 443 open for everyone else" "${R[other]:-}" open
            check "$L: jumped-to chain without bans — banned address still blocked" "${R[banned]:-}" closed
            check "$L: … one CryptIRC rule, none in $MY" "${R[ours]:-}/${R[ours_sub]:-}" 1/0
            (( ${R[ours_pos]:-0} > ${R[ban_pos]:-99} && ${R[ours_pos]:-99} < ${R[jump_pos]:-0} )) \
                && ok "$L: … right before the jump, as before (after the ban)" \
                || bad "$L: no-ban placement" "ours=${R[ours_pos]:-} ban=${R[ban_pos]:-} jump=${R[jump_pos]:-}"
            rerun "$L: jumped-to chain without bans"
            scen $fw-deleg-old
            check "$L: older accept before the jump — bypass reproduced first" "${R[before_banned]:-}" open
            check "$L: … moved: banned address blocked" "${R[banned]:-}" closed
            check "$L: … 443 still open for everyone else" "${R[other]:-}" open
            check "$L: … one CryptIRC rule, in $MY, none left before the jump" "${R[ours]:-}/${R[ours_input]:-}/${R[ours_sub]:-}" 1/0/1
            (( ${R[ours_pos]:-0} > ${R[ban_pos]:-99} )) && ok "$L: … below the ban in $MY" || bad "$L: moved below the delegated ban" "ours=${R[ours_pos]:-} ban=${R[ban_pos]:-}"
            [[ "$LAST_OUT" == *"Moved CryptIRC's earlier 80/443 rule"* ]] && ok "$L: … the move is reported" || bad "$L: delegated move reported" "$LAST_OUT"
            rerun "$L: older accept before the jump"
            scen $fw-deleg-return
            check "$L: jumped-to chain that returns some traffic — 443 open for everyone else" "${R[other]:-}" open
            check "$L: … banned address still blocked" "${R[banned]:-}" closed
            check "$L: … returned address was closed" "${R[before_x4]:-}" closed
            check "$L: … and is open through the accept after the jump" "${R[after_x4]:-}" open
            check "$L: … one CryptIRC rule in each chain" "${R[ours_sub]:-}/${R[ours_input]:-}" 1/1
            (( ${R[ours_pos]:-0} > ${R[jump_pos]:-99} && ${R[ours_pos]:-99} < ${R[reject_pos]:-0} )) \
                && ok "$L: … the second one between the jump and the reject" \
                || bad "$L: return placement" "ours=${R[ours_pos]:-} jump=${R[jump_pos]:-} reject=${R[reject_pos]:-}"
            rerun "$L: jumped-to chain that returns some traffic"
            scen $fw-deleg-sshban
            check "$L: shared jumped-to chain whose only ban is for port 22 — 443 opened" "${R[other]:-}" open
            check "$L: … one CryptIRC rule, none in $MY" "${R[ours]:-}/${R[ours_sub]:-}" 1/0
            (( ${R[ours_pos]:-99} < ${R[jump_pos]:-0} )) && ok "$L: … right before the jump, as before" \
                || bad "$L: port-22 ban placement" "ours=${R[ours_pos]:-} jump=${R[jump_pos]:-}"
            [[ "$LAST_OUT" != *"do NOT cover"* ]] && ok "$L: … no warning about uncovered bans" || bad "$L: port-22 ban: warning" "$LAST_OUT"
        done
        # Verdict maps keyed by protocol: only an entry that can be tcp applies to 80/443.
        for key in l4proto ipproto nexthdr; do
            scen nft-vmap-$key
            check "$inst nft: $key-keyed verdict map to a udp chain, then a ban — 443 was closed" "${R[before_other]:-}" closed
            check "$inst nft: … 443 open for everyone else" "${R[other]:-}" open
            check "$inst nft: … banned address still blocked" "${R[banned]:-}" closed
            check "$inst nft: … one CryptIRC rule" "${R[ours]:-}" 1
            between "$inst nft: … between the ban and the reject, not above the map" ban_pos
        done
        scen nft-vmap-tcp
        check "$inst nft: l4proto-keyed verdict map to a tcp chain with ban + reject — 443 open for everyone else" "${R[other]:-}" open
        check "$inst nft: … banned address still blocked" "${R[banned]:-}" closed
        check "$inst nft: … the accept went into the tcp chain" "${R[ours_sub]:-}" 1
        between "$inst nft: … between its ban and its reject" ban_pos
        scen ipt-protodispatch
        check "$inst iptables: -p udp jump to a rejecting chain, then a ban — 443 open for everyone else" "${R[other]:-}" open
        check "$inst iptables: … banned address still blocked" "${R[banned]:-}" closed
        check "$inst iptables: … one CryptIRC rule" "${R[ours]:-}" 1
        between "$inst iptables: … between the ban and the REJECT" ban_pos
        unset R
    done
fi

echo "── Caddy access log: preview URLs and signed media links redacted ───"
for inst in "${INSTALLERS[@]}"; do
    body="$(CADDY_CLIENT='{remote_host}' CADDY_GUEST_SKIP=log_skip bash -c "$(sed -n '/^caddy_site_body() {/,/^}/p' "$REPO/deploy/$inst"); caddy_site_body")"
    for k in token password url sig a; do
        grep -qE "^\s+replace $k REDACTED$" <<<"$body" && ok "$inst site redacts ?$k=" || bad "$inst site redacts ?$k=" "$body"
    done
    if command -v caddy >/dev/null; then
        printf 'https://203.0.113.10 {\n%s\n}\n' "$body" > "$TMP/site.caddy"
        caddy adapt --adapter caddyfile --config "$TMP/site.caddy" >/dev/null 2>"$TMP/adapt.err" \
            && ok "$inst site adapts with this Caddy ($(caddy version | cut -d' ' -f1))" || bad "$inst site adapts" "$(cat "$TMP/adapt.err")"
    fi
done

# (The awk program has lines of its own that start with "}": take everything up to the next function.)
redact() { bash -c "$(sed -n '/^_caddy_redact_awk() {/,/^_caddy_log_redaction() {/p' "$REPO/deploy/update.sh" | sed '$d'); _caddy_redact_awk" < "$1" 2>"$TMP/redact.err"; }
# 1) a log block with no format (0.5.7 installers / old INSTALL.md): the whole filter goes in.
cat > "$TMP/a.caddy" <<'EOF'
example.org {
    reverse_proxy 127.0.0.1:9001
    log {
        output file /var/log/caddy/cryptirc.log {
            roll_size 10mb
        }
    }
}
EOF
out="$(redact "$TMP/a.caddy")"
for k in token password url sig a; do
    grep -qE "^\s+replace $k REDACTED$" <<<"$out" && ok "update.sh: unfiltered log gets ?$k= redacted" || bad "update.sh: unfiltered log gets ?$k=" "$out"
done
# 2) the filter an older installer wrote (token + password only): the three keys are added.
cat > "$TMP/b.caddy" <<'EOF'
example.org {
    log {
        output file /var/log/caddy/cryptirc.log {
            roll_size 10mb
            roll_keep 5
        }
        # Keep one-time secrets out of the access log.
        format filter {
            request>uri query {
                replace token REDACTED
                replace password REDACTED
            }
            request>headers>Referer delete
        }
    }
}
EOF
out="$(redact "$TMP/b.caddy")"
for k in url sig a; do
    check "update.sh: an older installer's filter gets ?$k= added once" "$(grep -cE "^\s+replace $k REDACTED$" <<<"$out")" 1
done
check "update.sh: the older filter keeps token/password" "$(grep -cE '^\s+replace (token|password) REDACTED$' <<<"$out")" 2
check "update.sh: the added lines line up with the existing ones" \
    "$(grep -E 'replace (token|url) REDACTED$' <<<"$out" | sed 's/replace.*//' | sort -u | wc -l)" 1
printf '%s\n' "$out" > "$TMP/b2.caddy"
check "update.sh: a second run changes nothing" "$(redact "$TMP/b2.caddy")" "$out"
# 3) an operator's own format: left alone, pointed out.
cat > "$TMP/c.caddy" <<'EOF'
example.org {
    log {
        output file /var/log/caddy/cryptirc.log
        format json
    }
}
EOF
check "update.sh: a custom format is left alone" "$(redact "$TMP/c.caddy")" "$(cat "$TMP/c.caddy")"
grep -q '^CUSTOM ' "$TMP/redact.err" && ok "update.sh: … and pointed out" || bad "update.sh: custom format pointed out" "$(cat "$TMP/redact.err")"
# 4) somebody else's log: never touched.
sed 's#/var/log/caddy/cryptirc.log#/var/log/caddy/other.log#' "$TMP/b.caddy" > "$TMP/d.caddy"
check "update.sh: another site's log filter is not touched" "$(redact "$TMP/d.caddy")" "$(cat "$TMP/d.caddy")"
if command -v caddy >/dev/null; then
    for f in a b; do
        redact "$TMP/$f.caddy" > "$TMP/$f.out.caddy"
        caddy adapt --adapter caddyfile --config "$TMP/$f.out.caddy" >/dev/null 2>"$TMP/adapt.err" \
            && ok "update.sh: result ($f) adapts with this Caddy" || bad "update.sh: result ($f) adapts" "$(cat "$TMP/adapt.err")"
    done
fi

echo "── admin settings seeded into a symlinked data directory ────────────"
for inst in "${INSTALLERS[@]}"; do
    rm -rf "$TMP/real" "$TMP/link"; mkdir -m 750 "$TMP/real"; ln -s "$TMP/real" "$TMP/link"
    seed="$(awk '/^    _seed_out="\$\(CRYPTIRC_S_OPEN=/{p=1} p{print} p&&/^\)" \|\| _seed_rc=\$\?$/{exit}' "$REPO/deploy/$inst")"
    [[ -n "$seed" ]] || bad "$inst: seeding block found" ""
    out="$(DATA_DIR="$TMP/link" DATA_DIR_REAL="$TMP/real" SERVICE_USER="$(id -un)" REG_OPEN=true REG_CODE='c"o\de' \
           EMAIL_REQUIRED=false CAPTCHA_ENABLED=true bash -c "_seed_rc=0; $seed; echo \"rc=\$_seed_rc out=\$_seed_out\"" 2>&1)"
    check "$inst: seeding through a symlinked data dir succeeds" "$out" "rc=0 out=created"
    check "$inst: … the settings land in the real directory" \
        "$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["registration_open"], d["registration_code"], d["captcha_enabled"])' "$TMP/real/admin_settings.json" 2>&1)" 'True c"o\de True'
    check "$inst: … mode 0600" "$(stat -c %a "$TMP/real/admin_settings.json" 2>/dev/null)" 600
done

echo "── self-signed certificate: fingerprint printed for checking ────────"
if command -v openssl >/dev/null; then
    mkdir -p "$TMP/ss"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/ss/key.pem" -out "$TMP/ss/cert.pem" -days 2 \
        -subj /CN=203.0.113.10 -addext subjectAltName=IP:203.0.113.10 >/dev/null 2>&1
    want="$(openssl x509 -in "$TMP/ss/cert.pem" -noout -fingerprint -sha256 | sed 's/^[^=]*=//')"
    for inst in "${INSTALLERS[@]}"; do
        out="$(SS_DIR="$TMP/ss" CYAN='' NC='' BOLD='' DIM='' YELLOW='' bash -c "$(sed -n '/^ss_fingerprint_lines() {/,/^}/p' "$REPO/deploy/$inst"); ss_fingerprint_lines")"
        got="$(grep -oE '([0-9A-F]{2}:){15}[0-9A-F]{2}' <<<"$out" | paste -sd: -)"
        check "$inst: the summary shows the certificate's SHA-256 fingerprint" "$got" "$want"
        [[ "$out" == *"only if"* || "$out" == *"ONLY if"* ]] && ok "$inst: … and says to proceed only if it matches" || bad "$inst: proceed-only-if wording" "$out"
        [[ "$out" != *"expected & safe"* ]] && ok "$inst: … no blanket \"safe\" click-through" || bad "$inst: blanket click-through" "$out"
        out="$(SS_DIR="$TMP/none" CYAN='' NC='' BOLD='' DIM='' YELLOW='' bash -c "$(sed -n '/^ss_fingerprint_lines() {/,/^}/p' "$REPO/deploy/$inst"); ss_fingerprint_lines")"
        [[ "$out" == *"openssl x509 -in $TMP/none/cert.pem"* ]] && ok "$inst: unreadable certificate — tells how to get the fingerprint" || bad "$inst: fallback" "$out"
    done
    grep -q 'expected & safe' "$REPO/deploy/deploy.sh" "$REPO/deploy/deploy-arch.sh" \
        && bad "installers no longer call the click-through \"expected & safe\"" "" || ok "installers no longer call the click-through \"expected & safe\""
else
    echo "  SKIP fingerprint cases: needs openssl"
fi

echo ""
echo "  $PASS passed, $FAIL failed"
(( FAIL == 0 ))
