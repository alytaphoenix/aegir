#!/bin/bash
# test-failclosed.sh — evaluate the fail-closed jail ruleset (v3) against
# the known escape pattern and the TCP control plane, then restore.
#
# Background: user-cred pf rules fail OPEN under non-blocking + concurrent
# connects (tcpdump-proven SYN escapes from _splash). The fail-closed design
# uses an unqualified default-deny block, but pf auto-adds flags S/SA to TCP
# pass rules (keep-state default), so pass rules only match initial SYNs —
# kernel-generated SYN-ACKs/RSTs carry no socket credentials, match no pass
# rule, and would be dropped by the unqualified block (breaking loopback and
# every local listener). v3 therefore adds explicit control-plane passes:
#   block drop out proto { tcp, udp, icmp, ipv6-icmp } all
#   pass out proto tcp all flags R/R no state          (RSTs: refusals/aborts)
#   pass out on lo0 ... flags SA/SA                     (loopback SYN-ACKs)
#   pass out on lo0 ... (loopback SYNs/udp/icmp, everyone)
#   pass out proto tcp all flags SA/SA user { allowlist }   (external listeners)
#   pass out proto { ... } all user { allowlist }           (full outbound)
#
# This script loads that ruleset, then verifies:
#   A. parse check of the exact rule text
#   B. as _splash, concurrent non-blocking probe: egress ids 1-5 all blocked
#      (60), closed-port checks refuse (61) — escape gone, RST path works
#   C. as _splash, real loopback roundtrip to a _splash-owned listener:
#      id7 = 0 — loopback SYN + SYN-ACK paths work (serve would function)
#   D. as owner: external connects succeed (ids 1,3 = 0), loopback works
# Then restores the original ruleset (trap on EXIT).
#
# Usage: sudo ./Scripts/test-failclosed.sh
# Brief disruption while loaded (~2 min): new outbound from non-allowlisted
# uids is blocked; existing connections survive via pf states.

set -u

if [[ $EUID -ne 0 ]]; then
    echo "error: run with sudo" >&2
    exit 1
fi

PROBE=/Library/Aegir/bin/aegir
OWNER_UID="$(cat /var/db/aegir/owner 2>/dev/null || echo 501)"
SPLASH_UID="$(dscl . -read /Users/_splash UniqueID 2>/dev/null | awk '{print $2}')"
SPLASH_UID="${SPLASH_UID:-400}"
PYTHON="$(command -v python3 || true)"
[[ -z "$PYTHON" && -x /opt/homebrew/bin/python3 ]] && PYTHON=/opt/homebrew/bin/python3
TMP="$(mktemp -d /tmp/aegir-failclosed.XXXXXX)"
LB_PORT=59995

ensure_jail_anchor() {
    # Reload anchor rules after a main-ruleset reload ONLY if the jail is
    # actually ON — when the jail is off the anchor must stay empty.
    if grep -q '"jailOn": *true' /var/db/aegir/state.json 2>/dev/null && \
       [[ -f /var/db/aegir/pf/jail.rules ]] && \
       ! pfctl -a com.aegir.jail -s rules 2>/dev/null | grep -q block; then
        pfctl -a com.aegir.jail -f /var/db/aegir/pf/jail.rules >/dev/null 2>&1
    fi
}

restore() {
    pfctl -f /etc/pf.conf >/dev/null 2>&1
    ensure_jail_anchor
    rm -rf "$TMP"
}
trap restore EXIT

show_ids() {
    "$PYTHON" -c "
import json,sys
try:
    recs = json.load(sys.stdin)['records']
    print(' '.join(f\"id{r['id']}={r['result']}\" for r in sorted(recs, key=lambda r: r['id']) if r['id'] in (1,2,3,4,5,7,8)))
except Exception as e:
    print('unparseable:', e)
"
}

echo "== 1. Enumerate allowlist (all local uids except _splash) =="
ALLOW_UIDS="$(dscl . -list /Users UniqueID 2>/dev/null | awk -v splash="$SPLASH_UID" '{uid=$NF; if (uid ~ /^[0-9]+$/ && uid != splash) printf "%s, ", uid}')"
ALLOW_UIDS="${ALLOW_UIDS%, }"
if [[ -z "$ALLOW_UIDS" ]]; then
    ALLOW_UIDS="0, 65, $OWNER_UID"
    echo "WARNING: dscl enumeration empty; using minimal allowlist: $ALLOW_UIDS"
fi
echo "allowlist: $(echo "$ALLOW_UIDS" | tr ',' '\n' | wc -l | tr -d ' ') uids"

echo
echo "== 2. Parse-check the v3 rule text =="
cat > "$TMP/rules.conf" <<EOF
block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out proto tcp all flags R/R no state
pass out on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 flags SA/SA
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
pass out on lo0 inet6 proto tcp from ::1 to ::1 flags SA/SA
pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1
pass out proto tcp all flags SA/SA user { $ALLOW_UIDS }
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { $ALLOW_UIDS }
EOF
if pfctl -nf "$TMP/rules.conf" >/dev/null 2>&1; then
    echo "PARSE OK"
else
    echo "SYNTAX ERR — aborting (nothing loaded):" >&2
    pfctl -nf "$TMP/rules.conf" 2>&1 | head -5
    exit 1
fi

echo
echo "== 3. Load ruleset (appended to a copy of the main ruleset) =="
cat /etc/pf.conf > "$TMP/main.conf"
echo "" >> "$TMP/main.conf"
echo "# BEGIN AEGIR FAIL-CLOSED TEST (temporary)" >> "$TMP/main.conf"
cat "$TMP/rules.conf" >> "$TMP/main.conf"
echo "# END AEGIR FAIL-CLOSED TEST" >> "$TMP/main.conf"
pfctl -f "$TMP/main.conf" >/dev/null 2>&1 || { echo "error: reload failed" >&2; exit 1; }
ensure_jail_anchor
echo "loaded."

echo
echo "== 4. As _splash: escape pattern (concurrent non-blocking probe) =="
echo "    expect id1-5 = 60 (blocked), id7/id8 = 61 (closed-port RST refuses)"
sudo -u "#$SPLASH_UID" "$PROBE" _probe --loopback-port 9 2>/dev/null | show_ids

echo
echo "== 5. As _splash: real loopback roundtrip to a _splash-owned listener =="
echo "    expect id7 = 0 (connect+send worked through lo0 SYN + SYN-ACK passes)"
sudo -u "#$SPLASH_UID" "$PYTHON" -c "
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $LB_PORT)); s.listen(2)
c, _ = s.accept(); d = c.recv(4); print('listener got:', d, flush=True)
c.close(); s.close()
" &
LISTENER_PID=$!
sleep 1
sudo -u "#$SPLASH_UID" "$PROBE" _probe --loopback-port $LB_PORT 2>/dev/null | show_ids
wait $LISTENER_PID 2>/dev/null

echo
echo "== 6. As owner (uid $OWNER_UID): no collateral =="
echo "    expect id1/id3 = 0 (external works), id7/id8 = 61 (loopback refuses)"
sudo -u "#$OWNER_UID" "$PROBE" _probe --loopback-port 9 2>/dev/null | show_ids

echo
echo "== 7. Direct checks =="
echo -n "    owner external TCP: "
sudo -u "#$OWNER_UID" nc -vz -w 3 1.1.1.1 443 2>&1 | tail -1
echo -n "    owner loopback closed port: "
sudo -u "#$OWNER_UID" nc -vz -w 3 127.0.0.1 9 2>&1 | tail -1
echo -n "    _splash external TCP (must fail): "
sudo -u "#$SPLASH_UID" nc -vz -w 3 1.1.1.1 443 2>&1 | tail -1
echo -n "    owner DNS: "
sudo -u "#$OWNER_UID" "$PYTHON" -c "import socket; print(socket.getaddrinfo('example.com',80)[0][4][0])" 2>&1 | tail -1

echo
echo "== 8. Restoring original ruleset =="
restore
trap - EXIT
echo "unqualified test block rules remaining: $(pfctl -s rules 2>/dev/null | grep -c '^block drop out proto tcp all$') (expect 0)"
echo "jail anchor block rules after restore: $(pfctl -a com.aegir.jail -s rules 2>/dev/null | grep -c block) (expect 0 while jail is off)"
echo
echo "Done. Interpretation:"
echo "  sec4 id1-5 all 60 + id7/id8 = 61 -> escape blocked, RST path works."
echo "  sec5 id7 = 0                    -> loopback handshake (SYN-ACK pass) works."
echo "  sec6 id1/id3 = 0, id7/id8 = 61  -> no collateral for the owner."
echo "  sec7 _splash external fails, owner external+DNS work -> design holds."
