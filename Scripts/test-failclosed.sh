#!/bin/bash
# test-failclosed.sh — evaluate a fail-closed pf jail ruleset against the
# known escape pattern (non-blocking + concurrent connects from _splash).
#
# Background: the current jail uses `block ... user _splash` rules, which
# depend on pf's per-packet credential lookup. tcpdump proved that under
# non-blocking + concurrent connects some _splash SYNs escape those rules
# (real SYN-ACKs came back from 1.1.1.1:443 / 8.8.8.8:53). This script
# loads a candidate FAIL-CLOSED ruleset into the main ruleset:
#
#     block drop out proto tcp all          <- no user qualifier: matches
#     block drop out proto udp all             every packet, cred or not
#     pass out on lo0 ... user _splash       <- splash loopback still works
#     pass out proto tcp all user { !400 }   <- everyone else (if negation
#     pass out proto udp all user { !400 }       parses; else explicit list)
#
# A packet whose credential lookup fails matches ONLY the unqualified
# block -> dropped (fail-closed). Under the old design it fell through to
# default-pass -> escaped (fail-open).
#
# The script then runs the enforcement probe as _splash (escape must be
# GONE: ids 1-3 all result 60) and as the owner uid (connects must still
# SUCCEED: ids 1,3 result 0 — no collateral for normal users), then
# restores the original ruleset.
#
# Usage: sudo ./Scripts/test-failclosed.sh
# Safe: restores the /etc/pf.conf ruleset on exit (trap). Brief
# disruption: while the test ruleset is loaded (~1 minute), new outbound
# TCP/UDP from uids outside the allowlist is blocked.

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

ensure_jail_anchor() {
    # Main-ruleset reloads must not silently drop the jail anchor rules.
    if [[ -f /var/db/aegir/pf/jail.rules ]] && \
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
    # Extract id=result pairs for the TCP egress checks (ids 1,2,3).
    "$PYTHON" -c "
import json,sys
try:
    recs = json.load(sys.stdin)['records']
    print(' '.join(f\"id{r['id']}={r['result']}\" for r in sorted(recs, key=lambda r: r['id']) if r['id'] in (1,2,3)))
except Exception as e:
    print('unparseable:', e)
"
}

echo "== 1. Parse-check the negated-user syntax =="
if printf 'pass out proto tcp all user { !%s }\n' "$SPLASH_UID" > "$TMP/neg.conf" && \
   pfctl -nf "$TMP/neg.conf" >/dev/null 2>&1; then
    echo "PARSE OK   : user { !$SPLASH_UID } negation — allowlist becomes 'everyone except _splash'"
    ALLOW_RULE_TCP="pass out proto tcp all user { !$SPLASH_UID }"
    ALLOW_RULE_UDP="pass out proto udp all user { !$SPLASH_UID }"
else
    echo "SYNTAX ERR : negated user list — falling back to explicit allowlist"
    ALLOW_RULE_TCP="pass out proto tcp all user { 0, 65, 205, 222, $OWNER_UID }"
    ALLOW_RULE_UDP="pass out proto udp all user { 0, 65, 205, 222, $OWNER_UID }"
fi

echo
echo "== 2. Build and load the fail-closed candidate ruleset =="
cat /etc/pf.conf > "$TMP/main.conf"
cat >> "$TMP/main.conf" <<EOF

# BEGIN AEGIR FAIL-CLOSED TEST (temporary, removed on exit)
block drop out proto tcp all
block drop out proto udp all
pass out on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 user _splash
pass out on lo0 inet proto udp from 127.0.0.0/8 to 127.0.0.0/8 user _splash
pass out on lo0 inet6 proto tcp from ::1 to ::1 user _splash
pass out on lo0 inet6 proto udp from ::1 to ::1 user _splash
$ALLOW_RULE_TCP
$ALLOW_RULE_UDP
# END AEGIR FAIL-CLOSED TEST
EOF
if ! pfctl -nf "$TMP/main.conf" >/dev/null 2>&1; then
    echo "error: candidate ruleset does not parse; aborting (nothing loaded)" >&2
    pfctl -nf "$TMP/main.conf" 2>&1 | head -5
    exit 1
fi
pfctl -f "$TMP/main.conf" >/dev/null 2>&1 || { echo "error: reload failed" >&2; exit 1; }
ensure_jail_anchor
echo "loaded. jail anchor block rules active: $(pfctl -a com.aegir.jail -s rules 2>/dev/null | grep -c block)"

echo
echo "== 3. Probe as _splash (uid $SPLASH_UID), concurrent non-blocking — escape must be GONE =="
echo "    (expect: id1=60 id2=60 id3=60 — all blocked)"
sudo -u "#$SPLASH_UID" "$PROBE" _probe --loopback-port 9 2>/dev/null | show_ids
sudo -u "#$SPLASH_UID" "$PROBE" _probe --loopback-port 9 2>/dev/null | show_ids

echo
echo "== 4. Probe as owner (uid $OWNER_UID), concurrent non-blocking — no collateral =="
echo "    (expect: id1=0 id3=0 — the owner's connects still succeed)"
sudo -u "#$OWNER_UID" "$PROBE" _probe --loopback-port 9 2>/dev/null | show_ids

echo
echo "== 5. Restoring original ruleset =="
restore
trap - EXIT
LEFTOVER="$(pfctl -s rules 2>/dev/null | grep -c '^block drop out proto tcp all$')"
echo "unqualified test block rules remaining: $LEFTOVER (expect 0)"
echo "jail anchor block rules after restore: $(pfctl -a com.aegir.jail -s rules 2>/dev/null | grep -c block)"
echo
echo "Done. Interpretation:"
echo "  - Section 3 all 60  -> fail-closed rules stop the escape."
echo "  - Section 3 any 0   -> escaped packets carry allowlisted creds; allowlist needs work."
echo "  - Section 4 any 60  -> collateral: cred-less packets from normal uids would be"
echo "                         dropped while the jail is on (design tradeoff to weigh)."
