#!/bin/bash
# test-pf-syntax.sh — parse-only checks of candidate pf rule syntaxes on this
# Mac. Runs `pfctl -nf` (parse, do NOT load) against each candidate so we can
# see which `user`-qualifier positioning this macOS pf accepts. Safe: nothing
# is loaded into the kernel; the main ruleset is untouched.
#
# Usage: sudo ./Scripts/test-pf-syntax.sh

set -u

if [[ $EUID -ne 0 ]]; then
    echo "error: run with sudo (pfctl needs root even for parse-only checks)" >&2
    exit 1
fi

TMP="$(mktemp -d /tmp/aegir-pf-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# The service user's numeric uid, for the numeric-ID candidate.
SPLASH_UID="$(dscl . -read /Users/_splash UniqueID 2>/dev/null | awk '{print $2}')"
SPLASH_UID="${SPLASH_UID:-400}"

declare -a NAMES RULES

NAMES+=("current shipped rules (from-user positioning)")
RULES+=('block out from user _splash to any
pass out on lo0 from user _splash to any')

NAMES+=("man-page positioning: trailing user qualifier")
RULES+=('block out proto { tcp, udp } all user _splash
pass out on lo0 proto { tcp, udp } all user _splash')

NAMES+=("from-any-to-any then user")
RULES+=('block out from any to any user _splash')

NAMES+=("numeric uid, trailing qualifier")
RULES+=("block out proto { tcp, udp } all user $SPLASH_UID")

NAMES+=("user braces list form")
RULES+=('block out proto { tcp, udp } all user { _splash }')

NAMES+=("sanity: no user qualifier at all")
RULES+=('block out proto { tcp, udp } all')

NAMES+=("sanity: interface-only pass")
RULES+=('pass out on lo0 all')

NAMES+=("NEW shipped rules: address-qualified loopback pass")
RULES+=('block out proto tcp all user _splash
block out proto udp all user _splash
pass out on lo0 proto tcp from 127.0.0.0/8 to 127.0.0.0/8 user _splash
pass out on lo0 proto udp from 127.0.0.0/8 to 127.0.0.0/8 user _splash
pass out on lo0 proto tcp from ::1 to ::1 user _splash
pass out on lo0 proto udp from ::1 to ::1 user _splash')

NAMES+=("FAIL-CLOSED shipped rules: unqualified block + allowlist")
RULES+=('block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 65, 501 }')

pass=0 fail=0
for i in "${!NAMES[@]}"; do
    f="$TMP/rules-$i.conf"
    printf '%s\n' "${RULES[$i]}" > "$f"
    if out="$(pfctl -nf "$f" 2>&1)"; then
        echo "PARSE OK   : ${NAMES[$i]}"
        pass=$((pass+1))
    else
        echo "SYNTAX ERR : ${NAMES[$i]}"
        echo "             $(echo "$out" | grep -i 'syntax error' | head -1)"
        fail=$((fail+1))
    fi
done

echo
echo "parse-ok: $pass   syntax-error: $fail"
echo "note: pfctl -n parses only; no rules were loaded."
