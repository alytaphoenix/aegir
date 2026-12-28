#!/bin/bash
# aegir uninstall — run as: sudo ./Scripts/uninstall.sh [--keep-models]
#
# Reverses Scripts/install.sh: boots out and removes the launchd job,
# flushes and removes the pf anchor, disables pf if aegir enabled it,
# removes the directory tree, and deletes the _splash user/group.
# Idempotent: missing pieces are reported and skipped rather than fatal.
set -euo pipefail

PREFIX=/Library/Aegir
DB=/var/db/aegir
LOGDIR=/var/log/aegir
RUNDIR=/var/run/aegir
PLIST=/Library/LaunchDaemons/com.aegir.daemon.plist
PF_CONF=/etc/pf.conf
PF_BACKUP=/etc/pf.conf.pre-aegir
LABEL=com.aegir.daemon
ANCHOR=com.aegir.jail

KEEP_MODELS=0

usage() {
    cat <<EOF
usage: sudo $0 [--keep-models]

options:
  --keep-models  preserve the model store at $DB/models
  -h, --help     show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep-models) KEEP_MODELS=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

step() { printf '\n==> %s\n' "$*"; }

# --- preflight -----------------------------------------------------------

if [[ $EUID -ne 0 ]]; then
    echo "error: this script must be run as root: sudo $0" >&2
    exit 1
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: aegir supports macOS (Darwin) only" >&2
    exit 1
fi

# --- launchd -------------------------------------------------------------

step "Removing the launchd daemon"
if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    echo "booted out system/$LABEL"
else
    echo "system/$LABEL is not loaded"
fi
rm -f "$PLIST"
echo "removed $PLIST"

# --- pf ------------------------------------------------------------------

step "Removing the pf jail"
# Flush the anchor even if pf is disabled or the anchor was never loaded.
pfctl -a "$ANCHOR" -F all 2>/dev/null || true
echo "flushed anchor $ANCHOR (if it existed)"

if [[ -f "$PF_CONF" ]] && grep -q '# BEGIN AEGIR' "$PF_CONF"; then
    # Delete the whole marked block, markers included.
    sed -i '' '/# BEGIN AEGIR/,/# END AEGIR/d' "$PF_CONF"
    echo "removed the Aegir block from $PF_CONF"
fi

# If the daemon enabled pf itself (recorded in state.json), disable it
# again. Read this BEFORE removing $DB below.
pf_enabled_by_us=false
if [[ -f "$DB/state.json" ]]; then
    pf_enabled_by_us="$(python3 -c '
import json
try:
    with open("/var/db/aegir/state.json") as f:
        s = json.load(f)
    print("true" if s.get("pfEnabledByUs") else "false")
except Exception:
    print("false")
' 2>/dev/null || echo false)"
fi
if [[ "$pf_enabled_by_us" == "true" ]]; then
    pfctl -X 2>/dev/null || true
    echo "disabled pf (aegir had enabled it)"
fi

# --- files ---------------------------------------------------------------

step "Removing aegir files"

rm -f /usr/local/bin/aegir /usr/local/bin/aegir-splash /usr/local/bin/AegirBar
echo "removed /usr/local/bin symlinks"

rm -rf "$PREFIX"
echo "removed $PREFIX"

rm -rf "$LOGDIR"
echo "removed $LOGDIR"

rm -rf "$RUNDIR"
echo "removed $RUNDIR"

MODELS_NOTE="removed $DB"
if [[ -d "$DB" ]]; then
    if [[ "$KEEP_MODELS" -eq 1 && -d "$DB/models" ]]; then
        # Preserve the model store: delete everything else under $DB.
        find "$DB" -mindepth 1 -maxdepth 1 ! -name models -exec rm -rf {} +
        MODELS_NOTE="removed $DB except models/ (--keep-models: model store preserved at $DB/models)"
    else
        rm -rf "$DB"
    fi
fi
echo "$MODELS_NOTE"

# --- service account -----------------------------------------------------

step "Removing the _splash service account"
if dscl . -list /Users | grep -qx '_splash'; then
    dscl . -delete /Users/_splash
    echo "deleted user _splash"
else
    echo "user _splash does not exist"
fi
if dscl . -list /Groups | grep -qx '_splash'; then
    dscl . -delete /Groups/_splash
    echo "deleted group _splash"
else
    echo "group _splash does not exist"
fi

# --- summary -------------------------------------------------------------

cat <<EOF

Uninstall complete. Removed:
  - launchd job system/$LABEL and $PLIST
  - pf anchor $ANCHOR and the Aegir block in $PF_CONF
  - $PREFIX, $LOGDIR, $RUNDIR
  - $MODELS_NOTE
  - the _splash user and group

Note: a backup of the original pf.conf may remain at $PF_BACKUP
(created by install.sh). Remove it manually if you no longer want it.
EOF
