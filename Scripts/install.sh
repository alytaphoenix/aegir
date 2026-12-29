#!/bin/bash
# aegir install — run as: sudo ./Scripts/install.sh [--build] [--jail-on]
#
# Idempotent: safe to re-run. Creates the _splash service account, the
# directory tree from DESIGN.md, imports an existing splash engine if one is
# found, adds the com.aegir.jail anchor to /etc/pf.conf, installs the
# binaries (the launcher setuid-root) and bootstraps the launchd daemon.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PREFIX=/Library/Aegir
DB=/var/db/aegir
LOGDIR=/var/log/aegir
RUNDIR=/var/run/aegir
PLIST_DST=/Library/LaunchDaemons/com.aegir.daemon.plist
PF_CONF=/etc/pf.conf
PF_BACKUP=/etc/pf.conf.pre-aegir
LABEL=com.aegir.daemon
ANCHOR=com.aegir.jail

DO_BUILD=0
JAIL_ON="${JAIL_ON:-0}"

usage() {
    cat <<EOF
usage: sudo $0 [--build] [--jail-on]

options:
  --build     rebuild the Swift package even if release binaries exist
  --jail-on   turn the pf jail on immediately after install
              (or set JAIL_ON=1 in the environment)
  -h, --help  show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build)   DO_BUILD=1; shift ;;
        --jail-on) JAIL_ON=1; shift ;;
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
if [[ "$(uname -m)" != "arm64" ]]; then
    echo "error: aegir supports Apple silicon (arm64) only" >&2
    exit 1
fi

# The installing user: the sudo invoker, else the console user. This uid is
# recorded in /var/db/aegir/owner and is the only non-root uid allowed to
# run the launcher and issue mutating daemon commands.
if [[ -n "${SUDO_UID:-}" ]]; then
    OWNER_UID="$SUDO_UID"
else
    OWNER_UID="$(stat -f %u /dev/console)"
fi

# --- build ---------------------------------------------------------------

step "Building binaries"
if [[ "$DO_BUILD" -eq 1 || ! -f "$REPO_ROOT/.build/release/aegir" || ! -f "$REPO_ROOT/.build/release/aegird" ]]; then
    (cd "$REPO_ROOT" && swift build -c release)
else
    echo "release binaries already present (pass --build to rebuild)"
fi
for b in aegir aegird; do
    if [[ ! -f "$REPO_ROOT/.build/release/$b" ]]; then
        echo "error: expected build product .build/release/$b is missing" >&2
        exit 1
    fi
done
"$REPO_ROOT/Scripts/build-launcher.sh"

# --- service account -----------------------------------------------------

step "Creating the _splash service account"

# Pick an id no existing user/group has, scanning down from 400 into the
# 200-499 range macOS reserves for hidden service accounts.
pick_free_uid() {
    local used i
    used="$(dscl . -list /Users UniqueID | awk '{print $2}')"
    for ((i = 400; i >= 200; i--)); do
        if ! grep -qx "$i" <<< "$used"; then
            printf '%s\n' "$i"
            return 0
        fi
    done
    echo "error: no free uid in 200-400" >&2
    return 1
}

pick_free_gid() {
    local used i
    used="$(dscl . -list /Groups PrimaryGroupID | awk '{print $2}')"
    for ((i = 400; i >= 200; i--)); do
        if ! grep -qx "$i" <<< "$used"; then
            printf '%s\n' "$i"
            return 0
        fi
    done
    echo "error: no free gid in 200-400" >&2
    return 1
}

if dscl . -list /Groups | grep -qx '_splash'; then
    SPLASH_GID="$(dscl . -read /Groups/_splash PrimaryGroupID | awk '{print $2}')"
    echo "group _splash already exists (gid $SPLASH_GID)"
else
    SPLASH_GID="$(pick_free_gid)"
    dscl . -create /Groups/_splash
    dscl . -create /Groups/_splash PrimaryGroupID "$SPLASH_GID"
    dscl . -create /Groups/_splash RealName "Aegir Splash Service"
    echo "created group _splash (gid $SPLASH_GID)"
fi

if dscl . -list /Users | grep -qx '_splash'; then
    echo "user _splash already exists"
else
    SPLASH_UID="$(pick_free_uid)"
    dscl . -create /Users/_splash
    dscl . -create /Users/_splash UniqueID "$SPLASH_UID"
    dscl . -create /Users/_splash PrimaryGroupID "$SPLASH_GID"
    dscl . -create /Users/_splash NFSHomeDirectory "$DB/home"
    dscl . -create /Users/_splash UserShell /usr/bin/false
    dscl . -create /Users/_splash IsHidden 1
    dscl . -create /Users/_splash Password '*'
    dscl . -create /Users/_splash RealName "Aegir Splash Service"
    echo "created user _splash (uid $SPLASH_UID, gid $SPLASH_GID, hidden, locked, shell /usr/bin/false)"
fi

# --- directory tree ------------------------------------------------------

step "Creating the directory tree"
# Owners/modes per DESIGN.md "Filesystem layout". install -d also fixes
# attributes on re-run, which keeps the script idempotent.
install -d -o root -g wheel -m 0755 "$PREFIX" "$PREFIX/bin" "$PREFIX/engines" "$PREFIX/engines/splash"
install -d -o root -g wheel -m 0755 "$DB" "$DB/pf"
install -d -o root -g wheel -m 0700 "$DB/staging"
install -d -o _splash -g admin -m 0750 "$DB/models"
install -d -o _splash -g _splash -m 0700 "$DB/cache" "$DB/cache/ssd" "$DB/tmp" "$DB/home"
install -d -o root -g admin -m 0750 "$LOGDIR"
install -d -o root -g wheel -m 0755 "$RUNDIR"

# --- state files ---------------------------------------------------------

step "Writing state files"

if [[ ! -e "$DB/owner" ]]; then
    printf '%s\n' "$OWNER_UID" > "$DB/owner"
    chown root:wheel "$DB/owner"
    chmod 0644 "$DB/owner"
    echo "wrote $DB/owner (owner uid $OWNER_UID)"
else
    echo "$DB/owner already exists (uid $(cat "$DB/owner")); leaving it unchanged"
fi

if [[ ! -e "$DB/state.json" ]]; then
    # Default AegirState (see AegirCore): jail off, pf not enabled by us,
    # no engine version recorded yet, no models.
    cat > "$DB/state.json" <<'EOF'
{"jailOn":false,"pfEnabledByUs":false,"engineVersion":null,"lastUpdateCheck":null,"latestKnownEngine":null,"models":[]}
EOF
    chown root:wheel "$DB/state.json"
    chmod 0600 "$DB/state.json"
    echo "wrote default $DB/state.json"
fi

if [[ ! -e "$PREFIX/manifest.json" ]]; then
    printf '{"engines":{}}\n' > "$PREFIX/manifest.json"
    chown root:wheel "$PREFIX/manifest.json"
    chmod 0644 "$PREFIX/manifest.json"
    echo "wrote empty $PREFIX/manifest.json"
fi

# Merge the repo-shopped engine pins (sha256 + URL per version, verified
# against the release's own SHA256SUMS) into the root-owned manifest.
# Repo pins win for the versions they list; other entries are kept.
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -f "$REPO_ROOT/manifest.json" ]]; then
    python3 - "$PREFIX/manifest.json" "$REPO_ROOT/manifest.json" <<'PY'
import json, sys

target_path, repo_path = sys.argv[1], sys.argv[2]
with open(target_path) as f:
    target = json.load(f)
with open(repo_path) as f:
    repo = json.load(f)
engines = target.setdefault("engines", {})
added = []
for version, pin in repo.get("engines", {}).items():
    if engines.get(version) != pin:
        engines[version] = pin
        added.append(version)
with open(target_path, "w") as f:
    json.dump(target, f, indent=2)
    f.write("\n")
print("merged repo manifest pins: " + (", ".join(sorted(added)) if added else "(already present)"))
PY
    chown root:wheel "$PREFIX/manifest.json"
    chmod 0644 "$PREFIX/manifest.json"
fi

# --- import an existing engine -------------------------------------------

step "Importing an existing splash engine (if any)"

if [[ -L "$PREFIX/engines/splash/current" ]]; then
    # An engine is already installed (possibly upgraded via
    # 'aegir update engine' to a version newer than any local brew copy).
    # Never re-point current at an older import — that would silently
    # downgrade the engine on every reinstall.
    echo "engine already installed (current -> $(readlink "$PREFIX/engines/splash/current")); leaving it alone"
    echo "      manage engine versions with: aegir update engine [VERSION]"
else
SPLASH_SRC=""
for candidate in /opt/homebrew/bin/splash /usr/local/bin/splash; do
    if [[ -x "$candidate" ]]; then
        SPLASH_SRC="$candidate"
        break
    fi
done
if [[ -z "$SPLASH_SRC" ]] && command -v splash >/dev/null 2>&1; then
    SPLASH_SRC="$(command -v splash)"
fi

if [[ -z "$SPLASH_SRC" ]]; then
    echo "note: no existing splash binary found;"
    echo "      'aegir update engine' will fetch one once the daemon is running."
else
    # Parse the semver token out of `splash --version` (e.g. "splash 1.4.0").
    VERSION="$("$SPLASH_SRC" --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1 || true)"
    if [[ -z "$VERSION" ]]; then
        echo "warning: could not parse a version from '$SPLASH_SRC --version'; skipping engine import" >&2
    else
        DEST_DIR="$PREFIX/engines/splash/$VERSION"
        install -d -o root -g wheel -m 0755 "$DEST_DIR"
        install -o root -g wheel -m 0755 "$SPLASH_SRC" "$DEST_DIR/splash"
        SHA256="$(shasum -a 256 "$DEST_DIR/splash" | awk '{print $1}')"

        # Record the pin in the root-owned manifest (python3 for the JSON edit).
        python3 - "$PREFIX/manifest.json" "$VERSION" "$SHA256" <<'PY'
import json, sys

path, version, sha = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as f:
    manifest = json.load(f)
manifest.setdefault("engines", {})[version] = {"sha256": sha, "url": None}
with open(path, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY
        chown root:wheel "$PREFIX/manifest.json"
        chmod 0644 "$PREFIX/manifest.json"

        # Point `current` at the imported version. Refuse to clobber a
        # non-symlink: the launcher requires `current` to be a root-owned
        # symlink, so a real directory here means something is wrong.
        if [[ -e "$PREFIX/engines/splash/current" && ! -L "$PREFIX/engines/splash/current" ]]; then
            echo "error: $PREFIX/engines/splash/current exists and is not a symlink" >&2
            exit 1
        fi
        ln -sfn "$VERSION" "$PREFIX/engines/splash/current"

        # Record the imported version in the daemon state so stats and
        # update checks see it immediately.
        python3 - "/var/db/aegir/state.json" "$VERSION" <<'PY'
import json, sys

path, version = sys.argv[1], sys.argv[2]
try:
    with open(path) as f:
        state = json.load(f)
except (OSError, ValueError):
    state = {}
state["engineVersion"] = version
with open(path, "w") as f:
    json.dump(state, f, indent=2)
    f.write("\n")
PY
        chown root:wheel /var/db/aegir/state.json
        chmod 0600 /var/db/aegir/state.json
        echo "imported splash $VERSION from $SPLASH_SRC (sha256: $SHA256)"
    fi
fi
fi

# --- pf.conf anchor ------------------------------------------------------

step "Configuring $PF_CONF"

if [[ ! -e "$PF_BACKUP" ]]; then
    cp -p "$PF_CONF" "$PF_BACKUP"
    echo "backed up $PF_CONF to $PF_BACKUP"
fi

if grep -q 'BEGIN AEGIR' "$PF_CONF"; then
    echo "$PF_CONF already contains the Aegir anchor block; leaving it alone"
else
    cat >> "$PF_CONF" <<'EOF'

# BEGIN AEGIR
anchor "com.aegir.jail"
# END AEGIR
EOF
    echo "appended the $ANCHOR anchor to $PF_CONF (between BEGIN/END AEGIR markers)"

    # Anchor declarations only take effect when the main ruleset is loaded.
    # Reload it once so the kernel knows the anchor point. Caveat (from
    # Apple's pf.conf header): this flushes anchors that system services
    # inserted dynamically at runtime; the com.apple anchors reload from
    # /etc/pf.anchors/com.apple, so this matches boot state.
    echo "reloading the main ruleset so the kernel picks up the anchor declaration"
    echo "(note: this flushes dynamically-inserted system anchors; file-based ones reload)"
    if pfctl -f "$PF_CONF"; then
        echo "main ruleset reloaded"
    else
        echo "warning: pfctl -f $PF_CONF failed; run it manually with sudo, then 'aegir jail on'" >&2
    fi
fi

# --- install binaries ----------------------------------------------------

step "Installing binaries to $PREFIX/bin"
install -o root -g wheel -m 0755 "$REPO_ROOT/.build/release/aegir" "$PREFIX/bin/aegir"
install -o root -g wheel -m 0755 "$REPO_ROOT/.build/release/aegird" "$PREFIX/bin/aegird"
if [[ -f "$REPO_ROOT/.build/release/AegirBar" ]]; then
    install -o root -g wheel -m 0755 "$REPO_ROOT/.build/release/AegirBar" "$PREFIX/bin/AegirBar"
fi
# The launcher is the only setuid binary in the system: root:wheel 4755.
install -o root -g wheel -m 4755 "$REPO_ROOT/Launcher/aegir-splash" "$PREFIX/bin/aegir-splash"

# Put the CLI (and the menu bar app) on the default PATH.
mkdir -p /usr/local/bin
ln -sfn "$PREFIX/bin/aegir" /usr/local/bin/aegir
ln -sfn "$PREFIX/bin/aegir-splash" /usr/local/bin/aegir-splash
if [[ -f "$PREFIX/bin/AegirBar" ]]; then
    ln -sfn "$PREFIX/bin/AegirBar" /usr/local/bin/AegirBar
fi
echo "linked aegir, aegir-splash$( [[ -f "$PREFIX/bin/AegirBar" ]] && echo ", AegirBar" ) into /usr/local/bin"

# --- launchd -------------------------------------------------------------

step "Installing and bootstrapping the launchd daemon"
install -o root -g wheel -m 0644 "$REPO_ROOT/Resources/com.aegir.daemon.plist" "$PLIST_DST"

if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    launchctl kickstart -k "system/$LABEL"
    echo "system/$LABEL was already bootstrapped; kicked it"
else
    launchctl bootstrap system "$PLIST_DST"
    echo "bootstrapped system/$LABEL"
fi

# Wait until the daemon actually answers on the stats socket — not just
# until the socket file exists (a stale file from the previous daemon
# instance survives kickstart -k and is not yet connectable).
daemon_up=0
for ((i = 0; i < 100; i++)); do
    if [[ -S "$RUNDIR/stats.sock" ]] && "$PREFIX/bin/aegir" ping >/dev/null 2>&1; then
        daemon_up=1
        break
    fi
    sleep 0.1
done
if [[ "$daemon_up" == "1" ]]; then
    echo "daemon is up and answering on $RUNDIR/stats.sock"
else
    echo "warning: daemon did not answer on $RUNDIR/stats.sock within ~10s;" >&2
    echo "         check $LOGDIR/aegird.log and 'sudo launchctl print system/$LABEL'" >&2
fi

# --- optional: jail on ---------------------------------------------------

if [[ "$JAIL_ON" == "1" ]]; then
    step "Turning the jail on"
    if [[ "$daemon_up" == "1" ]]; then
        "$PREFIX/bin/aegir" jail on
    else
        echo "warning: skipping jail-on because the daemon is not answering;" >&2
        echo "         run 'aegir jail on' once it is up" >&2
    fi
fi

cat <<EOF

Install complete. Next steps:

  1. Check status:    aegir status
  2. Verify the jail: aegir jail test
  3. Install a model: aegir update model OWNER/REPO
  4. Serve it:        aegir serve --model OWNER/REPO
     (binds 127.0.0.1, runs as _splash inside the jail, offline;
      prints the endpoint and API key; Ctrl-C stops)

EOF
