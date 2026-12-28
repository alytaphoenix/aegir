#!/bin/bash
# Build the setuid-root launcher: Launcher/aegir-splash.c -> Launcher/aegir-splash.
#
# The launcher is deliberately NOT part of the Swift package (it must be a
# tiny, auditable C binary). install.sh invokes this script, then installs
# the result setuid-root (root:wheel 4755) into /Library/Aegir/bin/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# -Werror: this binary is security-critical; any compiler warning fails the
# build rather than shipping a launcher that was not fully reviewed.
cc -O2 -Wall -Wextra -Werror -o Launcher/aegir-splash Launcher/aegir-splash.c

echo "Built Launcher/aegir-splash (install as root:wheel mode 4755)"
