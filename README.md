# Aegir

A pf (packet filter) **jail around the [Splash](https://github.com/incoai/splash) inference engine** on macOS. When the jail is on, Splash cannot send any data to the internet — loopback only — while you still get brokered model/engine updates, live stats without sudo, and logs that require sudo.

Named for Ægir, the Norse sea jötunn who kept the gods in his hall.

## What you get

- **Network jail**: Splash runs as a dedicated, hidden service user `_splash`; a pf anchor (`com.aegir.jail`) blocks all of that user's outbound traffic except loopback. DNS, telemetry, model phone-home — everything is dropped, and the pf rule counters prove it.
- **Brokered updates**: the root daemon (`aegird`) downloads engine releases and Hugging Face models on your behalf, verifies sha256 against root-owned pins, and installs them into the locked store. The jailed process never touches the network, not even for updates.
- **Locked caches and models**: `/var/db/aegir/cache` is `_splash`-only (`0700`); the model store is `_splash:admin` (`0750`/`0640`) — no world access anywhere.
- **Logs need sudo, stats don't**: while the jail is on, `/var/log/aegir` is `0700 root:wheel`. The stats Unix socket stays readable by admin users either way.
- **Jail on/off**: one command; state persists across reboots (the daemon re-applies the jail at boot).
- **Menu bar app**: `AegirBar` shows jail state in the status bar with one-click jail toggle, jail test, update check, and a live stats window.
- **Audit trail**: every control command is logged with the peer uid to `audit.log`.

## Components

| Component | Runs as | Purpose |
| --- | --- | --- |
| `aegird` | root (launchd `com.aegir.daemon`) | Owns the pf anchor, both Unix sockets, the update broker, log permissions |
| `aegir` | you | CLI: status, stats, jail on/off/test, logs, updates, models |
| `AegirBar` | you | Menu bar extra: live jail status, toggle, stats window |
| `aegir-splash` | setuid root → drops to `_splash` | Minimal C launcher (~150 lines of logic): verifies caller + engine binary, scrubs the environment, drops privileges irreversibly, execs the real `splash` |
| pf anchor `com.aegir.jail` | kernel | `block out from user _splash to any` + `pass out on lo0` |

See [DESIGN.md](DESIGN.md) for the full architecture and [SECURITY.md](SECURITY.md) for the threat model.

## Install

Requirements: macOS 14+ on Apple Silicon, Xcode (or CLT) for `swift build`, and Splash installed (e.g. `brew install incoai/tap/splash`) — or let the broker fetch it after install.

```bash
git clone <this repo> aegir && cd aegir
sudo ./Scripts/install.sh          # add --jail-on to enable the jail immediately
```

The installer is idempotent: it creates the `_splash` user/group, the directory tree with locked permissions, imports your existing `splash` binary into the engine store (pinning its sha256 in the root-owned manifest), adds one anchor line to `/etc/pf.conf` (backed up first), installs the launchd daemon, and starts it.

## Usage

```bash
aegir status              # jail state, pf counters, splash processes, storage, updates
aegir stats               # full JSON stats (no sudo needed)
aegir jail on             # enable the jail (pf anchor + log lockdown)
aegir jail off            # disable it
aegir jail test           # probe: can _splash reach the internet? (must fail) and loopback? (must work)
aegir logs                # needs sudo while the jail is on
aegir logs --list         # log file metadata without sudo (via the stats socket)
aegir update check        # engine + model update status
aegir update engine       # download + verify + install the latest Splash
aegir update model mlx-community/Qwen3.8-27B-4bit
aegir models list
```

`AegirBar` (built as part of `swift build`) sits in the menu bar: shield icon locks when the jail is on, menu has the toggle, jail test, update check, and a live stats window. Optionally autostart it with the included `Resources/com.aegir.bar.plist` LaunchAgent.

## oMLX integration

In oMLX: **Settings → Integrations → External engines → launcher path** → `/Library/Aegir/bin/aegir-splash`.

oMLX starts Splash through the jail exactly as it would directly — same argv, same env contract (`SPLASH_API_KEY`, `HF_HUB_CACHE`, `HF_HUB_OFFLINE` pass through the launcher's allowlist), same process-group lifecycle (the launcher `exec`s, so oMLX's watchdog and signals behave identically). For the fully locked setup, manage models with `aegir update model` into `/var/db/aegir/models` and point oMLX's model directory there (readable via the admin group).

## Verify the jail is holding

```bash
aegir jail on
aegir jail test     # outbound blocked: YES, loopback allowed: YES, overall: PASS
aegir status        # watch the block rule's packet counter climb
```

## Uninstall

```bash
sudo ./Scripts/uninstall.sh              # or --keep-models to preserve the model store
```

## Development

```bash
swift build        # builds aegir, aegird, AegirBar
swift test         # AegirCore protocol/parser/semver tests
./Scripts/build-launcher.sh   # compiles the setuid C launcher
```

The socket protocol (NDJSON over Unix sockets) is specified in [DESIGN.md](DESIGN.md); `Sources/AegirCore` holds the shared types both sides use.

## License

MIT
