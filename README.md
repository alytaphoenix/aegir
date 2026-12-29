# Aegir

[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/alytaphoenix/aegir/blob/main/LICENSE)

![aegir header](.github/header.gif)

A pf (packet filter) **jail around the [Splash](https://github.com/incoai/splash) inference engine** on macOS. When the jail is on, Splash cannot send any data to the internet — loopback only — while you still get brokered model/engine updates, live stats without sudo, and logs that require sudo.

Named for Ægir, the Norse sea jötunn who kept the gods in his hall.

## What you get

- **Network jail**: Splash runs as a dedicated, hidden service user `_splash`; a pf anchor (`com.aegir.jail`) blocks all outbound traffic except loopback and an allowlist of every other local user. The block is **fail-closed** (unqualified — it matches packets even when pf's credential lookup fails, a real macOS pf escape we found and fixed). DNS, telemetry, model phone-home — everything is dropped, and the pf rule counters prove it.
- **Brokered updates**: the root daemon (`aegird`) downloads engine releases and Hugging Face models on your behalf, verifies sha256 against root-owned pins, and installs them into the locked store. The jailed process never touches the network, not even for updates.
- **Locked caches and models**: `/var/db/aegir/cache` (incl. the SSD cache) is `_splash`-only (`0700`) in both jail states; the model store is sudo-only (`0700`/`0600`) while the jail is up, admin-readable (`0750`/`0640`) only when it's down — no world access anywhere.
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
| pf anchor `com.aegir.jail` | kernel | fail-closed ruleset: unqualified `block drop out` for tcp/udp/icmp, then pass rules for kernel control-plane packets, address-qualified loopback, and an allowlist of all local uids except `_splash` |

See [DESIGN.md](DESIGN.md) for the full architecture and [SECURITY.md](SECURITY.md) for the threat model.

## Install

Requirements: an Apple Silicon Mac, Xcode (or CLT) for `swift build`. macOS 26+ for current Splash engines (1.9+); aegir itself builds with a macOS 14 deployment target. No prior Splash install needed — the broker fetches the pinned engine itself.

```bash
git clone https://github.com/alytaphoenix/aegir.git && cd aegir
sudo ./Scripts/install.sh          # add --jail-on to enable the jail immediately
```

The installer is idempotent: it creates the `_splash` user/group, the directory tree with locked permissions, merges the repo's verified engine pins into the root-owned manifest, adds one anchor line to `/etc/pf.conf` (backed up first), installs the launchd daemon, and starts it. If no engine is installed yet it imports an existing `splash` binary; otherwise it leaves your engine alone (never downgrades on reinstall). Then fetch the engine:

```bash
aegir update engine       # download + sha256-verify + install the pinned Splash
aegir jail on             # enable the jail
aegir jail test           # prove it holds (overall: PASS)
```

## Usage

```bash
aegir status              # jail state, pf counters, splash processes, storage, updates
aegir stats               # full JSON stats (no sudo needed)
aegir jail on             # enable the jail (pf anchor + log lockdown)
aegir jail off            # disable it
aegir jail test           # enforcement matrix: every egress vector must be blocked (TCP/UDP/DNS/hairpin), loopback must work
aegir logs                # needs sudo while the jail is on
aegir logs --list         # log file metadata without sudo (via the stats socket)
aegir update check        # engine + per-model update status (installed commit vs Hub HEAD)
aegir update engine       # download + verify + install the latest Splash
aegir update model mlx-community/Qwen3.8-27B-4bit   # also auto-installs its small DFlash2 draft
aegir update model unsloth/Qwen3.8-27B-GGUF:UD-Q4_K_M   # :VARIANT picks one quant of a multi-quant repo
aegir update models       # refresh every installed model
aegir models list         # installed models
aegir models available    # curated model list from the engine, with FITS / FITS NOW columns vs this Mac's memory
aegir serve --model mlx-community/Qwen3.8-27B-4bit   # run + serve inside the jail (background launchd job)
```

`aegir update model` automatically installs the DFlash2 speculative-decoding draft your model family needs (pass `--no-draft` to skip), and `aegir serve` pre-flights the store so a missing model or draft is reported with the exact install command instead of an engine error.

`AegirBar` (built as part of `swift build`) sits in the menu bar: shield icon locks when the jail is on, menu has the toggle, jail test, update check, and a live stats window. Optionally autostart it with the included `Resources/com.aegir.bar.plist` LaunchAgent.

## Run and serve Splash (standalone — no other software required)

```bash
aegir update model mlx-community/Qwen3.8-27B-4bit
```

```bash
aegir serve --model mlx-community/Qwen3.8-27B-4bit
```

`aegir serve` starts the server **in the background** as a launchd job (`com.aegir.serve`) registered by the root daemon: it survives your terminal closing, and the job runs the setuid launcher, which drops to `_splash` and starts `splash serve` **inside the jail** — loopback-only bind, offline model resolution from the locked store, pf blocking all non-loopback traffic. It prints the endpoint and a generated API key. Engine output goes to `/var/log/aegir/serve.log`.

```bash
aegir serve stop                                # stop the background server
sudo aegir logs --file serve.log                # watch the engine's output
aegir serve --foreground --model OWNER/REPO     # or run in your terminal (Ctrl-C stops)
```

All `splash serve` options pass through after `--` (e.g. `aegir serve --model OWNER/REPO -- --max-context 64K`).

Talk to it with any OpenAI-compatible client:

```bash
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"mlx-community/Qwen3.8-27B-4bit","messages":[{"role":"user","content":"hello"}]}'
```

`aegir status` shows the running server (process, memory) and the jail counters while it serves.

## Optional: other clients

Any OpenAI-compatible client can talk to the served API — aegir has no client dependency. If you use [oMLX](https://github.com/jundot/omlx), you can alternatively point its external-engine launcher path at `/Library/Aegir/bin/aegir-splash` so it starts Splash through the jail itself (same argv/env contract, same process lifecycle — the launcher `exec`s). Not required; `aegir serve` is the native path.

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

MIT — see [LICENSE](LICENSE).
