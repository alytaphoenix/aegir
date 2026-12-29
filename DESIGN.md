# Aegir — design

A pf (packet filter) jail around the [Splash](https://github.com/incoai/splash) inference engine on macOS, with brokered updates, a stats socket, and locked-down logs and caches.

Named for Ægir, the Norse jötunn of the sea who brewed ale for the gods — and kept them in his hall.

## Goals

1. **No network egress from Splash.** When the jail is on, the Splash process cannot send any data to the internet. Loopback only.
2. **Brokered updates.** Models and the engine version are updated by a root daemon on the user's behalf; the jailed process never touches the network, not even for updates.
3. **Locked caches and models.** Cache and model directories are owned by the jailed service account, mode `0700` — unreadable by anyone else without sudo.
4. **Logs need sudo, stats don't.** When the jail is on, `/var/log/aegir` is `0700 root:wheel`. The stats Unix socket stays readable by admin users either way.
5. **Jail on/off.** A single command toggles the pf anchor; state persists across reboots.
6. **Auditable.** Small components, a minimal setuid launcher (~150 lines of C), everything else in Swift.

## Threat model (summary — see SECURITY.md)

- Splash (or a malicious model file it loads) must not exfiltrate data or phone home.
- The jailed user `_splash` must not be able to escalate, read logs, or modify the engine binary.
- The user CLI must not be able to make the root daemon do anything beyond the documented commands, and only the installing user (or root) may issue mutating commands.
- Out of scope: kernel exploits, physical access, other users on the machine attacking the admin user's session.

## Components

```
┌──────────┐   NDJSON/Unix   ┌────────────────────────────────┐
│  aegir   │ ───────────────▶│ aegird (root, launchd)         │
│  (CLI)   │◀─────────────── │  • owns pf anchor com.aegir.jail│
└──────────┘   stats.sock    │  • stats.sock  (root:admin 0660)│
     │        control.sock   │  • control.sock(root:admin 0660)│
     │        (mutations)    │    + getpeereid uid check       │
     │                       │  • update broker (engine/models) │
     │                       │  • log permission management     │
     │                       └──────────────────────────────────┘
     │                                        │ spawns / verifies
     ▼                                        ▼
┌──────────────────────────────────┐   ┌──────────────────────┐
│ aegir-splash (setuid root, C)    │   │ pf anchor            │
│  • caller must be owner uid/root │   │ com.aegir.jail:      │
│  • verifies engine binary perms  │   │  block out from user │
│  • drops to _splash (clear groups)│   │    _splash to any    │
│  • clean env + allowlist passthrough│  │  pass out on lo0 ... │
│  • execs engines/splash/current  │   └──────────────────────┘
└──────────────────────────────────┘
```

- **`aegir`** — user CLI. Talks to the daemon over the two Unix sockets. `logs` reads the log directory directly (permissions enforce sudo).
- **`aegird`** — root launchd daemon (`com.aegir.daemon`). Owns pf, both sockets, the update broker, and log permissions.
- **`aegir-splash`** — setuid-root C launcher. The *only* privileged code that runs in the user's context. Verifies the caller, verifies the engine binary, drops privileges irreversibly to `_splash`, scrubs the environment, and execs the real `splash`. Invoked by `aegir serve` (the native path) or directly by any parent process.
- **pf anchor `com.aegir.jail`** — declared in `/etc/pf.conf` (install adds one line between markers), rules loaded dynamically with `pfctl -a com.aegir.jail -f …`.

## The `_splash` service account

Created at install time via `dscl`: hidden (uid in 200–499), shell `/usr/bin/false`, locked password, home `/var/db/aegir/home`, primary group `_splash`. Splash runs as this user. The jail's pass rules allowlist every local uid *except* `_splash`, so the dedicated account is what separates the jailed engine's traffic from everyone else's — pf filters by user/interface/port, not by process name.

## Filesystem layout

```
/Library/Aegir/                        root:wheel 0755
├── bin/aegir                          root:wheel 0755
├── bin/aegird                         root:wheel 0755
├── bin/aegir-splash                   root:wheel 4755  (setuid launcher)
├── manifest.json                      root:wheel 0644  (engine version → sha256 + URL pins)
└── engines/splash/
    ├── <version>/                     root:wheel, nothing group/other-writable
    │   ├── splash                     root:wheel 0755  (entry point: wrapper script or binary)
    │   ├── install/                   (packaged distros: the Splash CLI, launcher.py)
    │   ├── python/                    (packaged distros: bundled Python runtime)
    │   ├── engine/                    (packaged distros: native engine + .metallib)
    │   └── server/                    (packaged distros: web UI assets)
    └── current -> <version>           root-owned symlink (flipped atomically on update)

/var/db/aegir/                         root:wheel 0755
├── owner                              root:wheel 0644  (uid of installing user)
├── config.json                        root:wheel 0644
├── state.json                         root:wheel 0600  (jailOn, pfEnabledByUs, engine version, models)
├── pf/jail.rules                      root:wheel 0644  (generated)
├── staging/                           root:wheel 0700  (broker downloads, verified before install)
├── models/                            _splash 0700/0600 jailed, 0750/0640 unjailed (sudo-only while jailed)
├── cache/                             _splash:_splash 0700  (Splash's runtime HF/SSD cache — fully locked)
├── tmp/                               _splash:_splash 0700
└── home/                              _splash:_splash 0700

/var/log/aegir/                        root:wheel 0700 when jail ON, root:admin 0750 when OFF
├── aegird.log
├── audit.log                          (every control command + peer uid)
└── broker.log

/var/run/aegir/                        root:wheel 0755 (recreated by daemon at boot)
├── stats.sock                         root:admin 0660
└── control.sock                       root:admin 0660

/Library/LaunchDaemons/com.aegir.daemon.plist
/etc/pf.conf                           + `anchor "com.aegir.jail"` between # BEGIN/END AEGIR markers
```

## pf rules

`/var/db/aegir/pf/jail.rules` (generated by the daemon at each jail-on, loaded into anchor `com.aegir.jail`):

```
# Aegir jail - generated by aegird. Do not edit.
# Fail-closed: the unqualified block matches every outbound packet,
# credential lookup or not. Pass rules follow (last-match-wins):
# loopback for everyone (address-qualified so own-external-IP
# hairpin traffic via lo0 stays blocked), then outbound for
# allowlisted uids (all local users except _splash).
block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { <all local uids except _splash> }
```

**Fail-closed design.** The first version blocked `user _splash` and let everything else fall through to pf's default-pass — but pf's per-packet credential lookup **fails open** under non-blocking + concurrent connects (proven with tcpdump: real SYNs from `_splash` reached 1.1.1.1:443 and 8.8.8.8:53 and got SYN-ACKs back, while `nc` as the same user was always blocked; a probe matrix isolated the trigger to non-blocking connect + concurrency). The block rule is therefore now **unqualified** — it matches every outbound packet, credential lookup or not — and the pass rules come after it (pf is last-match-wins). A packet whose credential lookup fails matches only the block and is dropped, instead of escaping. Validated with `Scripts/test-failclosed.sh`: the escape pattern is fully blocked, and the owner uid's identical traffic pattern still succeeds (no collateral).

Rule semantics: (1) the unqualified block catches all outbound TCP/UDP/ICMP from everyone; (2) the loopback pass is **credential-independent** (no user qualifier) so `_splash`'s serve path never depends on cred lookup, and **address-qualified** so own-external-IP hairpin traffic (which routes via lo0) stays blocked — an unqualified `pass out on lo0` had let a jailed process reach services bound on the external interfaces (verified with a listener bound on the external IP); (3) the allowlist pass restores normal outbound for every local user except `_splash`, enumerated fresh at each jail-on via `dscl` (accounts created while the jail is on get outbound after the next off/on cycle). Negated user lists (`user { !400 }`) do not parse on macOS pf, hence the explicit enumeration. Verified consequence while the jail is on: uids not in the allowlist (e.g. accounts created after jail-on) cannot make new outbound connections — existing connections survive via pf states.

Syntax follows the local `pf.conf(5)` man page: `user` is a trailing rule qualifier placed after the address spec — an earlier draft put it between `from` and the address, which macOS pf rejects with a syntax error (verified on macOS 27; `Scripts/test-pf-syntax.sh` checks candidate syntaxes parse-only). Splash additionally binds loopback only (`aegir serve` passes `--host 127.0.0.1`) and runs with `HF_HUB_OFFLINE=1`/`--offline`. The generated file is kept pure ASCII (pf's lexer is byte-oriented). Inbound is unfiltered (default pass) — a documented limitation; splash binds 127.0.0.1 so it is not reachable from the network.

Jail on: `pfctl -E` (reference-counted on macOS; daemon records whether *it* enabled pf) + load anchor + **flush the state table** (`pfctl -F states`) + `chmod 0700 /var/log/aegir`. The state flush is required because pf matches existing states *before* evaluating rules — connections allowed while the jail was off would otherwise keep flowing through the new block rules (verified: a probe TCP connect to 8.8.8.8:53 succeeded right after an off→on toggle). Side effect, accepted for a security boundary: all users' established connections are reset once at jail-on and re-establish themselves.
Jail off: flush anchor (`pfctl -a com.aegir.jail -F all`) + `pfctl -X` only if the daemon enabled pf + `chown root:admin` + `chmod 0750 /var/log/aegir` (the owning user reads logs without sudo via the admin group; world gets nothing; `_splash` is never in admin).

### Jail enforcement matrix (`aegir jail test`)

`aegir jail test` has the daemon spawn a probe process as `_splash` (via `sudo -n -u _splash aegir _probe`, posix_spawn-based — no fork, so no malloc-after-fork hazard in the multithreaded daemon) which executes an enforcement matrix and prints its records as one JSON line; the daemon evaluates each check with PASS/FAIL plus the pf block-counter delta. Egress checks (all must be **blocked**): TCP to 1.1.1.1:443, 8.8.8.8:53, 9.9.9.9:443; a **hairpin** check — the probe binds a real listener on the machine's own external IPv4 and connects to it (own-IP traffic hairpins through lo0, so this proves the address-qualified pass rules hold, not just "the internet is blocked"); a UDP DNS query to 8.8.8.8:53 awaiting a response; and `getaddrinfo` of **fresh random hostnames** raced concurrently under several public wildcard providers (`vcap.me`, `localtest.me`, `nip.io`, 15s bound each) — a fixed name like example.com can resolve from the system resolver cache even with the network fully blocked, masking a real DNS channel, and per-provider latency varies wildly (vcap.me answers in 0.2s on this machine while localtest.me takes 30s), so any one resolving means the channel is open. All egress checks also run concurrently inside the probe (each blocked check burns its full timeout; sequentially the probe blew past the client's socket timeout), and the CLI waits 150s for the verdict against the daemon's 90s probe budget. Loopback positive controls (all must **work**): a real TCP connect + data exchange with a daemon-side listener on 127.0.0.1 (PING bytes verified), and a connect to a closed loopback port (expect ECONNREFUSED — pf passed it). Permission checks (open of the log dir and state file, EACCES expected in both jail states). The check implementations live in `AegirCore.ProbeChecks` as pure Darwin calls with unit tests (loopback-only, no root needed); the probe is bounded by a 90s daemon deadline. Exit code is 0 only when every check passes. The jail-off run is the negative control: every egress check must FAIL there, which also proves the fresh-hostname wildcard works through the machine's resolver. The fresh-hostname DNS check is reported as a `[limitation]` row (kind `limitation`, excluded from the verdict) because the brokered resolver channel below is a macOS constraint, not a fixable ruleset leak — it is still printed in full so the open channel stays visible.

**Known limit — brokered DNS.** On macOS, name resolution is brokered by `mDNSResponder`, which performs the network queries as itself, so pf `user` rules never see a jailed process's DNS traffic. If the fresh-hostname check resolves while jailed, the channel is open (hostname→IP metadata, and in principle DNS-tunnel exfiltration via crafted labels); pf cannot close it per-requester, and `sandbox-exec` profiles are parsed but **not enforced** on macOS 27 (verified: file-write denials ignored), so Seatbelt cannot close it either. Direct data connections remain fully blocked regardless — only the resolution channel itself is at issue. See SECURITY.md.

## Socket protocol

NDJSON over Unix domain sockets. One request per connection, one response, then close.

Request (single line):
```json
{"cmd":"jail.set","on":true}
{"cmd":"update.model","repo":"mlx-community/Qwen3.8-27B-4bit","revision":"main"}
{"cmd":"update.engine","version":"1.4.1","allowUnpinned":false}
{"cmd":"stats"}
{"cmd":"jail.test"}
{"cmd":"update.check"}
{"cmd":"models.list"}
{"cmd":"ping"}
```
All fields optional except `cmd`. Unknown/extra fields are ignored.

Response (single line):
```json
{"ok":true,"data":{...}}
{"ok":false,"error":"permission denied: peer uid 501 is not the owner"}
```

- **stats.sock** — accepts only `stats` and `ping`. No per-request auth (socket is `root:admin 0660`; stats are non-sensitive metadata).
- **control.sock** — accepts all commands. Mutating commands (`jail.set`, `jail.test`, `update.*`) require the peer uid (via `getpeereid`) to be 0 or the owner uid recorded in `/var/db/aegir/owner`. Read-only commands (`stats`, `models.list`, `update.check`, `ping`) are allowed for any admin-group peer.

## Stats payload

```json
{
  "daemonVersion": "0.1.0",
  "uptimeSeconds": 1234,
  "jail": {
    "on": true,
    "pfEnabled": true,
    "anchorLoaded": true,
    "rules": [{"rule":"block out from user _splash to any","evaluations":10,"packets":4,"bytes":533}]
  },
  "splash": {
    "running": true,
    "engineVersion": "1.4.0",
    "processes": [{"pid":123,"cpuPercent":95.2,"memBytes":18000000000,"etime":"04:12","command":"splash serve …"}]
  },
  "storage": {"modelsBytes": 0, "cacheBytes": 0, "modelCount": 0},
  "updates": {"lastCheck": null, "engineCurrent": "1.4.0", "engineLatest": "1.4.1", "updateAvailable": true},
  "logs": {"dir": "/var/log/aegir", "readableWithoutSudo": false, "files": [{"name":"aegird.log","bytes":1024,"mtime":"…"}]}
}
```

Rule counters come from `pfctl -a com.aegir.jail -v -s Rules` — they are the proof the jail is working (blocked packet counts).

## Update broker

- **Engine**: `update.check` queries `https://api.github.com/repos/incoai/splash/releases/latest` and also resolves every installed model's revision to its current Hub commit (per-model currency). `update.engine` downloads the release asset to `/var/db/aegir/staging`, verifies sha256 against the root-owned `manifest.json` pin (refuses unpinned versions unless `allowUnpinned`, which is audit-logged and records the computed sha as the new pin), extracts with `--strip-components 1`, and installs the **whole tree** to `/Library/Aegir/engines/splash/<version>/` (root:wheel, `go-w` everywhere). Splash 1.9+ ships a full distribution (bundled Python + CLI + native engine + metallibs), so installing only a bare binary would break it; the broker detects the tree layout (`EngineLayout`) and writes a root-owned entry wrapper at `<version>/splash` that runs the packaged CLI with the bundled Python (legacy single-binary trees keep the binary as the entry). It then flips the `current` symlink atomically (temp symlink + rename). The launcher execs through `current`, so the next start uses the new engine; running processes are unaffected. The daemon also detects the installed version from the `current` symlink at every startup (syncing stale state) and refreshes the latest-known release at most once per day, best-effort. Pins ship in the repo `manifest.json` (verified against each release's own SHA256SUMS) and are merged into the root-owned manifest by install.sh.
- **Models**: `update.model REPO[:VARIANT]` lists files via the Hugging Face API (`/api/models/{repo}/tree/{revision}?recursive=true`), downloads each to staging, verifies size and sha256 (from the API's LFS metadata) when present, then `chown -R _splash:admin` and installs in HF hub cache layout under `/var/db/aegir/models/` with modes following the jail state (`0700`/`0600` jailed — sudo only; `0750`/`0640` unjailed). A `:VARIANT` suffix (multi-quant GGUF repos) filters the download to the files whose paths contain the variant token plus metadata — fail-closed with a list of available weight files when nothing matches. Auto-installs the family's DFlash2 draft. Records the repo, variant, revision and commit in `state.json`. `update.models` refreshes every installed model; `models.available` serves the curated model list shipped inside the installed engine tree (`install/suggested-models.tsv`), annotated with this Mac's memory.
- The broker runs as root, which the jail does not restrict — the jail applies only to user `_splash`. All broker activity goes to `broker.log` and `audit.log`.

## Launcher environment

The launcher builds the environment from scratch (never inherits the caller's wholesale): fixed `PATH`, `HOME=/var/db/aegir/home`, `TMPDIR=/var/db/aegir/tmp`, `HF_HOME=/var/db/aegir/cache`, `HF_HUB_OFFLINE=1`, `LANG=C`, `USER`/`LOGNAME`=`_splash`; `umask(077)` is set before exec. It then copies through **only** caller variables matching `SPLASH_*` or `HF_*` that it did not already set — these are read by Splash itself, never by the dynamic loader (`DYLD_*`/`LD_*` are never passed; this matters because the exec happens *after* the privilege drop, so dyld's setuid protections no longer apply). This preserves `SPLASH_API_KEY`, `HF_HUB_CACHE` and `HF_HUB_OFFLINE` (set by `aegir serve` or any parent process) while blocking `DYLD_INSERT_LIBRARIES`-style attacks. Caller-provided `HF_HUB_CACHE` wins over the default; `aegir serve` points it at the locked model store `/var/db/aegir/models` (HF hub cache layout; sudo-only while jailed).

Before exec the launcher verifies: the `current` symlink and the resolved binary are owned by root and not group/other-writable.

## Install / uninstall

`sudo ./Scripts/install.sh` — builds (or takes prebuilt binaries), creates the `_splash` user/group, the directory tree, merges the repo `manifest.json` engine pins into the root-owned manifest, imports an existing `splash` from `/opt/homebrew/bin` into the engine store **only when no engine is installed yet** (recording its sha256 in the manifest; an already-installed engine is never downgraded by a reinstall), adds the pf anchor line to `/etc/pf.conf`, installs the launchd plist, bootstraps the daemon, and optionally turns the jail on.

`sudo ./Scripts/uninstall.sh` — reverses everything (with `--keep-models` to preserve the model store).

## Serving and clients

**`aegir serve` is the native, standalone path** — no other software required. Default mode starts the server **backgrounded as a launchd job** (`com.aegir.serve`): the root daemon writes a root-only plist (it contains the API key) and bootstraps it; the job runs the setuid launcher as root, the launcher's caller check allows uid 0, and it drops to `_splash` and execs the engine — so the server runs jailed with the full verification chain intact. Engine output goes to `/var/log/aegir/serve.log`; `aegir serve stop` boots the job out. `--foreground` instead execs the launcher from the CLI (output in the terminal, Ctrl-C stops).

The model store is laid out as a standard HF hub cache (`models--owner--repo/refs/<revision>` + `snapshots/<commit>/`) by the update broker, which is what lets `splash serve --offline` resolve models from the locked store with zero network access. The broker also auto-installs the family's DFlash2 draft, and `aegir serve` pre-flights the store (model + draft present) with actionable errors.

**Any OpenAI-compatible HTTP client works** against the served API — aegir has no client dependency. oMLX, for example, can optionally point its external-engine launcher path at `/Library/Aegir/bin/aegir-splash` to start Splash through the jail itself (same argv/env contract, same process lifecycle); this is one option among many, not a requirement.

## AegirBar — menu bar app

`AegirBar` is a Swift/AppKit menu bar extra (activation policy `.accessory`, no Dock icon) that talks to the same sockets as the CLI:

- **Status item icon** reflects jail state: locked shield when the jail is on, open shield when off, warning triangle when the daemon is unreachable. Tooltip shows a one-line summary.
- **Polls the stats socket** every 5 seconds for jail state, pf rule counters, and Splash process status.
- **Menu**: jail status + blocked-packet counter, Splash status (running, engine version, process count, memory), `Turn Jail On/Off` (control socket `jail.set`), `Run Jail Test`, `Check for Updates`, a live **Stats window** (auto-refreshing full stats), `Open Logs` (reveals `/var/log/aegir` in Finder; contents still need sudo while jailed), and Quit.
- Runs as the regular user — no privileges of its own; all mutations go through the control socket's peer-uid check.

## Project layout

```
Package.swift
DESIGN.md  README.md  SECURITY.md
Sources/
├── AegirCore/     shared: protocol types, paths, pf rule text + pfctl output parser, semver, socket client
├── aegird/        root daemon
├── aegir/         user CLI
└── AegirBar/      menu bar app (AppKit, NSStatusItem)
Launcher/
└── aegir-splash.c setuid launcher (built by Scripts/build-launcher.sh, not part of the Swift package)
Resources/
├── com.aegir.daemon.plist
├── com.aegir.bar.plist        (LaunchAgent for AegirBar, optional autostart)
└── pf.conf.snippet
Scripts/
├── install.sh
├── uninstall.sh
└── build-launcher.sh
Tests/AegirCoreTests/
```

## Version

`aegir`/`aegird` report `0.1.0` (defined once in AegirCore as `AegirVersion`).
