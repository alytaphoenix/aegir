# Aegir — security model

## Threat model

**In scope**

- Splash (or a malicious model file it loads) must not exfiltrate data or phone home while the jail is on.
- The `_splash` service account must not be able to escalate privileges, read logs, or modify the engine binary.
- The user CLI / menu bar app must not be able to make the root daemon do anything beyond the documented commands, and only the installing user (or root) may issue mutating commands.
- Cache, model, and log directories must not be readable by unrelated local users.

**Out of scope**

- Kernel exploits, physical access, compromise of the admin user's session (an admin can `sudo` anyway — that is by design).
- Inbound connections to Splash: prevented by Splash binding loopback only (`aegir serve` binds 127.0.0.1 on a free loopback port) plus the outbound block; pf cannot filter inbound packets by user, so loopback-only binding is the inbound control. If you run Splash in a way that binds external interfaces, add your own inbound pf rules.

## How each requirement is enforced

### No internet egress

- Splash runs as `_splash` (hidden user, uid 200–499, shell `/usr/bin/false`, locked password) — the one local uid *not* in the jail's allowlist.
- pf anchor `com.aegir.jail` (declared in `/etc/pf.conf`, rules loaded dynamically). The shipped ruleset is **fail-closed** — an unqualified block that matches every outbound packet whether or not pf's per-packet credential lookup succeeds, with pass rules after it (pf is last-match-wins):

  ```
  block drop out proto { tcp, udp, icmp, ipv6-icmp } all
  pass out proto tcp all flags R/R no state
  pass out on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 flags SA/SA
  pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
  pass out on lo0 inet6 proto tcp from ::1 to ::1 flags SA/SA
  pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1
  pass out proto tcp all flags SA/SA user { <allowlist> }
  pass out proto { tcp, udp, icmp, ipv6-icmp } all user { <allowlist> }
  ```

  Rule order, bottom to top (last match wins): (1) the unqualified `block` drops everything outbound — a packet whose credential lookup fails matches only the block and is dropped instead of escaping; (2) `pass ... flags R/R no state` lets kernel-generated RSTs through so closed ports refuse instead of hang (RSTs carry no payload); (3–6) loopback passes, address-qualified to `127.0.0.0/8`/`::1` so own-external-IP hairpin traffic (which routes via lo0) stays blocked, with explicit `flags SA/SA` rules because pf auto-adds `flags S/SA` to TCP pass rules and kernel SYN-ACKs carry no socket credentials; (7–8) outbound passes for the **allowlist** — every local uid except `_splash`, enumerated at each jail-on via `dscl`. Why not simply `block ... user _splash`? pf's per-packet credential lookup **fails open** under non-blocking + concurrent connects (proven by tcpdump — see Residual risks), so a user-qualified blocklist is not fail-closed; the unqualified block plus allowlist is. Direct DNS packets (outbound UDP) are blocked; the brokered-resolution limitation is documented below.
- The launcher additionally sets `HF_HUB_OFFLINE=1` and a clean environment.
- `aegir jail on` flushes the pf state table first (`pfctl -F states`) so pre-jail states cannot bypass the fresh block rules.
- `aegir jail test` proves it at runtime: the daemon spawns a probe process as `_splash` (posix_spawn — a forked child in a multithreaded daemon is unsafe) which runs an enforcement matrix: TCP connects to several external IPs, a hairpin connect to the machine's own external IP, a raw UDP DNS query, fresh-random-hostname DNS resolution (reported as a `[limitation]` row, see below), loopback positive controls (real data exchange with a daemon-side listener; a closed port must get `ECONNREFUSED`), and permission audits (the jailed process must get EACCES on root-only files; every data path must have no group/other bits while jailed). It also diffs the pf block-rule packet counter. Overall PASS requires every non-limitation row to pass.
- pf on macOS is reference-counted: the daemon records whether *it* enabled pf (`pfctl -E`) and only disables it on jail-off if so (`pfctl -X`), so it never tears down someone else's pf usage.

### Brokered updates

- Only the root daemon performs network fetches (GitHub releases, Hugging Face). The jail applies to user `_splash`, not root.
- Engine updates verify sha256 against `/Library/Aegir/manifest.json` — root-owned, `0644`, not writable by admin. Unpinned versions are **refused** unless `allowUnpinned` is passed, which is loudly audit-logged and records the computed hash as the new pin.
- Model downloads verify size and LFS sha256 from the HF API before install.
- Installs are staged in `/var/db/aegir/staging` (root-only `0700`), then moved into place; the engine `current` symlink is flipped atomically (temp symlink + `rename`).
- Repo names are validated against path traversal (`..`, leading `/`, non-allowlisted characters).

### Locked caches, models, and the SSD cache

- `/var/db/aegir/cache` (incl. `cache/ssd`, the explicit SSD prefix/KV cache location injected by `aegir serve` when `--persistent-cache` is used), `tmp`, `home`: `_splash:_splash` `0700` in **both** jail states — they hold conversation-derived data (KV pages, states) and are never group/world readable. The launcher also points `TMPDIR` and `HOME` inside this tree, so Splash's temporary SSD cache and its default `~/Library/Caches/Splash` location both land inside the locked dirs.
- `/var/db/aegir/models`: while the jail is **on**, dirs `0700` / files `0600` — no group/other bits at all, sudo required to read. While **off**, dirs `0750` / files `0640` (admin group may read; world never). The daemon re-applies this on every jail toggle, and the broker applies the jailed modes to models installed while the jail is up.
- `/var/db/aegir/staging`, `state.json` (`0600`), `owner`, the serve plist (`0600`, holds the API key): root-only.
- **Models execute as `_splash`** — any code a model file runs (e.g. pickle payloads) inherits the pf jail: the unqualified block matches every outbound packet from any `_splash` process regardless of credential lookup. The launcher's environment scrub additionally blocks `DYLD_INSERT_LIBRARIES`-style injection.

### Logs need sudo, stats don't

- Jail on → daemon `chmod 0700` on `/var/log/aegir`. Jail off → `root:admin 0750` (admin group may read; world never).
- `aegir logs` reads the directory directly — the filesystem is the access control; on `EACCES` it tells you to use sudo.
- `aegir stats`, `aegir status`, `aegir logs --list`, and the menu bar app use the **stats socket** (`root:admin 0660`), which serves metadata only — including log file names/sizes, never contents.

### Control socket authentication

- Both sockets are `root:admin 0660` (only root and admin-group users can connect at all).
- On the control socket, every connection's peer credentials are checked with `getpeereid`. Mutating commands (`jail.set`, `jail.test`, `update.engine`, `update.model`, `update.models`, `serve.start`, `serve.stop`) require peer uid == 0 or the owner uid recorded in `/var/db/aegir/owner` (root-owned). Everyone else gets `permission denied`.
- The stats socket refuses any command that isn't `stats`/`ping`.
- Every control command — allowed or denied — is appended to `audit.log` with timestamp, peer uid, command, and result.

### The setuid launcher

`aegir-splash` is the only privileged code running in the user's context. It is deliberately tiny and fail-closed:

1. Caller must be root or the owner uid (read from the root-owned `owner` file, opened with `O_NOFOLLOW` and verified on the descriptor).
2. Verifies the engine: `current` must be a root-owned symlink; the resolved entry point (`<version>/splash`) must be root-owned, not group/other-writable, and executable. For packaged Splash distributions (1.9+) that entry point is a root-owned wrapper script generated by the update broker; the whole engine tree beneath it is installed root:wheel with `go-w` applied recursively, so neither `_splash` nor any other non-root user can modify the CLI, the bundled Python, the native engine or its metallibs. Engine pins (sha256 + URL per version) ship in the repo `manifest.json` — verified against each release's own SHA256SUMS — and are merged into the root-owned `/Library/Aegir/manifest.json` at install; the broker refuses to install any version without a pin unless `--allow-unpinned` is passed (audit-logged, and the computed sha is recorded as the new pin).
3. Builds the environment **from scratch** — fixed `PATH`/`HOME`/`TMPDIR`/`HF_HOME`/`HF_HUB_OFFLINE=1` etc., plus passthrough of only `SPLASH_*` and `HF_*` variables (read by Splash itself). `DYLD_*`/`LD_*` are never passed. This matters because the `exec` happens *after* the privilege drop, when dyld's setuid protections no longer apply — so the launcher itself must do the scrubbing. Caller-provided `SPLASH_API_KEY` and `HF_HUB_CACHE` survive; `DYLD_INSERT_LIBRARIES` does not.
4. Drops privileges irreversibly: `setgroups(0, NULL)` → `setgid` → `setuid`, every return value checked, post-drop verification, `_exit(1)` on any failure. `umask(077)` before exec.
5. `execve`s the engine with the caller's argv unchanged — so process-group semantics (the caller's watchdog, signals) are identical to running Splash directly.

The binary is installed `root:wheel 4755` — only root can modify it.

## Residual risks / notes

- **Credential-lookup fail-open (fixed with fail-closed rules).** The original jail blocked `user _splash` and relied on default-pass for everyone else. tcpdump proved that under **non-blocking + concurrent connects**, some `_splash` SYNs escaped those rules (real SYN-ACKs returned from 1.1.1.1:443 / 8.8.8.8:53) while `nc` as the same user was always blocked; a probe matrix isolated the trigger to the non-blocking + concurrency combination. pf's per-packet credential lookup is therefore not fail-closed on macOS, and any async engine (which uses non-blocking sockets) could leak through a user-qualified blocklist. The shipped ruleset is now **fail-closed**: an unqualified `block drop out proto { tcp, udp, icmp, ipv6-icmp } all` matches every outbound packet credential-lookup-or-not, with pass rules after it (last-match-wins) for loopback (credential-independent, address-qualified) and an enumerated allowlist of all local users except `_splash`. A failed credential lookup now hits the block and is dropped. Validated by `Scripts/test-failclosed.sh` (escape pattern fully blocked; owner uid's identical traffic unaffected). Consequence while the jail is on: uids outside the allowlist (e.g. accounts created after jail-on) cannot make new outbound connections until the next off/on cycle; existing connections survive via pf states.
- **Protocols beyond tcp/udp/icmp/ipv6-icmp** (GRE, ESP, …) are not covered by the block and fall through to default-pass for everyone including `_splash`. Realistic exfil channels for an inference engine are TCP/UDP/ICMP, which are covered; pf cannot associate those other protocols with users at all.
- **Inbound is unfiltered** (default pass; no `in` rules). `_splash` binds 127.0.0.1 only, so it is not reachable from the network, but a malicious process could bind an external address and accept inbound connections. Closing this fail-closed would require inbound user matching on the receiving socket, which risks breaking the loopback serve path — left as a documented limitation.
- **Brokered DNS (known limit, reported as a `[limitation]` matrix row).** macOS name resolution is brokered by `mDNSResponder` (uid 65), which emits the actual DNS queries as itself — pf rules never see a jailed process's resolution traffic, and pf cannot filter per-requester. `_mdnsresponder` must stay allowlisted or machine-wide DNS breaks while the jail is on, so the resolution channel remains open for `_splash` (hostname→IP metadata; in principle DNS-tunnel exfil via crafted labels). The matrix races `getaddrinfo` of **fresh random hostnames** under several public wildcard providers (`vcap.me`, `localtest.me`, `nip.io`; 15s bound each, any one resolving = channel open) and prints the result prominently as a limitation row rather than counting it against the verdict. Direct data connections (including direct DNS packets, the UDP check) are blocked by the fail-closed rules. `sandbox-exec` cannot close this on macOS 27 — profiles are parsed but not enforced for third-party use (verified empirically: file-write denials are ignored). A fixed name like example.com proves nothing because the system resolver cache answers it.
- **Stale pf states.** pf matches existing states before evaluating rules, so connections allowed while the jail was off would bypass freshly loaded block rules. `jail on` therefore flushes the state table (`pfctl -F states`) — all users' established connections reset once at toggle-on and re-establish. Verified hole before the fix: a probe connect succeeded immediately after an off→on toggle.
- **lo0 hairpin.** Traffic to the machine's own external IPs routes via lo0, so the loopback pass rules are address-qualified (`127.0.0.0/8`, `::1` only); an unqualified `pass out on lo0` let a jailed process reach services bound on the external interfaces (verified with a listener bound on the external IP).
- **The enforcement matrix** is the ongoing verification that the jail holds on your macOS version: TCP to multiple external IPs, a hairpin connect to the machine's own external IP, a UDP DNS query, fresh-name DNS resolution (reported as a limitation row), plus loopback positive controls (real data exchange with a daemon-side listener) and permission audits (the jailed process must get EACCES on root-only files; every data path must have no group/other bits while jailed). It exits 0 only when every non-limitation check passes — run it with the jail on *and* off (the off run must FAIL) to prove the test isn't vacuous, and repeat it a few times since the old escape was intermittent. `Scripts/test-pf-syntax.sh` verifies which rule syntaxes this macOS pf accepts (parse-only, safe); `Scripts/test-failclosed.sh` re-validates the fail-closed ruleset against the escape pattern.
- **Admin users can sudo.** The log lockdown and socket auth keep *unprivileged* processes and non-owner admins out; a determined admin with sudo can read anything. That is inherent to macOS.
- **The broker runs as root and performs HTTPS downloads.** Manifest pins are the supply-chain control; keep `manifest.json` root-owned and review pins when aegir itself updates.
- **AegirBar and the CLI hold no privileges.** All mutations go through the control socket's peer-uid check.
- Log files inside `/var/log/aegir` are created `0644 root:wheel`; the directory mode (`0700` while jailed) is the gate.
