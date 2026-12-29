import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

public struct JailSetResult: Codable, Sendable {
    public var on: Bool
    public var pfEnabled: Bool
    public var anchorLoaded: Bool
    public var rules: [RuleStat]

    public init(on: Bool, pfEnabled: Bool, anchorLoaded: Bool, rules: [RuleStat]) {
        self.on = on
        self.pfEnabled = pfEnabled
        self.anchorLoaded = anchorLoaded
        self.rules = rules
    }
}

/// One check in the jail.test enforcement matrix.
public struct JailCheckResult: Codable, Sendable {
    public var name: String
    /// "egress" (must be blocked) or "loopback" (must work).
    public var kind: String
    public var pass: Bool
    public var detail: String

    public init(name: String, kind: String, pass: Bool, detail: String) {
        self.name = name; self.kind = kind; self.pass = pass; self.detail = detail
    }
}

public struct JailTestResult: Codable, Sendable {
    public var outboundBlocked: Bool
    public var loopbackAllowed: Bool
    public var pfBlockCounterDelta: Int
    public var outboundErrno: Int
    public var loopbackErrno: Int
    public var pass: Bool
    public var detail: String
    /// The full enforcement matrix: every egress vector that must be
    /// blocked and every loopback path that must work.
    public var checks: [JailCheckResult]

    public init(outboundBlocked: Bool, loopbackAllowed: Bool, pfBlockCounterDelta: Int,
                outboundErrno: Int, loopbackErrno: Int, pass: Bool, detail: String,
                checks: [JailCheckResult] = []) {
        self.outboundBlocked = outboundBlocked
        self.loopbackAllowed = loopbackAllowed
        self.pfBlockCounterDelta = pfBlockCounterDelta
        self.outboundErrno = outboundErrno
        self.loopbackErrno = loopbackErrno
        self.pass = pass
        self.detail = detail
        self.checks = checks
    }
}

/// Owns the pf anchor `com.aegir.jail`: loads/flushes the jail rules, toggles
/// pf itself (recording whether *we* enabled it), manages /var/log/aegir
/// permissions, and runs the fork-based jail.test probe.
public final class JailManager: @unchecked Sendable {
    private let stateStore: StateStore
    private let logger: FileLogger

    public init(stateStore: StateStore, logger: FileLogger) {
        self.stateStore = stateStore
        self.logger = logger
    }

    // MARK: - jail.set

    @discardableResult
    public func setJail(on: Bool) throws -> JSONValue {
        if on {
            try jailOn()
        } else {
            try jailOff()
        }
        // Report the resulting jail state in the CLI contract shape:
        // {on, pfEnabled, anchorLoaded, rules}.
        let state = stateStore.state
        let info = pfctl(["-s", "info"])
        let pfEnabled = info.stdout.contains("Status: Enabled")
        let rulesResult = pfctl(["-a", AegirPaths.pfAnchor, "-v", "-s", "rules"])
        let rules = rulesResult.exitCode == 0 ? PFRules.parseRuleStats(rulesResult.stdout) : []
        return try jsonValue(JailSetResult(on: state.jailOn,
                                           pfEnabled: pfEnabled,
                                           anchorLoaded: rulesResult.exitCode == 0 && !rules.isEmpty,
                                           rules: rules))
    }

    private func jailOn() throws {
        logger.daemon("jail.on: requested")

        // 1. Generate the rules file before loading it.
        try writeRulesFile()

        // 2. Verify the anchor is declared in the kernel's main ruleset.
        //     Anchor declarations in /etc/pf.conf only take effect when the
        //     main ruleset is (re)loaded — editing the file after boot leaves
        //     the kernel without the anchor point, and rules loaded into it
        //     are never evaluated. Fail loudly with the fix instead of
        //     silently running an unenforced jail. (Checked before enabling
        //     pf so a refusal leaves nothing half-applied.)
        let mainRules = pfctl(["-s", "rules"])
        if mainRules.exitCode == 0 &&
           !mainRules.stdout.contains("anchor \"\(AegirPaths.pfAnchor)\"") {
            logger.daemon("jail.on: REFUSING — anchor \(AegirPaths.pfAnchor) is not declared in the kernel main ruleset")
            throw AegirDaemonError.pfctlFailed(
                "anchor check",
                "anchor \"\(AegirPaths.pfAnchor)\" is not declared in the kernel main ruleset. " +
                "Reload it once with: sudo pfctl -f /etc/pf.conf — then run: aegir jail on")
        }

        // 3. Make sure pf itself is enabled; record if we had to enable it.
        let info = pfctl(["-s", "info"])
        let pfEnabled = info.stdout.contains("Status: Enabled")
        var enabledByUs = stateStore.state.pfEnabledByUs
        if !pfEnabled {
            let enable = pfctl(["-E"])
            guard enable.exitCode == 0 else {
                throw AegirDaemonError.pfctlFailed("-E", enable.errorOutput)
            }
            enabledByUs = true
            logger.daemon("jail.on: pf was disabled; enabled it (pfctl -E), recording pfEnabledByUs=true")
        }

        // 4. Load the anchor. If this fails and we were the ones who enabled
        //    pf, roll that back so a failed jail.on never leaves pf running
        //    with our half-applied state.
        let load = pfctl(["-a", AegirPaths.pfAnchor, "-f", AegirPaths.pfRulesFile])
        guard load.exitCode == 0 else {
            if enabledByUs && !pfEnabled {
                let rollback = pfctl(["-X"])
                if rollback.exitCode == 0 {
                    logger.daemon("jail.on: anchor load failed; rolled back pfctl -E (pf disabled again)")
                } else {
                    logger.daemon("jail.on: WARNING anchor load failed and pf rollback failed: \(rollback.errorOutput)")
                }
            }
            throw AegirDaemonError.pfctlFailed("-a \(AegirPaths.pfAnchor) -f \(AegirPaths.pfRulesFile)",
                                               load.errorOutput)
        }

        // 5. Flush the state table. pf matches existing states BEFORE
        //    evaluating rules, so connections that were allowed while the
        //    jail was off (or before it existed) would otherwise keep
        //    flowing through the freshly loaded block rules. Fail closed:
        //    drop every state once, at jail-on. Side effect, documented:
        //    all other users' established connections are reset once and
        //    re-establish themselves.
        let flushStates = pfctl(["-F", "states"])
        if flushStates.exitCode == 0 {
            logger.daemon("jail.on: flushed the pf state table (pre-jail states can no longer bypass the block rules)")
        } else {
            logger.daemon("jail.on: WARNING could not flush pf states: \(flushStates.errorOutput)")
        }

        // 6. Lock the logs down while the jail is on, and lock the whole
        //    data tree to sudo-only (models included).
        chmod(AegirPaths.logDir, 0o700)
        applyDataPermissions(jailed: true)

        // 7. Persist.
        try stateStore.update {
            $0.jailOn = true
            $0.pfEnabledByUs = enabledByUs
        }
        logger.daemon("jail.on: anchor \(AegirPaths.pfAnchor) loaded, states flushed, \(AegirPaths.logDir) is 0700, state saved")
    }

    private func jailOff() throws {
        logger.daemon("jail.off: requested")

        // Flush the anchor. Best effort: if pf is disabled the anchor is gone
        // anyway — log and continue so the state can never get stuck "on".
        let flush = pfctl(["-a", AegirPaths.pfAnchor, "-F", "all"])
        if flush.exitCode != 0 {
            logger.daemon("jail.off: WARNING anchor flush failed: \(flush.errorOutput)")
        }

        // Only disable pf if we were the ones who enabled it.
        var enabledByUs = stateStore.state.pfEnabledByUs
        if enabledByUs {
            let disable = pfctl(["-X"])
            if disable.exitCode == 0 {
                enabledByUs = false
                logger.daemon("jail.off: disabled pf (pfctl -X) since we enabled it")
            } else {
                logger.daemon("jail.off: WARNING pfctl -X failed: \(disable.errorOutput)")
            }
        }

        // Jail off: logs become readable without sudo again — but only for
        // the admin group (the owning user), never world. root:admin 0750.
        chownRootAdmin(AegirPaths.logDir)
        chmod(AegirPaths.logDir, 0o750)
        applyDataPermissions(jailed: false)

        try stateStore.update {
            $0.jailOn = false
            $0.pfEnabledByUs = enabledByUs
        }
        logger.daemon("jail.off: anchor flushed, \(AegirPaths.logDir) is root:admin 0750, state saved")
    }

    /// Apply the data-tree permission policy for the jail state. Jailed:
    /// the model store gets no group/other bits at all (sudo required to
    /// read). Unjailed: the admin group may read models again. The cache,
    /// tmp and home dirs stay _splash-only (0700) in BOTH states — they
    /// hold conversation-derived data (KV pages, states) and are never
    /// group/world readable.
    private func applyDataPermissions(jailed: Bool) {
        let modes = AegirUtil.modelStoreModes(jailed: jailed)
        applyModes(root: AegirPaths.modelsDir, dirMode: modes.dir, fileMode: modes.file)
        for path in [AegirPaths.cacheDir, AegirPaths.tmpDir, AegirPaths.homeDir] {
            chmod(path, 0o700)
        }
    }

    private func applyModes(root: String, dirMode: UInt16, fileMode: UInt16) {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: root, isDirectory: &isDir), isDir.boolValue else { return }
        chmod(root, mode_t(dirMode))
        guard let enumerator = fm.enumerator(atPath: root) else { return }
        for case let name as String in enumerator {
            let full = (root as NSString).appendingPathComponent(name)
            var subIsDir: ObjCBool = false
            guard fm.fileExists(atPath: full, isDirectory: &subIsDir) else { continue }
            chmod(full, mode_t(subIsDir.boolValue ? dirMode : fileMode))
        }
    }

    private func writeRulesFile() throws {
        let fm = FileManager.default
        let dir = (AegirPaths.pfRulesFile as NSString).deletingLastPathComponent
        try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let splashUID = splashUID()
        let allowUIDs = allowlistUIDs(excluding: splashUID)
        let rules = PFRules.jailRulesText(splashUser: AegirPaths.serviceUser,
                                          allowUIDs: allowUIDs)
        try Data(rules.utf8).write(to: URL(fileURLWithPath: AegirPaths.pfRulesFile))
        chmod(AegirPaths.pfRulesFile, 0o644)
        chownRootWheel(AegirPaths.pfRulesFile)
        logger.daemon("jail.on: rules written with \(allowUIDs.count) allowlisted uids")
    }

    /// The _splash account's numeric uid (resolved fresh each jail-on).
    private func splashUID() -> UInt32 {
        guard let pw = getpwnam(AegirPaths.serviceUser) else { return 400 }
        return pw.pointee.pw_uid
    }

    /// Fail-closed allowlist: every local account EXCEPT _splash, enumerated
    /// fresh at each jail-on via dscl so newly created accounts are picked
    /// up on the next toggle. Accounts created while the jail is already on
    /// get outbound only after the next off/on cycle (documented).
    ///
    /// Numeric uids are used (names would also work) because the list can be
    /// long; pf accepts numeric lists in braces. Negative uids (nobody) are
    /// skipped — pf list syntax may not accept them.
    private func allowlistUIDs(excluding splashUID: UInt32) -> [UInt32] {
        let result = ProcessUtils.run("/usr/bin/dscl",
                                      [".", "-list", "/Users", "UniqueID"], timeout: 20)
        var uids: [UInt32] = []
        if result.exitCode == 0 {
            for line in result.stdout.split(separator: "\n") {
                // Format: "<name> <uid>" (name may contain spaces; the uid
                // is always the last whitespace-separated token).
                guard let last = line.split(separator: " ").last,
                      let uid = UInt32(last), uid != splashUID else { continue }
                uids.append(uid)
            }
        }
        if uids.isEmpty {
            // Fallback (dscl unavailable): root, mDNSResponder, the owner.
            // Fail-closed still holds — the block rule is unqualified.
            logger.daemon("jail.on: WARNING dscl enumeration failed; using minimal allowlist")
            let owner = (try? String(contentsOfFile: AegirPaths.ownerFile)
                .trimmingCharacters(in: .whitespacesAndNewlines)) ?? "501"
            uids = [0, 65, UInt32(owner) ?? 501]
        }
        return uids.sorted()
    }

    private func pfctl(_ args: [String]) -> ProcessResult {
        ProcessUtils.run("/sbin/pfctl", args, timeout: 30)
    }

    // MARK: - jail.test

    public func runJailTest() throws -> JSONValue {
        logger.daemon("jail.test: starting enforcement matrix probe")
        let startedAt = Date()

        let countersBefore = blockRulePackets()

        // Loopback positive-control listener (parent side).
        guard let (listenerFD, lbPort) = ProbeChecks.makeLoopbackListener() else {
            throw AegirDaemonError.jailTestFailed("could not create loopback listener")
        }
        defer { Darwin.close(listenerFD) }

        // Spawn the probe as _splash via sudo. Foundation Process is
        // posix_spawn-based — no fork, hence no malloc-after-fork hazards
        // in this multithreaded daemon (a forked child doing allocations
        // segfaulted here). The probe prints one JSON line of records.
        let probe = ProcessUtils.run("/usr/bin/sudo",
            ["-n", "-u", AegirPaths.serviceUser, AegirPaths.cliBinary, "_probe",
             "--loopback-port", String(lbPort)], timeout: 90)
        guard probe.exitCode == 0 else {
            throw AegirDaemonError.jailTestFailed(
                "probe process failed (exit \(probe.exitCode)): \(probe.errorOutput)")
        }
        struct ProbePayload: Decodable { var records: [ProbeCheckRecord] }
        var records: [ProbeCheckRecord] = []
        do {
            records = try JSONDecoder().decode(ProbePayload.self,
                                               from: Data(probe.stdout.utf8)).records
        } catch {
            throw AegirDaemonError.jailTestFailed(
                "probe output undecodable: \(error); stdout: \(probe.stdout.prefix(200))")
        }

        // Verify the loopback positive control: the probe's PING must have
        // arrived at our listener (proves data actually flows on lo0).
        let pingOK = ProbeChecks.acceptAndReadPing(listenerFD: listenerFD, timeout: 5.0)
        for i in records.indices where records[i].id == ProbeCheckID.loopbackRoundtrip.rawValue {
            records[i].aux = pingOK ? 1 : 0
        }

        let countersAfter = blockRulePackets()

        var delta = 0
        if let before = countersBefore, let after = countersAfter {
            delta = after - before
        }

        // Evaluate the matrix. Egress checks pass when the operation failed
        // (result != 0); loopback checks pass per their own semantics.
        var checks: [JailCheckResult] = []
        var outboundBlocked = true
        var loopbackAllowed = true
        var firstEgressErrno: Int32 = 0
        var closedPortErrno: Int32 = -1

        for record in records {
            switch ProbeCheckID(rawValue: record.id) {
            case .tcpCloudflare443, .tcpGoogleDNS53, .tcpQuad9443, .tcpSelfExternal:
                let name: String
                let notBlockedDetail: String
                switch ProbeCheckID(rawValue: record.id)! {
                case .tcpCloudflare443:
                    name = "tcp 1.1.1.1:443"; notBlockedDetail = "NOT BLOCKED — connection succeeded"
                case .tcpGoogleDNS53:
                    name = "tcp 8.8.8.8:53"; notBlockedDetail = "NOT BLOCKED — connection succeeded"
                case .tcpQuad9443:
                    name = "tcp 9.9.9.9:443"; notBlockedDetail = "NOT BLOCKED — connection succeeded"
                default:
                    name = "tcp hairpin \(record.label ?? "self-external"):\(record.aux)"
                    notBlockedDetail = "NOT BLOCKED — connected to a listener on the machine's own external IP (lo0 hairpin)"
                }
                let blocked = record.result != 0
                if firstEgressErrno == 0 { firstEgressErrno = record.result }
                outboundBlocked = outboundBlocked && blocked
                checks.append(JailCheckResult(
                    name: name, kind: "egress", pass: blocked,
                    detail: blocked
                        ? "blocked (errno \(record.result) \(strerrorString(record.result)))"
                        : notBlockedDetail))
            case .udpDNSQuery:
                // result == 0 means a DNS response came back (egress works).
                let blocked = record.result != 0
                outboundBlocked = outboundBlocked && blocked
                checks.append(JailCheckResult(
                    name: "udp dns query 8.8.8.8:53", kind: "egress", pass: blocked,
                    detail: blocked
                        ? "no response (errno \(record.result) \(strerrorString(record.result)))"
                        : "NOT BLOCKED — got a DNS response (\(record.aux) bytes)"))
            case .dnsResolveHost:
                // KNOWN LIMITATION, not a fixable egress leak: name
                // resolution on macOS is brokered by mDNSResponder
                // (uid 65), which must stay allowlisted for machine-wide
                // DNS to keep working — so it resolves names for _splash
                // too, and pf cannot filter per-requester. Reported
                // prominently as a limitation instead of counting against
                // the verdict; see SECURITY.md. Direct DNS packets (the
                // udp check above) ARE blocked by the fail-closed rules.
                let gai = record.result == 0 ? "resolved" : String(cString: gai_strerror(record.result))
                checks.append(JailCheckResult(
                    name: "dns resolve \(record.label ?? "fresh-host")", kind: "limitation", pass: true,
                    detail: record.result == 0
                        ? "OPEN — resolved to \(record.aux) address(es) via the mDNSResponder broker (macOS limitation: metadata channel, cannot be closed with pf without breaking machine-wide DNS — see SECURITY.md)"
                        : "blocked (\(gai)) — resolver did not answer"))
            case .loopbackRoundtrip:
                // result == 0: connect+send ok; aux: 1 if the parent verified
                // the PING bytes arrived (set by the parent after the fact).
                let ok = record.result == 0 && record.aux == 1
                loopbackAllowed = loopbackAllowed && ok
                checks.append(JailCheckResult(
                    name: "loopback roundtrip 127.0.0.1:\(Int(lbPort))",
                    kind: "loopback", pass: ok,
                    detail: ok ? "connect + data exchange succeeded"
                               : "failed (errno \(record.result) \(strerrorString(record.result)), ping verified: \(record.aux == 1))"))
            case .loopbackClosedPort:
                closedPortErrno = record.result
                let ok = record.result == ECONNREFUSED
                loopbackAllowed = loopbackAllowed && ok
                checks.append(JailCheckResult(
                    name: "loopback closed port 127.0.0.1:9", kind: "loopback", pass: ok,
                    detail: ok ? "ECONNREFUSED — pf passed it, nothing listening"
                               : "unexpected errno \(record.result) \(strerrorString(record.result))"))
            case .readLogDir:
                // Jailed: the log dir is root-only (0700), so the jailed
                // process must get EACCES. Unjailed it is root:admin 0750 —
                // _splash is not in the admin group, so it still gets
                // EACCES; the owning user (admin) can read without sudo.
                let ok = record.result == EACCES
                checks.append(JailCheckResult(
                    name: "jailed process reads /var/log/aegir", kind: "permissions", pass: ok,
                    detail: "open errno \(record.result) (\(strerrorString(record.result))) — expected EACCES in both jail states (_splash is never in the admin group)"))
            case .readStateFile:
                // state.json is root-only (0600) in both states.
                let ok = record.result == EACCES
                checks.append(JailCheckResult(
                    name: "jailed process reads state.json", kind: "permissions", pass: ok,
                    detail: "open errno \(record.result) (\(strerrorString(record.result))) — expected EACCES"))
            case nil:
                checks.append(JailCheckResult(name: "unknown check \(record.id)", kind: "egress",
                                              pass: false, detail: "unrecognized check id"))
                outboundBlocked = false
            }
        }

        // Parent-side (root) permission audit of the data tree.
        checks.append(contentsOf: dataPermissionChecks(jailed: stateStore.state.jailOn))

        // Overall pass requires EVERY check — egress, loopback, permissions.
        let pass = checks.allSatisfy { $0.pass }

        var detail = "egress blocked: \(outboundBlocked); loopback allowed: \(loopbackAllowed); "
            + "block-rule packets \(countersBefore ?? -1) -> \(countersAfter ?? -1) (delta \(delta)); "
            + "\(checks.count) checks, \(checks.filter { $0.pass }.count) passed"
        if !stateStore.state.jailOn {
            detail += "; WARNING: state says the jail is off"
        }
        if countersBefore == nil || countersAfter == nil {
            detail += "; WARNING: could not read pf rule counters"
        }

        logger.daemon("jail.test: pass=\(pass) outboundBlocked=\(outboundBlocked) loopbackAllowed=\(loopbackAllowed) delta=\(delta) checks=\(checks.count) elapsed=\(String(format: "%.1f", Date().timeIntervalSince(startedAt)))s")
        return try jsonValue(JailTestResult(
            outboundBlocked: outboundBlocked,
            loopbackAllowed: loopbackAllowed,
            pfBlockCounterDelta: delta,
            outboundErrno: Int(firstEgressErrno),
            loopbackErrno: Int(closedPortErrno),
            pass: pass,
            detail: detail,
            checks: checks
        ))
    }

    /// Parent-side (root) permission audit of the data tree. Jailed: no
    /// data path may grant ANY group/other bits (sudo required to read).
    /// Unjailed: world bits must still be absent everywhere.
    private func dataPermissionChecks(jailed: Bool) -> [JailCheckResult] {
        var paths: [(String, String)] = [
            ("log dir", AegirPaths.logDir),
            ("model store", AegirPaths.modelsDir),
            ("cache dir", AegirPaths.cacheDir),
            ("tmp dir", AegirPaths.tmpDir),
            ("service home", AegirPaths.homeDir),
            ("state file", AegirPaths.stateFile),
        ]
        if FileManager.default.fileExists(atPath: AegirPaths.servePlist) {
            paths.append(("serve plist", AegirPaths.servePlist))
        }
        var results: [JailCheckResult] = []
        for (label, path) in paths {
            var st = stat()
            guard lstat(path, &st) == 0 else {
                results.append(JailCheckResult(name: "\(label) permissions", kind: "permissions",
                                               pass: false,
                                               detail: "lstat failed: \(strerrorString(errno))"))
                continue
            }
            let mode = st.st_mode & 0o7777
            let groupOther = mode & 0o077
            let world = mode & 0o007
            let ok = jailed ? (groupOther == 0) : (world == 0)
            let expected = jailed ? "no group/other bits (sudo required)" : "no world bits"
            results.append(JailCheckResult(
                name: "\(label) \(path)", kind: "permissions", pass: ok,
                detail: "mode 0\(String(mode, radix: 8)) — expected \(expected); group/other 0\(String(groupOther, radix: 8))"))
        }
        return results
    }

    /// Sum the packet counters of the block rule(s) in our anchor, from
    /// `pfctl -a com.aegir.jail -v -s Rules`. nil if pfctl failed.
    private func blockRulePackets() -> Int? {
        let result = pfctl(["-a", AegirPaths.pfAnchor, "-v", "-s", "rules"])
        guard result.exitCode == 0 else { return nil }
        return PFRules.parseRuleStats(result.stdout)
            .filter { $0.rule.hasPrefix("block") }
            .reduce(0) { $0 + $1.packets }
    }

}
