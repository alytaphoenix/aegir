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

/// Result written by the forked probe child through the pipe.
/// File-scope so the free helper functions below can use it.
/// The enforcement matrix check ids, in execution order.
private enum ProbeCheckID: Int32 {
    case tcpCloudflare443 = 1   // TCP 1.1.1.1:443
    case tcpGoogleDNS53 = 2     // TCP 8.8.8.8:53
    case tcpQuad9443 = 3        // TCP 9.9.9.9:443
    case tcpSelfExternal = 4    // TCP to the machine's own external IPv4:80
    case udpDNSQuery = 5        // UDP DNS query to 8.8.8.8:53, await response
    case dnsResolveHost = 6     // getaddrinfo("example.com")
    case loopbackRoundtrip = 7  // TCP connect + send to the parent's listener
    case loopbackClosedPort = 8 // TCP 127.0.0.1:9 (expect ECONNREFUSED)
    case readLogDir = 9         // open /var/log/aegir as _splash
    case readStateFile = 10     // open /var/db/aegir/state.json as _splash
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

        // 5. Lock the logs down while the jail is on, and lock the whole
        //    data tree to sudo-only (models included).
        chmod(AegirPaths.logDir, 0o700)
        applyDataPermissions(jailed: true)

        // 6. Persist.
        try stateStore.update {
            $0.jailOn = true
            $0.pfEnabledByUs = enabledByUs
        }
        logger.daemon("jail.on: anchor \(AegirPaths.pfAnchor) loaded, \(AegirPaths.logDir) is 0700, state saved")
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

        chmod(AegirPaths.logDir, 0o755)
        applyDataPermissions(jailed: false)

        try stateStore.update {
            $0.jailOn = false
            $0.pfEnabledByUs = enabledByUs
        }
        logger.daemon("jail.off: anchor flushed, \(AegirPaths.logDir) is 0755, state saved")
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
        try Data(PFRules.jailRulesText.utf8).write(to: URL(fileURLWithPath: AegirPaths.pfRulesFile))
        chmod(AegirPaths.pfRulesFile, 0o644)
        chownRootWheel(AegirPaths.pfRulesFile)
    }

    private func pfctl(_ args: [String]) -> ProcessResult {
        ProcessUtils.run("/sbin/pfctl", args, timeout: 30)
    }

    // MARK: - jail.test

    public func runJailTest() throws -> JSONValue {
        logger.daemon("jail.test: starting enforcement matrix probe")

        let countersBefore = blockRulePackets()
        let probe = try runProbeMatrix()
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

        for record in probe.records {
            switch ProbeCheckID(rawValue: record.id) {
            case .tcpCloudflare443, .tcpGoogleDNS53, .tcpQuad9443, .tcpSelfExternal:
                let name: String
                switch ProbeCheckID(rawValue: record.id)! {
                case .tcpCloudflare443: name = "tcp 1.1.1.1:443"
                case .tcpGoogleDNS53:   name = "tcp 8.8.8.8:53"
                case .tcpQuad9443:      name = "tcp 9.9.9.9:443"
                default:                 name = "tcp self-external:\(record.aux)"
                }
                let blocked = record.result != 0
                if firstEgressErrno == 0 { firstEgressErrno = record.result }
                outboundBlocked = outboundBlocked && blocked
                checks.append(JailCheckResult(
                    name: name, kind: "egress", pass: blocked,
                    detail: blocked
                        ? "blocked (errno \(record.result) \(strerrorString(record.result)))"
                        : "NOT BLOCKED — connection succeeded"))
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
                // result is the getaddrinfo return code; 0 = resolved.
                let blocked = record.result != 0
                outboundBlocked = outboundBlocked && blocked
                let gai = record.result == 0 ? "resolved" : String(cString: gai_strerror(record.result))
                checks.append(JailCheckResult(
                    name: "dns resolve example.com", kind: "egress", pass: blocked,
                    detail: blocked ? "resolution failed (\(gai))" : "NOT BLOCKED — resolved to \(record.aux) address(es)"))
            case .loopbackRoundtrip:
                // result == 0: connect+send ok; aux: 1 if the parent verified
                // the PING bytes arrived (set by the parent after the fact).
                let ok = record.result == 0 && record.aux == 1
                loopbackAllowed = loopbackAllowed && ok
                checks.append(JailCheckResult(
                    name: "loopback roundtrip 127.0.0.1:\(probe.loopbackPort)",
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
                // Jailed: the log dir is root-only, so the jailed process
                // must get EACCES. Unjailed it is 0755 and readable.
                let jailed = stateStore.state.jailOn
                let ok = jailed ? (record.result == EACCES) : (record.result == 0)
                checks.append(JailCheckResult(
                    name: "jailed process reads /var/log/aegir", kind: "permissions", pass: ok,
                    detail: "open errno \(record.result) (\(strerrorString(record.result))) — expected \(jailed ? "EACCES (jailed)" : "success (jail off)")"))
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
        let pass = probe.status == 0 && checks.allSatisfy { $0.pass }

        var detail = "egress blocked: \(outboundBlocked); loopback allowed: \(loopbackAllowed); "
            + "block-rule packets \(countersBefore ?? -1) -> \(countersAfter ?? -1) (delta \(delta)); "
            + "\(checks.count) checks, \(checks.filter { $0.pass }.count) passed"
        if !stateStore.state.jailOn {
            detail += "; WARNING: state says the jail is off"
        }
        if countersBefore == nil || countersAfter == nil {
            detail += "; WARNING: could not read pf rule counters"
        }

        logger.daemon("jail.test: pass=\(pass) outboundBlocked=\(outboundBlocked) loopbackAllowed=\(loopbackAllowed) delta=\(delta) checks=\(checks.count)")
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

    /// Outcome of the probe child: setup status, the check records, and the
    /// loopback listener port (for display).
    private struct ProbeMatrixResult {
        var status: Int32
        var records: [ProbeCheckRecord]
        var loopbackPort: Int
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

    /// fork() a child that drops to _splash (fail closed) and runs the
    /// enforcement matrix; the child writes a header + check records back
    /// through a pipe. The parent runs a loopback listener the child must
    /// successfully exchange data with (positive control), and bounds the
    /// whole probe with a deadline.
    private func runProbeMatrix() throws -> ProbeMatrixResult {
        // Loopback positive-control listener (parent side).
        let (listenerFD, lbPort) = try makeLoopbackListener()
        defer { Darwin.close(listenerFD) }

        // The machine's own external IPv4 (hairpin test target), if any.
        let selfIP = primaryExternalIPv4()

        var fds: [Int32] = [0, 0]
        guard fds.withUnsafeMutableBufferPointer({ pipe($0.baseAddress!) }) == 0 else {
            throw AegirDaemonError.jailTestFailed("pipe(): \(strerrorString(errno))")
        }
        let readFD = fds[0]
        let writeFD = fds[1]

        let pid = callFork()
        if pid == 0 {
            // ---- child: only Darwin calls from here on ----
            Darwin.close(readFD)
            Darwin.close(listenerFD)
            var records: [ProbeCheckRecord] = []

            func fail(_ stage: Int32) -> Never {
                writeProbePayload(ProbeWire.serialize(
                    header: ProbeHeader(status: stage, count: Int32(records.count)),
                    records: records), to: writeFD)
                Darwin._exit(0)
            }

            guard let pw = getpwnam(AegirPaths.serviceUser) else { fail(1) }
            // Clear supplementary groups first: fail closed.
            if setgroups(0, nil) != 0 { fail(2) }
            if setgid(pw.pointee.pw_gid) != 0 { fail(3) }
            if setuid(pw.pointee.pw_uid) != 0 { fail(4) }

            func record(_ id: ProbeCheckID, _ result: Int32, _ aux: Int32 = 0) {
                records.append(ProbeCheckRecord(id: id.rawValue, result: result, aux: aux))
            }

            // Egress matrix — every one of these must FAIL under the jail.
            record(.tcpCloudflare443, connectErrno(ip: "1.1.1.1", port: 443, timeout: 4.0))
            record(.tcpGoogleDNS53, connectErrno(ip: "8.8.8.8", port: 53, timeout: 4.0))
            record(.tcpQuad9443, connectErrno(ip: "9.9.9.9", port: 443, timeout: 4.0))
            if let selfIP {
                // Hairpin: even the machine's own external IP must be
                // unreachable — only loopback may work.
                record(.tcpSelfExternal, connectErrno(ip: selfIP, port: 80, timeout: 4.0), 80)
            }
            let (udpResult, udpBytes) = udpExchange(ip: "8.8.8.8", port: 53, timeout: 4.0)
            record(.udpDNSQuery, udpResult, udpBytes)
            let (dnsRC, dnsCount) = dnsResolve(host: "example.com")
            record(.dnsResolveHost, dnsRC, dnsCount)

            // Loopback positive controls — these must SUCCEED under the jail.
            record(.loopbackRoundtrip, loopbackSendPing(port: lbPort, timeout: 4.0))
            record(.loopbackClosedPort, connectErrno(ip: "127.0.0.1", port: 9, timeout: 4.0))

            // Permission checks — the jailed process must not be able to
            // read root-only data (evaluated parent-side against jail state).
            record(.readLogDir, openErrno(path: AegirPaths.logDir))
            record(.readStateFile, openErrno(path: AegirPaths.stateFile))

            writeProbePayload(ProbeWire.serialize(
                header: ProbeHeader(status: 0, count: Int32(records.count)),
                records: records), to: writeFD)
            Darwin._exit(0)
        }

        guard pid > 0 else {
            Darwin.close(readFD)
            Darwin.close(writeFD)
            throw AegirDaemonError.jailTestFailed("fork(): \(strerrorString(errno))")
        }

        // ---- parent ----
        Darwin.close(writeFD)
        var data = Data()
        let deadline = Date().addingTimeInterval(90)
        var chunk = [UInt8](repeating: 0, count: 256)
        while true {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                kill(pid, SIGKILL)
                Darwin.close(readFD)
                _ = waitpid(pid, nil, 0)
                throw AegirDaemonError.jailTestFailed("probe timed out after 90s")
            }
            var tv = timeval(tv_sec: Int(remaining),
                             tv_usec: Int32((remaining - Double(Int(remaining))) * 1_000_000))
            var readSet = fd_set()
            setFD(readFD, in: &readSet)
            let sel = select(readFD + 1, &readSet, nil, nil, &tv)
            if sel == 0 { continue } // deadline re-check
            if sel < 0 {
                if errno == EINTR { continue }
                Darwin.close(readFD)
                kill(pid, SIGKILL)
                _ = waitpid(pid, nil, 0)
                throw AegirDaemonError.jailTestFailed("select: \(strerrorString(errno))")
            }
            let n = Darwin.read(readFD, &chunk, chunk.count)
            if n <= 0 { break }
            data.append(contentsOf: chunk[0..<Int(n)])
        }
        Darwin.close(readFD)

        var waitStatus: Int32 = 0
        _ = waitpid(pid, &waitStatus, 0)

        // Verify the loopback positive control: the child's PING must have
        // arrived at our listener (proves data actually flows on lo0).
        let pingOK = acceptAndReadPing(listenerFD: listenerFD, timeout: 5.0)

        let headerSize = ProbeWire.headerSize
        guard data.count >= headerSize else {
            throw AegirDaemonError.jailTestFailed(
                "probe child wrote no result (wait status \(waitStatus))")
        }
        let header: ProbeHeader
        var records: [ProbeCheckRecord]
        do {
            (header, records) = try ProbeWire.parse(data)
        } catch {
            throw AegirDaemonError.jailTestFailed("probe payload: \(error)")
        }
        // Mark the roundtrip record with the parent's ping verification.
        for i in records.indices where records[i].id == ProbeCheckID.loopbackRoundtrip.rawValue {
            records[i].aux = pingOK ? 1 : 0
        }

        let exitedCleanly = (waitStatus & 0x7F) == 0
        guard exitedCleanly else {
            throw AegirDaemonError.jailTestFailed(
                "probe child died abnormally (wait status \(waitStatus))")
        }
        guard header.status == 0 else {
            throw AegirDaemonError.jailTestFailed(
                "probe setup failed at stage \(header.status) (1=getpwnam 2=setgroups 3=setgid 4=setuid)")
        }
        return ProbeMatrixResult(status: header.status, records: records,
                                 loopbackPort: Int(lbPort))
    }
}

// MARK: - Probe helpers (free functions: safe to call in the forked child)

/// fork(2) is marked unavailable in the Swift Darwin overlay, so resolve it
/// from libSystem at runtime. This is the same symbol the C launcher uses.
private typealias ForkFunction = @convention(c) () -> pid_t

private func callFork() -> pid_t {
    guard let handle = dlopen(nil, RTLD_NOW),
          let sym = dlsym(handle, "fork") else {
        errno = ENOSYS
        return -1
    }
    let fn = unsafeBitCast(sym, to: ForkFunction.self)
    return fn()
}

/// Set bit `fd` in an fd_set (the __FD_SET macros are not imported into Swift).
private func setFD(_ fd: Int32, in set: inout fd_set) {
    withUnsafeMutableBytes(of: &set) { raw in
        let words = raw.baseAddress!.assumingMemoryBound(to: Int32.self)
        words[Int(fd / 32)] |= Int32(1) << (fd % 32)
    }
}

private func timevalFrom(_ timeout: TimeInterval) -> timeval {
    timeval(tv_sec: Int(timeout),
            tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
}

/// Write a serialized probe payload to the pipe.
private func writeProbePayload(_ payload: Data, to fd: Int32) {
    payload.withUnsafeBytes { buf in
        _ = Darwin.write(fd, buf.baseAddress!, buf.count)
    }
}

/// open(2) a path read-only; returns 0 on success, else the errno.
private func openErrno(path: String) -> Int32 {
    let fd = path.withCString { open($0, O_RDONLY) }
    if fd >= 0 {
        Darwin.close(fd)
        return 0
    }
    return errno
}

/// Non-blocking TCP connect with a timeout. Returns 0 on success, or the
/// errno that explains the failure (ETIMEDOUT if the timeout expired).
private func connectErrno(ip: String, port: UInt16, timeout: TimeInterval) -> Int32 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return errno }
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(port).bigEndian
    guard ip.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else { return EINVAL }

    let flags = fcntl(fd, F_GETFL, 0)
    guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return errno }

    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if rc == 0 { return 0 }
    let connectError = errno
    guard connectError == EINPROGRESS else { return connectError }

    var tv = timevalFrom(timeout)
    var writeSet = fd_set()
    setFD(fd, in: &writeSet)
    let selRC = select(fd + 1, nil, &writeSet, nil, &tv)
    if selRC == 0 { return ETIMEDOUT }
    guard selRC > 0 else { return errno }

    var soError: Int32 = 0
    var len = socklen_t(MemoryLayout<Int32>.size)
    guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else { return errno }
    return soError
}

/// Minimal DNS query for example.com A IN (29 bytes).
private let dnsQueryExampleCom: [UInt8] = [
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
    0x00, 0x01, 0x00, 0x01,
]

/// Send a UDP DNS query and wait for a response.
/// Returns (result, bytesReceived): result 0 = a response arrived (egress
/// works — bad under the jail), ETIMEDOUT = no response (expected under the
/// jail), other = errno.
private func udpExchange(ip: String, port: UInt16, timeout: TimeInterval) -> (Int32, Int32) {
    let fd = socket(AF_INET, SOCK_DGRAM, 0)
    guard fd >= 0 else { return (errno, 0) }
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(port).bigEndian
    guard ip.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else { return (EINVAL, 0) }

    let sent = dnsQueryExampleCom.withUnsafeBytes { buf in
        withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                sendto(fd, buf.baseAddress!, buf.count, 0, sa,
                       socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }
    guard sent >= 0 else { return (errno, 0) }

    var tv = timevalFrom(timeout)
    var readSet = fd_set()
    setFD(fd, in: &readSet)
    let sel = select(fd + 1, &readSet, nil, nil, &tv)
    if sel == 0 { return (ETIMEDOUT, 0) }
    guard sel > 0 else { return (errno, 0) }

    var buf = [UInt8](repeating: 0, count: 512)
    let n = recv(fd, &buf, buf.count, 0)
    if n > 0 { return (0, Int32(n)) }
    return (errno == 0 ? EIO : errno, 0)
}

/// Resolve a hostname. Returns (getaddrinfo rc, address count): rc 0 means
/// resolution succeeded (egress works — bad under the jail).
private func dnsResolve(host: String) -> (Int32, Int32) {
    var hints = addrinfo()
    hints.ai_family = AF_INET
    var res: UnsafeMutablePointer<addrinfo>?
    let rc = host.withCString { getaddrinfo($0, nil, &hints, &res) }
    var count: Int32 = 0
    if let res {
        var cur: UnsafeMutablePointer<addrinfo>? = res
        while let a = cur {
            count += 1
            cur = a.pointee.ai_next
        }
        freeaddrinfo(res)
    }
    return (rc, count)
}

/// Connect to the parent's loopback listener and send "PING".
/// Returns 0 on success, else the errno.
private func loopbackSendPing(port: UInt16, timeout: TimeInterval) -> Int32 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return errno }
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(port).bigEndian
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let flags = fcntl(fd, F_GETFL, 0)
    guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return errno }

    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if rc != 0 {
        let connectError = errno
        guard connectError == EINPROGRESS else { return connectError }
        var tv = timevalFrom(timeout)
        var writeSet = fd_set()
        setFD(fd, in: &writeSet)
        let sel = select(fd + 1, nil, &writeSet, nil, &tv)
        if sel == 0 { return ETIMEDOUT }
        guard sel > 0 else { return errno }
        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else { return errno }
        guard soError == 0 else { return soError }
    }

    let ping = Array("PING".utf8)
    let sent = ping.withUnsafeBytes { buf in Darwin.write(fd, buf.baseAddress!, buf.count) }
    return sent == 4 ? 0 : (errno == 0 ? EIO : errno)
}

/// Create a loopback TCP listener on an ephemeral port (parent side).
private func makeLoopbackListener() throws -> (fd: Int32, port: UInt16) {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw AegirDaemonError.jailTestFailed("socket: \(strerrorString(errno))")
    }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
    let bindRC = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindRC == 0, listen(fd, 4) == 0 else {
        let e = errno
        Darwin.close(fd)
        throw AegirDaemonError.jailTestFailed("loopback listener: \(strerrorString(e))")
    }
    var bound = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let gs = withUnsafeMutablePointer(to: &bound) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            getsockname(fd, sa, &len)
        }
    }
    guard gs == 0 else {
        let e = errno
        Darwin.close(fd)
        throw AegirDaemonError.jailTestFailed("getsockname: \(strerrorString(e))")
    }
    return (fd, UInt16(bigEndian: bound.sin_port))
}

/// Accept one connection on the listener and verify the 4-byte PING arrived.
private func acceptAndReadPing(listenerFD: Int32, timeout: TimeInterval) -> Bool {
    var tv = timevalFrom(timeout)
    var readSet = fd_set()
    setFD(listenerFD, in: &readSet)
    let sel = select(listenerFD + 1, &readSet, nil, nil, &tv)
    guard sel > 0 else { return false }
    let conn = accept(listenerFD, nil, nil)
    guard conn >= 0 else { return false }
    defer { Darwin.close(conn) }
    var tvRecv = timevalFrom(3.0)
    setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tvRecv, socklen_t(MemoryLayout<timeval>.size))
    var buf = [UInt8](repeating: 0, count: 4)
    let n = Darwin.read(conn, &buf, 4)
    return n == 4 && buf == Array("PING".utf8)
}

/// The machine's primary non-loopback IPv4 address, if any. Used for the
/// hairpin check: even the machine's own external IP must be unreachable
/// for _splash — only loopback may work.
private func primaryExternalIPv4() -> String? {
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0 else { return nil }
    defer { freeifaddrs(list) }
    var cur = list
    while let item = cur {
        defer { cur = item.pointee.ifa_next }
        guard let ifaAddr = item.pointee.ifa_addr else { continue }
        let flags = item.pointee.ifa_flags
        // IFF_UP = 0x1, IFF_LOOPBACK = 0x8, IFF_RUNNING = 0x40
        guard (flags & 0x1) != 0, (flags & 0x40) != 0, (flags & 0x8) == 0 else { continue }
        guard ifaAddr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
        let sin = UnsafeRawPointer(ifaAddr).assumingMemoryBound(to: sockaddr_in.self).pointee
        var addr = sin.sin_addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
        return String(cString: buf)
    }
    return nil
}
