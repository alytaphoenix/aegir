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

public struct JailTestResult: Codable, Sendable {
    public var outboundBlocked: Bool
    public var loopbackAllowed: Bool
    public var pfBlockCounterDelta: Int
    public var outboundErrno: Int
    public var loopbackErrno: Int
    public var pass: Bool
    public var detail: String

    public init(outboundBlocked: Bool, loopbackAllowed: Bool, pfBlockCounterDelta: Int,
                outboundErrno: Int, loopbackErrno: Int, pass: Bool, detail: String) {
        self.outboundBlocked = outboundBlocked
        self.loopbackAllowed = loopbackAllowed
        self.pfBlockCounterDelta = pfBlockCounterDelta
        self.outboundErrno = outboundErrno
        self.loopbackErrno = loopbackErrno
        self.pass = pass
        self.detail = detail
    }
}

/// Result written by the forked probe child through the pipe.
/// File-scope so the free helper functions below can use it.
private struct ProbeResult {
    var status: Int32        // 0 = ok; 1...4 = setup stage that failed
    var outboundErrno: Int32
    var loopbackErrno: Int32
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

        // 5. Lock the logs down while the jail is on.
        chmod(AegirPaths.logDir, 0o700)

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

        try stateStore.update {
            $0.jailOn = false
            $0.pfEnabledByUs = enabledByUs
        }
        logger.daemon("jail.off: anchor flushed, \(AegirPaths.logDir) is 0755, state saved")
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
        logger.daemon("jail.test: starting probe")

        let countersBefore = blockRulePackets()
        let probe = try runProbeChild()
        let countersAfter = blockRulePackets()

        var delta = 0
        if let before = countersBefore, let after = countersAfter {
            delta = after - before
        }

        let outboundBlocked = probe.outboundErrno != 0
        let loopbackAllowed = probe.loopbackErrno == ECONNREFUSED

        var detail = "outbound 1.1.1.1:443 errno=\(probe.outboundErrno) (\(strerrorString(probe.outboundErrno))); "
            + "loopback 127.0.0.1:9 errno=\(probe.loopbackErrno) (\(strerrorString(probe.loopbackErrno))); "
            + "block-rule packets \(countersBefore ?? -1) -> \(countersAfter ?? -1) (delta \(delta))"
        if !stateStore.state.jailOn {
            detail += "; WARNING: state says the jail is off"
        }
        if countersBefore == nil || countersAfter == nil {
            detail += "; WARNING: could not read pf rule counters"
        }

        logger.daemon("jail.test: outboundBlocked=\(outboundBlocked) loopbackAllowed=\(loopbackAllowed) pfBlockCounterDelta=\(delta)")
        return try jsonValue(JailTestResult(
            outboundBlocked: outboundBlocked,
            loopbackAllowed: loopbackAllowed,
            pfBlockCounterDelta: delta,
            outboundErrno: Int(probe.outboundErrno),
            loopbackErrno: Int(probe.loopbackErrno),
            pass: outboundBlocked && loopbackAllowed,
            detail: detail
        ))
    }

    /// Sum the packet counters of the block rule(s) in our anchor, from
    /// `pfctl -a com.aegir.jail -v -s Rules`. nil if pfctl failed.
    private func blockRulePackets() -> Int? {
        let result = pfctl(["-a", AegirPaths.pfAnchor, "-v", "-s", "rules"])
        guard result.exitCode == 0 else { return nil }
        return PFRules.parseRuleStats(result.stdout)
            .filter { $0.rule.contains("block out") }
            .reduce(0) { $0 + $1.packets }
    }

    /// fork() a child that drops to _splash (fail closed) and attempts two
    /// TCP connects; the child writes the errno values back through a pipe.
    private func runProbeChild() throws -> ProbeResult {
        var fds: [Int32] = [0, 0]
        guard fds.withUnsafeMutableBufferPointer({ pipe($0.baseAddress!) }) == 0 else {
            throw AegirDaemonError.jailTestFailed("pipe(): \(strerrorString(errno))")
        }
        let readFD = fds[0]
        let writeFD = fds[1]

        let pid = callFork()
        if pid == 0 {
            // ---- child: only async-signal-safe Darwin calls from here on ----
            Darwin.close(readFD)
            var result = ProbeResult(status: 0, outboundErrno: 0, loopbackErrno: 0)

            func fail(_ stage: Int32) -> Never {
                result.status = stage
                writeProbeResult(result, to: writeFD)
                Darwin._exit(0)
            }

            guard let pw = getpwnam(AegirPaths.serviceUser) else { fail(1) }
            // Clear supplementary groups first: fail closed.
            if setgroups(0, nil) != 0 { fail(2) }
            if setgid(pw.pointee.pw_gid) != 0 { fail(3) }
            if setuid(pw.pointee.pw_uid) != 0 { fail(4) }

            // (a) outbound internet: expected to FAIL (dropped by pf).
            result.outboundErrno = connectErrno(ip: "1.1.1.1", port: 443, timeout: 4.0)
            // (b) loopback: expected ECONNREFUSED (passed pf; nothing listens on port 9).
            result.loopbackErrno = connectErrno(ip: "127.0.0.1", port: 9, timeout: 4.0)

            writeProbeResult(result, to: writeFD)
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
        var chunk = [UInt8](repeating: 0, count: 64)
        while true {
            let n = Darwin.read(readFD, &chunk, chunk.count)
            if n <= 0 { break }
            data.append(contentsOf: chunk[0..<Int(n)])
        }
        Darwin.close(readFD)

        var waitStatus: Int32 = 0
        _ = waitpid(pid, &waitStatus, 0)

        guard data.count >= MemoryLayout<ProbeResult>.size else {
            throw AegirDaemonError.jailTestFailed(
                "probe child wrote no result (wait status \(waitStatus))")
        }
        var probe = ProbeResult(status: -1, outboundErrno: -1, loopbackErrno: -1)
        _ = data.withUnsafeBytes { src in
            withUnsafeMutableBytes(of: &probe) { dst in
                memcpy(dst.baseAddress!, src.baseAddress!, MemoryLayout<ProbeResult>.size)
            }
        }

        let exitedCleanly = (waitStatus & 0x7F) == 0
        guard exitedCleanly else {
            throw AegirDaemonError.jailTestFailed(
                "probe child died abnormally (wait status \(waitStatus))")
        }
        guard probe.status == 0 else {
            throw AegirDaemonError.jailTestFailed(
                "probe setup failed at stage \(probe.status) (1=getpwnam 2=setgroups 3=setgid 4=setuid)")
        }
        return probe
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

private func writeProbeResult(_ result: ProbeResult, to fd: Int32) {
    var r = result
    withUnsafeBytes(of: &r) { buf in
        _ = Darwin.write(fd, buf.baseAddress!, buf.count)
    }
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

    // Wait for the socket to become writable (connection finished) or timeout.
    var tv = timeval(tv_sec: Int(timeout),
                     tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
    var writeSet = fd_set()
    withUnsafeMutableBytes(of: &writeSet) { raw in
        // fd_set is 32 Int32 words; set bit (fd % 32) of word (fd / 32).
        let words = raw.baseAddress!.assumingMemoryBound(to: Int32.self)
        words[Int(fd / 32)] |= Int32(1) << (fd % 32)
    }
    let selRC = select(fd + 1, nil, &writeSet, nil, &tv)
    if selRC == 0 { return ETIMEDOUT }
    guard selRC > 0 else { return errno }

    var soError: Int32 = 0
    var len = socklen_t(MemoryLayout<Int32>.size)
    guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else { return errno }
    return soError
}
