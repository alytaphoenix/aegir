import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

/// Builds the AegirStats payload for the `stats` command. Safe to call
/// concurrently from multiple connection tasks; all subprocess calls are
/// read-only.
public final class StatsProvider: @unchecked Sendable {
    private let stateStore: StateStore
    private let startDate: Date

    public init(stateStore: StateStore, startDate: Date) {
        self.stateStore = stateStore
        self.startDate = startDate
    }

    public func buildStats() throws -> AegirStats {
        let state = stateStore.state

        // ---- jail ----
        let info = ProcessUtils.run("/sbin/pfctl", ["-s", "info"], timeout: 30)
        let pfEnabled = info.stdout.contains("Status: Enabled")
        let rulesResult = ProcessUtils.run(
            "/sbin/pfctl", ["-a", AegirPaths.pfAnchor, "-v", "-s", "rules"], timeout: 30)
        let rules = rulesResult.exitCode == 0 ? PFRules.parseRuleStats(rulesResult.stdout) : []
        let anchorLoaded = rulesResult.exitCode == 0 && !rules.isEmpty
        let jail = JailStats(on: state.jailOn, pfEnabled: pfEnabled,
                             anchorLoaded: anchorLoaded, rules: rules)

        // ---- splash ----
        let processes = splashProcesses()
        let engineVersion = state.engineVersion ?? currentEngineVersion()
        let splash = SplashStats(running: !processes.isEmpty,
                                 engineVersion: engineVersion,
                                 processes: processes)

        // ---- storage ----
        let storage = StorageStats(modelsBytes: duSK(AegirPaths.modelsDir),
                                   cacheBytes: duSK(AegirPaths.cacheDir),
                                   modelCount: state.models.count)

        // ---- updates ----
        var updateAvailable = false
        if let current = engineVersion, let latest = state.latestKnownEngine {
            updateAvailable = Semver.lessThan(current, latest)
        }
        let updates = UpdateStats(lastCheck: state.lastUpdateCheck,
                                  engineCurrent: engineVersion,
                                  engineLatest: state.latestKnownEngine,
                                  updateAvailable: updateAvailable)

        // ---- logs ----
        let logs = logsStats()

        return AegirStats(daemonVersion: AegirVersion,
                          uptimeSeconds: Int(Date().timeIntervalSince(startDate)),
                          jail: jail, splash: splash, storage: storage,
                          updates: updates, logs: logs)
    }

    // MARK: - splash

    /// `ps -U _splash -o pid= -o %cpu= -o rss= -o etime= -o command=`;
    /// rss is reported in KB and converted to bytes. Only lines whose
    /// command is the engine binary count — the service user also owns
    /// other processes (per-uid distnoted agents etc.) that must not be
    /// reported as a running engine.
    private func splashProcesses() -> [SplashProcess] {
        let result = ProcessUtils.run("/bin/ps",
            ["-U", AegirPaths.serviceUser,
             "-o", "pid=", "-o", "%cpu=", "-o", "rss=", "-o", "etime=", "-o", "command="],
            timeout: 30)
        guard result.exitCode == 0 else { return [] }

        var processes: [SplashProcess] = []
        for rawLine in result.stdout.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 5,
                  let pid = Int(parts[0]),
                  let cpu = Double(parts[1]), cpu.isFinite,
                  let rssKB = Int(parts[2]) else { continue }
            let etime = String(parts[3])
            let command = parts[4...].joined(separator: " ")
            guard AegirUtil.isEngineProcessCommand(command) else { continue }
            processes.append(SplashProcess(pid: pid, cpuPercent: cpu,
                                           memBytes: rssKB * 1024,
                                           etime: etime, command: command))
        }
        return processes
    }

    /// Version recorded in the `current` engine symlink's destination.
    private func currentEngineVersion() -> String? {
        guard let destination = try? FileManager.default
            .destinationOfSymbolicLink(atPath: AegirPaths.currentEngineSymlink) else {
            return nil
        }
        return (destination as NSString).lastPathComponent
    }

    // MARK: - storage

    /// `du -sk` on a path, converted from KB to bytes (0 if missing/error).
    private func duSK(_ path: String) -> Int {
        guard FileManager.default.fileExists(atPath: path) else { return 0 }
        let result = ProcessUtils.run("/usr/bin/du", ["-sk", path], timeout: 60)
        guard result.exitCode == 0 else { return 0 }
        guard let token = result.stdout.split(whereSeparator: { $0.isWhitespace }).first else {
            return 0
        }
        return (Int(token) ?? 0) * 1024
    }

    // MARK: - logs

    private func logsStats() -> LogsStats {
        let fm = FileManager.default

        // readableWithoutSudo: any group/other permission bit on the directory.
        var readableWithoutSudo = false
        var st = stat()
        if stat(AegirPaths.logDir, &st) == 0 {
            readableWithoutSudo = (st.st_mode & 0o077) != 0
        }

        var files: [LogFileInfo] = []
        if let names = try? fm.contentsOfDirectory(atPath: AegirPaths.logDir) {
            for name in names.sorted() {
                let fullPath = (AegirPaths.logDir as NSString).appendingPathComponent(name)
                guard let attrs = try? fm.attributesOfItem(atPath: fullPath) else { continue }
                if (attrs[.type] as? FileAttributeType) == .typeDirectory { continue }
                let bytes = (attrs[.size] as? NSNumber)?.intValue ?? 0
                var mtime: String?
                if let date = attrs[.modificationDate] as? Date {
                    mtime = ISO8601DateFormatter().string(from: date)
                }
                files.append(LogFileInfo(name: name, bytes: bytes, mtime: mtime))
            }
        }
        return LogsStats(dir: AegirPaths.logDir,
                         readableWithoutSudo: readableWithoutSudo,
                         files: files)
    }
}
