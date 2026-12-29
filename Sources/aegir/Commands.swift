// Commands.swift — implementation of every aegir subcommand.
//
// The CLI talks to aegird over the two Unix sockets (AegirCore.SocketClient):
// read-only commands go to the stats socket, everything else to the control
// socket. `logs` reads /var/log/aegir directly from disk — file permissions
// are the access control.
//
// Response payload contract (the `data` field of an {"ok":true,"data":...}
// response); all local payload structs decode tolerantly (optional fields) and
// unknown shapes fall back to printing the raw JSON:
//   stats, jail status  -> AegirStats (AegirCore)
//   jail.set            -> {"on":Bool, "pfEnabled":Bool, "anchorLoaded":Bool, "rules":[RuleStat]}
//   jail.test           -> {"outboundBlocked":Bool, "outboundErrno":Int,
//                           "loopbackAllowed":Bool, "loopbackErrno":Int,
//                           "pfBlockCounterDelta":Int, "pass":Bool}
//   update.check        -> {"engineCurrent":String, "engineLatest":String,
//                           "updateAvailable":Bool, "lastCheck":String, "models":[ModelRecord]}
//   update.engine       -> {"version":String, "previousVersion":String, "bytes":Int,
//                           "sha256":String, "unpinned":Bool}
//   update.model        -> {"repo":String, "revision":String, "files":Int, "bytes":Int}
//   models.list         -> [ModelRecord] or {"models":[ModelRecord]}
//   ping                -> {"version":String, "uptimeSeconds":Int}
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif
import Darwin

// MARK: - Argument parsing

/// Minimal manual argument parser: positionals, `--flag`, `--option value`
/// and `--option=value`. Anything else is a usage error.
struct Arguments {
    private(set) var positionals: [String] = []
    private(set) var flags: Set<String> = []
    private(set) var options: [String: String] = [:]

    static func parse(_ args: [String], flags: Set<String>, options: Set<String>) throws -> Arguments {
        var parsed = Arguments()
        var index = 0
        while index < args.count {
            let arg = args[index]
            if arg.hasPrefix("--") {
                let body = arg.dropFirst(2)
                if let equals = body.firstIndex(of: "=") {
                    let name = String(body[..<equals])
                    guard options.contains(name) else {
                        throw UsageError(message: "unknown option '--\(name)'")
                    }
                    parsed.options[name] = String(body[body.index(after: equals)...])
                } else {
                    let name = String(body)
                    if flags.contains(name) {
                        parsed.flags.insert(name)
                    } else if options.contains(name) {
                        index += 1
                        guard index < args.count else {
                            throw UsageError(message: "option '--\(name)' requires a value")
                        }
                        parsed.options[name] = args[index]
                    } else {
                        throw UsageError(message: "unknown option '--\(name)'")
                    }
                }
            } else if arg.hasPrefix("-") && arg.count > 1 {
                throw UsageError(message: "unknown option '\(arg)'")
            } else {
                parsed.positionals.append(arg)
            }
            index += 1
        }
        return parsed
    }
}

// MARK: - Response payload structs (see the contract in the header comment)

private struct JailStatePayload: Decodable {
    var on: Bool?
    var pfEnabled: Bool?
    var anchorLoaded: Bool?
    var rules: [RuleStat]?
}

private struct JailCheckPayload: Decodable {
    var name: String?
    var kind: String?
    var pass: Bool?
    var detail: String?
}

private struct JailTestPayload: Decodable {
    var outboundBlocked: Bool?
    var outboundErrno: Int?
    var loopbackAllowed: Bool?
    var loopbackErrno: Int?
    var pfBlockCounterDelta: Int?
    var pass: Bool?
    var checks: [JailCheckPayload]?
}

private struct UpdateCheckPayload: Decodable {
    var engineCurrent: String?
    var engineLatest: String?
    var updateAvailable: Bool?
    var lastCheck: String?
    var models: [ModelRecord]?
    var modelUpdates: [ModelUpdateStatusPayload]?
}

private struct ModelUpdateStatusPayload: Decodable {
    var repo: String?
    var revision: String?
    var installedCommit: String?
    var latestCommit: String?
    var updateAvailable: Bool?
    var error: String?
}

private struct UpdateEnginePayload: Decodable {
    var version: String?
    var previousVersion: String?
    var bytes: Int?
    var sha256: String?
    var unpinned: Bool?
}

private struct UpdateModelPayload: Decodable {
    var repo: String?
    var revision: String?
    var files: Int?
    var bytes: Int?
    var draft: String?
    var draftError: String?
}

private struct ModelsListPayload: Decodable {
    var models: [ModelRecord]?
}

private struct UpdateModelsPayload: Decodable {
    var updated: [UpdateModelPayload]?
    var failed: [ModelUpdateFailurePayload]?
}

private struct ModelUpdateFailurePayload: Decodable {
    var repo: String?
    var error: String?
}

private struct SuggestedModelPayload: Decodable {
    var id: String?
    var name: String?
    var minMemoryGB: Int?
    var sizeGB: Int?
    var about: String?
}

private struct ModelsAvailablePayload: Decodable {
    var models: [SuggestedModelPayload]?
    var source: String?
    var engineVersion: String?
    var machineMemoryGB: Int?
    var machineAvailableGB: Int?
}

private struct PingPayload: Decodable {
    var version: String?
    var daemonVersion: String?
    var uptimeSeconds: Int?
}

// MARK: - Commands

enum Commands {
    // MARK: Socket helpers

    private static func statsClient() -> SocketClient {
        SocketClient(path: AegirPaths.statsSocket)
    }

    private static func controlClient() -> SocketClient {
        SocketClient(path: AegirPaths.controlSocket)
    }

    /// update.engine / update.model can take a long time (the broker downloads
    /// on our behalf), so they get a much longer socket timeout.
    private static func brokerClient() -> SocketClient {
        SocketClient(path: AegirPaths.controlSocket, timeoutSeconds: 3600)
    }

    static func fetchStatsValue() throws -> JSONValue {
        let response = try statsClient().send(AegirRequest(cmd: .stats))
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty stats payload")
        }
        return data
    }

    static func fetchStats() throws -> AegirStats {
        try decodePayload(AegirStats.self, from: fetchStatsValue())
    }

    // MARK: Dispatch

    static func dispatch(_ args: [String]) throws {
        guard let command = args.first else {
            printUsage()
            return
        }
        let rest = Array(args.dropFirst())
        switch command {
        case "status":
            try requireNoArgs(rest, command: "status")
            try status()
        case "stats":
            let parsed = try Arguments.parse(rest, flags: ["json"], options: [])
            try requireNoPositionals(parsed, command: "stats")
            try stats(compact: parsed.flags.contains("json"))
        case "jail":
            try jail(rest)
        case "logs":
            try logs(rest)
        case "update":
            try update(rest)
        case "models":
            try models(rest)
        case "serve":
            try Serve.run(rest)
        case "_probe":
            // Internal: spawned by aegird as _splash for jail.test.
            try Probe.run(rest)
        case "ping":
            try requireNoArgs(rest, command: "ping")
            try ping()
        case "version":
            try requireNoArgs(rest, command: "version")
            print(AegirVersion)
        case "help", "--help", "-h":
            printUsage()
        default:
            throw UsageError(message: "unknown command '\(command)'")
        }
    }

    private static func requireNoArgs(_ args: [String], command: String) throws {
        let parsed = try Arguments.parse(args, flags: [], options: [])
        try requireNoPositionals(parsed, command: command)
    }

    private static func requireNoPositionals(_ parsed: Arguments, command: String) throws {
        if let extra = parsed.positionals.first {
            throw UsageError(message: "unexpected argument '\(extra)' for 'aegir \(command)'")
        }
    }

    // MARK: status / stats

    /// aegir status — human-readable summary from the stats socket.
    static func status() throws {
        let stats = try fetchStats()
        print("aegir \(AegirVersion) — daemon \(stats.daemonVersion), uptime \(FormatUtils.uptime(stats.uptimeSeconds))")
        print("")
        printJailSection(stats.jail)
        print("")
        printSplashSection(stats.splash)
        print("")
        printStorageSection(stats.storage)
        print("")
        printUpdatesSection(stats.updates)
        print("")
        printLogsSection(stats.logs)
    }

    /// aegir stats [--json] — full AegirStats; pretty-printed by default,
    /// compact single-line with --json.
    static func stats(compact: Bool) throws {
        let value = try fetchStatsValue()
        // Validate the payload shape before printing it.
        _ = try decodePayload(AegirStats.self, from: value)
        let encoder = JSONEncoder()
        encoder.outputFormatting = compact ? [.sortedKeys] : [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(value)
        print(String(decoding: data, as: UTF8.self))
    }

    // MARK: jail

    static func jail(_ args: [String]) throws {
        guard let subcommand = args.first else {
            throw UsageError(message: "usage: aegir jail on|off|status|test")
        }
        let rest = Array(args.dropFirst())
        switch subcommand {
        case "on":
            try requireNoArgs(rest, command: "jail on")
            try setJail(true)
        case "off":
            try requireNoArgs(rest, command: "jail off")
            try setJail(false)
        case "status":
            try requireNoArgs(rest, command: "jail status")
            try jailStatus()
        case "test":
            try requireNoArgs(rest, command: "jail test")
            try jailTest()
        default:
            throw UsageError(message: "unknown jail subcommand '\(subcommand)' (expected on, off, status or test)")
        }
    }

    /// aegir jail on|off — control socket {cmd:jail.set}.
    static func setJail(_ on: Bool) throws {
        let response = try controlClient().send(AegirRequest(cmd: .jailSet, on: on))
        guard let data = try checkResponse(response) else {
            print("jail: \(on ? "ON" : "off")")
            return
        }
        guard let state = try? decodePayload(JailStatePayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        let effectiveOn = state.on ?? on
        print("jail: \(effectiveOn ? "ON" : "off")")
        if let pfEnabled = state.pfEnabled {
            print("  pf enabled: \(FormatUtils.yesNo(pfEnabled))")
        }
        if let anchorLoaded = state.anchorLoaded {
            print("  anchor loaded: \(FormatUtils.yesNo(anchorLoaded))")
        }
        if let rules = state.rules, !rules.isEmpty {
            print("  rules:")
            for rule in rules {
                print("    \(rule.rule)")
                print("      packets \(rule.packets)  bytes \(FormatUtils.humanBytes(rule.bytes))")
            }
        }
    }

    /// aegir jail status — the jail section of the stats payload.
    static func jailStatus() throws {
        let stats = try fetchStats()
        printJailSection(stats.jail)
    }

    /// aegir jail test — control socket {cmd:jail.test}; prints a verdict.
    /// Exits 1 when the verdict is FAIL (the jail is not holding).
    static func jailTest() throws {
        // The daemon allows the probe up to 90s (blocked connects burn
        // their timeouts; a fresh-name DNS resolve can take ~30s on a slow
        // resolver), so the client must wait well past that — the default
        // 30s produced "read failed: Resource temporarily unavailable".
        let response = try SocketClient(path: AegirPaths.controlSocket, timeoutSeconds: 150)
            .send(AegirRequest(cmd: .jailTest))
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty jail.test payload")
        }
        guard let result = try? decodePayload(JailTestPayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        // Print the enforcement matrix when present (newer daemons), else
        // fall back to the legacy summary fields.
        if let checks = result.checks, !checks.isEmpty {
            print("jail enforcement matrix:")
            for check in checks {
                let mark = (check.pass ?? false) ? "PASS" : "FAIL"
                print("  [\(mark)] \(check.kind ?? "?"): \(check.name ?? "?") — \(check.detail ?? "")")
            }
            if checks.contains(where: { $0.kind == "limitation" }) {
                print("note: [limitation] rows are known macOS constraints, not verdict failures — see SECURITY.md")
            }
        }
        let outboundBlocked = result.outboundBlocked ?? false
        let loopbackAllowed = result.loopbackAllowed ?? false
        // With the matrix printed above, the per-check lines carry the
        // errnos; bare errno suffixes here were misleading (e.g. "NO
        // (errno 60)" when DNS resolved but TCP timed out). Keep them
        // only for the legacy no-matrix fallback.
        let suffix: (Int?) -> String = (result.checks?.isEmpty == false) ? { _ in "" } : errnoSuffix
        print("outbound blocked: \(FormatUtils.upperYesNo(outboundBlocked))\(suffix(result.outboundErrno))")
        print("loopback allowed: \(FormatUtils.upperYesNo(loopbackAllowed))\(suffix(result.loopbackErrno))")
        if let delta = result.pfBlockCounterDelta {
            print("pf block counter delta: \(delta)")
        }
        let pass = result.pass ?? (outboundBlocked && loopbackAllowed)
        print("overall: \(pass ? "PASS" : "FAIL")")
        if !pass {
            throw ReportedError()
        }
    }

    private static func errnoSuffix(_ code: Int?) -> String {
        code.map { " (errno \($0))" } ?? ""
    }

    // MARK: logs

    /// aegir logs [--file NAME] [--follow] [--list]
    ///
    /// Reads /var/log/aegir directly from disk — file permissions are the
    /// access control, so while the jail is on this needs sudo.
    static func logs(_ args: [String]) throws {
        let parsed = try Arguments.parse(args, flags: ["follow", "list"], options: ["file"])
        try requireNoPositionals(parsed, command: "logs")
        let wantsList = parsed.flags.contains("list")
        let wantsFollow = parsed.flags.contains("follow")
        let fileName = parsed.options["file"]
        if wantsList && (wantsFollow || fileName != nil) {
            throw UsageError(message: "--list cannot be combined with --follow or --file")
        }
        if wantsList {
            try listLogs()
        } else {
            try readLogFile(named: fileName ?? defaultLogFileName, follow: wantsFollow)
        }
    }

    private static var defaultLogFileName: String {
        (AegirPaths.daemonLog as NSString).lastPathComponent
    }

    /// aegir logs --list — log file metadata via the stats socket (no sudo needed).
    static func listLogs() throws {
        let stats = try fetchStats()
        print("log dir: \(stats.logs.dir) (readable without sudo: \(FormatUtils.yesNo(stats.logs.readableWithoutSudo)))")
        if stats.logs.files.isEmpty {
            print("no log files reported")
            return
        }
        let rows = stats.logs.files.map { file in
            [file.name, FormatUtils.humanBytes(file.bytes), file.mtime ?? "-"]
        }
        printTable(headers: ["NAME", "BYTES", "MTIME"], rows: rows)
    }

    private static func validateLogFileName(_ name: String) throws {
        if name.isEmpty || name == "." || name == ".." || name.contains("/") {
            throw UsageError(message: "invalid log file name '\(name)' (expected a plain file name within \(AegirPaths.logDir))")
        }
    }

    /// Dump a log file to stdout, optionally following appended data (tail -f
    /// style, polling once a second) until Ctrl-C.
    static func readLogFile(named name: String, follow: Bool) throws {
        try validateLogFileName(name)
        let path = "\(AegirPaths.logDir)/\(name)"
        let fd = open(path, O_RDONLY)
        guard fd >= 0 else {
            let code = errno
            if code == EACCES || code == EPERM {
                Output.err("permission denied — log files are root-only while the jail is on. Run: sudo aegir logs")
            } else {
                Output.err("error: cannot open \(path): \(String(cString: strerror(code)))")
            }
            throw ReportedError()
        }
        defer { close(fd) }

        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        try drainAvailable(fd, path: path, buffer: &buffer)
        guard follow else { return }
        while true {
            sleep(1)
            try drainAvailable(fd, path: path, buffer: &buffer)
        }
    }

    /// Copy everything currently readable from `fd` to stdout; returns at EOF.
    private static func drainAvailable(_ fd: Int32, path: String, buffer: inout [UInt8]) throws {
        while true {
            let count = buffer.withUnsafeMutableBytes { pointer in
                read(fd, pointer.baseAddress!, pointer.count)
            }
            if count == 0 { return }
            guard count > 0 else {
                if errno == EINTR { continue }
                Output.err("error: read failed on \(path): \(String(cString: strerror(errno)))")
                throw ReportedError()
            }
            writeStdout(buffer, count: count)
        }
    }

    private static func writeStdout(_ buffer: [UInt8], count: Int) {
        buffer.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            var written = 0
            while written < count {
                let n = write(STDOUT_FILENO, base.advanced(by: written), count - written)
                if n > 0 {
                    written += n
                    continue
                }
                if n < 0 && errno == EINTR { continue }
                return
            }
        }
    }

    // MARK: update

    static func update(_ args: [String]) throws {
        guard let subcommand = args.first else {
            throw UsageError(message: "usage: aegir update check | engine [VERSION] [--allow-unpinned] | model REPO[:VARIANT] [--revision REV] | models")
        }
        let rest = Array(args.dropFirst())
        switch subcommand {
        case "check":
            try requireNoArgs(rest, command: "update check")
            try updateCheck()
        case "engine":
            let parsed = try Arguments.parse(rest, flags: ["allow-unpinned"], options: [])
            if parsed.positionals.count > 1 {
                throw UsageError(message: "usage: aegir update engine [VERSION] [--allow-unpinned]")
            }
            try updateEngine(version: parsed.positionals.first,
                             allowUnpinned: parsed.flags.contains("allow-unpinned"))
        case "model":
            let parsed = try Arguments.parse(rest, flags: ["no-draft"], options: ["revision"])
            guard parsed.positionals.count == 1 else {
                throw UsageError(message: "usage: aegir update model REPO[:VARIANT] [--revision REV] [--no-draft]")
            }
            try updateModel(repo: parsed.positionals[0], revision: parsed.options["revision"],
                            noDraft: parsed.flags.contains("no-draft"))
        case "models":
            try requireNoArgs(rest, command: "update models")
            try updateModels()
        default:
            throw UsageError(message: "unknown update subcommand '\(subcommand)' (expected check, engine, model or models)")
        }
    }

    /// aegir update check — control socket {cmd:update.check}.
    static func updateCheck() throws {
        let response = try controlClient().send(AegirRequest(cmd: .updateCheck))
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty update.check payload")
        }
        guard let payload = try? decodePayload(UpdateCheckPayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        print("engine current: \(payload.engineCurrent ?? "unknown")")
        print("engine latest:  \(payload.engineLatest ?? "unknown")")
        if let available = payload.updateAvailable {
            print("update available: \(FormatUtils.upperYesNo(available))")
        }
        if let lastCheck = payload.lastCheck {
            print("last check: \(lastCheck)")
        }
        print("installed models:")
        if let models = payload.models, !models.isEmpty {
            for model in models {
                print("  \(model.modelID) @ \(model.revision) — \(FormatUtils.humanBytes(model.sizeBytes)), \(model.fileCount) files, installed \(model.installedAt)")
            }
        } else {
            print("  (none)")
        }
        if let updates = payload.modelUpdates, !updates.isEmpty {
            print("model currency:")
            for status in updates {
                let repo = status.repo ?? "?"
                if let error = status.error {
                    print("  \(repo) — check failed: \(error)")
                } else if status.updateAvailable == true {
                    let from = status.installedCommit.map { String($0.prefix(12)) } ?? "unknown"
                    let to = status.latestCommit.map { String($0.prefix(12)) } ?? "unknown"
                    print("  \(repo) — UPDATE AVAILABLE (installed \(from), latest \(to)); run: aegir update model \(repo)")
                } else {
                    print("  \(repo) — up to date")
                }
            }
        }
    }

    /// aegir update engine [VERSION] [--allow-unpinned] — control socket
    /// {cmd:update.engine}. Unpinned installs are audit-logged by the daemon.
    static func updateEngine(version: String?, allowUnpinned: Bool) throws {
        let request = AegirRequest(cmd: .updateEngine, version: version,
                                   allowUnpinned: allowUnpinned ? true : nil)
        let response = try brokerClient().send(request)
        guard let data = try checkResponse(response) else {
            print("engine update complete")
            return
        }
        guard let payload = try? decodePayload(UpdateEnginePayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        let installed = payload.version ?? version ?? "unknown"
        if let previous = payload.previousVersion {
            print("installed engine \(installed) (previously \(previous))")
        } else {
            print("installed engine \(installed)")
        }
        if let bytes = payload.bytes {
            print("downloaded: \(FormatUtils.humanBytes(bytes))")
        }
        if let sha256 = payload.sha256 {
            print("sha256: \(sha256)")
        }
        if payload.unpinned == true {
            print("warning: unpinned install — recorded in the audit log")
        }
    }

    /// aegir update model REPO [--revision REV] — control socket {cmd:update.model}.
    static func updateModel(repo: String, revision: String?, noDraft: Bool = false) throws {
        let request = AegirRequest(cmd: .updateModel, repo: repo, revision: revision,
                                   noDraft: noDraft ? true : nil)
        let response = try brokerClient().send(request)
        guard let data = try checkResponse(response) else {
            print("model update complete")
            return
        }
        guard let payload = try? decodePayload(UpdateModelPayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        print("installed model \(payload.repo ?? repo) @ \(payload.revision ?? revision ?? "main")")
        if let files = payload.files {
            print("files: \(files)")
        }
        if let bytes = payload.bytes {
            print("size: \(FormatUtils.humanBytes(bytes))")
        }
        if let draft = payload.draft {
            print("also installed DFlash2 draft: \(draft) (auto-selected for this model family)")
        }
        if let draftError = payload.draftError {
            Output.err("warning: DFlash2 draft not installed (\(draftError))")
            Output.err("install it manually: aegir update model \(draftError.split(separator: ":").first ?? "")")
        }
    }

    // MARK: models

    /// aegir update models — control socket {cmd:update.models}; refreshes
    /// every installed model to the current HEAD of its revision.
    static func updateModels() throws {
        let response = try brokerClient().send(AegirRequest(cmd: .updateModels))
        guard let data = try checkResponse(response) else {
            print("model updates complete")
            return
        }
        guard let payload = try? decodePayload(UpdateModelsPayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        let updated = payload.updated ?? []
        let failed = payload.failed ?? []
        for model in updated {
            print("updated \(model.repo ?? "?") @ \(model.revision ?? "main")" +
                  (model.files.map { " — \($0) files, \(FormatUtils.humanBytes(model.bytes ?? 0))" } ?? ""))
        }
        for failure in failed {
            Output.err("failed \(failure.repo ?? "?"): \(failure.error ?? "unknown error")")
        }
        print("\(updated.count) updated, \(failed.count) failed")
        if !failed.isEmpty {
            throw ReportedError()
        }
    }

    static func models(_ args: [String]) throws {
        guard let subcommand = args.first else {
            throw UsageError(message: "usage: aegir models list | available")
        }
        let rest = Array(args.dropFirst())
        switch subcommand {
        case "list":
            try requireNoArgs(rest, command: "models list")
            try modelsList()
        case "available":
            try requireNoArgs(rest, command: "models available")
            try modelsAvailable()
        default:
            throw UsageError(message: "unknown models subcommand '\(subcommand)' (expected list or available)")
        }
    }

    /// aegir models available — control socket {cmd:models.available};
    /// prints the curated model list shipped inside the installed engine,
    /// marking the models that fit this Mac's memory.
    static func modelsAvailable() throws {
        let response = try controlClient().send(AegirRequest(cmd: .modelsAvailable))
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty models.available payload")
        }
        guard let payload = try? decodePayload(ModelsAvailablePayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        let models = payload.models ?? []
        if models.isEmpty {
            print("no suggested models in the installed engine")
            return
        }
        var header = "suggested models"
        if let version = payload.engineVersion {
            header += " (engine \(version))"
        }
        if let total = payload.machineMemoryGB {
            header += " — this Mac has \(total) GB total"
            if let available = payload.machineAvailableGB {
                header += ", \(available) GB available now"
            }
        }
        print(header)
        let total = payload.machineMemoryGB
        let available = payload.machineAvailableGB
        let rows = models.map { model in
            let fits: String
            if let need = model.minMemoryGB, let have = total {
                fits = need <= have ? "yes" : "no"
            } else {
                fits = "?"
            }
            let fitsNow: String
            if let need = model.minMemoryGB, let have = available {
                fitsNow = need <= have ? "yes" : "no"
            } else {
                fitsNow = "?"
            }
            return [model.id ?? "?", model.name ?? "",
                    model.minMemoryGB.map { "\($0) GB" } ?? "?",
                    model.sizeGB.map { "\($0) GB" } ?? "?",
                    fits, fitsNow, model.about ?? ""]
        }
        printTable(headers: ["MODEL", "NAME", "MIN RAM", "DOWNLOAD", "FITS", "FITS NOW", "ABOUT"], rows: rows)
        print("")
        print("FITS      — model's minimum RAM vs this Mac's total memory")
        print("FITS NOW  — vs memory free + reclaimable right now (changes as apps open/quit)")
        print("install one:  aegir update model OWNER/REPO[:VARIANT]")
        print("serve it:     aegir serve --model OWNER/REPO[:VARIANT]")
    }

    /// aegir models list — control socket {cmd:models.list}; prints a table.
    static func modelsList() throws {
        let response = try controlClient().send(AegirRequest(cmd: .modelsList))
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty models.list payload")
        }
        let records: [ModelRecord]
        if let array = try? decodePayload([ModelRecord].self, from: data) {
            records = array
        } else if let wrapper = try? decodePayload(ModelsListPayload.self, from: data) {
            records = wrapper.models ?? []
        } else {
            printRawJSON(data)
            return
        }
        if records.isEmpty {
            print("no models installed")
            return
        }
        let rows = records.map { record in
            [record.modelID, record.revision, FormatUtils.humanBytes(record.sizeBytes),
             "\(record.fileCount)", record.installedAt]
        }
        printTable(headers: ["REPO", "REVISION", "SIZE", "FILES", "INSTALLED"], rows: rows)
    }

    // MARK: ping

    /// aegir ping — stats socket {cmd:ping}; prints daemon version + uptime.
    static func ping() throws {
        let response = try statsClient().send(AegirRequest(cmd: .ping))
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty ping payload")
        }
        guard let payload = try? decodePayload(PingPayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        let version = payload.version ?? payload.daemonVersion ?? "unknown"
        var line = "aegird \(version)"
        if let uptimeSeconds = payload.uptimeSeconds {
            line += " — uptime \(FormatUtils.uptime(uptimeSeconds))"
        }
        print(line)
    }

    // MARK: Section printers (shared by status and jail status)

    static func printJailSection(_ jail: JailStats) {
        print("jail: \(jail.on ? "ON" : "off")")
        print("  pf enabled:    \(FormatUtils.yesNo(jail.pfEnabled))")
        print("  anchor loaded: \(FormatUtils.yesNo(jail.anchorLoaded)) (\(AegirPaths.pfAnchor))")
        if jail.rules.isEmpty {
            print("  rules: (none reported)")
        } else {
            print("  rules:")
            for rule in jail.rules {
                print("    \(rule.rule)")
                print("      evaluations \(rule.evaluations)  packets \(rule.packets)  bytes \(FormatUtils.humanBytes(rule.bytes))")
            }
        }
    }

    private static func printSplashSection(_ splash: SplashStats) {
        let engine = splash.engineVersion ?? "unknown"
        print("splash: \(splash.running ? "running" : "not running") (engine \(engine))")
        for process in splash.processes {
            print("  pid \(process.pid)  cpu \(String(format: "%.1f", process.cpuPercent))%  mem \(FormatUtils.gigabytes(process.memBytes))  etime \(process.etime)  \(process.command)")
        }
    }

    private static func printStorageSection(_ storage: StorageStats) {
        print("storage:")
        print("  models: \(FormatUtils.humanBytes(storage.modelsBytes)) (\(storage.modelCount) model\(storage.modelCount == 1 ? "" : "s"))")
        print("  cache:  \(FormatUtils.humanBytes(storage.cacheBytes))")
    }

    private static func printUpdatesSection(_ updates: UpdateStats) {
        print("updates:")
        print("  engine current: \(updates.engineCurrent ?? "unknown")")
        print("  engine latest:  \(updates.engineLatest ?? "unknown")")
        print("  update available: \(FormatUtils.upperYesNo(updates.updateAvailable))")
        if let lastCheck = updates.lastCheck {
            print("  last check: \(lastCheck)")
        }
    }

    private static func printLogsSection(_ logs: LogsStats) {
        print("logs:")
        print("  dir: \(logs.dir) (readable without sudo: \(FormatUtils.yesNo(logs.readableWithoutSudo)))")
        if logs.files.isEmpty {
            print("  files: (none reported)")
        } else {
            print("  files:")
            for file in logs.files {
                print("    \(file.name)  \(FormatUtils.humanBytes(file.bytes))  \(file.mtime ?? "-")")
            }
        }
    }

    // MARK: Usage

    static func printUsage() {
        print("""
        aegir — user CLI for the Aegir pf jail around the Splash inference engine

        usage: aegir <command> [arguments] [options]

        commands:
          status                                summary: jail, pf counters, splash processes, storage, updates, logs
          stats [--json]                        full stats payload as JSON (pretty-printed; --json = compact one line)
          jail on | off                         enable or disable the pf jail (owner only)
          jail status                           print the jail section of the stats payload
          jail test                             self-test: outbound block, loopback pass, pf block counters
          logs [--file NAME] [--follow]         read /var/log/aegir/NAME directly (default: aegird.log)
          logs --list                           list log file metadata via the stats socket (no sudo needed)
              --file NAME                       log file name within /var/log/aegir
              --follow                          keep polling for appended data until Ctrl-C
          update check                          show current vs latest engine, installed models and their currency
          update engine [VERSION] [--allow-unpinned]
                                                install an engine via the root update broker
                                                note: unpinned installs are recorded in the audit log
          update model REPO[:VARIANT] [--revision REV] [--no-draft]
                                                install a model via the root update broker;
                                                the family's DFlash2 draft is auto-installed
                                                too (small) unless --no-draft is passed;
                                                :VARIANT selects one quant of a multi-quant GGUF repo
          update models                       re-install every installed model at its revision's current HEAD
          models list                           table of installed models
          models available                      curated model list from the installed engine,
                                                marked with what fits this Mac's memory
          serve [--foreground] --model REPO [--port N] [--revision REV] [--api-key KEY] [-- EXTRA...]
                                                run and serve Splash natively inside the jail;
                                                default: background launchd job (logs via
                                                `sudo aegir logs --file serve.log`);
                                                --foreground keeps output in this terminal
          serve stop                            stop the background server
          ping                                  daemon version and uptime
          version                               print the aegir version
          help                                  show this help

        log files are root-only while the jail is on — run `sudo aegir logs` to read them.
        exit codes: 0 success, 1 runtime error, 2 usage error
        """)
    }
}
