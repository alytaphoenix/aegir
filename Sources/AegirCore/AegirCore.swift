// AegirCore — shared types, paths, and helpers for aegir and aegird.

public let AegirVersion = "0.1.0"

// MARK: - Paths

public enum AegirPaths {
    public static let prefix = "/Library/Aegir"
    public static let binDir = "\(prefix)/bin"
    public static let cliBinary = "\(binDir)/aegir"
    public static let daemonBinary = "\(binDir)/aegird"
    public static let launcherBinary = "\(binDir)/aegir-splash"
    public static let manifest = "\(prefix)/manifest.json"
    public static let enginesDir = "\(prefix)/engines/splash"
    public static let currentEngineSymlink = "\(enginesDir)/current"

    public static let dbDir = "/var/db/aegir"
    public static let ownerFile = "\(dbDir)/owner"
    public static let configFile = "\(dbDir)/config.json"
    public static let stateFile = "\(dbDir)/state.json"
    public static let pfRulesFile = "\(dbDir)/pf/jail.rules"
    public static let stagingDir = "\(dbDir)/staging"
    public static let modelsDir = "\(dbDir)/models"
    public static let cacheDir = "\(dbDir)/cache"
    /// Explicit SSD (prefix/KV) cache location inside the locked cache dir.
    public static let ssdCacheDir = "\(cacheDir)/ssd"
    public static let tmpDir = "\(dbDir)/tmp"
    public static let homeDir = "\(dbDir)/home"

    public static let logDir = "/var/log/aegir"
    public static let daemonLog = "\(logDir)/aegird.log"
    public static let auditLog = "\(logDir)/audit.log"
    public static let brokerLog = "\(logDir)/broker.log"

    public static let runDir = "/var/run/aegir"
    public static let statsSocket = "\(runDir)/stats.sock"
    public static let controlSocket = "\(runDir)/control.sock"

    /// Background serving: launchd job registered by aegird.
    public static let serveLabel = "com.aegir.serve"
    public static let serveDir = "\(dbDir)/serve"
    public static let servePlist = "\(serveDir)/\(serveLabel).plist"
    public static let serveLog = "\(logDir)/serve.log"

    public static let launchdPlist = "/Library/LaunchDaemons/com.aegir.daemon.plist"
    public static let pfConf = "/etc/pf.conf"

    public static let serviceUser = "_splash"
    public static let serviceGroup = "_splash"
    public static let pfAnchor = "com.aegir.jail"

    /// The engine binary the launcher execs (through the root-owned `current` symlink).
    public static let engineBinary = "\(currentEngineSymlink)/splash"
}

// MARK: - Jail probe wire format

/// Header written by the jail.test probe child before its check records.
public struct ProbeHeader: Sendable {
    public var status: Int32   // 0 = ok; 1...4 = setup stage that failed
    public var count: Int32    // number of ProbeCheckRecord entries that follow
    public init(status: Int32, count: Int32) {
        self.status = status; self.count = count
    }
}

/// One probe check result (per-check semantics defined in JailManager).
public struct ProbeCheckRecord: Sendable {
    public var id: Int32
    public var result: Int32
    public var aux: Int32
    public init(id: Int32, result: Int32, aux: Int32) {
        self.id = id; self.result = result; self.aux = aux
    }
}

public enum ProbeWireError: Error, CustomStringConvertible {
    case truncated(String)
    case malformed(String)
    public var description: String {
        switch self {
        case .truncated(let what): "truncated probe payload: \(what)"
        case .malformed(let what): "malformed probe payload: \(what)"
        }
    }
}

/// Serialization for the jail.test probe pipe protocol: a fixed-size header
/// followed by fixed-size check records (raw memory layout; both sides are
/// the same binary family on the same machine).
public enum ProbeWire {
    public static let headerSize = MemoryLayout<ProbeHeader>.size
    public static let recordSize = MemoryLayout<ProbeCheckRecord>.size
    public static let maxRecords = 64

    public static func serialize(header: ProbeHeader, records: [ProbeCheckRecord]) -> Data {
        var data = Data()
        var h = header
        withUnsafeBytes(of: &h) { data.append(contentsOf: $0) }
        for var r in records {
            withUnsafeBytes(of: &r) { data.append(contentsOf: $0) }
        }
        return data
    }

    public static func parse(_ data: Data) throws -> (header: ProbeHeader, records: [ProbeCheckRecord]) {
        guard data.count >= headerSize else {
            throw ProbeWireError.truncated("header (have \(data.count) bytes)")
        }
        var header = ProbeHeader(status: -1, count: 0)
        _ = data.withUnsafeBytes { src in
            withUnsafeMutableBytes(of: &header) { dst in
                memcpy(dst.baseAddress!, src.baseAddress!, headerSize)
            }
        }
        guard header.count >= 0, header.count < maxRecords else {
            throw ProbeWireError.malformed("record count \(header.count)")
        }
        let expected = headerSize + Int(header.count) * recordSize
        guard data.count >= expected else {
            throw ProbeWireError.truncated("records (have \(data.count) bytes, need \(expected))")
        }
        var records: [ProbeCheckRecord] = []
        for i in 0..<Int(header.count) {
            var rec = ProbeCheckRecord(id: 0, result: 0, aux: 0)
            let offset = headerSize + i * recordSize
            _ = data.withUnsafeBytes { src in
                withUnsafeMutableBytes(of: &rec) { dst in
                    memcpy(dst.baseAddress!, src.baseAddress!.advanced(by: offset), recordSize)
                }
            }
            records.append(rec)
        }
        return (header, records)
    }
}

// MARK: - Shared utilities

public enum AegirUtil {
    /// Random hex string from /dev/urandom (API keys).
    public static func randomHex(bytes count: Int) -> String {
        var buffer = [UInt8](repeating: 0, count: count)
        let fd = open("/dev/urandom", O_RDONLY)
        guard fd >= 0 else { return "aegir-default-key" }
        defer { close(fd) }
        let n = read(fd, &buffer, count)
        guard n == count else { return "aegir-default-key" }
        return buffer.map { String(format: "%02x", $0) }.joined()
    }

    /// First TCP port at or after `start` that can be bound on loopback.
    public static func firstFreeLoopbackPort(startingAt start: Int) -> Int? {
        for candidate in start..<min(start + 200, 65536) {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = in_port_t(candidate).bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            let bindRC = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            close(fd)
            if bindRC == 0 { return candidate }
        }
        return nil
    }

    /// Hub repo name rules: `owner/name`, alnum plus - _ . per part,
    /// no leading "/", no ".." (path-traversal rejection).
    public static func isValidRepoName(_ repo: String) -> Bool {
        guard !repo.isEmpty, !repo.hasPrefix("/"), !repo.contains("..") else { return false }
        let allowed = CharacterSet(charactersIn:
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")
        let parts = repo.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        return parts.allSatisfy { part in
            !part.isEmpty && part.unicodeScalars.allSatisfy { allowed.contains($0) }
        }
    }

    /// Inject the jailed SSD cache location into `splash serve` arguments
    /// when the caller enables the persistent cache without naming a
    /// directory — so the cache always lives inside the locked tree.
    /// Returns the arguments unchanged when no injection is needed.
    public static func withJailedSSDCacheDir(_ args: [String]) -> [String] {
        guard args.contains("--persistent-cache") else { return args }
        guard !args.contains("--cache-dir"),
              !args.contains(where: { $0.hasPrefix("--cache-dir=") }) else { return args }
        return args + ["--cache-dir", AegirPaths.ssdCacheDir]
    }

    /// Directory/file modes for the model store depending on jail state.
    /// Jailed: nothing for group/other (sudo required to read). Unjailed:
    /// admin group may read (oMLX-style clients), world still nothing.
    public static func modelStoreModes(jailed: Bool) -> (dir: UInt16, file: UInt16) {
        jailed ? (0o700, 0o600) : (0o750, 0o640)
    }
}

// MARK: - Background serve plist

/// Builds the launchd plist for a background `aegir serve` job. Pure
/// function so it is unit-testable without root. The job runs the setuid
/// launcher as root (the launcher's caller check allows uid 0) and the
/// launcher drops to _splash itself, keeping the verification chain intact.
public enum ServePlist {
    public static func xmlEscape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }

    /// - Parameters:
    ///   - label: launchd label (com.aegir.serve)
    ///   - programArguments: launcher path + `serve` args
    ///   - environment: extra environment (HF_HUB_CACHE, SPLASH_API_KEY, ...)
    ///   - stdoutPath: where the engine's stdout/stderr go
    ///   - workingDirectory: cwd for the job
    public static func build(label: String, programArguments: [String],
                             environment: [String: String], stdoutPath: String,
                             workingDirectory: String) -> String {
        let argsXML = programArguments.map { "        <string>\(xmlEscape($0))</string>" }.joined(separator: "\n")
        let envKeys = environment.keys.sorted()
        let envXML = envKeys.map { k in
            "        <key>\(xmlEscape(k))</key>\n        <string>\(xmlEscape(environment[k]!))</string>"
        }.joined(separator: "\n")
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(xmlEscape(label))</string>
            <key>ProgramArguments</key>
            <array>
        \(argsXML)
            </array>
            <key>EnvironmentVariables</key>
            <dict>
        \(envXML)
            </dict>
            <key>WorkingDirectory</key>
            <string>\(xmlEscape(workingDirectory))</string>
            <key>StandardOutPath</key>
            <string>\(xmlEscape(stdoutPath))</string>
            <key>StandardErrorPath</key>
            <string>\(xmlEscape(stdoutPath))</string>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <false/>
            <key>Umask</key>
            <integer>27</integer>
            <key>ProcessType</key>
            <string>Background</string>
        </dict>
        </plist>

        """
    }
}

// MARK: - DFlash2 draft pairing

/// Splash pairs each supported model family with a DFlash2 speculative-
/// decoding draft (per Splash's documentation). Serving offline requires
/// the draft to be installed in the store too, so aegir uses this table to
/// auto-install it during `aegir update model` and to pre-flight
/// `aegir serve`.
public enum DraftModels {
    /// The DFlash2 draft repo Splash auto-selects for `repo`, or nil when
    /// the family is unknown. Matching is substring-based on the repo name
    /// (lowercased) so quantized variants (mlx-community/Qwen3.8-27B-4bit,
    /// unsloth/...-GGUF, ...) map to the same family draft. Most specific
    /// families are checked first.
    public static func knownDraft(forRepo repo: String) -> String? {
        let name = repo.lowercased()
        if name.contains("qwen3.8-flash-next") { return "incoai/Qwen3.8-Flash-Next-DFlash2" }
        if name.contains("qwen3.6-35b-a3b") { return "incoai/Qwen3.6-35B-A3B-DFlash2" }
        if name.contains("qwen3.5-122b") || name.contains("ornith-1.5-122b") {
            return "incoai/Ornith-1.5-122B-DFlash2"
        }
        if name.contains("qwen3.8-27b") { return "incoai/Qwen3.8-27B-DFlash2" }
        if name.contains("flint") { return "incoai/Flint-DFlash2" }
        return nil
    }
}

// MARK: - Protocol

/// Commands understood by the daemon. Raw values are the wire names.
public enum AegirCommand: String, Codable, Sendable {
    case ping
    case stats
    case jailSet = "jail.set"
    case jailTest = "jail.test"
    case updateCheck = "update.check"
    case updateEngine = "update.engine"
    case updateModel = "update.model"
    case modelsList = "models.list"
    case serveStart = "serve.start"
    case serveStop = "serve.stop"

    /// Commands that change system state and therefore require the peer to be
    /// root or the registered owner uid on the control socket.
    public var isMutating: Bool {
        switch self {
        case .jailSet, .jailTest, .updateEngine, .updateModel, .serveStart, .serveStop: true
        case .ping, .stats, .updateCheck, .modelsList: false
        }
    }

    /// Commands the stats socket will answer. Everything else is control-only.
    public var isStatsSafe: Bool {
        switch self {
        case .ping, .stats: true
        default: false
        }
    }
}

/// A single-line NDJSON request. All fields except `cmd` are optional;
/// unknown fields are ignored by the decoder.
public struct AegirRequest: Codable, Sendable {
    public var cmd: AegirCommand
    public var on: Bool?
    public var version: String?
    public var repo: String?
    public var revision: String?
    public var allowUnpinned: Bool?
    /// update.model: skip auto-installing the family's DFlash2 draft.
    public var noDraft: Bool?
    /// serve.start: loopback port (nil = daemon picks a free one).
    public var port: Int?
    /// serve.start: extra arguments passed through to `splash serve`.
    public var args: [String]?
    /// serve.start: API key (nil = daemon generates one).
    public var apiKey: String?

    public init(cmd: AegirCommand, on: Bool? = nil, version: String? = nil,
                repo: String? = nil, revision: String? = nil, allowUnpinned: Bool? = nil,
                noDraft: Bool? = nil, port: Int? = nil, args: [String]? = nil,
                apiKey: String? = nil) {
        self.cmd = cmd
        self.on = on
        self.version = version
        self.repo = repo
        self.revision = revision
        self.allowUnpinned = allowUnpinned
        self.noDraft = noDraft
        self.port = port
        self.args = args
        self.apiKey = apiKey
    }

    public func encodedLine() throws -> String {
        let data = try JSONEncoder().encode(self)
        return String(decoding: data, as: UTF8.self) + "\n"
    }

    public static func decodeLine(_ line: String) throws -> AegirRequest {
        try JSONDecoder().decode(AegirRequest.self, from: Data(line.utf8))
    }
}

/// Arbitrary JSON value for flexible response payloads.
public enum JSONValue: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Int.self) { self = .int(v) }
        else if let v = try? c.decode(Double.self) { self = .double(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .int(let v): try c.encode(v)
        case .double(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }

    public var objectValue: [String: JSONValue]? {
        if case .object(let o) = self { o } else { nil }
    }

    public var stringValue: String? {
        if case .string(let s) = self { s } else { nil }
    }
}

public struct AegirResponse: Codable, Sendable {
    public var ok: Bool
    public var data: JSONValue?
    public var error: String?

    public init(ok: Bool, data: JSONValue? = nil, error: String? = nil) {
        self.ok = ok
        self.data = data
        self.error = error
    }

    public static func success(_ data: JSONValue) -> AegirResponse {
        AegirResponse(ok: true, data: data)
    }

    public static func failure(_ error: String) -> AegirResponse {
        AegirResponse(ok: false, error: error)
    }

    public func encodedLine() throws -> String {
        let data = try JSONEncoder().encode(self)
        return String(decoding: data, as: UTF8.self) + "\n"
    }

    public static func decodeLine(_ line: String) throws -> AegirResponse {
        try JSONDecoder().decode(AegirResponse.self, from: Data(line.utf8))
    }
}

// MARK: - Stats payload types

public struct RuleStat: Codable, Sendable {
    public var rule: String
    public var evaluations: Int
    public var packets: Int
    public var bytes: Int

    public init(rule: String, evaluations: Int, packets: Int, bytes: Int) {
        self.rule = rule; self.evaluations = evaluations
        self.packets = packets; self.bytes = bytes
    }
}

public struct JailStats: Codable, Sendable {
    public var on: Bool
    public var pfEnabled: Bool
    public var anchorLoaded: Bool
    public var rules: [RuleStat]

    public init(on: Bool, pfEnabled: Bool, anchorLoaded: Bool, rules: [RuleStat]) {
        self.on = on; self.pfEnabled = pfEnabled
        self.anchorLoaded = anchorLoaded; self.rules = rules
    }
}

public struct SplashProcess: Codable, Sendable {
    public var pid: Int
    public var cpuPercent: Double
    public var memBytes: Int
    public var etime: String
    public var command: String

    public init(pid: Int, cpuPercent: Double, memBytes: Int, etime: String, command: String) {
        self.pid = pid; self.cpuPercent = cpuPercent; self.memBytes = memBytes
        self.etime = etime; self.command = command
    }
}

public struct SplashStats: Codable, Sendable {
    public var running: Bool
    public var engineVersion: String?
    public var processes: [SplashProcess]

    public init(running: Bool, engineVersion: String?, processes: [SplashProcess]) {
        self.running = running; self.engineVersion = engineVersion
        self.processes = processes
    }
}

public struct StorageStats: Codable, Sendable {
    public var modelsBytes: Int
    public var cacheBytes: Int
    public var modelCount: Int

    public init(modelsBytes: Int, cacheBytes: Int, modelCount: Int) {
        self.modelsBytes = modelsBytes; self.cacheBytes = cacheBytes
        self.modelCount = modelCount
    }
}

public struct UpdateStats: Codable, Sendable {
    public var lastCheck: String?
    public var engineCurrent: String?
    public var engineLatest: String?
    public var updateAvailable: Bool

    public init(lastCheck: String?, engineCurrent: String?, engineLatest: String?, updateAvailable: Bool) {
        self.lastCheck = lastCheck; self.engineCurrent = engineCurrent
        self.engineLatest = engineLatest; self.updateAvailable = updateAvailable
    }
}

public struct LogFileInfo: Codable, Sendable {
    public var name: String
    public var bytes: Int
    public var mtime: String?

    public init(name: String, bytes: Int, mtime: String?) {
        self.name = name; self.bytes = bytes; self.mtime = mtime
    }
}

public struct LogsStats: Codable, Sendable {
    public var dir: String
    public var readableWithoutSudo: Bool
    public var files: [LogFileInfo]

    public init(dir: String, readableWithoutSudo: Bool, files: [LogFileInfo]) {
        self.dir = dir; self.readableWithoutSudo = readableWithoutSudo; self.files = files
    }
}

public struct AegirStats: Codable, Sendable {
    public var daemonVersion: String
    public var uptimeSeconds: Int
    public var jail: JailStats
    public var splash: SplashStats
    public var storage: StorageStats
    public var updates: UpdateStats
    public var logs: LogsStats

    public init(daemonVersion: String, uptimeSeconds: Int, jail: JailStats,
                splash: SplashStats, storage: StorageStats, updates: UpdateStats, logs: LogsStats) {
        self.daemonVersion = daemonVersion; self.uptimeSeconds = uptimeSeconds
        self.jail = jail; self.splash = splash; self.storage = storage
        self.updates = updates; self.logs = logs
    }

    /// Wrap into a response `data` payload.
    public func toJSONValue() throws -> JSONValue {
        let data = try JSONEncoder().encode(self)
        return try JSONDecoder().decode(JSONValue.self, from: data)
    }
}

// MARK: - Daemon state (persisted in /var/db/aegir/state.json, root-only)

public struct ModelRecord: Codable, Sendable {
    public var repo: String
    public var revision: String
    /// The resolved commit sha the snapshot was installed from (HF cache layout).
    public var commit: String?
    public var sizeBytes: Int
    public var fileCount: Int
    public var installedAt: String

    public init(repo: String, revision: String, commit: String? = nil,
                sizeBytes: Int, fileCount: Int, installedAt: String) {
        self.repo = repo; self.revision = revision; self.commit = commit
        self.sizeBytes = sizeBytes; self.fileCount = fileCount
        self.installedAt = installedAt
    }
}

public struct AegirState: Codable, Sendable {
    public var jailOn: Bool
    public var pfEnabledByUs: Bool
    public var engineVersion: String?
    public var lastUpdateCheck: String?
    public var latestKnownEngine: String?
    public var models: [ModelRecord]

    public init(jailOn: Bool = false, pfEnabledByUs: Bool = false, engineVersion: String? = nil,
                lastUpdateCheck: String? = nil, latestKnownEngine: String? = nil,
                models: [ModelRecord] = []) {
        self.jailOn = jailOn; self.pfEnabledByUs = pfEnabledByUs
        self.engineVersion = engineVersion; self.lastUpdateCheck = lastUpdateCheck
        self.latestKnownEngine = latestKnownEngine; self.models = models
    }
}

// MARK: - Engine manifest (root-owned pins: version -> sha256 + download URL)

public struct EnginePin: Codable, Sendable {
    public var sha256: String
    public var url: String?

    public init(sha256: String, url: String?) {
        self.sha256 = sha256; self.url = url
    }
}

public struct EngineManifest: Codable, Sendable {
    public var engines: [String: EnginePin]

    public init(engines: [String: EnginePin] = [:]) {
        self.engines = engines
    }
}

// MARK: - pf helpers

public enum PFRules {
    /// The jail rule text loaded into anchor `com.aegir.jail`.
    ///
    /// Syntax follows the pf.conf(5) man page on macOS: `user` is a trailing
    /// rule qualifier placed AFTER the address spec (`all user <name>`), not
    /// between `from` and the address. Only TCP and UDP packets can be
    /// associated with users, so the proto qualifier is explicit; other
    /// protocols never match these rules (see SECURITY.md limitations).
    ///
    /// pf is last-match-wins (no `quick`): loopback TCP/UDP matches both rules
    /// and the later `pass` wins; traffic on real interfaces matches only the
    /// `block`. Keep this file pure ASCII — pf's lexer is byte-oriented.
    public static let jailRulesText = """
    # Aegir jail - generated by aegird. Do not edit.
    # _splash may talk to loopback only; everything else is dropped.
    block out proto { tcp, udp } all user _splash
    pass out on lo0 proto { tcp, udp } all user _splash

    """

    /// Parse `pfctl -a <anchor> -v -s rules` output into per-rule counters.
    ///
    /// Two formats are supported:
    /// - macOS: rules print WITHOUT a rule-number prefix, pf normalizes them
    ///   ("block" -> "block drop", proto lists split into one rule per
    ///   protocol, user names resolved to "user = <uid>"), and noise lines
    ///   like "No ALTQ support in kernel" may appear:
    ///     block drop out proto tcp all user = 400
    ///       [ Evaluations: 1555   Packets: 5   Bytes: 320   States: 0 ]
    ///       [ Inserted: uid 0 pid 46345 ]
    /// - OpenBSD: rules carry an "@N " prefix.
    ///
    /// Lines that are not counter lines ("[ ... ]") and do not start with a
    /// rule action keyword are treated as noise and ignored.
    public static func parseRuleStats(_ pfctlOutput: String) -> [RuleStat] {
        let actionKeywords: Set<String> = ["pass", "block", "match", "anchor",
                                           "scrub", "nat", "rdr", "antispoof"]
        var result: [RuleStat] = []
        var currentRule: String?
        var evals = 0, packets = 0, bytes = 0

        func flush() {
            if let rule = currentRule {
                result.append(RuleStat(rule: rule, evaluations: evals, packets: packets, bytes: bytes))
            }
            currentRule = nil; evals = 0; packets = 0; bytes = 0
        }

        for rawLine in pfctlOutput.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("[") {
                if currentRule != nil {
                    evals += extractInt(line, key: "Evaluations:")
                    packets += extractInt(line, key: "Packets:")
                    bytes += extractInt(line, key: "Bytes:")
                }
                continue
            }
            // Strip an OpenBSD-style "@N " rule-number prefix if present.
            var ruleLine = line
            if line.hasPrefix("@"), let space = line.firstIndex(of: " ") {
                ruleLine = String(line[line.index(after: space)...])
            }
            let firstWord = ruleLine.split(separator: " ", maxSplits: 1).first.map(String.init) ?? ""
            if actionKeywords.contains(firstWord) {
                flush()
                currentRule = ruleLine
            }
            // Anything else is noise (ALTQ warnings, etc.) — ignore.
        }
        flush()
        return result
    }

    private static func extractInt(_ line: String, key: String) -> Int {
        guard let range = line.range(of: key) else { return 0 }
        let rest = line[range.upperBound...].trimmingCharacters(in: .whitespaces)
        let digits = rest.prefix { $0.isNumber }
        return Int(digits) ?? 0
    }
}

// MARK: - Semver

public enum Semver {
    /// Compare dotted-numeric versions ("1.4.0" vs "1.4.1"). Returns true if `a < b`.
    /// Non-numeric suffixes are compared lexically; missing components are zero.
    public static func lessThan(_ a: String, _ b: String) -> Bool {
        let pa = a.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let pb = b.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : "0"
            let y = i < pb.count ? pb[i] : "0"
            let nx = Int(x), ny = Int(y)
            if let nx, let ny {
                if nx != ny { return nx < ny }
            } else if x != y {
                return x < y
            }
        }
        return false
    }
}

// MARK: - Unix socket client

import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum SocketClientError: Error, CustomStringConvertible {
    case connectFailed(String)
    case writeFailed(String)
    case readFailed(String)
    case badResponse(String)

    public var description: String {
        switch self {
        case .connectFailed(let m): "connect failed: \(m)"
        case .writeFailed(let m): "write failed: \(m)"
        case .readFailed(let m): "read failed: \(m)"
        case .badResponse(let m): "bad response: \(m)"
        }
    }
}

/// Minimal NDJSON-over-Unix-socket client: one request, one response, close.
public final class SocketClient {
    private let path: String
    private let timeoutSeconds: TimeInterval

    public init(path: String, timeoutSeconds: TimeInterval = 30) {
        self.path = path
        self.timeoutSeconds = timeoutSeconds
    }

    public func send(_ request: AegirRequest) throws -> AegirResponse {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketClientError.connectFailed(String(cString: strerror(errno))) }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < 104 else { throw SocketClientError.connectFailed("socket path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            dst.baseAddress!.assumingMemoryBound(to: CChar.self).initialize(from: pathBytes.map { CChar(bitPattern: $0) }, count: pathBytes.count)
        }
        let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count + 1)

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, addrLen)
            }
        }
        guard connectRC == 0 else {
            throw SocketClientError.connectFailed("\(String(cString: strerror(errno))) (is aegird running? sudo launchctl kickstart -k system/com.aegir.daemon)")
        }

        var tv = timeval(tv_sec: Int(timeoutSeconds), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let line = try request.encodedLine()
        let writeRC = line.withCString { ptr in
            Darwin.write(fd, ptr, strlen(ptr))
        }
        guard writeRC >= 0 else { throw SocketClientError.writeFailed(String(cString: strerror(errno))) }

        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n == 0 { break }
            guard n > 0 else { throw SocketClientError.readFailed(String(cString: strerror(errno))) }
            buffer.append(contentsOf: chunk[0..<n])
            if buffer.contains(0x0A) { break }
        }
        guard !buffer.isEmpty else { throw SocketClientError.badResponse("empty response") }
        let responseLine = String(decoding: buffer, as: UTF8.self)
            .split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)[0]
        return try AegirResponse.decodeLine(String(responseLine))
    }
}
