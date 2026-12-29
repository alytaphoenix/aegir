import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

// MARK: - Daemon context (shared services)

public final class DaemonContext: @unchecked Sendable {
    public let startDate: Date
    public let logger: FileLogger
    public let stateStore: StateStore
    public let jailManager: JailManager
    public let statsProvider: StatsProvider
    public let updateBroker: UpdateBroker
    public let serveManager: ServeManager

    public init(startDate: Date, logger: FileLogger = .shared) {
        self.startDate = startDate
        self.logger = logger
        self.stateStore = StateStore(logger: logger)
        self.jailManager = JailManager(stateStore: stateStore, logger: logger)
        self.statsProvider = StatsProvider(stateStore: stateStore, startDate: startDate)
        self.updateBroker = UpdateBroker(stateStore: stateStore, logger: logger)
        self.serveManager = ServeManager(logger: logger)
    }

    public var uptimeSeconds: Int {
        Int(Date().timeIntervalSince(startDate))
    }

    /// The installing user's uid, recorded in /var/db/aegir/owner.
    public func ownerUID() -> uid_t? {
        guard let data = FileManager.default.contents(atPath: AegirPaths.ownerFile),
              let text = String(data: data, encoding: .utf8) else { return nil }
        return uid_t(text.trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

// MARK: - Payloads

public struct PingPayload: Codable, Sendable {
    public var version: String
    public var uptimeSeconds: Int

    public init(version: String, uptimeSeconds: Int) {
        self.version = version
        self.uptimeSeconds = uptimeSeconds
    }
}

public struct ModelsListPayload: Codable, Sendable {
    public var models: [ModelRecord]

    public init(models: [ModelRecord]) {
        self.models = models
    }
}

// MARK: - Command handler

/// Reads one NDJSON request from an accepted connection, authenticates the
/// peer, dispatches the command, and writes one NDJSON response line.
///
/// Auth policy:
/// - stats.sock answers only commands where `isStatsSafe` is true.
/// - control.sock answers everything; mutating commands additionally require
///   the peer uid (via getpeereid) to be 0 or the owner uid from
///   /var/db/aegir/owner.
public final class CommandHandler: @unchecked Sendable {
    public let context: DaemonContext

    /// Mutating commands are serialized here so pf and state can't race.
    private let mutationQueue = DispatchQueue(label: "com.aegir.aegird.mutations")

    public init(context: DaemonContext) {
        self.context = context
    }

    public func handleConnection(fd: Int32, kind: SocketKind) {
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        let hasPeer = getpeereid(fd, &peerUID, &peerGID) == 0

        guard let line = readRequestLine(fd: fd, maxBytes: 64 * 1024) else {
            writeResponse(.failure("no request received"), to: fd)
            return
        }

        let request: AegirRequest
        do {
            request = try AegirRequest.decodeLine(line)
        } catch {
            context.logger.audit(peerUID: peerUID, cmd: "unknown", ok: false,
                                 detail: "undecodable request: \(error)")
            writeResponse(.failure("invalid request: \(error)"), to: fd)
            return
        }

        let response = process(request, peerUID: peerUID, hasPeer: hasPeer, kind: kind)
        writeResponse(response, to: fd)
    }

    private func process(_ request: AegirRequest, peerUID: uid_t, hasPeer: Bool,
                         kind: SocketKind) -> AegirResponse {
        let cmd = request.cmd

        // The stats socket only answers stats-safe commands.
        if kind == .stats && !cmd.isStatsSafe {
            context.logger.audit(peerUID: peerUID, cmd: cmd.rawValue, ok: false,
                                 detail: "rejected on stats socket")
            return .failure("command '\(cmd.rawValue)' is not allowed on the stats socket")
        }

        // Mutating commands on the control socket require root or the owner uid.
        if kind == .control && cmd.isMutating {
            guard hasPeer else {
                context.logger.audit(peerUID: peerUID, cmd: cmd.rawValue, ok: false,
                                     detail: "getpeereid failed")
                return .failure("could not determine peer credentials (getpeereid failed)")
            }
            let owner = context.ownerUID()
            if peerUID != 0 && peerUID != owner {
                context.logger.audit(peerUID: peerUID, cmd: cmd.rawValue, ok: false,
                                     detail: "peer is neither root nor the owner")
                return .failure("permission denied: peer uid \(peerUID) is not the owner")
            }
        }

        // Serialize mutating commands on one queue; stats may run concurrently.
        let result: Result<JSONValue, Error>
        if cmd.isMutating {
            result = mutationQueue.sync { dispatch(request) }
        } else {
            result = dispatch(request)
        }

        switch result {
        case .success(let data):
            context.logger.audit(peerUID: peerUID, cmd: cmd.rawValue, ok: true)
            return .success(data)
        case .failure(let error):
            context.logger.audit(peerUID: peerUID, cmd: cmd.rawValue, ok: false,
                                 detail: String(describing: error))
            return .failure(String(describing: error))
        }
    }

    private func dispatch(_ request: AegirRequest) -> Result<JSONValue, Error> {
        switch request.cmd {
        case .ping:
            return Result {
                try jsonValue(PingPayload(version: AegirVersion,
                                          uptimeSeconds: context.uptimeSeconds))
            }
        case .stats:
            return Result { try context.statsProvider.buildStats().toJSONValue() }
        case .modelsList:
            return Result {
                try jsonValue(ModelsListPayload(models: context.stateStore.state.models))
            }
        case .jailSet:
            guard let on = request.on else {
                return .failure(AegirDaemonError.badRequest("jail.set requires the 'on' field"))
            }
            return Result { try context.jailManager.setJail(on: on) }
        case .jailTest:
            return Result { try context.jailManager.runJailTest() }
        case .updateCheck:
            return Result { try context.updateBroker.checkForUpdates() }
        case .updateEngine:
            return Result {
                try context.updateBroker.updateEngine(version: request.version,
                                                      allowUnpinned: request.allowUnpinned ?? false)
            }
        case .updateModel:
            guard let repo = request.repo, !repo.isEmpty else {
                return .failure(AegirDaemonError.badRequest("update.model requires the 'repo' field"))
            }
            return Result {
                try context.updateBroker.updateModel(repo: repo, revision: request.revision,
                                                     includeDraft: !(request.noDraft ?? false))
            }
        case .updateModels:
            return Result { try context.updateBroker.updateAllModels() }
        case .modelsAvailable:
            return Result { try context.updateBroker.modelsAvailable() }
        case .serveStart:
            guard let model = request.repo, !model.isEmpty else {
                return .failure(AegirDaemonError.badRequest("serve.start requires the 'repo' field (the model)"))
            }
            return Result {
                try context.serveManager.start(model: model, revision: request.revision,
                                               port: request.port, args: request.args,
                                               apiKey: request.apiKey)
            }
        case .serveStop:
            return Result { try context.serveManager.stop() }
        }
    }

    // MARK: - Wire I/O

    /// Read a single NDJSON line (up to `maxBytes`), without the newline.
    private func readRequestLine(fd: Int32, maxBytes: Int) -> String? {
        var data = Data()
        var byte: UInt8 = 0
        while data.count < maxBytes {
            let n = Darwin.read(fd, &byte, 1)
            if n == 0 { break }             // EOF
            guard n > 0 else { return nil } // error (including timeout)
            if byte == 0x0A { break }       // newline
            data.append(byte)
        }
        guard !data.isEmpty else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    private func writeResponse(_ response: AegirResponse, to fd: Int32) {
        // If encoding ever fails (e.g. a non-finite double in a payload),
        // fall back to a plain error line — never close the connection
        // without writing anything (clients read that as "empty response").
        let line: String
        if let encoded = try? response.encodedLine() {
            line = encoded
        } else {
            line = "{\"ok\":false,\"error\":\"daemon failed to encode its response\"}\n"
            context.logger.daemon("writeResponse: response encoding failed; sent fallback error")
        }
        let bytes = Array(line.utf8)
        bytes.withUnsafeBytes { buf in
            guard let base = buf.baseAddress else { return }
            var written = 0
            while written < bytes.count {
                let n = Darwin.write(fd, base.advanced(by: written), bytes.count - written)
                if n <= 0 { break }
                written += n
            }
        }
    }
}
