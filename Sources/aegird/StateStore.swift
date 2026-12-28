import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

/// Persists AegirState to /var/db/aegir/state.json (root:wheel 0600).
/// Saves are atomic (temp file + rename) and all access is serialized on
/// one queue, so concurrent stats reads never see a half-written state.
public final class StateStore: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.aegir.aegird.state")
    private var _state: AegirState
    private let logger: FileLogger

    public init(logger: FileLogger = .shared) {
        self.logger = logger
        if let loaded = StateStore.loadFromDisk() {
            _state = loaded
        } else {
            if FileManager.default.fileExists(atPath: AegirPaths.stateFile) {
                logger.daemon("WARNING: \(AegirPaths.stateFile) is unreadable or corrupt; starting from default state")
            }
            _state = AegirState()
        }
    }

    /// A snapshot of the current state.
    public var state: AegirState {
        queue.sync { _state }
    }

    /// Mutate the state and persist it atomically. Returns the new state.
    @discardableResult
    public func update(_ body: (inout AegirState) -> Void) throws -> AegirState {
        try queue.sync {
            body(&_state)
            try saveLocked()
            return _state
        }
    }

    private static func loadFromDisk() -> AegirState? {
        guard let data = FileManager.default.contents(atPath: AegirPaths.stateFile) else { return nil }
        return try? JSONDecoder().decode(AegirState.self, from: data)
    }

    // Must be called on `queue`.
    private func saveLocked() throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: AegirPaths.dbDir) {
            try fm.createDirectory(atPath: AegirPaths.dbDir, withIntermediateDirectories: true)
            chownRootWheel(AegirPaths.dbDir)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(_state)

        let tmpPath = AegirPaths.stateFile + ".tmp"
        try data.write(to: URL(fileURLWithPath: tmpPath))
        chmod(tmpPath, 0o600)
        chownRootWheel(tmpPath)
        guard rename(tmpPath, AegirPaths.stateFile) == 0 else {
            throw AegirDaemonError.stateError("rename(\(tmpPath)) failed: \(strerrorString(errno))")
        }
    }
}
