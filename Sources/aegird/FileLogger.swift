import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

/// Append-only logger for the daemon's three log files (aegird.log,
/// audit.log, broker.log). All writes are serialized on one queue and each
/// line is prefixed with an ISO8601 timestamp. Logging must never crash the
/// daemon, so all errors are swallowed.
public final class FileLogger: @unchecked Sendable {
    public static let shared = FileLogger()

    private let queue = DispatchQueue(label: "com.aegir.aegird.logger")
    private var handles: [String: FileHandle] = [:]

    private init() {}

    /// Create /var/log/aegir (root:wheel 0755) if it doesn't exist.
    public func setup() {
        queue.sync { ensureLogDir() }
    }

    /// Drain any pending async writes (used at shutdown).
    public func flush() {
        queue.sync {}
    }

    public func daemon(_ message: String) {
        write(message, to: AegirPaths.daemonLog)
    }

    public func broker(_ message: String) {
        write(message, to: AegirPaths.brokerLog)
    }

    /// Audit line: ISO8601 timestamp (added by `write`), peer uid, command,
    /// ok/error, plus an optional detail string.
    public func audit(peerUID: uid_t, cmd: String, ok: Bool, detail: String = "") {
        var line = "uid=\(peerUID) cmd=\(cmd) ok=\(ok)"
        if !detail.isEmpty { line += " detail=\(detail)" }
        write(line, to: AegirPaths.auditLog)
    }

    public func write(_ message: String, to path: String) {
        queue.async {
            self.ensureLogDir()
            guard let handle = self.handle(for: path) else { return }
            let line = "\(iso8601Now()) \(message)\n"
            guard let data = line.data(using: .utf8) else { return }
            do {
                // seekToEnd every time: launchd also appends the daemon's
                // stdout/stderr to aegird.log, so a cached offset can be stale.
                _ = try handle.seekToEnd()
                try handle.write(contentsOf: data)
            } catch {
                // Logging must never take the daemon down.
            }
        }
    }

    // Must be called on `queue`.
    private func ensureLogDir() {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: AegirPaths.logDir) else { return }
        try? fm.createDirectory(atPath: AegirPaths.logDir, withIntermediateDirectories: true)
        // root:admin 0750 — the owning user (admin group) reads logs
        // without sudo while the jail is off; world gets nothing.
        // jailOn/jailOff tighten/loosen this as the jail toggles.
        chmod(AegirPaths.logDir, 0o750)
        chownRootAdmin(AegirPaths.logDir)
    }

    // Must be called on `queue`.
    private func handle(for path: String) -> FileHandle? {
        if let existing = handles[path] { return existing }
        let fm = FileManager.default
        if !fm.fileExists(atPath: path) {
            fm.createFile(atPath: path, contents: nil)
            chmod(path, 0o644)
            chownRootWheel(path)
        }
        guard let handle = FileHandle(forWritingAtPath: path) else { return nil }
        handles[path] = handle
        return handle
    }
}
