import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

// MARK: - Errors

public enum AegirDaemonError: Error, CustomStringConvertible {
    case socketError(String)
    case badRequest(String)
    case pfctlFailed(String, String)
    case brokerError(String)
    case jailTestFailed(String)
    case stateError(String)

    public var description: String {
        switch self {
        case .socketError(let m): return "socket error: \(m)"
        case .badRequest(let m): return m
        case .pfctlFailed(let cmd, let err): return "pfctl \(cmd) failed: \(err)"
        case .brokerError(let m): return m
        case .jailTestFailed(let m): return "jail.test failed: \(m)"
        case .stateError(let m): return "state error: \(m)"
        }
    }
}

// MARK: - Small shared helpers

/// Convert any Encodable payload into a JSONValue for `AegirResponse.data`.
public func jsonValue<T: Encodable>(_ value: T) throws -> JSONValue {
    let data = try JSONEncoder().encode(value)
    return try JSONDecoder().decode(JSONValue.self, from: data)
}

public func iso8601Now() -> String {
    ISO8601DateFormatter().string(from: Date())
}

public func strerrorString(_ code: Int32) -> String {
    String(cString: strerror(code))
}

/// chown a path to root:wheel (no-op if the user/group lookup fails).
public func chownRootWheel(_ path: String) {
    guard let pw = getpwnam("root"), let gr = getgrnam("wheel") else { return }
    chown(path, pw.pointee.pw_uid, gr.pointee.gr_gid)
}

/// chown a path to root:admin (no-op if the user/group lookup fails).
/// Used for the log directory while the jail is OFF: members of the
/// admin group (the owning user) can read logs without sudo, world
/// gets nothing.
public func chownRootAdmin(_ path: String) {
    guard let pw = getpwnam("root"), let gr = getgrnam("admin") else { return }
    chown(path, pw.pointee.pw_uid, gr.pointee.gr_gid)
}

// MARK: - Process running

public struct ProcessResult {
    public var exitCode: Int32
    public var stdout: String
    public var stderr: String

    public var success: Bool { exitCode == 0 }

    /// Best single string describing a failure.
    public var errorOutput: String {
        stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? stdout : stderr
    }
}

public enum ProcessUtils {
    /// Run an executable, capturing stdout/stderr. Both pipes are drained
    /// concurrently so a chatty child cannot deadlock us on a full pipe
    /// buffer. If `timeout` is set, the child is terminated (then SIGKILLed)
    /// when it runs too long.
    @discardableResult
    public static func run(_ executable: String, _ args: [String] = [],
                           timeout: TimeInterval? = nil) -> ProcessResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = args

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        do {
            try process.run()
        } catch {
            return ProcessResult(exitCode: -1, stdout: "",
                                 stderr: "launch failed: \(error.localizedDescription)")
        }

        var outData = Data()
        var errData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global().async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        if let timeout = timeout {
            let done = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                process.waitUntilExit()
                done.signal()
            }
            if done.wait(timeout: .now() + timeout) == .timedOut {
                process.terminate()
                if done.wait(timeout: .now() + 5) == .timedOut {
                    kill(process.processIdentifier, SIGKILL)
                    _ = done.wait(timeout: .now() + 5)
                }
            }
            group.wait()
        } else {
            process.waitUntilExit()
            group.wait()
        }

        return ProcessResult(
            exitCode: process.terminationStatus,
            stdout: String(decoding: outData, as: UTF8.self),
            stderr: String(decoding: errData, as: UTF8.self)
        )
    }
}
