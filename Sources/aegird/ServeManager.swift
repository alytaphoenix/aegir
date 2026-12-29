// ServeManager.swift — background `aegir serve` via a launchd job.
//
// The job (label com.aegir.serve) runs the setuid launcher as root; the
// launcher's caller check allows uid 0, it verifies the engine binary,
// drops to _splash and execs the engine — so the server runs inside the
// pf jail with the full verification chain intact. The engine's
// stdout/stderr go to /var/log/aegir/serve.log (root-only while jailed).
// The plist holds the API key and is therefore written root-only (0600).
//
// Part of aegird. Foundation + Darwin only, macOS only.

import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

public struct ServeStartResult: Codable, Sendable {
    public var model: String
    public var port: Int
    public var apiKey: String
    public var logPath: String
    public var label: String

    public init(model: String, port: Int, apiKey: String, logPath: String, label: String) {
        self.model = model; self.port = port; self.apiKey = apiKey
        self.logPath = logPath; self.label = label
    }
}

public struct ServeStopResult: Codable, Sendable {
    public var stopped: Bool
    public init(stopped: Bool) { self.stopped = stopped }
}

public final class ServeManager: @unchecked Sendable {
    private let logger: FileLogger
    private let launchctl = "/bin/launchctl"

    public init(logger: FileLogger) {
        self.logger = logger
    }

    /// Start a background server. Throws when a job is already loaded or
    /// the model repo name is invalid.
    public func start(model: String, revision: String?, port requestedPort: Int?,
                      args passthrough: [String]?, apiKey requestedKey: String?) throws -> JSONValue {
        guard ModelID.isValid(model) else {
            throw AegirDaemonError.badRequest("invalid model ID: '\(model)' (expected OWNER/REPO or OWNER/REPO:VARIANT)")
        }
        if jobLoaded() {
            throw AegirDaemonError.badRequest(
                "a server is already running (\(AegirPaths.serveLabel)); stop it first: aegir serve stop")
        }

        let port = requestedPort ?? AegirUtil.firstFreeLoopbackPort(startingAt: 8000) ?? 8000
        let key = (requestedKey?.isEmpty == false) ? requestedKey! : AegirUtil.randomHex(bytes: 24)

        var programArguments = [
            AegirPaths.launcherBinary, "serve",
            "--model", model,
            "--host", "127.0.0.1",
            "--port", String(port),
            "--offline",
        ]
        if let revision, !revision.isEmpty {
            programArguments.append(contentsOf: ["--revision", revision])
        }
        // Pin the SSD cache inside the locked tree when persistence is on.
        if let passthrough {
            programArguments.append(contentsOf: AegirUtil.withJailedSSDCacheDir(passthrough))
        }

        // The launcher passes SPLASH_*/HF_* through its environment
        // allowlist, so these reach the engine.
        let environment: [String: String] = [
            "HF_HUB_CACHE": AegirPaths.modelsDir,
            "HF_HUB_OFFLINE": "1",
            "SPLASH_API_KEY": key,
        ]
        let plist = ServePlist.build(label: AegirPaths.serveLabel,
                                     programArguments: programArguments,
                                     environment: environment,
                                     stdoutPath: AegirPaths.serveLog,
                                     workingDirectory: AegirPaths.homeDir)

        // The plist contains the API key: root-only directory and file.
        let fm = FileManager.default
        try fm.createDirectory(atPath: AegirPaths.serveDir, withIntermediateDirectories: true)
        chmod(AegirPaths.serveDir, 0o700)
        chownRootWheel(AegirPaths.serveDir)
        try plist.write(toFile: AegirPaths.servePlist, atomically: true, encoding: .utf8)
        chmod(AegirPaths.servePlist, 0o600)
        chownRootWheel(AegirPaths.servePlist)

        let boot = ProcessUtils.run(launchctl, ["bootstrap", "system", AegirPaths.servePlist], timeout: 30)
        guard boot.exitCode == 0 else {
            try? fm.removeItem(atPath: AegirPaths.servePlist)
            throw AegirDaemonError.brokerError("launchctl bootstrap failed: \(boot.errorOutput)")
        }
        logger.daemon("serve.start: bootstrapped \(AegirPaths.serveLabel) model=\(model) port=\(port) log=\(AegirPaths.serveLog)")
        return try jsonValue(ServeStartResult(model: model, port: port, apiKey: key,
                                              logPath: AegirPaths.serveLog,
                                              label: AegirPaths.serveLabel))
    }

    /// Stop the background server. Idempotent: stopping when nothing is
    /// running succeeds.
    public func stop() throws -> JSONValue {
        let out = ProcessUtils.run(launchctl, ["bootout", "system/\(AegirPaths.serveLabel)"], timeout: 30)
        if out.exitCode != 0 {
            // Not loaded is fine; anything else is worth logging.
            logger.daemon("serve.stop: bootout exit \(out.exitCode): \(out.errorOutput)")
        }
        try? FileManager.default.removeItem(atPath: AegirPaths.servePlist)
        logger.daemon("serve.stop: booted out \(AegirPaths.serveLabel)")
        return try jsonValue(ServeStopResult(stopped: true))
    }

    /// Whether the launchd job is currently loaded.
    public func jobLoaded() -> Bool {
        ProcessUtils.run(launchctl, ["print", "system/\(AegirPaths.serveLabel)"], timeout: 15).exitCode == 0
    }
}
