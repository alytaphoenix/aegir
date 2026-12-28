// Serve.swift — `aegir serve`: run and serve Splash natively, inside the jail.
//
// This is aegir's standalone serving path — no other software required.
// The command execs the setuid launcher (aegir-splash), which verifies the
// caller, drops to the _splash service account, scrubs the environment and
// execs the real engine — so the server process runs jailed (pf blocks all
// its non-loopback traffic) from the moment it starts. The CLI process is
// replaced by the engine: Ctrl-C in the terminal stops the server.
//
// The model must already be installed in the locked store via
// `aegir update model REPO` (the broker lays it out as a standard HF hub
// cache). Serving is offline: HF_HUB_OFFLINE=1 and --offline are set, and
// the pf jail would block any network attempt regardless.
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif
import Darwin

enum Serve {
    /// aegir serve --model OWNER/REPO [--revision REV] [--port N] [--api-key KEY]
    ///             [-- EXTRA_SPLASH_ARGS...]
    ///
    /// aegir-owned options are parsed anywhere before `--`; everything after
    /// `--` (and any unrecognized arguments) pass through to `splash serve`.
    static func run(_ args: [String]) throws {
        var model: String?
        var revision: String?
        var port: Int?
        var apiKey: String?
        var passthrough: [String] = []

        var i = 0
        var afterDoubleDash = false
        while i < args.count {
            let arg = args[i]
            if afterDoubleDash {
                passthrough.append(arg)
            } else if arg == "--" {
                afterDoubleDash = true
            } else if arg == "--model" || arg == "-m" {
                i += 1
                guard i < args.count else { throw UsageError(message: "--model requires a value") }
                model = args[i]
            } else if arg.hasPrefix("--model=") {
                model = String(arg.dropFirst("--model=".count))
            } else if arg == "--revision" || arg == "-r" {
                i += 1
                guard i < args.count else { throw UsageError(message: "--revision requires a value") }
                revision = args[i]
            } else if arg.hasPrefix("--revision=") {
                revision = String(arg.dropFirst("--revision=".count))
            } else if arg == "--port" || arg == "-p" {
                i += 1
                guard i < args.count, let p = Int(args[i]) else {
                    throw UsageError(message: "--port requires a numeric value")
                }
                port = p
            } else if arg.hasPrefix("--port=") {
                guard let p = Int(arg.dropFirst("--port=".count)) else {
                    throw UsageError(message: "--port requires a numeric value")
                }
                port = p
            } else if arg == "--api-key" || arg == "-k" {
                i += 1
                guard i < args.count else { throw UsageError(message: "--api-key requires a value") }
                apiKey = args[i]
            } else if arg.hasPrefix("--api-key=") {
                apiKey = String(arg.dropFirst("--api-key=".count))
            } else if arg == "--help" || arg == "-h" {
                printServeUsage()
                return
            } else {
                // Unrecognized arguments pass through to splash serve.
                passthrough.append(arg)
            }
            i += 1
        }

        guard let model, !model.isEmpty else {
            throw UsageError(message: "serve requires --model OWNER/REPO (install it first with: aegir update model OWNER/REPO)")
        }
        if let p = port, p < 1 || p > 65535 {
            throw UsageError(message: "port must be 1...65535")
        }

        // Pre-flight: fail fast with an actionable message when the model
        // (or its DFlash2 draft) is missing from the locked store, instead
        // of letting the engine fail with a cryptic resolution error.
        // Best-effort: if the daemon is unreachable, skip the check.
        try preflight(model: model)

        // Port: explicit, or the first free loopback port from 8000 up.
        let chosenPort = port ?? firstFreePort(startingAt: 8000)
        guard let chosenPort else {
            throw DaemonError(message: "no free loopback port found from 8000 up; pass --port explicitly")
        }

        // API key: explicit flag, else SPLASH_API_KEY env, else generate one.
        // It travels in the environment (never on the command line, so it
        // never shows in the process list); the launcher's allowlist passes
        // SPLASH_* through to the engine.
        let key: String
        if let apiKey, !apiKey.isEmpty {
            key = apiKey
        } else if let envKey = ProcessInfo.processInfo.environment["SPLASH_API_KEY"], !envKey.isEmpty {
            key = envKey
        } else {
            key = randomHex(bytes: 24)
        }

        // Point the engine at the locked model store (HF hub cache layout)
        // and force offline mode. The launcher passes HF_* and SPLASH_*
        // through its environment allowlist.
        setenv("HF_HUB_CACHE", AegirPaths.modelsDir, 1)
        setenv("HF_HUB_OFFLINE", "1", 1)
        setenv("SPLASH_API_KEY", key, 1)

        print("""
        aegir serve — Splash inside the pf jail
          model:    \(model)\(revision.map { " @ \($0)" } ?? "")
          endpoint: http://127.0.0.1:\(chosenPort)/v1
          api key:  \(key)
          store:    \(AegirPaths.modelsDir) (offline)
          jail:     process runs as _splash; pf blocks all non-loopback traffic
          stop:     Ctrl-C

        """)

        // Build the launcher argv: serve with loopback binding and offline
        // mode forced, then the user's passthrough arguments.
        var argv: [String] = [
            AegirPaths.launcherBinary, "serve",
            "--model", model,
            "--host", "127.0.0.1",
            "--port", String(chosenPort),
            "--offline",
        ]
        if let revision, !revision.isEmpty {
            argv.append(contentsOf: ["--revision", revision])
        }
        argv.append(contentsOf: passthrough)

        // execve replaces this process: the launcher drops to _splash and
        // execs the engine, so signals (Ctrl-C) reach the server directly.
        var cArgs: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) }
        cArgs.append(nil)
        defer { for p in cArgs { if let p { free(p) } } }
        let rc: Int32 = AegirPaths.launcherBinary.withCString { pathPtr in
            cArgs.withUnsafeMutableBufferPointer { buf in
                execve(pathPtr, buf.baseAddress, environ)
            }
        }
        // Only reached on exec failure.
        Output.err("aegir: exec of \(AegirPaths.launcherBinary) failed: \(String(cString: strerror(errno))) (rc=\(rc))")
        throw ReportedError()
    }

    /// Pre-flight the locked store before launching: the model (and its
    /// DFlash2 draft, when the family is known) must be installed, or the
    /// engine would fail later with a cryptic resolution error. Best-effort:
    /// when the daemon is unreachable the check is skipped.
    private static func preflight(model: String) throws {
        guard let installed = try? fetchInstalledRepos() else { return }
        // GGUF variants are written repo:variant; the store records the repo.
        let baseRepo = model.split(separator: ":", maxSplits: 1).first.map(String.init) ?? model
        let norm = { (s: String) in s.lowercased() }
        if !installed.contains(where: { norm($0) == norm(baseRepo) }) {
            Output.err("aegir serve: model '\(baseRepo)' is not in the locked store.")
            Output.err("install it first: aegir update model \(baseRepo)")
            throw ReportedError()
        }
        if let draft = DraftModels.knownDraft(forRepo: baseRepo),
           norm(draft) != norm(baseRepo),
           !installed.contains(where: { norm($0) == norm(draft) }) {
            Output.err("aegir serve: '\(baseRepo)' needs its DFlash2 draft '\(draft)'")
            Output.err("for speculative decoding, but the draft is not installed.")
            Output.err("install it: aegir update model \(draft)")
            throw ReportedError()
        }
    }

    /// Repo names of the models recorded in the daemon state (models.list).
    private static func fetchInstalledRepos() throws -> [String] {
        struct ListPayload: Decodable { var models: [ModelRecord]? }
        let response = try SocketClient(path: AegirPaths.controlSocket, timeoutSeconds: 10)
            .send(AegirRequest(cmd: .modelsList))
        guard let data = try checkResponse(response) else { return [] }
        if let payload = try? decodePayload(ListPayload.self, from: data), let models = payload.models {
            return models.map { $0.repo }
        }
        // Tolerate a bare array payload.
        if case .array = data, let models = try? decodePayload([ModelRecord].self, from: data) {
            return models.map { $0.repo }
        }
        return []
    }

    /// First TCP port at or after `start` that can be bound on loopback.
    private static func firstFreePort(startingAt start: Int) -> Int? {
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

    private static func randomHex(bytes count: Int) -> String {
        var buffer = [UInt8](repeating: 0, count: count)
        let fd = open("/dev/urandom", O_RDONLY)
        guard fd >= 0 else { return "aegir-default-key" }
        defer { close(fd) }
        let n = read(fd, &buffer, count)
        guard n == count else { return "aegir-default-key" }
        return buffer.map { String(format: "%02x", $0) }.joined()
    }

    private static func printServeUsage() {
        print("""
        aegir serve — run and serve Splash natively, inside the pf jail

        usage: aegir serve --model OWNER/REPO [options] [-- EXTRA_SPLASH_ARGS...]

        options:
          --model, -m OWNER/REPO   model to serve (install first: aegir update model OWNER/REPO)
          --revision, -r REV       model revision (default: the repo default branch)
          --port, -p N             loopback port (default: first free from 8000)
          --api-key, -k KEY        API key (default: SPLASH_API_KEY env, else generated and printed)
          --                       everything after this passes through to splash serve

        The server binds 127.0.0.1 only, runs as _splash with all non-loopback
        traffic blocked by pf, and resolves the model offline from the locked
        store at /var/db/aegir/models. Ctrl-C stops the server.
        """)
    }
}
