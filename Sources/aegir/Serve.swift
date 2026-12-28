// Serve.swift — `aegir serve`: run and serve Splash natively, inside the jail.
//
// This is aegir's standalone serving path — no other software required.
//
// By default the server starts BACKGROUNDED as a launchd job
// (com.aegir.serve) registered by the root daemon: it survives your
// terminal closing, logs to /var/log/aegir/serve.log, and is stopped with
// `aegir serve stop`. The job runs the setuid launcher, which verifies the
// caller, drops to _splash and execs the engine — so the server runs
// jailed (pf blocks all non-loopback traffic) from the moment it starts.
//
// `--foreground` instead execs the launcher directly, replacing the CLI
// process, so the engine's output stays in your terminal and Ctrl-C stops
// it — useful for debugging.
//
// The model must already be installed in the locked store via
// `aegir update model REPO` (the broker lays it out as a standard HF hub
// cache and auto-installs the family's DFlash2 draft). Serving is offline:
// HF_HUB_OFFLINE=1 and --offline are set, and the pf jail would block any
// network attempt regardless. A pre-flight check reports a missing model
// or draft with the exact install command before anything starts.
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif
import Darwin

enum Serve {
    /// aegir serve [--foreground] --model OWNER/REPO [--revision REV]
    ///             [--port N] [--api-key KEY] [-- EXTRA_SPLASH_ARGS...]
    /// aegir serve stop
    static func run(_ args: [String]) throws {
        if args.first == "stop" {
            try stop()
            return
        }

        var model: String?
        var revision: String?
        var port: Int?
        var apiKey: String?
        var foreground = false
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
            } else if arg == "--foreground" || arg == "-f" {
                foreground = true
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

        if foreground {
            try runForeground(model: model, revision: revision, port: port,
                              apiKey: apiKey, passthrough: passthrough)
        } else {
            try runBackground(model: model, revision: revision, port: port,
                              apiKey: apiKey, passthrough: passthrough)
        }
    }

    // MARK: - Background (default)

    /// Ask the daemon to register and bootstrap the launchd job.
    private static func runBackground(model: String, revision: String?, port: Int?,
                                      apiKey: String?, passthrough: [String]) throws {
        struct StartPayload: Decodable {
            var model: String?
            var port: Int?
            var apiKey: String?
            var logPath: String?
            var label: String?
        }
        let request = AegirRequest(cmd: .serveStart, repo: model, revision: revision,
                                   port: port,
                                   args: passthrough.isEmpty ? nil : passthrough,
                                   apiKey: apiKey)
        let response = try SocketClient(path: AegirPaths.controlSocket, timeoutSeconds: 30).send(request)
        guard let data = try checkResponse(response) else {
            throw DaemonError(message: "daemon returned an empty serve.start payload")
        }
        guard let payload = try? decodePayload(StartPayload.self, from: data) else {
            printRawJSON(data)
            return
        }
        let chosenPort = payload.port ?? port ?? 8000
        print("""
        aegir serve — Splash inside the pf jail (background)
          model:    \(payload.model ?? model)\(revision.map { " @ \($0)" } ?? "")
          endpoint: http://127.0.0.1:\(chosenPort)/v1
          api key:  \(payload.apiKey ?? apiKey ?? "(see plist)")
          store:    \(AegirPaths.modelsDir) (offline)
          jail:     process runs as _splash; pf blocks all non-loopback traffic
          job:      launchd \(payload.label ?? AegirPaths.serveLabel) — survives this terminal
          logs:     sudo aegir logs --file serve.log
          stop:     aegir serve stop

        """)
    }

    /// `aegir serve stop` — boot out the launchd job via the daemon.
    private static func stop() throws {
        let response = try SocketClient(path: AegirPaths.controlSocket, timeoutSeconds: 30)
            .send(AegirRequest(cmd: .serveStop))
        _ = try checkResponse(response)
        print("server stopped (launchd \(AegirPaths.serveLabel) booted out)")
    }

    // MARK: - Foreground (--foreground)

    /// Exec the launcher directly: this process is replaced by the engine
    /// (via the launcher's own exec), so output stays in the terminal and
    /// Ctrl-C reaches the server.
    private static func runForeground(model: String, revision: String?, port: Int?,
                                      apiKey: String?, passthrough: [String]) throws {
        let chosenPort = port ?? AegirUtil.firstFreeLoopbackPort(startingAt: 8000)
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
            key = AegirUtil.randomHex(bytes: 24)
        }

        // Point the engine at the locked model store (HF hub cache layout)
        // and force offline mode. The launcher passes HF_* and SPLASH_*
        // through its environment allowlist.
        setenv("HF_HUB_CACHE", AegirPaths.modelsDir, 1)
        setenv("HF_HUB_OFFLINE", "1", 1)
        setenv("SPLASH_API_KEY", key, 1)

        print("""
        aegir serve — Splash inside the pf jail (foreground)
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
        // Pin the SSD cache inside the locked tree when persistence is on.
        argv.append(contentsOf: AegirUtil.withJailedSSDCacheDir(passthrough))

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

    // MARK: - Pre-flight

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

    // MARK: - Usage

    private static func printServeUsage() {
        print("""
        aegir serve — run and serve Splash natively, inside the pf jail

        usage: aegir serve [--foreground] --model OWNER/REPO [options] [-- EXTRA_SPLASH_ARGS...]
               aegir serve stop

        options:
          --model, -m OWNER/REPO   model to serve (install first: aegir update model OWNER/REPO)
          --revision, -r REV       model revision (default: the repo default branch)
          --port, -p N             loopback port (default: first free from 8000)
          --api-key, -k KEY        API key (default: generated and printed)
          --foreground, -f         run in this terminal instead of as a background
                                   launchd job (output stays here; Ctrl-C stops)
          --                       everything after this passes through to splash serve

        Default (background): the daemon registers a launchd job
        (com.aegir.serve) that runs the launcher, which drops to _splash and
        execs the engine — jailed, loopback-only, offline model resolution
        from /var/db/aegir/models. Logs: sudo aegir logs --file serve.log
        Stop: aegir serve stop
        """)
    }
}
