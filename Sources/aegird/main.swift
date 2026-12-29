import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

// MARK: - aegird entry point (runs as root via launchd, com.aegir.daemon)

// A client that disconnects before reading our response must never take the
// daemon down: writing to such a socket raises SIGPIPE, whose default action
// is to terminate the process (silently — no stderr, then launchd KeepAlive
// restarts us and in-flight clients see EOF). Ignore it; write() returns
// EPIPE instead, which writeResponse already tolerates.
signal(SIGPIPE, SIG_IGN)

let startDate = Date()
let logger = FileLogger.shared
logger.setup()

// /var/run/aegir (root:wheel 0755) — recreated by the daemon at every boot.
do {
    try FileManager.default.createDirectory(atPath: AegirPaths.runDir,
                                            withIntermediateDirectories: true)
    chmod(AegirPaths.runDir, 0o755)
    chownRootWheel(AegirPaths.runDir)
} catch {
    logger.daemon("FATAL: cannot create \(AegirPaths.runDir): \(error)")
    exit(1)
}

let context = DaemonContext(startDate: startDate, logger: logger)
logger.daemon("aegird \(AegirVersion) starting (pid \(getpid()))")

// If the jail was on when the daemon last ran, re-apply it at boot.
if context.stateStore.state.jailOn {
    logger.daemon("persisted state says the jail is ON — re-applying at boot")
    do {
        _ = try context.jailManager.setJail(on: true)
    } catch {
        logger.daemon("WARNING: failed to re-apply the jail at boot: \(error)")
    }
}

// Detect the installed engine version from the `current` symlink (not from
// persisted state, which can be stale after a manual flip or a failed
// update) and sync state so status and update checks tell the truth.
if let installed = AegirUtil.installedEngineVersion() {
    if installed != context.stateStore.state.engineVersion {
        logger.daemon("startup: installed engine is \(installed) (state said \(context.stateStore.state.engineVersion ?? "none")); syncing state")
        _ = try? context.stateStore.update { $0.engineVersion = installed }
    }
    logger.daemon("startup: engine \(installed) installed")
} else if let recorded = context.stateStore.state.engineVersion {
    logger.daemon("startup: WARNING state records engine \(recorded) but no installed engine was found")
}

// Start both socket accept loops.
let handler = CommandHandler(context: context)
let statsServer = SocketServer(path: AegirPaths.statsSocket, kind: .stats) { fd in
    handler.handleConnection(fd: fd, kind: .stats)
}
let controlServer = SocketServer(path: AegirPaths.controlSocket, kind: .control) { fd in
    handler.handleConnection(fd: fd, kind: .control)
}

do {
    try statsServer.start()
    try controlServer.start()
} catch {
    logger.daemon("FATAL: socket setup failed: \(error)")
    statsServer.stop()
    controlServer.stop()
    logger.flush()
    exit(1)
}
statsServer.startAcceptLoop()
controlServer.startAcceptLoop()
logger.daemon("listening on \(AegirPaths.statsSocket) and \(AegirPaths.controlSocket)")

// Best-effort refresh of the latest-known engine release at most once per
// day, so `aegir status` can show "update available" without a manual
// `aegir update check`. Runs async after the sockets are up; failures are
// logged and ignored (the daemon runs as root, which the jail allowlists).
func shouldRefreshUpdateCheck(_ state: AegirState) -> Bool {
    guard let last = state.lastUpdateCheck else { return true }
    let formatter = ISO8601DateFormatter()
    guard let date = formatter.date(from: last) else { return true }
    return Date().timeIntervalSince(date) > 24 * 3600
}
if shouldRefreshUpdateCheck(context.stateStore.state) {
    DispatchQueue.global().async {
        do {
            _ = try context.updateBroker.checkForUpdates()
            logger.daemon("startup: background update check complete")
        } catch {
            logger.daemon("startup: background update check failed (non-fatal): \(error)")
        }
    }
}

// SIGTERM/SIGINT: remove the socket files and exit 0.
// The signals are ignored at the BSD level and delivered via dispatch
// sources on the main queue (which dispatchMain() below drives).
for sig in [SIGTERM, SIGINT] {
    signal(sig, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
    source.setEventHandler {
        logger.daemon("received signal \(sig); shutting down")
        statsServer.stop()
        controlServer.stop()
        logger.flush()
        exit(0)
    }
    source.resume()
}

dispatchMain()
