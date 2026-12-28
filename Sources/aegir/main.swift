// main.swift — entry point of the aegir user CLI.
//
// Talks to aegird over the stats/control Unix sockets (AegirCore.SocketClient)
// and reads /var/log/aegir directly from disk (file permissions are the access
// control). Manual argument parsing, Foundation + Darwin only, macOS only.
//
// Exit codes: 0 success, 1 runtime error, 2 usage error.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif
import Darwin

let arguments = Array(CommandLine.arguments.dropFirst())

do {
    try Commands.dispatch(arguments)
    exit(0)
} catch let error as UsageError {
    Output.err("aegir: \(error.message)")
    Output.err("try: aegir help")
    exit(2)
} catch let error as SocketClientError {
    Output.err(error.description)
    Output.err("hint: is aegird running? try: sudo launchctl kickstart -k system/com.aegir.daemon")
    exit(1)
} catch let error as DaemonError {
    Output.err("error: \(error.message)")
    exit(1)
} catch is ReportedError {
    // Already reported to stderr.
    exit(1)
} catch {
    Output.err("aegir: unexpected error: \(error)")
    exit(1)
}
