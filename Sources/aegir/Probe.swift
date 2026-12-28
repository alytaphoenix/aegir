// Probe.swift — `aegir _probe`: internal jail enforcement probe.
//
// Runs the enforcement matrix checks as the CURRENT user and prints one
// JSON line to stdout: {"records":[{"id":..,"result":..,"aux":..},...]}.
// The daemon spawns this command as _splash (via sudo, posix_spawn-based
// Process — no fork) and evaluates the records. Running it manually as
// yourself simply measures your own connectivity; it changes nothing.
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif

enum Probe {
    /// aegir _probe --loopback-port N
    static func run(_ args: [String]) throws {
        var loopbackPort: UInt16?
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--loopback-port" {
                i += 1
                guard i < args.count, let p = UInt16(args[i]) else {
                    throw UsageError(message: "--loopback-port requires a numeric value")
                }
                loopbackPort = p
            }
            i += 1
        }
        guard let lbPort = loopbackPort else {
            throw UsageError(message: "_probe requires --loopback-port N (internal command)")
        }

        var records: [ProbeCheckRecord] = []
        func record(_ id: ProbeCheckID, _ result: Int32, _ aux: Int32 = 0) {
            records.append(ProbeCheckRecord(id: id.rawValue, result: result, aux: aux))
        }

        // Egress matrix — every one of these must FAIL under the jail.
        record(.tcpCloudflare443, ProbeChecks.connectErrno(ip: "1.1.1.1", port: 443, timeout: 4.0))
        record(.tcpGoogleDNS53, ProbeChecks.connectErrno(ip: "8.8.8.8", port: 53, timeout: 4.0))
        record(.tcpQuad9443, ProbeChecks.connectErrno(ip: "9.9.9.9", port: 443, timeout: 4.0))
        if let selfIP = ProbeChecks.primaryExternalIPv4() {
            // Hairpin: even the machine's own external IP must be
            // unreachable — only loopback may work.
            record(.tcpSelfExternal, ProbeChecks.connectErrno(ip: selfIP, port: 80, timeout: 4.0), 80)
        }
        let (udpResult, udpBytes) = ProbeChecks.udpExchange(ip: "8.8.8.8", port: 53, timeout: 4.0)
        record(.udpDNSQuery, udpResult, udpBytes)
        let (dnsRC, dnsCount) = ProbeChecks.dnsResolve(host: "example.com")
        record(.dnsResolveHost, dnsRC, dnsCount)

        // Loopback positive controls — these must SUCCEED under the jail.
        record(.loopbackRoundtrip, ProbeChecks.loopbackSendPing(port: lbPort, timeout: 4.0))
        record(.loopbackClosedPort, ProbeChecks.connectErrno(ip: "127.0.0.1", port: 9, timeout: 4.0))

        // Permission checks — the daemon evaluates these against jail state.
        record(.readLogDir, ProbeChecks.openErrno(path: AegirPaths.logDir))
        record(.readStateFile, ProbeChecks.openErrno(path: AegirPaths.stateFile))

        struct Payload: Encodable { var records: [ProbeCheckRecord] }
        let data = try JSONEncoder().encode(Payload(records: records))
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data("\n".utf8))
    }
}
