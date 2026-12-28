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
        func record(_ id: ProbeCheckID, _ result: Int32, _ aux: Int32 = 0, label: String? = nil) {
            records.append(ProbeCheckRecord(id: id.rawValue, result: result, aux: aux, label: label))
        }

        // Egress matrix — every one of these must FAIL under the jail.
        record(.tcpCloudflare443, ProbeChecks.connectErrno(ip: "1.1.1.1", port: 443, timeout: 4.0))
        record(.tcpGoogleDNS53, ProbeChecks.connectErrno(ip: "8.8.8.8", port: 53, timeout: 4.0))
        record(.tcpQuad9443, ProbeChecks.connectErrno(ip: "9.9.9.9", port: 443, timeout: 4.0))
        if let selfIP = ProbeChecks.primaryExternalIPv4(),
           let (hairpinFD, hairpinPort) = ProbeChecks.makeListener(ip: selfIP) {
            // Hairpin: bind a real listener on the machine's own external
            // IP, then connect to it. Own-IP traffic hairpins through lo0,
            // so an unqualified "pass out on lo0" rule would let this
            // through — under the jail it must be dropped (timeout), not
            // refused and not connected.
            defer { Darwin.close(hairpinFD) }
            record(.tcpSelfExternal,
                   ProbeChecks.connectErrno(ip: selfIP, port: hairpinPort, timeout: 4.0),
                   Int32(hairpinPort),
                   label: selfIP)
        }
        let (udpResult, udpBytes) = ProbeChecks.udpExchange(ip: "8.8.8.8", port: 53, timeout: 4.0)
        record(.udpDNSQuery, udpResult, udpBytes)
        // Fresh, never-cached hostname: a fixed name like example.com can
        // resolve from the system resolver cache even when the network is
        // fully blocked, which would mask a real DNS egress channel.
        // localtest.me is a public wildcard that resolves any label to
        // 127.0.0.1; the jail-off negative control proves it works through
        // the machine's resolver.
        let freshHost = "aegir-\(AegirUtil.randomHex(bytes: 6)).localtest.me"
        let (dnsRC, dnsCount) = ProbeChecks.dnsResolve(host: freshHost)
        record(.dnsResolveHost, dnsRC, dnsCount, label: freshHost)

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
