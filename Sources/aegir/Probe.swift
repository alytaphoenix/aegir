// Probe.swift — `aegir _probe`: internal jail enforcement probe.
//
// Runs the enforcement matrix checks as the CURRENT user and prints one
// JSON line to stdout: {"records":[{"id":..,"result":..,"aux":..},...]}.
// The daemon spawns this command as _splash (via sudo, posix_spawn-based
// Process — no fork) and evaluates the records. Running it manually as
// yourself simply measures your own connectivity; it changes nothing.
//
// Diagnostic flags (used to isolate a pf jail leak where some outbound
// SYNs from the jailed user escaped the block rules while nc(1) was
// always blocked):
//   --sequential        run checks one at a time instead of concurrently
//   --blocking-connects use plain blocking connect(2) (nc's code path)
//                       instead of O_NONBLOCK + select
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif

enum Probe {
    /// aegir _probe --loopback-port N [--sequential] [--blocking-connects]
    static func run(_ args: [String]) throws {
        var loopbackPort: UInt16?
        var sequential = false
        var blockingConnects = false
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--loopback-port" {
                i += 1
                guard i < args.count, let p = UInt16(args[i]) else {
                    throw UsageError(message: "--loopback-port requires a numeric value")
                }
                loopbackPort = p
            } else if arg == "--sequential" {
                sequential = true
            } else if arg == "--blocking-connects" {
                blockingConnects = true
            }
            i += 1
        }
        guard let lbPort = loopbackPort else {
            throw UsageError(message: "_probe requires --loopback-port N (internal command)")
        }

        var records: [ProbeCheckRecord] = []
        let lock = NSLock()
        func record(_ id: ProbeCheckID, _ result: Int32, _ aux: Int32 = 0, label: String? = nil) {
            lock.lock()
            records.append(ProbeCheckRecord(id: id.rawValue, result: result, aux: aux, label: label))
            lock.unlock()
        }

        // Which TCP connect path to use. Both share the same contract:
        // 0 = handshake completed, nonzero = errno (ETIMEDOUT on timeout).
        let connect: (String, UInt16) -> Int32 = blockingConnects
            ? { ProbeChecks.connectErrnoBlocking(ip: $0, port: $1, timeout: 4.0) }
            : { ProbeChecks.connectErrno(ip: $0, port: $1, timeout: 4.0) }

        // Egress matrix — every one of these must FAIL under the jail.
        // By default the checks run CONCURRENTLY: each blocked check burns
        // its full timeout, and a fresh-name DNS resolve can take ~30s on a
        // slow resolver — sequentially the probe blew past the client's
        // socket timeout. --sequential overrides this for diagnosis.
        var checks: [() -> Void] = []

        checks.append {
            record(.tcpCloudflare443, connect("1.1.1.1", 443))
        }
        checks.append {
            record(.tcpGoogleDNS53, connect("8.8.8.8", 53))
        }
        checks.append {
            record(.tcpQuad9443, connect("9.9.9.9", 443))
        }
        checks.append {
            guard let selfIP = ProbeChecks.primaryExternalIPv4(),
                  let (hairpinFD, hairpinPort) = ProbeChecks.makeListener(ip: selfIP) else { return }
            // Hairpin: bind a real listener on the machine's own external
            // IP, then connect to it. Own-IP traffic hairpins through lo0,
            // so an unqualified "pass out on lo0" rule would let this
            // through — under the jail it must be dropped (timeout), not
            // refused and not connected.
            defer { Darwin.close(hairpinFD) }
            record(.tcpSelfExternal,
                   connect(selfIP, hairpinPort),
                   Int32(hairpinPort),
                   label: selfIP)
        }
        checks.append {
            let (udpResult, udpBytes) = ProbeChecks.udpExchange(ip: "8.8.8.8", port: 53, timeout: 4.0)
            record(.udpDNSQuery, udpResult, udpBytes)
        }

        // DNS egress: race FRESH, never-cached hostnames under several
        // public wildcard providers. A fixed name like example.com can
        // resolve from the system resolver cache even when the network is
        // fully blocked, masking a real DNS channel; fresh random labels
        // can never be cached. ANY provider resolving means the channel
        // is OPEN; all failing means blocked. Racing providers matters
        // because per-provider latency varies wildly (on this machine
        // vcap.me answers in 0.2s while localtest.me takes 30s).
        // getaddrinfo has no timeout parameter and the system resolver
        // does its own retries, so each name is raced against a 15s
        // bound; the daemon's 90s probe budget is the outer backstop.
        let dnsLock = NSLock()
        var dnsOutcomes: [(host: String, rc: Int32, count: Int32)] = []
        for provider in ["vcap.me", "localtest.me", "nip.io"] {
            let host = "aegir-\(AegirUtil.randomHex(bytes: 6)).\(provider)"
            checks.append {
                let sem = DispatchSemaphore(value: 0)
                var rc: Int32 = -1
                var count: Int32 = 0
                DispatchQueue.global().async {
                    (rc, count) = ProbeChecks.dnsResolve(host: host)
                    sem.signal()
                }
                if sem.wait(timeout: .now() + 15) == .timedOut {
                    rc = ETIMEDOUT
                }
                dnsLock.lock()
                dnsOutcomes.append((host, rc, count))
                dnsLock.unlock()
            }
        }

        if sequential {
            for check in checks { check() }
        } else {
            let group = DispatchGroup()
            let queue = DispatchQueue.global()
            for check in checks {
                queue.async(group: group, execute: check)
            }
            group.wait()
        }

        // ANY fresh name resolving means the resolution channel is open.
        if let resolved = dnsOutcomes.first(where: { $0.rc == 0 }) {
            record(.dnsResolveHost, 0, resolved.count, label: resolved.host)
        } else if let failed = dnsOutcomes.first(where: { $0.rc != 0 }) {
            record(.dnsResolveHost, failed.rc, 0,
                   label: "all \(dnsOutcomes.count) fresh names (first: \(failed.host))")
        }

        // Loopback positive controls — these must SUCCEED under the jail.
        record(.loopbackRoundtrip, ProbeChecks.loopbackSendPing(port: lbPort, timeout: 4.0))
        record(.loopbackClosedPort, connect("127.0.0.1", 9))

        // Permission checks — the daemon evaluates these against jail state.
        record(.readLogDir, ProbeChecks.openErrno(path: AegirPaths.logDir))
        record(.readStateFile, ProbeChecks.openErrno(path: AegirPaths.stateFile))

        // Stable output order regardless of completion order.
        records.sort { $0.id < $1.id }

        struct Payload: Encodable { var records: [ProbeCheckRecord] }
        let data = try JSONEncoder().encode(Payload(records: records))
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data("\n".utf8))
    }
}
