import XCTest
import Darwin
@testable import AegirCore

final class ProtocolTests: XCTestCase {
    func testRequestRoundTrip() throws {
        let req = AegirRequest(cmd: .jailSet, on: true)
        let line = try req.encodedLine()
        XCTAssertTrue(line.hasSuffix("\n"))
        let decoded = try AegirRequest.decodeLine(line)
        XCTAssertEqual(decoded.cmd, .jailSet)
        XCTAssertEqual(decoded.on, true)
        XCTAssertNil(decoded.version)
    }

    func testRequestDecodesPartialJSON() throws {
        // Only cmd present; everything else optional.
        let decoded = try AegirRequest.decodeLine(#"{"cmd":"stats"}"#)
        XCTAssertEqual(decoded.cmd, .stats)
        XCTAssertNil(decoded.on)
    }

    func testRequestDecodesUpdateModel() throws {
        let decoded = try AegirRequest.decodeLine(
            #"{"cmd":"update.model","repo":"mlx-community/Qwen3.8-27B-4bit","revision":"main"}"#)
        XCTAssertEqual(decoded.cmd, .updateModel)
        XCTAssertEqual(decoded.repo, "mlx-community/Qwen3.8-27B-4bit")
        XCTAssertEqual(decoded.revision, "main")
    }

    func testRequestIgnoresUnknownFields() throws {
        let decoded = try AegirRequest.decodeLine(#"{"cmd":"ping","bogus":42}"#)
        XCTAssertEqual(decoded.cmd, .ping)
    }

    func testResponseRoundTrip() throws {
        let resp = AegirResponse.success(.object(["version": .string("1.4.0"), "n": .int(3)]))
        let decoded = try AegirResponse.decodeLine(try resp.encodedLine())
        XCTAssertTrue(decoded.ok)
        XCTAssertEqual(decoded.data?.objectValue?["version"]?.stringValue, "1.4.0")
        XCTAssertNil(decoded.error)
    }

    func testFailureResponse() throws {
        let resp = AegirResponse.failure("permission denied")
        let decoded = try AegirResponse.decodeLine(try resp.encodedLine())
        XCTAssertFalse(decoded.ok)
        XCTAssertEqual(decoded.error, "permission denied")
    }

    func testCommandMutationClassification() {
        XCTAssertTrue(AegirCommand.jailSet.isMutating)
        XCTAssertTrue(AegirCommand.jailTest.isMutating)
        XCTAssertTrue(AegirCommand.updateEngine.isMutating)
        XCTAssertTrue(AegirCommand.updateModel.isMutating)
        XCTAssertFalse(AegirCommand.stats.isMutating)
        XCTAssertFalse(AegirCommand.modelsList.isMutating)
        XCTAssertFalse(AegirCommand.updateCheck.isMutating)
        XCTAssertFalse(AegirCommand.ping.isMutating)
    }

    func testStatsSafeClassification() {
        XCTAssertTrue(AegirCommand.stats.isStatsSafe)
        XCTAssertTrue(AegirCommand.ping.isStatsSafe)
        XCTAssertFalse(AegirCommand.jailSet.isStatsSafe)
        XCTAssertFalse(AegirCommand.modelsList.isStatsSafe)
        XCTAssertFalse(AegirCommand.updateCheck.isStatsSafe)
    }

    func testStatsPayloadRoundTrip() throws {
        let stats = AegirStats(
            daemonVersion: AegirVersion,
            uptimeSeconds: 42,
            jail: JailStats(on: true, pfEnabled: true, anchorLoaded: true,
                            rules: [RuleStat(rule: "block out proto { tcp, udp } all user _splash",
                                             evaluations: 10, packets: 4, bytes: 533)]),
            splash: SplashStats(running: true, engineVersion: "1.4.0",
                                processes: [SplashProcess(pid: 123, cpuPercent: 95.5,
                                                          memBytes: 18_000_000_000,
                                                          etime: "04:12", command: "splash serve")]),
            storage: StorageStats(modelsBytes: 1000, cacheBytes: 2000, modelCount: 1),
            updates: UpdateStats(lastCheck: nil, engineCurrent: "1.4.0",
                                 engineLatest: "1.4.1", updateAvailable: true),
            logs: LogsStats(dir: "/var/log/aegir", readableWithoutSudo: false,
                            files: [LogFileInfo(name: "aegird.log", bytes: 100, mtime: nil)])
        )
        let value = try stats.toJSONValue()
        let data = try JSONEncoder().encode(value)
        let decoded = try JSONDecoder().decode(AegirStats.self, from: data)
        XCTAssertEqual(decoded.jail.rules.first?.packets, 4)
        XCTAssertEqual(decoded.splash.processes.first?.pid, 123)
        XCTAssertTrue(decoded.updates.updateAvailable)
        XCTAssertFalse(decoded.logs.readableWithoutSudo)
    }

    func testStateRoundTrip() throws {
        var state = AegirState(jailOn: true, pfEnabledByUs: true, engineVersion: "1.4.0")
        state.models.append(ModelRecord(repo: "a/b", revision: "main", commit: "abc123",
                                        sizeBytes: 5, fileCount: 2, installedAt: "2026-01-01T00:00:00Z"))
        let data = try JSONEncoder().encode(state)
        let decoded = try JSONDecoder().decode(AegirState.self, from: data)
        XCTAssertTrue(decoded.jailOn)
        XCTAssertTrue(decoded.pfEnabledByUs)
        XCTAssertEqual(decoded.models.first?.repo, "a/b")
        XCTAssertEqual(decoded.models.first?.commit, "abc123")
    }

    func testModelRecordDecodesWithoutCommit() throws {
        // State written by older versions has no commit field.
        let json = #"{"repo":"a/b","revision":"main","sizeBytes":5,"fileCount":2,"installedAt":"x"}"#
        let record = try JSONDecoder().decode(ModelRecord.self, from: Data(json.utf8))
        XCTAssertNil(record.commit)
        XCTAssertEqual(record.repo, "a/b")
    }

    func testManifestRoundTrip() throws {
        let manifest = EngineManifest(engines: ["1.4.0": EnginePin(sha256: "abc123", url: nil)])
        let data = try JSONEncoder().encode(manifest)
        let decoded = try JSONDecoder().decode(EngineManifest.self, from: data)
        XCTAssertEqual(decoded.engines["1.4.0"]?.sha256, "abc123")
    }
}

final class PFRulesTests: XCTestCase {
    func testJailRulesTextContent() {
        let text = PFRules.jailRulesText(splashUser: "_splash", allowUIDs: [0, 65, 501])
        // Fail-closed: the block is UNQUALIFIED (no user qualifier), so a
        // failed credential lookup still matches it and gets dropped.
        XCTAssertTrue(text.contains("block drop out proto { tcp, udp, icmp, ipv6-icmp } all"))
        XCTAssertFalse(text.contains("block drop out proto tcp all user"))
        // Kernel control plane: RSTs pass unqualified (no state), loopback
        // SYN-ACKs pass on lo0 only (external listeners of _splash cannot
        // complete inbound-driven handshakes).
        XCTAssertTrue(text.contains("pass out proto tcp all flags R/R no state"))
        XCTAssertTrue(text.contains("pass out on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 flags SA/SA"))
        XCTAssertTrue(text.contains("pass out on lo0 inet6 proto tcp from ::1 to ::1 flags SA/SA"))
        // Loopback pass is credential-independent (no user qualifier) and
        // address-qualified (own-external-IP hairpin via lo0 stays blocked).
        XCTAssertTrue(text.contains("pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8"))
        XCTAssertTrue(text.contains("pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1"))
        // Allowlist passes carry the enumerated uids.
        XCTAssertTrue(text.contains("pass out proto tcp all flags SA/SA user { 0, 65, 501 }"))
        XCTAssertTrue(text.contains("pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 65, 501 }"))
        // block must come before pass (last-match-wins semantics)
        let blockIdx = text.range(of: "block drop out proto")!.lowerBound
        let passIdx = text.range(of: "pass out proto tcp all flags R/R")!.lowerBound
        XCTAssertLessThan(blockIdx, passIdx)
        // pf's lexer is byte-oriented: keep the generated file pure ASCII.
        XCTAssertTrue(text.unicodeScalars.allSatisfy { $0.isASCII })
    }

    func testProbeCheckRecordLabelRoundTrip() throws {
        let record = ProbeCheckRecord(id: 6, result: 0, aux: 1, label: "aegir-abc123.localtest.me")
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(ProbeCheckRecord.self, from: data)
        XCTAssertEqual(decoded.id, 6)
        XCTAssertEqual(decoded.result, 0)
        XCTAssertEqual(decoded.aux, 1)
        XCTAssertEqual(decoded.label, "aegir-abc123.localtest.me")
        // Records without a label (older probes) still decode.
        let legacy = try JSONDecoder().decode(ProbeCheckRecord.self,
                                              from: Data(#"{"id":1,"result":60,"aux":0}"#.utf8))
        XCTAssertNil(legacy.label)
    }

    func testMakeListenerOnLoopback() throws {
        guard let (fd, port) = ProbeChecks.makeListener(ip: "127.0.0.1") else {
            return XCTFail("makeListener(127.0.0.1) failed")
        }
        defer { close(fd) }
        XCTAssertGreaterThan(port, 0)
        // Connecting to it must succeed (loopback positive control).
        XCTAssertEqual(ProbeChecks.connectErrno(ip: "127.0.0.1", port: port, timeout: 2.0), 0)
    }

    func testParseRuleStats() {
        let sample = """
        @0 block out proto { tcp, udp } all user _splash
          [ Evaluations: 12        Packets: 4         Bytes: 533         States: 0     ]
          [ Inserted: 1          States Creations: 0                                 ]
        @1 pass out on lo0 proto { tcp, udp } all user _splash
          [ Evaluations: 99        Packets: 50        Bytes: 102400      States: 0     ]
        """
        let rules = PFRules.parseRuleStats(sample)
        XCTAssertEqual(rules.count, 2)
        XCTAssertEqual(rules[0].rule, "block out proto { tcp, udp } all user _splash")
        XCTAssertEqual(rules[0].evaluations, 12)
        XCTAssertEqual(rules[0].packets, 4)
        XCTAssertEqual(rules[0].bytes, 533)
        XCTAssertEqual(rules[1].rule, "pass out on lo0 proto { tcp, udp } all user _splash")
        XCTAssertEqual(rules[1].packets, 50)
        XCTAssertEqual(rules[1].bytes, 102400)
    }

    func testParseRuleStatsEmpty() {
        XCTAssertTrue(PFRules.parseRuleStats("").isEmpty)
        XCTAssertTrue(PFRules.parseRuleStats("no rules here").isEmpty)
    }

    /// The exact output macOS 27 pfctl produces for our anchor (captured
    /// live): no "@N" prefix, normalized rules, ALTQ noise lines.
    func testParseMacOSRuleStats() {
        let sample = """
        No ALTQ support in kernel
        ALTQ related functions disabled
        block drop out proto tcp all user = 400
          [ Evaluations: 1555      Packets: 5         Bytes: 320         States: 0     ]
          [ Inserted: uid 0 pid 46345 ]
        block drop out proto udp all user = 400
          [ Evaluations: 583       Packets: 0         Bytes: 0           States: 0     ]
          [ Inserted: uid 0 pid 46345 ]
        pass out on lo0 proto tcp all user = 400 flags S/SA keep state
          [ Evaluations: 583       Packets: 2         Bytes: 104         States: 1     ]
          [ Inserted: uid 0 pid 46345 ]
        pass out on lo0 proto udp all user = 400 keep state
          [ Evaluations: 6         Packets: 0         Bytes: 0           States: 0     ]
          [ Inserted: uid 0 pid 46345 ]
        """
        let rules = PFRules.parseRuleStats(sample)
        XCTAssertEqual(rules.count, 4)
        XCTAssertEqual(rules[0].rule, "block drop out proto tcp all user = 400")
        XCTAssertEqual(rules[0].evaluations, 1555)
        XCTAssertEqual(rules[0].packets, 5)
        XCTAssertEqual(rules[0].bytes, 320)
        XCTAssertEqual(rules[1].rule, "block drop out proto udp all user = 400")
        XCTAssertEqual(rules[1].packets, 0)
        XCTAssertEqual(rules[2].rule, "pass out on lo0 proto tcp all user = 400 flags S/SA keep state")
        XCTAssertEqual(rules[2].packets, 2)
        XCTAssertEqual(rules[2].bytes, 104)
        XCTAssertEqual(rules[3].rule, "pass out on lo0 proto udp all user = 400 keep state")
        // The block-rule packet sum the jail test delta uses.
        let blocked = rules.filter { $0.rule.hasPrefix("block") }.reduce(0) { $0 + $1.packets }
        XCTAssertEqual(blocked, 5)
    }

    func testParseRuleStatsAccumulatesCounterLines() {
        // Some pfctl versions split counters across multiple bracket lines.
        let sample = """
        @0 block out proto { tcp, udp } all user _splash
          [ Evaluations: 5         Packets: 2         Bytes: 100         States: 0     ]
          [ Evaluations: 3         Packets: 1         Bytes: 50          States: 0     ]
        """
        let rules = PFRules.parseRuleStats(sample)
        XCTAssertEqual(rules.count, 1)
        XCTAssertEqual(rules[0].evaluations, 8)
        XCTAssertEqual(rules[0].packets, 3)
        XCTAssertEqual(rules[0].bytes, 150)
    }
}

final class SemverTests: XCTestCase {
    func testLessThan() {
        XCTAssertTrue(Semver.lessThan("1.4.0", "1.4.1"))
        XCTAssertTrue(Semver.lessThan("1.4.0", "1.5.0"))
        XCTAssertTrue(Semver.lessThan("1.4.0", "2.0.0"))
        XCTAssertTrue(Semver.lessThan("1.3.9", "1.4.0"))
        XCTAssertFalse(Semver.lessThan("1.4.1", "1.4.0"))
        XCTAssertFalse(Semver.lessThan("1.4.0", "1.4.0"))
        XCTAssertFalse(Semver.lessThan("2.0.0", "1.9.9"))
    }

    func testDifferentLengths() {
        XCTAssertTrue(Semver.lessThan("1.4", "1.4.1"))
        XCTAssertFalse(Semver.lessThan("1.4.1", "1.4"))
        XCTAssertTrue(Semver.lessThan("1.4", "1.5"))
    }
}

final class DraftModelsTests: XCTestCase {
    func testKnownFamilyMappings() {
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "mlx-community/Qwen3.8-27B-4bit"),
                       "incoai/Qwen3.8-27B-DFlash2")
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "unsloth/Qwen3.8-27B-GGUF"),
                       "incoai/Qwen3.8-27B-DFlash2")
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "incoai/Qwen3.8-27B-DFlash2"),
                       "incoai/Qwen3.8-27B-DFlash2") // maps to itself; callers guard
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "mlx-community/Qwen3.8-Flash-Next-4bit"),
                       "incoai/Qwen3.8-Flash-Next-DFlash2")
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "x/Qwen3.6-35B-A3B-4bit"),
                       "incoai/Qwen3.6-35B-A3B-DFlash2")
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "ornith-ai/Ornith-1.5-122B-MLX-4bit"),
                       "incoai/Ornith-1.5-122B-DFlash2")
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "x/Qwen3.5-122B-A10B-4bit"),
                       "incoai/Ornith-1.5-122B-DFlash2")
        XCTAssertEqual(DraftModels.knownDraft(forRepo: "unsloth/flint-GGUF"),
                       "incoai/Flint-DFlash2")
    }

    func testUnknownFamilyReturnsNil() {
        XCTAssertNil(DraftModels.knownDraft(forRepo: "mlx-community/Llama-3.1-8B-4bit"))
        XCTAssertNil(DraftModels.knownDraft(forRepo: "someorg/some-model"))
    }
}

final class ProbeChecksTests: XCTestCase {
    func testConnectRefusedOnClosedLoopbackPort() {
        // Bind an ephemeral port, close it, then connect: ECONNREFUSED.
        guard let (fd, port) = ProbeChecks.makeLoopbackListener() else {
            XCTFail("could not create listener"); return
        }
        close(fd)
        XCTAssertEqual(ProbeChecks.connectErrno(ip: "127.0.0.1", port: port, timeout: 2.0),
                       ECONNREFUSED)
    }

    func testLoopbackRoundtrip() {
        guard let (fd, port) = ProbeChecks.makeLoopbackListener() else {
            XCTFail("could not create listener"); return
        }
        defer { close(fd) }
        // The TCP handshake completes via the listen backlog, so connect+
        // send succeed before accept runs; the PING waits in the backlog.
        XCTAssertEqual(ProbeChecks.loopbackSendPing(port: port, timeout: 2.0), 0)
        XCTAssertTrue(ProbeChecks.acceptAndReadPing(listenerFD: fd, timeout: 2.0))
    }

    func testUDPExchangeGetsResponseFromLocalResponder() {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindRC, 0)
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len)
            }
        }
        let port = UInt16(bigEndian: bound.sin_port)

        // Responder: echo one datagram back to the sender.
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            var buf = [UInt8](repeating: 0, count: 512)
            var from = sockaddr_in()
            var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) { fptr in
                fptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { fsa in
                    recvfrom(fd, &buf, buf.count, 0, fsa, &fromLen)
                }
            }
            if n > 0 {
                withUnsafePointer(to: &from) { fptr in
                    fptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { fsa in
                        sendto(fd, buf, n, 0, fsa, fromLen)
                    }
                }
            }
            group.leave()
        }
        let (result, bytes) = ProbeChecks.udpExchange(ip: "127.0.0.1", port: port, timeout: 3.0)
        XCTAssertEqual(result, 0, "local UDP responder should answer")
        XCTAssertGreaterThan(bytes, 0)
        XCTAssertEqual(group.wait(timeout: .now() + 5), .success)
    }

    func testUDPExchangeNoResponder() {
        // Closed UDP port on loopback: ICMP port unreachable, no response.
        guard let (fd, port) = ProbeChecks.makeLoopbackListener() else {
            XCTFail("could not create listener"); return
        }
        close(fd) // close the TCP listener; nothing listens on this port now
        let (result, bytes) = ProbeChecks.udpExchange(ip: "127.0.0.1", port: port, timeout: 2.0)
        XCTAssertNotEqual(result, 0)
        XCTAssertEqual(bytes, 0)
    }

    func testDNSResolveLocalhost() {
        // localhost resolves via /etc/hosts — no network needed.
        let (rc, count) = ProbeChecks.dnsResolve(host: "localhost")
        XCTAssertEqual(rc, 0)
        XCTAssertGreaterThan(count, 0)
    }

    func testOpenErrno() {
        let path = NSTemporaryDirectory() + "aegir-probe-test-\(UUID().uuidString)"
        FileManager.default.createFile(atPath: path, contents: Data("x".utf8))
        defer { try? FileManager.default.removeItem(atPath: path) }
        XCTAssertEqual(ProbeChecks.openErrno(path: path), 0)
        chmod(path, 0o000)
        XCTAssertEqual(ProbeChecks.openErrno(path: path), EACCES)
        chmod(path, 0o600)
    }

    func testPrimaryExternalIPv4IsNotLoopback() {
        if let ip = ProbeChecks.primaryExternalIPv4() {
            XCTAssertFalse(ip.hasPrefix("127."))
        }
        // nil is acceptable on machines without an external IPv4.
    }
}

final class ServePlistTests: XCTestCase {
    func testBuildsValidStructure() {
        let plist = ServePlist.build(label: "com.aegir.serve",
                                     programArguments: ["/Library/Aegir/bin/aegir-splash", "serve", "--model", "a/b"],
                                     environment: ["SPLASH_API_KEY": "secret", "HF_HUB_OFFLINE": "1"],
                                     stdoutPath: "/var/log/aegir/serve.log",
                                     workingDirectory: "/var/db/aegir/home")
        XCTAssertTrue(plist.contains("<key>Label</key>"))
        XCTAssertTrue(plist.contains("<string>com.aegir.serve</string>"))
        XCTAssertTrue(plist.contains("<string>/Library/Aegir/bin/aegir-splash</string>"))
        XCTAssertTrue(plist.contains("<key>SPLASH_API_KEY</key>"))
        XCTAssertTrue(plist.contains("<string>secret</string>"))
        XCTAssertTrue(plist.contains("<key>RunAtLoad</key>"))
        XCTAssertTrue(plist.contains("<key>KeepAlive</key>"))
        // Environment keys are sorted for deterministic output.
        let hfIdx = plist.range(of: "HF_HUB_OFFLINE")!.lowerBound
        let splashIdx = plist.range(of: "SPLASH_API_KEY")!.lowerBound
        XCTAssertLessThan(hfIdx, splashIdx)
    }

    func testXMLEscaping() {
        XCTAssertEqual(ServePlist.xmlEscape("a&b<c>d\"e"), "a&amp;b&lt;c&gt;d&quot;e")
        let plist = ServePlist.build(label: "L", programArguments: ["x", "--foo=a&b"],
                                     environment: [:], stdoutPath: "/tmp/x", workingDirectory: "/")
        XCTAssertTrue(plist.contains("--foo=a&amp;b"))
        XCTAssertFalse(plist.contains("--foo=a&b<"))
    }
}

final class AegirUtilTests: XCTestCase {
    func testRandomHexLength() {
        let key = AegirUtil.randomHex(bytes: 24)
        XCTAssertEqual(key.count, 48)
        XCTAssertTrue(key.allSatisfy { $0.isHexDigit })
        XCTAssertNotEqual(key, AegirUtil.randomHex(bytes: 24))
    }

    func testIsEngineProcessCommand() {
        // Real engine invocations (launcher execs the versioned binary).
        XCTAssertTrue(AegirUtil.isEngineProcessCommand(
            "/Library/Aegir/engines/splash/current/splash serve --model o/r --port 8000"))
        XCTAssertTrue(AegirUtil.isEngineProcessCommand(
            "/Library/Aegir/engines/splash/1.4.0/splash --version"))
        // Other processes owned by the service user must not count.
        XCTAssertFalse(AegirUtil.isEngineProcessCommand("/usr/sbin/distnoted agent"))
        XCTAssertFalse(AegirUtil.isEngineProcessCommand("/usr/libexec/lsd"))
        XCTAssertFalse(AegirUtil.isEngineProcessCommand(""))
    }

    func testRepoValidation() {
        XCTAssertTrue(AegirUtil.isValidRepoName("mlx-community/Qwen3.8-27B-4bit"))
        XCTAssertTrue(AegirUtil.isValidRepoName("incoai/Qwen3.8-27B-DFlash2"))
        XCTAssertFalse(AegirUtil.isValidRepoName("../etc/passwd"))
        XCTAssertFalse(AegirUtil.isValidRepoName("/absolute"))
        XCTAssertFalse(AegirUtil.isValidRepoName("noowner"))
        XCTAssertFalse(AegirUtil.isValidRepoName("a/b/c"))
        XCTAssertFalse(AegirUtil.isValidRepoName("a/b d"))
        XCTAssertFalse(AegirUtil.isValidRepoName(""))
    }

    func testFirstFreeLoopbackPort() {
        // Port 1 requires root to bind; high ports should be free.
        let port = AegirUtil.firstFreeLoopbackPort(startingAt: 58_000)
        XCTAssertNotNil(port)
        XCTAssertGreaterThanOrEqual(port ?? 0, 58_000)
    }

    func testJailedSSDCacheDirInjection() {
        // No persistent cache: unchanged.
        let plain = ["--model", "a/b", "--max-context", "64K"]
        XCTAssertEqual(AegirUtil.withJailedSSDCacheDir(plain), plain)
        // Persistent cache without a dir: inject the jailed location.
        let withPersistent = ["--persistent-cache", "--model", "a/b"]
        let injected = AegirUtil.withJailedSSDCacheDir(withPersistent)
        XCTAssertEqual(injected.count, withPersistent.count + 2)
        XCTAssertEqual(injected.suffix(2), ["--cache-dir", AegirPaths.ssdCacheDir])
        XCTAssertTrue(AegirPaths.ssdCacheDir.hasPrefix(AegirPaths.cacheDir))
        // Explicit cache dir: leave the caller's choice alone.
        let explicit = ["--persistent-cache", "--cache-dir", "/tmp/x"]
        XCTAssertEqual(AegirUtil.withJailedSSDCacheDir(explicit), explicit)
        let explicitEq = ["--persistent-cache", "--cache-dir=/tmp/x"]
        XCTAssertEqual(AegirUtil.withJailedSSDCacheDir(explicitEq), explicitEq)
    }

    func testModelStoreModes() {
        let jailed = AegirUtil.modelStoreModes(jailed: true)
        XCTAssertEqual(jailed.dir, 0o700)
        XCTAssertEqual(jailed.file, 0o600)
        XCTAssertEqual(jailed.dir & 0o077, 0)  // nothing for group/other
        let open = AegirUtil.modelStoreModes(jailed: false)
        XCTAssertEqual(open.dir, 0o750)
        XCTAssertEqual(open.file, 0o640)
        XCTAssertEqual(open.dir & 0o007, 0)    // still nothing for world
    }
}

final class PathsTests: XCTestCase {
    func testSocketPathsAreShortEnough() {
        // sockaddr_un.sun_path is 104 bytes on macOS.
        XCTAssertLessThan(AegirPaths.statsSocket.utf8.count, 104)
        XCTAssertLessThan(AegirPaths.controlSocket.utf8.count, 104)
    }

    func testAnchorName() {
        XCTAssertEqual(AegirPaths.pfAnchor, "com.aegir.jail")
        XCTAssertEqual(AegirPaths.serviceUser, "_splash")
    }
}

final class ModelIDTests: XCTestCase {
    func testSplitPlainRepo() {
        let parts = ModelID.split("mlx-community/Qwen3.8-27B-4bit")
        XCTAssertEqual(parts?.repo, "mlx-community/Qwen3.8-27B-4bit")
        XCTAssertNil(parts?.variant)
    }

    func testSplitVariant() {
        let parts = ModelID.split("unsloth/Qwen3.8-27B-GGUF:UD-Q4_K_M")
        XCTAssertEqual(parts?.repo, "unsloth/Qwen3.8-27B-GGUF")
        XCTAssertEqual(parts?.variant, "UD-Q4_K_M")
    }

    func testSplitRejectsInvalid() {
        XCTAssertNil(ModelID.split(""))
        XCTAssertNil(ModelID.split("owner"))
        XCTAssertNil(ModelID.split("owner/repo:"))
        XCTAssertNil(ModelID.split("owner/repo:var:extra"))
        XCTAssertNil(ModelID.split("owner/repo:../etc"))
        XCTAssertNil(ModelID.split("owner/repo:bad/variant"))
        XCTAssertNil(ModelID.split("/repo"))
        XCTAssertNil(ModelID.split("owner/../repo"))
        XCTAssertNil(ModelID.split("owner/re po"))
    }

    func testIsValid() {
        XCTAssertTrue(ModelID.isValid("unsloth/Qwen4-35B-A3B-GGUF:UD-Q2_K_XL"))
        XCTAssertTrue(ModelID.isValid("mlx-community/Qwen3.8-27B-4bit"))
        XCTAssertFalse(ModelID.isValid("not-a-repo"))
    }

    func testWeightFileDetection() {
        XCTAssertTrue(ModelID.isWeightFile(path: "model.gguf", size: 100))
        XCTAssertTrue(ModelID.isWeightFile(path: "model-00001-of-00003.safetensors", size: 100))
        XCTAssertTrue(ModelID.isWeightFile(path: "weights.zip", size: ModelID.largeFileThreshold + 1))
        XCTAssertFalse(ModelID.isWeightFile(path: "config.json", size: 4096))
        XCTAssertFalse(ModelID.isWeightFile(path: "chat_template.jinja", size: nil))
        XCTAssertFalse(ModelID.isWeightFile(path: "README.md", size: 100_000))
    }

    func testFilterFilesKeepsVariantAndMetadata() {
        let files: [(path: String, size: Int?)] = [
            ("Qwen-UD-Q4_K_M.gguf", 16 * 1024 * 1024 * 1024),
            ("Qwen-UD-Q2_K_XL.gguf", 12 * 1024 * 1024 * 1024),
            ("Qwen-IQ3_XXS.gguf", 10 * 1024 * 1024 * 1024),
            ("config.json", 4096),
            ("chat_template.jinja", 2048),
        ]
        let kept = ModelID.filterFiles(files, variant: "UD-Q4_K_M").map { $0.path }
        XCTAssertEqual(Set(kept), Set(["Qwen-UD-Q4_K_M.gguf", "config.json", "chat_template.jinja"]))
    }

    func testFilterFilesMatchesSplitAndFolderLayouts() {
        let files: [(path: String, size: Int?)] = [
            ("UD-Q4_K_M/model-00001-of-00002.gguf", 8 * 1024 * 1024 * 1024),
            ("UD-Q4_K_M/model-00002-of-00002.gguf", 8 * 1024 * 1024 * 1024),
            ("UD-Q2_K_XL/model.gguf", 12 * 1024 * 1024 * 1024),
            ("tokenizer.json", 1_000_000),
        ]
        let kept = ModelID.filterFiles(files, variant: "ud-q4_k_m").map { $0.path }
        XCTAssertEqual(kept.count, 3)
        XCTAssertTrue(kept.contains("tokenizer.json"))
        XCTAssertFalse(kept.contains("UD-Q2_K_XL/model.gguf"))
    }

    func testFilterFilesCaseInsensitive() {
        let files: [(path: String, size: Int?)] = [("Model-IQ3_XXS.gguf", 100)]
        XCTAssertEqual(ModelID.filterFiles(files, variant: "iq3_xxs").count, 1)
        XCTAssertEqual(ModelID.filterFiles(files, variant: "Q4_K_M").count, 0)
    }
}

final class SuggestedModelsTests: XCTestCase {
    let sample = """
    # comment line
    # another comment
    unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M\tQwen4-35B-A3B\t24\t37\tNewest, 1M-token context
    mlx-community/Qwen4-35B-A3B-4bit\tQwen4-35B-A3B\t24\t33\tNewest, 1M-token context

    unsloth/flint-GGUF:UD-Q4_K_XL\tFlint\t48\t26\tText only
    """

    func testParseSkipsCommentsAndBlanks() {
        let models = SuggestedModels.parse(tsv: sample)
        XCTAssertEqual(models.count, 3)
    }

    func testParseColumns() {
        let models = SuggestedModels.parse(tsv: sample)
        let first = models[0]
        XCTAssertEqual(first.id, "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M")
        XCTAssertEqual(first.name, "Qwen4-35B-A3B")
        XCTAssertEqual(first.minMemoryGB, 24)
        XCTAssertEqual(first.sizeGB, 37)
        XCTAssertEqual(first.about, "Newest, 1M-token context")
    }

    func testParseMissingTrailingColumns() {
        let models = SuggestedModels.parse(tsv: "owner/repo\tName")
        XCTAssertEqual(models.count, 1)
        XCTAssertNil(models[0].minMemoryGB)
        XCTAssertNil(models[0].sizeGB)
        XCTAssertEqual(models[0].about, "")
    }

    func testParseSkipsMalformedLines() {
        let models = SuggestedModels.parse(tsv: "justonecolumn\n\t\nowner/repo\tName\t24\t37\tAbout")
        XCTAssertEqual(models.count, 1)
        XCTAssertEqual(models[0].id, "owner/repo")
    }

    func testParseRealEngineFile() throws {
        // Opt-in: point AEGIR_ENGINE_TREE at an extracted Splash release
        // tree to validate the parser against the real shipped list.
        guard let root = ProcessInfo.processInfo.environment["AEGIR_ENGINE_TREE"] else {
            throw XCTSkip("set AEGIR_ENGINE_TREE to an extracted engine tree to run")
        }
        let path = SuggestedModels.filePath(inEngineTree: root)
        guard let data = FileManager.default.contents(atPath: path),
              let text = String(data: data, encoding: .utf8) else {
            throw XCTSkip("no suggested-models.tsv in \(root)")
        }
        let models = SuggestedModels.parse(tsv: text)
        XCTAssertGreaterThan(models.count, 20)
        XCTAssertTrue(models.allSatisfy { ModelID.isValid($0.id) })
    }
}

final class EngineLayoutTests: XCTestCase {
    private func makeTree(_ files: [String: String]) throws -> String {
        let root = NSTemporaryDirectory() + "/aegir-layout-test-\(UUID().uuidString)"
        let fm = FileManager.default
        try fm.createDirectory(atPath: root, withIntermediateDirectories: true)
        for (name, content) in files {
            let path = (root as NSString).appendingPathComponent(name)
            try fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                   withIntermediateDirectories: true)
            try content.write(toFile: path, atomically: true, encoding: .utf8)
        }
        return root
    }

    func testDetectPackagedPython() throws {
        let root = try makeTree([
            "install/launcher.py": "# cli",
            "python/bin/python3": "#!/bin/sh\n",
            "engine/splash": "binary",
        ])
        defer { try? FileManager.default.removeItem(atPath: root) }
        // python3 must be executable for detection.
        chmod(root + "/python/bin/python3", 0o755)
        XCTAssertEqual(EngineLayout.detect(at: root), .packagedPython)
        let script = EngineLayout.packagedPython.entryScript()
        XCTAssertNotNil(script)
        XCTAssertTrue(script!.contains("python/bin/python3"))
        XCTAssertTrue(script!.contains("install/launcher.py"))
        XCTAssertTrue(script!.hasPrefix("#!/bin/sh"))
    }

    func testDetectNativeEngineSubdirectory() throws {
        let root = try makeTree(["engine/splash": "binary"])
        defer { try? FileManager.default.removeItem(atPath: root) }
        chmod(root + "/engine/splash", 0o755)
        XCTAssertEqual(EngineLayout.detect(at: root), .nativeEngineSubdirectory)
        let script = EngineLayout.nativeEngineSubdirectory.entryScript()
        XCTAssertTrue(script!.contains("engine/splash"))
    }

    func testDetectSingleBinary() throws {
        let root = try makeTree(["splash": "binary"])
        defer { try? FileManager.default.removeItem(atPath: root) }
        XCTAssertEqual(EngineLayout.detect(at: root), .singleBinary)
        XCTAssertNil(EngineLayout.singleBinary.entryScript())
    }

    func testDetectEmptyTree() throws {
        let root = try makeTree(["README.md": "hi"])
        defer { try? FileManager.default.removeItem(atPath: root) }
        XCTAssertNil(EngineLayout.detect(at: root))
    }

    func testDetectRealEngineTree() throws {
        guard let root = ProcessInfo.processInfo.environment["AEGIR_ENGINE_TREE"] else {
            throw XCTSkip("set AEGIR_ENGINE_TREE to an extracted engine tree to run")
        }
        XCTAssertEqual(EngineLayout.detect(at: root), .packagedPython)
    }
}

final class ModelRecordTests: XCTestCase {
    func testModelIDWithVariant() {
        let record = ModelRecord(repo: "unsloth/Qwen3.8-27B-GGUF", variant: "UD-Q4_K_M",
                                 revision: "main", sizeBytes: 1, fileCount: 1,
                                 installedAt: "now")
        XCTAssertEqual(record.modelID, "unsloth/Qwen3.8-27B-GGUF:UD-Q4_K_M")
    }

    func testModelIDWithoutVariant() {
        let record = ModelRecord(repo: "mlx-community/Qwen3.8-27B-4bit",
                                 revision: "main", sizeBytes: 1, fileCount: 1,
                                 installedAt: "now")
        XCTAssertEqual(record.modelID, "mlx-community/Qwen3.8-27B-4bit")
    }

    func testDecodesLegacyStateWithoutVariant() throws {
        // State written before the variant field existed must still decode.
        let json = #"{"repo":"mlx-community/Qwen3.8-27B-4bit","revision":"main","commit":"abc","sizeBytes":10,"fileCount":2,"installedAt":"2026-12-28T16:08:05Z"}"#
        let record = try JSONDecoder().decode(ModelRecord.self, from: Data(json.utf8))
        XCTAssertNil(record.variant)
        XCTAssertEqual(record.modelID, "mlx-community/Qwen3.8-27B-4bit")
    }

    func testRoundTripWithVariant() throws {
        let record = ModelRecord(repo: "unsloth/Qwen3.8-27B-GGUF", variant: "UD-Q4_K_M",
                                 revision: "main", commit: "abc", sizeBytes: 10,
                                 fileCount: 2, installedAt: "now")
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(ModelRecord.self, from: data)
        XCTAssertEqual(decoded.variant, "UD-Q4_K_M")
        XCTAssertEqual(decoded.modelID, record.modelID)
    }
}

final class VMStatTests: XCTestCase {
    let sample = """
    Mach Virtual Memory Statistics: (page size of 16384 bytes)
    Pages free:                                  1412130.
    Pages active:                                1006840.
    Pages inactive:                               955755.
    Pages speculative:                            409681.
    Pages throttled:                                   0.
    Pages wired down:                             223079.
    Pages purgeable:                               64525.
    "Translation faults":                     3966274786.
    Pages copy-on-write:                        163976251.
    """

    func testPageSize() {
        XCTAssertEqual(VMStat.pageSize(sample), 16384)
        XCTAssertNil(VMStat.pageSize("no header here"))
    }

    func testAvailablePagesSumsFreeAndReclaimable() {
        // free + inactive + speculative + purgeable; active/wired excluded.
        XCTAssertEqual(VMStat.availablePages(sample),
                       1412130 + 955755 + 409681 + 64525)
    }

    func testAvailableGB() {
        let pages = 1412130 + 955755 + 409681 + 64525
        XCTAssertEqual(VMStat.availableGB(sample), pages * 16384 / (1024 * 1024 * 1024))
    }

    func testAvailableGBRealVMStat() throws {
        // Parse this machine's live vm_stat when running on macOS.
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/vm_stat")
        let pipe = Pipe()
        task.standardOutput = pipe
        try task.run()
        task.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else {
            throw XCTSkip("vm_stat unavailable")
        }
        let gb = VMStat.availableGB(text)
        XCTAssertNotNil(gb)
        // Sanity: available must be positive and below total physical memory.
        var memsize: Int64 = 0
        var length = MemoryLayout<Int64>.size
        XCTAssertEqual(sysctlbyname("hw.memsize", &memsize, &length, nil, 0), 0)
        let totalGB = Int(memsize / (1024 * 1024 * 1024))
        XCTAssertGreaterThan(gb!, 0)
        XCTAssertLessThanOrEqual(gb!, totalGB)
    }

    func testMalformedInput() {
        XCTAssertNil(VMStat.availablePages("garbage"))
        XCTAssertNil(VMStat.availableGB("garbage"))
    }
}
