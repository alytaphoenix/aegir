// PayloadParsing — defensive readers for control-socket command payloads.
// The exact key names are owned by aegird; unknown shapes fall back to
// pretty-printed JSON rather than failing.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif

enum PayloadParsing {

    static func bool(_ obj: [String: JSONValue], keys: [String]) -> Bool? {
        for key in keys {
            if case .bool(let v)? = obj[key] { return v }
        }
        return nil
    }

    static func int(_ obj: [String: JSONValue], keys: [String]) -> Int? {
        for key in keys {
            switch obj[key] {
            case .int(let v)?: return v
            case .double(let v)?: return Int(v)
            default: break
            }
        }
        return nil
    }

    static func string(_ obj: [String: JSONValue], keys: [String]) -> String? {
        for key in keys {
            if case .string(let v)? = obj[key] { return v }
        }
        return nil
    }

    static func prettyJSON(_ value: JSONValue?) -> String {
        guard let value else { return "(no data)" }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(value) else { return "(unencodable payload)" }
        return String(decoding: data, as: UTF8.self)
    }

    /// jail.test result: outbound blocked YES/NO, loopback allowed YES/NO,
    /// block counter delta, overall PASS/FAIL.
    static func jailTestSummary(_ data: JSONValue?) -> String {
        guard let obj = data?.objectValue else { return prettyJSON(data) }
        let outbound = bool(obj, keys: ["outboundBlocked", "outbound_blocked", "blocked"])
        let loopback = bool(obj, keys: ["loopbackAllowed", "loopback_allowed"])
        let delta = int(obj, keys: ["pfBlockCounterDelta", "blockCounterDelta", "blockedDelta", "blockDelta", "delta"])
        let passed = bool(obj, keys: ["passed", "pass", "success"])

        guard outbound != nil || loopback != nil || delta != nil || passed != nil else {
            return prettyJSON(data)
        }
        var lines = [
            "Outbound blocked: \(yesNo(outbound))",
            "Loopback allowed: \(yesNo(loopback))",
        ]
        if let delta {
            lines.append("Block counter delta: \(delta >= 0 ? "+" : "")\(delta) packets")
        }
        if let passed {
            lines.append("Overall: \(passed ? "PASS" : "FAIL")")
        }
        return lines.joined(separator: "\n")
    }

    /// update.check result: current vs latest engine version.
    static func updateCheckSummary(_ data: JSONValue?) -> String {
        guard let obj = data?.objectValue else { return prettyJSON(data) }
        let current = string(obj, keys: ["engineCurrent", "current", "currentVersion"])
        let latest = string(obj, keys: ["engineLatest", "latest", "latestVersion"])
        let available = bool(obj, keys: ["updateAvailable", "available"])

        guard current != nil || latest != nil || available != nil else {
            return prettyJSON(data)
        }
        var lines = [
            "Current engine: \(current ?? "unknown")",
            "Latest engine: \(latest ?? "unknown")",
        ]
        if let available {
            lines.append("Update available: \(available ? "YES" : "NO")")
        }
        return lines.joined(separator: "\n")
    }

    private static func yesNo(_ value: Bool?) -> String {
        guard let value else { return "unknown" }
        return value ? "YES" : "NO"
    }
}
