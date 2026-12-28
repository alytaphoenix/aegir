// BarState — snapshot of everything the menu bar UI renders, plus formatting.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif

/// Immutable-ish snapshot of the last poll result. `unreachable` means the
/// stats socket connect failed; we keep the last stats for reference but the
/// UI reflects the unreachable state.
struct BarState {
    var stats: AegirStats?
    var unreachable: Bool = false

    var jailOn: Bool { stats?.jail.on ?? false }

    /// Sum of the counters of every rule whose text contains "block".
    var blockedPackets: Int {
        blockRules.reduce(0) { $0 + $1.packets }
    }

    var blockedBytes: Int {
        blockRules.reduce(0) { $0 + $1.bytes }
    }

    private var blockRules: [RuleStat] {
        stats?.jail.rules.filter {
            $0.rule.range(of: "block", options: .caseInsensitive) != nil
        } ?? []
    }

    /// Total Splash memory in GB (decimal, matching "X GB" in the spec).
    var splashMemoryGB: Double {
        let bytes = stats?.splash.processes.reduce(0) { $0 + $1.memBytes } ?? 0
        return Double(bytes) / 1_000_000_000
    }

    var engineVersion: String {
        stats?.splash.engineVersion ?? stats?.updates.engineCurrent ?? "unknown"
    }

    var iconSymbolName: String {
        if unreachable { return "exclamationmark.triangle.fill" }
        return jailOn ? "lock.shield.fill" : "lock.open.shield"
    }

    var tooltip: String {
        if unreachable { return "Aegir: daemon unreachable" }
        if jailOn { return "Aegir: jail ON — \(blockedPackets) packets blocked" }
        return "Aegir: jail OFF"
    }

    /// Disabled status lines shown at the top of the menu.
    var statusLines: [String] {
        if unreachable { return ["Daemon: unreachable"] }
        guard let stats else { return ["Aegir: no stats yet"] }
        var lines = [
            "Jail: \(stats.jail.on ? "ON" : "OFF")",
            "pf: \(stats.jail.pfEnabled ? "enabled" : "disabled")",
            "Blocked: \(blockedPackets) packets (\(byteString(blockedBytes)))",
        ]
        if stats.splash.running {
            lines.append("Splash: running (\(stats.splash.processes.count) processes, " +
                         "\(String(format: "%.1f", splashMemoryGB)) GB)")
        } else {
            lines.append("Splash: not running")
        }
        lines.append("Engine: \(engineVersion)")
        return lines
    }

    private func byteString(_ bytes: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
    }
}
