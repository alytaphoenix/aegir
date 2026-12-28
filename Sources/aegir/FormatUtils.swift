// FormatUtils.swift — human-readable formatting helpers for CLI output.
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation

enum FormatUtils {
    /// 533 -> "533 B", 1536 -> "1.5 KB", 18000000000 -> "16.77 GB".
    static func humanBytes(_ bytes: Int) -> String {
        humanBytes(Int64(bytes))
    }

    static func humanBytes(_ bytes: Int64) -> String {
        let value = Double(bytes)
        let kb = 1024.0
        let mb = kb * 1024.0
        let gb = mb * 1024.0
        let tb = gb * 1024.0
        if value < kb { return "\(bytes) B" }
        if value < mb { return String(format: "%.1f KB", value / kb) }
        if value < gb { return String(format: "%.1f MB", value / mb) }
        if value < tb { return String(format: "%.2f GB", value / gb) }
        return String(format: "%.2f TB", value / tb)
    }

    /// Process memory, always rendered in GB (per the `status` spec).
    static func gigabytes(_ bytes: Int) -> String {
        String(format: "%.2f GB", Double(bytes) / (1024.0 * 1024.0 * 1024.0))
    }

    /// 45 -> "45s", 754 -> "12m 34s", 7330 -> "2h 2m", 90000 -> "1d 1h".
    static func uptime(_ seconds: Int) -> String {
        if seconds < 0 { return "0s" }
        if seconds < 60 { return "\(seconds)s" }
        let minutes = seconds / 60
        if minutes < 60 { return "\(minutes)m \(seconds % 60)s" }
        let hours = minutes / 60
        if hours < 24 { return "\(hours)h \(minutes % 60)m" }
        let days = hours / 24
        return "\(days)d \(hours % 24)h"
    }

    static func yesNo(_ value: Bool) -> String {
        value ? "yes" : "no"
    }

    static func upperYesNo(_ value: Bool) -> String {
        value ? "YES" : "NO"
    }
}
