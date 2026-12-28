// Output.swift — output helpers, error types, and response-payload decoding
// for the aegir user CLI.
//
// Part of the aegir user CLI. Foundation + Darwin only, macOS only.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif

enum Output {
    /// Write a line to stderr.
    static func err(_ message: String) {
        FileHandle.standardError.write(Data((message + "\n").utf8))
    }
}

/// Usage error (bad command line) — reported to stderr, exit code 2.
struct UsageError: Error {
    let message: String
}

/// The daemon answered {"ok": false, "error": ...} — reported as
/// "error: <message>" to stderr, exit code 1.
struct DaemonError: Error {
    let message: String
}

/// The problem was already reported to stderr — exit 1 without further output.
struct ReportedError: Error {}

/// Unwrap a daemon response: throws DaemonError when `ok` is false,
/// otherwise returns the (possibly nil) `data` payload.
func checkResponse(_ response: AegirResponse) throws -> JSONValue? {
    guard response.ok else {
        throw DaemonError(message: response.error ?? "unknown daemon error")
    }
    return response.data
}

/// Decode a response `data` payload by re-encoding the JSONValue to JSON data
/// and running JSONDecoder into the requested type.
func decodePayload<T: Decodable>(_ type: T.Type, from value: JSONValue) throws -> T {
    do {
        let data = try JSONEncoder().encode(value)
        return try JSONDecoder().decode(T.self, from: data)
    } catch {
        throw DaemonError(message: "could not decode daemon response as \(T.self): \(error)")
    }
}

/// Print a payload as compact JSON — fallback for response shapes this CLI
/// does not know, so output is never silently wrong.
func printRawJSON(_ value: JSONValue) {
    guard let data = try? JSONEncoder().encode(value) else { return }
    print(String(decoding: data, as: UTF8.self))
}

/// Print an aligned table. The last column is not padded.
func printTable(headers: [String], rows: [[String]]) {
    var widths = headers.map { $0.count }
    for row in rows {
        for index in row.indices where index < widths.count {
            widths[index] = max(widths[index], row[index].count)
        }
    }
    func render(_ columns: [String]) -> String {
        var line = ""
        for index in columns.indices {
            if index > 0 { line += "  " }
            if index == columns.count - 1 {
                line += columns[index]
            } else {
                line += columns[index].padding(toLength: widths[index], withPad: " ", startingAt: 0)
            }
        }
        return line
    }
    print(render(headers))
    for row in rows {
        print(render(row))
    }
}
