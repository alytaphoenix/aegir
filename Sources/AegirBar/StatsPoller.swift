// StatsPoller / ControlClient — all socket I/O happens on background queues.

import Foundation
#if canImport(AegirCore)
import AegirCore
#endif

/// Polls the stats socket. `onUpdate` is called on the poller's background
/// queue; consumers must hop to the main queue for UI work.
final class StatsPoller {
    private let queue = DispatchQueue(label: "aegir.bar.stats")
    private let client = SocketClient(path: AegirPaths.statsSocket, timeoutSeconds: 5)

    var onUpdate: ((Result<AegirStats, Error>) -> Void)?

    func pollOnce() {
        queue.async {
            let result = Result(catching: { try Self.fetchStats(using: self.client) })
            self.onUpdate?(result)
        }
    }

    /// One stats round-trip: request `.stats`, then decode `response.data`
    /// (a JSONValue) by re-encoding it to JSON data and decoding AegirStats.
    static func fetchStats(using client: SocketClient) throws -> AegirStats {
        let response = try client.send(AegirRequest(cmd: .stats))
        guard response.ok else {
            throw SocketClientError.badResponse(response.error ?? "stats request failed")
        }
        guard let data = response.data else {
            throw SocketClientError.badResponse("stats response missing data")
        }
        let encoded = try JSONEncoder().encode(data)
        return try JSONDecoder().decode(AegirStats.self, from: encoded)
    }
}

/// One-shot commands against the control socket, on a background queue.
/// The completion handler is called on the client's background queue.
final class ControlClient {
    private let queue = DispatchQueue(label: "aegir.bar.control")
    private let client = SocketClient(path: AegirPaths.controlSocket, timeoutSeconds: 30)

    func send(_ request: AegirRequest,
              completion: @escaping (Result<AegirResponse, Error>) -> Void) {
        queue.async {
            completion(Result(catching: { try self.client.send(request) }))
        }
    }
}
