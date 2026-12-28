import Foundation
import Darwin
#if canImport(AegirCore)
import AegirCore
#endif

/// Which socket a connection arrived on; determines the auth policy.
public enum SocketKind: Sendable {
    case stats
    case control
}

/// POSIX Unix domain socket server speaking NDJSON: one request line in,
/// one response line out, then close. The accept loop runs on a background
/// queue and every accepted connection is handled on its own task.
public final class SocketServer: @unchecked Sendable {
    public let path: String
    public let kind: SocketKind
    private let onAccept: (Int32) -> Void

    private let acceptQueue = DispatchQueue(label: "com.aegir.aegird.socket.accept")
    private var listenerFD: Int32 = -1
    private var running = false

    public init(path: String, kind: SocketKind, onAccept: @escaping (Int32) -> Void) {
        self.path = path
        self.kind = kind
        self.onAccept = onAccept
    }

    /// socket/bind/listen. Unlinks any stale socket file first, then sets
    /// root:admin 0660 on the socket path.
    public func start() throws {
        unlink(path) // remove stale socket from a previous run

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AegirDaemonError.socketError("socket(): \(strerrorString(errno))")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < 104 else {
            Darwin.close(fd)
            throw AegirDaemonError.socketError("socket path too long: \(path)")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            dst.baseAddress!.assumingMemoryBound(to: CChar.self)
                .initialize(from: pathBytes.map { CChar(bitPattern: $0) }, count: pathBytes.count)
        }
        // Same length convention as AegirCore's SocketClient so bind and
        // connect present identical names to the kernel.
        let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count + 1)
        addr.sun_len = UInt8(addrLen)

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, addrLen)
            }
        }
        guard bindRC == 0 else {
            let message = strerrorString(errno)
            Darwin.close(fd)
            throw AegirDaemonError.socketError("bind(\(path)): \(message)")
        }
        guard listen(fd, 16) == 0 else {
            let message = strerrorString(errno)
            Darwin.close(fd)
            throw AegirDaemonError.socketError("listen(\(path)): \(message)")
        }

        // root:admin 0660 — only root and admin-group users can connect.
        chmod(path, 0o660)
        if let gr = getgrnam("admin") {
            chown(path, 0, gr.pointee.gr_gid)
        }

        listenerFD = fd
    }

    public func startAcceptLoop() {
        running = true
        acceptQueue.async {
            while self.running {
                var peerAddr = sockaddr_un()
                var peerLen = socklen_t(MemoryLayout<sockaddr_un>.size)
                let clientFD = withUnsafeMutablePointer(to: &peerAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        accept(self.listenerFD, sa, &peerLen)
                    }
                }
                if clientFD < 0 {
                    if errno == EINTR { continue }
                    if !self.running { break }
                    // Transient errors (EMFILE, ECONNABORTED, ENOMEM...) must
                    // not kill the accept loop — log, back off briefly, retry.
                    // Only a bad listener fd (EBADF/EINVAL) is fatal.
                    if errno == EBADF || errno == EINVAL {
                        FileLogger.shared.daemon("accept(\(self.path)) failed fatally: \(strerrorString(errno))")
                        break
                    }
                    FileLogger.shared.daemon("accept(\(self.path)) failed: \(strerrorString(errno)); retrying")
                    usleep(100_000)
                    continue
                }
                let fd = clientFD
                // Each connection is handled on its own task.
                DispatchQueue.global().async {
                    self.onAccept(fd)
                }
            }
        }
    }

    /// Close the listener and remove the socket file.
    public func stop() {
        running = false
        if listenerFD >= 0 {
            shutdown(listenerFD, SHUT_RDWR) // wakes a blocked accept()
            Darwin.close(listenerFD)
            listenerFD = -1
        }
        unlink(path)
    }
}
