import Foundation
import Darwin
import CryptoKit
import os
import libssh2

public enum HostKeyStatus: Sendable {
    case notFound(keyFingerprint: String)
    case mismatch(keyFingerprint: String)
}

public enum HostKeyFingerprint {
    /// SHA-256 fingerprint of a raw host key, OpenSSH style (base64, no padding).
    public static func sha256(of keyData: Data) -> String {
        let digest = SHA256.hash(data: keyData)
        let base64 = Data(digest).base64EncodedString()
        return "SHA256:" + base64.trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }
}

/// Transfers an `OpaquePointer` across an actor / `ioQueue` boundary when
/// exclusive access is guaranteed by `SSHSession.withSessionLock`.
private struct SendableOpaquePointer: @unchecked Sendable {
    let pointer: OpaquePointer
    init(_ pointer: OpaquePointer) {
        self.pointer = pointer
    }
}

/// A thread-safe cooperative-cancellation flag that also tracks the currently
/// active socket FD so `cancel()` can immediately interrupt blocked `recv`,
/// `send`, or `connect`/`poll` syscalls via `Darwin.shutdown(_, SHUT_RDWR)`.
final class SSHCancelFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    private var activeSocketFD: Int32 = -1

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    /// Registers the active socket FD. If cancellation was already requested,
    /// immediately shuts down the socket so no race can leave a blocking call stuck.
    func setSocketFD(_ fd: Int32) {
        lock.lock()
        activeSocketFD = fd
        if value && fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        lock.unlock()
    }

    /// Clears the tracked socket FD. Must be called under lock *before* `Darwin.close(fd)`
    /// so `cancel()` can never invoke `shutdown` on a closed or reused descriptor.
    func clearSocketFD() {
        lock.lock()
        activeSocketFD = -1
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        value = true
        let fd = activeSocketFD
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        lock.unlock()
    }

    func reset() {
        lock.lock()
        value = false
        activeSocketFD = -1
        lock.unlock()
    }
}

/// User-data handed to libssh2 via `libssh2_session_init_ex` and dereferenced
/// by the send/recv callbacks. Must outlive the C session (held by the actor).
final class SSHCallbackContext: @unchecked Sendable {
    let cancelFlag: SSHCancelFlag

    init(cancelFlag: SSHCancelFlag) {
        self.cancelFlag = cancelFlag
    }
}

// MARK: - C socket I/O callbacks
//
// Installed over the default libssh2 recv/send so that a cancellation request
// can interrupt blocking-mode calls (handshake, userauth, blocking reads):
// once the flag is set (and the socket is shut down) the callback fails the
// I/O with ECANCELED, making libssh2 abort immediately instead of blocking.

private func sshkitSocketIO(
    socketFD: Int32,
    recv: Bool,
    buf: UnsafeMutablePointer<UInt8>?,
    len: Int,
    flags: Int32,
    abstract: UnsafeMutablePointer<UnsafeMutableRawPointer?>?
) -> Int {
    guard let abstract, let ptr = abstract.pointee else {
        errno = EIO
        return -Int(EIO)
    }
    let context = Unmanaged<SSHCallbackContext>.fromOpaque(ptr).takeUnretainedValue()
    if context.cancelFlag.isCancelled {
        errno = ECANCELED
        return -Int(ECANCELED)
    }
    guard let buf, socketFD >= 0 else {
        errno = EBADF
        return -Int(EBADF)
    }
    if recv {
        var result: Int
        repeat {
            result = Darwin.recv(socketFD, buf, len, flags)
        } while result < 0 && errno == EINTR && !context.cancelFlag.isCancelled
        if context.cancelFlag.isCancelled {
            errno = ECANCELED
            return -Int(ECANCELED)
        }
        if result < 0 {
            let err = errno
            if err == EAGAIN || err == EWOULDBLOCK {
                return -Int(EAGAIN)
            }
            return -Int(err)
        }
        return result
    } else {
        var result: Int
        repeat {
            result = Darwin.send(socketFD, buf, len, flags)
        } while result < 0 && errno == EINTR && !context.cancelFlag.isCancelled
        if context.cancelFlag.isCancelled {
            errno = ECANCELED
            return -Int(ECANCELED)
        }
        if result < 0 {
            let err = errno
            if err == EAGAIN || err == EWOULDBLOCK {
                return -Int(EAGAIN)
            }
            return -Int(err)
        }
        return result
    }
}

private let sshkitRecvCallback: @convention(c) (
    Int32, UnsafeMutablePointer<UInt8>?, Int, Int32,
    UnsafeMutablePointer<UnsafeMutableRawPointer?>?
) -> Int = { socketFD, buf, len, flags, abstract in
    sshkitSocketIO(socketFD: socketFD, recv: true, buf: buf, len: len, flags: flags, abstract: abstract)
}

private let sshkitSendCallback: @convention(c) (
    Int32, UnsafeMutablePointer<UInt8>?, Int, Int32,
    UnsafeMutablePointer<UnsafeMutableRawPointer?>?
) -> Int = { socketFD, buf, len, flags, abstract in
    sshkitSocketIO(socketFD: socketFD, recv: false, buf: buf, len: len, flags: flags, abstract: abstract)
}

public actor SSHSession {
    public enum State: Equatable, Sendable {
        case disconnected
        case connecting
        case connected
    }

    public private(set) var state: State = .disconnected

    public init() {}

    deinit {
        readTask?.cancel()
        outputContinuation?.finish()
        if let channel {
            libssh2_channel_free(channel.pointer)
        }
        if let cachedSFTP {
            libssh2_sftp_shutdown(cachedSFTP.pointer)
        }
        if let session {
            libssh2_session_free(session.pointer)
        }
        cancelFlag.clearSocketFD()
        if socketFD != -1 {
            Darwin.close(socketFD)
        }
        if hasLibsshInitRef {
            SSHSession.libsshExit()
        }
    }

    private var session: SendableOpaquePointer?
    private var channel: SendableOpaquePointer?
    private var cachedSFTP: SendableOpaquePointer?
    private var socketFD: Int32 = -1
    private var hasLibsshInitRef: Bool = false

    private var sessionGeneration: UInt64 = 0
    private var readTask: Task<Void, Never>?
    private var outputContinuation: AsyncStream<Data>.Continuation?

    /// Dedicated per-session serial queue for blocking socket / libssh2 C I/O
    /// so Swift's cooperative thread pool is never blocked.
    private let ioQueue = DispatchQueue(label: "com.steveshi.ssh2kit.io.\(UUID().uuidString)")
    private let pollQueue = DispatchQueue(label: "com.steveshi.ssh2kit.poll.\(UUID().uuidString)")

    /// Actor-level FIFO gate ensuring strict mutual exclusion over `LIBSSH2_SESSION*`
    /// across `await` suspension points (preventing actor reentrancy races).
    private var ioLocked: Bool = false
    private var ioWaiters: [CheckedContinuation<Void, Never>] = []

    private func acquireSessionLock() async {
        if !ioLocked {
            ioLocked = true
            return
        }
        await withCheckedContinuation { continuation in
            ioWaiters.append(continuation)
        }
    }

    private func releaseSessionLock() {
        if let next = ioWaiters.first {
            ioWaiters.removeFirst()
            next.resume()
        } else {
            ioLocked = false
        }
    }

    private func withSessionLock<T>(_ body: () async throws -> T) async rethrows -> T {
        await acquireSessionLock()
        defer { releaseSessionLock() }
        return try await body()
    }

    private func runBlockingIO<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            ioQueue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func runBlockingIONonThrowing<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            ioQueue.async {
                continuation.resume(returning: work())
            }
        }
    }

    /// Cooperative-cancellation state for in-flight blocking operations.
    /// `cancelFlag` is accessed nonisolated so cancellation can be requested
    /// even while the actor is awaiting blocking C I/O on `ioQueue`.
    private let cancelFlag = SSHCancelFlag()
    private var callbackContext: SSHCallbackContext?

    /// Requests cancellation of any in-flight blocking operation (connect, handshake,
    /// userauth, exec, SFTP). Safe to call from any thread without awaiting the actor.
    public nonisolated func cancelActiveOperation() {
        cancelFlag.cancel()
    }

    private func checkCancelled() throws {
        if cancelFlag.isCancelled || Task.isCancelled {
            throw SSHError.cancelled
        }
    }

    private var pendingHostKey: Data?
    private var pendingHostKeyType: Int32?
    private var pendingHost: String?
    private var pendingPort: Int?
    private var pendingHostStatus: HostKeyStatus?
    private var pendingUsername: String?

    /// libssh2_init / libssh2_exit reference counting (process-wide).
    /// libssh2 documents that init/exit must be balanced, and calling init
    /// concurrently across multiple sessions can race. The mutable count is
    /// guarded by `initLock` — `nonisolated(unsafe)` is required because
    /// actor-isolated `static` storage is otherwise unreachable from the lock-
    /// guarded helpers below under Swift 6 strict concurrency.
    nonisolated private static let initLock = NSLock()
    nonisolated(unsafe) private static var initRefCount: Int = 0

    private nonisolated static func libsshInit() throws {
        initLock.lock()
        defer { initLock.unlock() }
        if initRefCount == 0 {
            guard libssh2_init(0) == 0 else { throw SSHError.initializationFailed }
        }
        initRefCount += 1
    }

    private nonisolated static func libsshExit() {
        initLock.lock()
        defer { initLock.unlock() }
        guard initRefCount > 0 else { return }
        initRefCount -= 1
        if initRefCount == 0 {
            libssh2_exit()
        }
    }

    private func acquireLibsshInit() throws {
        guard !hasLibsshInitRef else { return }
        try SSHSession.libsshInit()
        hasLibsshInitRef = true
    }

    private func releaseLibsshInit() {
        guard hasLibsshInitRef else { return }
        hasLibsshInitRef = false
        SSHSession.libsshExit()
    }

    /// Runs `body` on `ioQueue` under the session's serial lock with a cached
    /// `LIBSSH2_SFTP*` subsystem handle and per-operation Task cancellation.
    /// Does NOT shut down the underlying SSH socket when only the Swift Task cancels.
    func withSFTPSession<T: Sendable>(
        _ body: @escaping @Sendable (OpaquePointer, OpaquePointer, @escaping @Sendable () -> Bool) throws -> T
    ) async throws -> T {
        let taskCancelled = OSAllocatedUnfairLock(initialState: false)
        return try await withTaskCancellationHandler {
            try await withSessionLock {
                guard let rawSession = self.session else { throw SSHError.notConnected }
                try checkCancelled()
                if taskCancelled.withLock({ $0 }) || Task.isCancelled {
                    throw CancellationError()
                }
                let flag = self.cancelFlag
                let fd = self.socketFD
                let existingSFTP = self.cachedSFTP
                // Transfer ownership out before runBlockingIO so a throwing body
                // calling libssh2_sftp_shutdown(sftpPtr) never leaves a dangling pointer.
                self.cachedSFTP = nil
                flag.setSocketFD(fd)

                let (result, activeSFTP, shouldInvalidate) = try await runBlockingIO {
                    let sess = rawSession.pointer
                    libssh2_session_set_blocking(sess, 1)
                    libssh2_session_set_timeout(sess, 30_000)
                    defer {
                        libssh2_session_set_timeout(sess, 0)
                        libssh2_session_set_blocking(sess, 0)
                    }

                    let sftpPtr: OpaquePointer
                    if let existingSFTP {
                        sftpPtr = existingSFTP.pointer
                    } else {
                        guard let created = libssh2_sftp_init(sess) else {
                            throw SFTPService.SFTPError.initFailed
                        }
                        sftpPtr = created
                    }

                    let isOpCancelled: @Sendable () -> Bool = {
                        flag.isCancelled || taskCancelled.withLock { $0 }
                    }

                    do {
                        let value = try body(sess, sftpPtr, isOpCancelled)
                        return (value, SendableOpaquePointer(sftpPtr), false)
                    } catch {
                        // Shut down SFTP subsystem on error so stale handle state cannot linger.
                        libssh2_sftp_shutdown(sftpPtr)
                        throw error
                    }
                }
                self.cachedSFTP = shouldInvalidate ? nil : activeSFTP
                return result
            }
        } onCancel: {
            taskCancelled.withLock { $0 = true }
        }
    }

    func invalidateCachedSFTP() async {
        await withSessionLock {
            guard let sftp = self.cachedSFTP else { return }
            self.cachedSFTP = nil
            await runBlockingIONonThrowing {
                libssh2_sftp_shutdown(sftp.pointer)
            }
        }
    }

    public func connect(
        host: String,
        port: Int,
        username: String,
        auth: SSHAuth,
        cols: Int = 80,
        rows: Int = 24,
        openShell: Bool = true,
        allowAgentFallback: Bool = false
    ) async throws -> AsyncStream<Data> {
        try await withSessionLock {
            // Reentry guard: if a previous attempt left state behind, clean up first.
            if session != nil || channel != nil || socketFD != -1 || hasLibsshInitRef {
                await disconnectLocked()
            }

            cancelFlag.reset()
            sessionGeneration &+= 1
            state = .connecting

            let context = SSHCallbackContext(cancelFlag: cancelFlag)
            self.callbackContext = context
            let flag = self.cancelFlag

            do {
                try checkCancelled()

                let fd = try await runBlockingIO {
                    try SSHSession.openSocket(host: host, port: port, cancelFlag: flag)
                }
                self.socketFD = fd
                try checkCancelled()

                try acquireLibsshInit()

                let rawSession = try await runBlockingIO { () -> SendableOpaquePointer in
                    guard let s = libssh2_session_init_ex(
                        nil,
                        nil,
                        nil,
                        Unmanaged.passUnretained(context).toOpaque()
                    ) else {
                        throw SSHError.sessionInitFailed
                    }
                    let recvCB = unsafeBitCast(sshkitRecvCallback, to: (@convention(c) () -> Void).self)
                    let sendCB = unsafeBitCast(sshkitSendCallback, to: (@convention(c) () -> Void).self)
                    libssh2_session_callback_set2(s, Int32(LIBSSH2_CALLBACK_RECV), recvCB)
                    libssh2_session_callback_set2(s, Int32(LIBSSH2_CALLBACK_SEND), sendCB)
                    SSHSession.configureModernAlgorithms(session: s)
                    libssh2_session_set_blocking(s, 1)
                    libssh2_session_set_timeout(s, 15_000)
                    return SendableOpaquePointer(s)
                }
                self.session = rawSession

                let checkResult = try await runBlockingIO { () -> HostKeyCheckResult in
                    let handshake = libssh2_session_handshake(rawSession.pointer, fd)
                    guard handshake == 0 else {
                        if flag.isCancelled { throw SSHError.cancelled }
                        throw SSHError.handshakeFailed(handshake)
                    }
                    // Clear handshake socket/session timeouts so subsequent host-key prompts,
                    // SFTP transfers, or long-running commands don't hit a stale 15s limit.
                    libssh2_session_set_timeout(rawSession.pointer, 0)
                    SSHSession.clearSocketTimeouts(fd: fd)
                    return try KnownHostsStore.check(session: rawSession.pointer, host: host, port: port)
                }

                pendingUsername = username

                switch checkResult {
                case .match:
                    break
                case let .notFound(keyData, keyType), let .mismatch(keyData, keyType):
                    let status: HostKeyStatus = if case .notFound = checkResult {
                        .notFound(keyFingerprint: HostKeyFingerprint.sha256(of: keyData))
                    } else {
                        .mismatch(keyFingerprint: HostKeyFingerprint.sha256(of: keyData))
                    }
                    pendingHostKey = keyData
                    pendingHostKeyType = keyType
                    pendingHost = host
                    pendingPort = port
                    pendingHostStatus = status
                    // No blocking I/O is active while awaiting user trust confirmation;
                    // detach the FD from cancelFlag so a pre-accept cancelActiveOperation()
                    // does not tear down the live handshake socket.
                    cancelFlag.clearSocketFD()
                    throw SSHError.hostKeyNotTrusted(status)
                }

                return try await authenticateAndOpenChannelLocked(
                    auth: auth,
                    cols: cols,
                    rows: rows,
                    openShell: openShell,
                    allowAgentFallback: allowAgentFallback
                )
            } catch SSHError.hostKeyNotTrusted(let status) {
                // Keep socket + session alive so the user can accept the key and continue.
                throw SSHError.hostKeyNotTrusted(status)
            } catch {
                rollbackLocked()
                throw error
            }
        }
    }

    public func acceptHostKeyAndConnect(
        auth: SSHAuth,
        cols: Int = 80,
        rows: Int = 24,
        openShell: Bool = true,
        allowAgentFallback: Bool = false
    ) async throws -> AsyncStream<Data> {
        try await acceptHostKeyAndConnectLocked(
            replaceOverride: nil,
            auth: auth,
            cols: cols,
            rows: rows,
            openShell: openShell,
            allowAgentFallback: allowAgentFallback
        )
    }

    public func acceptHostKeyAndConnect(
        replace: Bool,
        auth: SSHAuth,
        cols: Int = 80,
        rows: Int = 24,
        openShell: Bool = true,
        allowAgentFallback: Bool = false
    ) async throws -> AsyncStream<Data> {
        try await acceptHostKeyAndConnectLocked(
            replaceOverride: replace,
            auth: auth,
            cols: cols,
            rows: rows,
            openShell: openShell,
            allowAgentFallback: allowAgentFallback
        )
    }

    private func acceptHostKeyAndConnectLocked(
        replaceOverride: Bool?,
        auth: SSHAuth,
        cols: Int,
        rows: Int,
        openShell: Bool,
        allowAgentFallback: Bool
    ) async throws -> AsyncStream<Data> {
        try await withSessionLock {
            guard let rawSession = self.session,
                  let host = pendingHost,
                  let port = pendingPort,
                  let keyData = pendingHostKey,
                  let keyType = pendingHostKeyType
            else {
                throw SSHError.hostKeyUnavailable
            }

            let replace: Bool
            if let replaceOverride {
                replace = replaceOverride
            } else if case .mismatch = pendingHostStatus {
                replace = true
            } else {
                replace = false
            }

            // Re-arm cancellation tracking for the upcoming auth/channel I/O.
            cancelFlag.reset()
            cancelFlag.setSocketFD(self.socketFD)

            do {
                try await runBlockingIO {
                    try KnownHostsStore.addOrReplace(
                        session: rawSession.pointer,
                        host: host,
                        port: port,
                        keyData: keyData,
                        keyType: keyType,
                        replace: replace
                    )
                }
                pendingHostKey = nil
                pendingHostKeyType = nil
                pendingHost = nil
                pendingPort = nil
                pendingHostStatus = nil

                return try await authenticateAndOpenChannelLocked(
                    auth: auth,
                    cols: cols,
                    rows: rows,
                    openShell: openShell,
                    allowAgentFallback: allowAgentFallback
                )
            } catch {
                rollbackLocked()
                throw error
            }
        }
    }

    public func send(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        var totalSent = 0
        while totalSent < data.count {
            let offset = totalSent
            let sent: Int = try await withSessionLock {
                // Re-read `self.channel` on every iteration (especially after Task.sleep)
                // so a concurrent disconnect can never cause a use-after-free.
                guard let channel = self.channel else { throw SSHError.notConnected }
                return data.withUnsafeBytes { buffer -> Int in
                    guard let base = buffer.bindMemory(to: Int8.self).baseAddress else { return 0 }
                    return libssh2_channel_write_ex(channel.pointer, 0, base.advanced(by: offset), buffer.count - offset)
                }
            }
            if sent == Int(LIBSSH2_ERROR_EAGAIN) {
                try checkCancelled()
                // Yield outside the session lock so readLoop/disconnect/monitoring can progress.
                try await Task.sleep(nanoseconds: 5_000_000)
                continue
            }
            if sent == 0 {
                throw SSHError.writeFailed(0)
            }
            if sent < 0 {
                throw SSHError.writeFailed(sent)
            }
            totalSent += sent
        }
    }

    public func resize(cols: Int, rows: Int) async {
        await withSessionLock {
            guard let rawChannel = self.channel, let rawSession = self.session else { return }
            let fd = self.socketFD
            let flag = self.cancelFlag
            await runBlockingIONonThrowing {
                let deadline = Date().addingTimeInterval(0.2)
                while true {
                    let rc = libssh2_channel_request_pty_size_ex(
                        rawChannel.pointer,
                        Int32(cols),
                        Int32(rows),
                        0,
                        0
                    )
                    if rc != LIBSSH2_ERROR_EAGAIN { break }
                    let remainingMs = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                    if remainingMs <= 0 || flag.isCancelled { break }
                    _ = SSHSession.pollSocket(fd: fd, session: rawSession.pointer, timeoutMs: min(remainingMs, 50))
                }
            }
        }
    }

    public func disconnect() async {
        sessionGeneration &+= 1
        readTask?.cancel()
        readTask = nil
        outputContinuation?.finish()
        outputContinuation = nil

        // If another operation currently holds the session lock (e.g. a wedged
        // connect/handshake/exec/SFTP call), abort it immediately so it releases the lock.
        if ioLocked {
            cancelFlag.cancel()
        }

        await withSessionLock {
            await disconnectLocked()
        }
    }

    private func disconnectLocked() async {
        sessionGeneration &+= 1
        readTask?.cancel()
        readTask = nil
        outputContinuation?.finish()
        outputContinuation = nil

        let rawChannel = self.channel
        let rawSFTP = self.cachedSFTP
        let rawSession = self.session
        let fd = self.socketFD
        let flag = self.cancelFlag
        let keptContext = self.callbackContext

        self.channel = nil
        self.cachedSFTP = nil
        self.session = nil
        self.socketFD = -1

        if rawChannel != nil || rawSFTP != nil || rawSession != nil || fd != -1 {
            await runBlockingIONonThrowing {
                _ = keptContext // keep callback context alive until session is freed
                if let sess = rawSession?.pointer {
                    libssh2_session_set_timeout(sess, 0)
                    libssh2_session_set_blocking(sess, 0)
                }
                if let sftp = rawSFTP?.pointer {
                    libssh2_sftp_shutdown(sftp)
                }
                if let ch = rawChannel?.pointer {
                    if let sess = rawSession?.pointer, !flag.isCancelled {
                        let deadline = Date().addingTimeInterval(0.2)
                        while libssh2_channel_send_eof(ch) == LIBSSH2_ERROR_EAGAIN {
                            let rem = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                            if rem <= 0 || flag.isCancelled { break }
                            _ = SSHSession.pollSocket(fd: fd, session: sess, timeoutMs: min(rem, 50))
                        }
                        while libssh2_channel_close(ch) == LIBSSH2_ERROR_EAGAIN {
                            let rem = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                            if rem <= 0 || flag.isCancelled { break }
                            _ = SSHSession.pollSocket(fd: fd, session: sess, timeoutMs: min(rem, 50))
                        }
                    }
                    libssh2_channel_free(ch)
                }

                if let sess = rawSession?.pointer {
                    if !flag.isCancelled {
                        let deadline = Date().addingTimeInterval(0.2)
                        while libssh2_session_disconnect_ex(
                            sess,
                            SSH_DISCONNECT_BY_APPLICATION,
                            "Client disconnect",
                            ""
                        ) == LIBSSH2_ERROR_EAGAIN {
                            let rem = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                            if rem <= 0 || flag.isCancelled { break }
                            _ = SSHSession.pollSocket(fd: fd, session: sess, timeoutMs: min(rem, 50))
                        }
                    }
                    libssh2_session_free(sess)
                }

                flag.clearSocketFD()
                if fd != -1 {
                    Darwin.close(fd)
                }
            }
        } else {
            flag.clearSocketFD()
        }

        self.callbackContext = nil
        pendingHostKey = nil
        pendingHostKeyType = nil
        pendingHost = nil
        pendingPort = nil
        pendingHostStatus = nil
        pendingUsername = nil

        releaseLibsshInit()
        cancelFlag.reset()
        state = .disconnected
    }

    private func rollbackLocked() {
        sessionGeneration &+= 1
        readTask?.cancel()
        readTask = nil
        outputContinuation?.finish()
        outputContinuation = nil

        if let ch = self.channel {
            libssh2_channel_free(ch.pointer)
            self.channel = nil
        }
        if let sftp = self.cachedSFTP {
            libssh2_sftp_shutdown(sftp.pointer)
            self.cachedSFTP = nil
        }
        if let sess = self.session {
            libssh2_session_free(sess.pointer)
            self.session = nil
        }
        cancelFlag.clearSocketFD()
        if self.socketFD != -1 {
            Darwin.close(self.socketFD)
            self.socketFD = -1
        }
        self.callbackContext = nil

        pendingHostKey = nil
        pendingHostKeyType = nil
        pendingHost = nil
        pendingPort = nil
        pendingHostStatus = nil
        pendingUsername = nil

        releaseLibsshInit()
        cancelFlag.reset()
        state = .disconnected
    }

    public func executeCommand(
        _ command: String,
        maxBytes: Int = 4 * 1024 * 1024,
        timeoutSeconds: TimeInterval = 30
    ) async throws -> String {
        let taskCancelled = OSAllocatedUnfairLock(initialState: false)
        return try await withTaskCancellationHandler {
            try await withSessionLock {
                guard let rawSession = self.session, self.socketFD >= 0 else {
                    throw SSHError.notConnected
                }
                try checkCancelled()
                if taskCancelled.withLock({ $0 }) || Task.isCancelled {
                    throw CancellationError()
                }

                let fd = self.socketFD
                let flag = self.cancelFlag
                let cappedMaxBytes = max(0, maxBytes)
                let timeout = max(0.05, timeoutSeconds)
                flag.setSocketFD(fd)

                return try await runBlockingIO {
                    let sess = rawSession.pointer
                    libssh2_session_set_blocking(sess, 0)
                    let deadline = Date().addingTimeInterval(timeout)

                    func isAborted() -> Bool {
                        flag.isCancelled || taskCancelled.withLock { $0 }
                    }

                    func checkAborted() throws {
                        if flag.isCancelled { throw SSHError.cancelled }
                        if taskCancelled.withLock({ $0 }) { throw CancellationError() }
                    }

                    func waitForIO(forcedEvents: Int16? = nil) throws {
                        try checkAborted()
                        let remainingMs = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                        if remainingMs <= 0 {
                            throw SSHError.readFailed(Int32(LIBSSH2_ERROR_TIMEOUT))
                        }
                        let rc = SSHSession.pollSocket(
                            fd: fd,
                            session: sess,
                            timeoutMs: min(remainingMs, 100),
                            forcedEvents: forcedEvents
                        )
                        try checkAborted()
                        if rc < 0 {
                            throw SSHError.readFailed(Int32(LIBSSH2_ERROR_SOCKET_RECV))
                        }
                    }

                    // 1. Open exec channel (non-blocking with poll until deadline).
                    var openedChannel: OpaquePointer?
                    while true {
                        if let ch = libssh2_channel_open_ex(
                            sess,
                            "session",
                            UInt32("session".utf8.count),
                            2 * 1024 * 1024,
                            32_768,
                            nil,
                            0
                        ) {
                            openedChannel = ch
                            break
                        }
                        if libssh2_session_last_errno(sess) == LIBSSH2_ERROR_EAGAIN {
                            try waitForIO()
                            continue
                        }
                        try checkAborted()
                        throw SSHError.channelOpenFailed
                    }

                    guard let execChannel = openedChannel else {
                        throw SSHError.channelOpenFailed
                    }
                    defer {
                        if !isAborted() {
                            let closeDeadline = Date().addingTimeInterval(0.2)
                            while libssh2_channel_send_eof(execChannel) == LIBSSH2_ERROR_EAGAIN {
                                let rem = Int32(max(0, closeDeadline.timeIntervalSinceNow * 1000))
                                if rem <= 0 || isAborted() { break }
                                _ = SSHSession.pollSocket(fd: fd, session: sess, timeoutMs: min(rem, 50))
                            }
                            while libssh2_channel_close(execChannel) == LIBSSH2_ERROR_EAGAIN {
                                let rem = Int32(max(0, closeDeadline.timeIntervalSinceNow * 1000))
                                if rem <= 0 || isAborted() { break }
                                _ = SSHSession.pollSocket(fd: fd, session: sess, timeoutMs: min(rem, 50))
                            }
                        }
                        libssh2_channel_free(execChannel)
                    }

                    // 2. Ignore stderr extended data so stderr output can never fill
                    // the SSH window and deadlock stdout reads.
                    while true {
                        let extRC = libssh2_channel_handle_extended_data2(
                            execChannel,
                            LIBSSH2_CHANNEL_EXTENDED_DATA_IGNORE
                        )
                        if extRC == 0 { break }
                        if extRC == LIBSSH2_ERROR_EAGAIN {
                            try waitForIO()
                            continue
                        }
                        try checkAborted()
                        throw SSHError.channelOpenFailed
                    }

                    // 3. Start the remote exec command.
                    while true {
                        let rc = libssh2_channel_process_startup(
                            execChannel,
                            "exec",
                            UInt32("exec".utf8.count),
                            command,
                            UInt32(command.utf8.count)
                        )
                        if rc == 0 { break }
                        if rc == LIBSSH2_ERROR_EAGAIN {
                            try waitForIO()
                            continue
                        }
                        try checkAborted()
                        throw SSHError.shellFailed(rc)
                    }

                    // 4. Read stdout up to `maxBytes` within the total deadline.
                    var resultData = Data()
                    var buffer = [UInt8](repeating: 0, count: 8192)
                    while true {
                        try checkAborted()
                        let bytesRead = buffer.withUnsafeMutableBytes { rawBuffer in
                            libssh2_channel_read_ex(
                                execChannel,
                                0,
                                rawBuffer.bindMemory(to: Int8.self).baseAddress,
                                rawBuffer.count
                            )
                        }
                        if bytesRead > 0 {
                            let remainingCapacity = cappedMaxBytes - resultData.count
                            if remainingCapacity > 0 {
                                let toAppend = min(bytesRead, remainingCapacity)
                                resultData.append(buffer, count: toAppend)
                            }
                            if resultData.count >= cappedMaxBytes {
                                break
                            }
                        } else if bytesRead == 0 {
                            if libssh2_channel_eof(execChannel) != 0 {
                                break
                            }
                            try waitForIO(forcedEvents: Int16(POLLIN))
                        } else if bytesRead == Int(LIBSSH2_ERROR_EAGAIN) {
                            try waitForIO()
                        } else {
                            try checkAborted()
                            throw SSHError.readFailed(Int32(bytesRead))
                        }
                    }

                    return String(decoding: resultData, as: UTF8.self)
                }
            }
        } onCancel: {
            taskCancelled.withLock { $0 = true }
        }
    }

    private nonisolated static func getAgentSocketPath() -> String? {
        if let env = ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"], !env.isEmpty {
            return env
        }
        let pipe = Pipe()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["getenv", "SSH_AUTH_SOCK"]
        process.standardOutput = pipe
        do {
            try process.run()
            process.waitUntilExit()
            if process.terminationStatus == 0 {
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                if let str = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), !str.isEmpty {
                    return str
                }
            }
        } catch {}
        return nil
    }

    private nonisolated static func tryAgentAuth(session: OpaquePointer, username: String) -> Bool {
        guard let agent = libssh2_agent_init(session) else { return false }
        defer { libssh2_agent_free(agent) }

        if let socketPath = getAgentSocketPath() {
            libssh2_agent_set_identity_path(agent, socketPath)
        }

        guard libssh2_agent_connect(agent) == 0 else { return false }
        defer { libssh2_agent_disconnect(agent) }

        guard libssh2_agent_list_identities(agent) == 0 else { return false }

        var identity: UnsafeMutablePointer<libssh2_agent_publickey>? = nil
        var prev: UnsafeMutablePointer<libssh2_agent_publickey>? = nil

        while libssh2_agent_get_identity(agent, &identity, prev) == 0 {
            if let identity {
                let rc = libssh2_agent_userauth(agent, username, identity)
                if rc == 0 {
                    return true
                }
            }
            prev = identity
        }
        return false
    }

    private func authenticateAndOpenChannelLocked(
        auth: SSHAuth,
        cols: Int,
        rows: Int,
        openShell: Bool,
        allowAgentFallback: Bool
    ) async throws -> AsyncStream<Data> {
        guard let rawSession = self.session else { throw SSHError.sessionInitFailed }
        guard let username = pendingUsername else { throw SSHError.sessionInitFailed }
        try checkCancelled()

        let flag = self.cancelFlag
        flag.setSocketFD(self.socketFD)

        let openedChannel: SendableOpaquePointer? = try await runBlockingIO {
            let sess = rawSession.pointer
            libssh2_session_set_blocking(sess, 1)
            libssh2_session_set_timeout(sess, 30_000)
            defer { libssh2_session_set_timeout(sess, 0) }

            var authenticated = false
            var lastAuthError: Int32 = -18 // LIBSSH2_ERROR_AUTHENTICATION_FAILED

            switch auth {
            case .password(let password, _):
                let userauth = libssh2_userauth_password_ex(
                    sess,
                    username,
                    UInt32(username.utf8.count),
                    password,
                    UInt32(password.utf8.count),
                    nil
                )
                if userauth == 0 {
                    authenticated = true
                } else {
                    lastAuthError = userauth
                    if allowAgentFallback && !flag.isCancelled {
                        authenticated = SSHSession.tryAgentAuth(session: sess, username: username)
                    }
                }

            case .publicKey(let rawPath, let passphrase):
                // Always try the explicitly configured key path first.
                let privPath: String
                let pubPath: String
                if rawPath.hasSuffix(".pub") {
                    let base = String(rawPath.dropLast(4))
                    privPath = FileManager.default.fileExists(atPath: base) ? base : rawPath
                    pubPath = rawPath
                } else {
                    privPath = rawPath
                    pubPath = rawPath + ".pub"
                }
                let hasPub = FileManager.default.fileExists(atPath: pubPath)
                let userauthResult: Int32
                if let passphrase {
                    userauthResult = passphrase.utf8CString.withUnsafeBufferPointer { ptr in
                        libssh2_userauth_publickey_fromfile_ex(
                            sess,
                            username,
                            UInt32(username.utf8.count),
                            hasPub ? pubPath : nil,
                            privPath,
                            ptr.baseAddress
                        )
                    }
                } else {
                    userauthResult = libssh2_userauth_publickey_fromfile_ex(
                        sess,
                        username,
                        UInt32(username.utf8.count),
                        hasPub ? pubPath : nil,
                        privPath,
                        nil
                    )
                }
                if userauthResult == 0 {
                    authenticated = true
                } else {
                    lastAuthError = userauthResult
                    if allowAgentFallback && !flag.isCancelled {
                        authenticated = SSHSession.tryAgentAuth(session: sess, username: username)
                    }
                }
            }

            guard authenticated else {
                if flag.isCancelled { throw SSHError.cancelled }
                throw SSHError.authFailed(lastAuthError)
            }
            if flag.isCancelled { throw SSHError.cancelled }

            guard openShell else {
                libssh2_session_set_blocking(sess, 0)
                return nil
            }

            let windowSize: UInt32 = 2 * 1024 * 1024
            let packetSize: UInt32 = 32_768
            guard let ch = libssh2_channel_open_ex(
                sess,
                "session",
                UInt32("session".utf8.count),
                windowSize,
                packetSize,
                nil,
                0
            ) else {
                if flag.isCancelled { throw SSHError.cancelled }
                throw SSHError.channelOpenFailed
            }

            var committed = false
            defer {
                if !committed {
                    libssh2_channel_free(ch)
                }
            }

            let ptyResult = libssh2_channel_request_pty_ex(
                ch,
                "xterm-256color",
                UInt32("xterm-256color".utf8.count),
                nil,
                0,
                Int32(cols),
                Int32(rows),
                0,
                0
            )
            guard ptyResult == 0 else {
                if flag.isCancelled { throw SSHError.cancelled }
                throw SSHError.ptyFailed(ptyResult)
            }

            let shellResult = libssh2_channel_process_startup(
                ch,
                "shell",
                UInt32("shell".utf8.count),
                nil,
                0
            )
            guard shellResult == 0 else {
                if flag.isCancelled { throw SSHError.cancelled }
                throw SSHError.shellFailed(shellResult)
            }

            committed = true
            libssh2_session_set_blocking(sess, 0)
            return SendableOpaquePointer(ch)
        }

        if let openedChannel {
            self.channel = openedChannel
        }
        state = .connected

        if openShell {
            return startReadingLoop()
        } else {
            return AsyncStream { $0.finish() }
        }
    }

    private enum ReadStepResult: Sendable {
        case data(Data)
        case idle(fd: Int32)
        case stop
    }

    private func startReadingLoop() -> AsyncStream<Data> {
        sessionGeneration &+= 1
        let expectedGen = sessionGeneration
        readTask?.cancel()
        readTask = nil
        outputContinuation?.finish()
        outputContinuation = nil

        var capturedContinuation: AsyncStream<Data>.Continuation?
        let stream = AsyncStream<Data> { continuation in
            capturedContinuation = continuation
        }
        guard let continuation = capturedContinuation else {
            return stream
        }
        self.outputContinuation = continuation

        let task = Task<Void, Never> { [weak self] in
            guard let self else {
                continuation.finish()
                return
            }
            await self.readLoop(continuation: continuation, expectedGeneration: expectedGen)
        }
        self.readTask = task
        continuation.onTermination = { _ in
            task.cancel()
        }
        return stream
    }

    private func waitSocketReadable(fd: Int32, timeoutMs: Int32) async {
        guard fd >= 0 else {
            try? await Task.sleep(nanoseconds: 2_000_000)
            return
        }
        let flag = cancelFlag
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            pollQueue.async {
                if !flag.isCancelled {
                    var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                    _ = Darwin.poll(&pfd, 1, timeoutMs)
                }
                continuation.resume()
            }
        }
    }

    private func readLoop(continuation: AsyncStream<Data>.Continuation, expectedGeneration: UInt64) async {
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)

        while !Task.isCancelled && self.sessionGeneration == expectedGeneration {
            let step: ReadStepResult = await withSessionLock {
                guard !Task.isCancelled,
                      self.sessionGeneration == expectedGeneration,
                      let channel = self.channel
                else {
                    return .stop
                }
                let rc = buffer.withUnsafeMutableBytes { rawBuffer in
                    libssh2_channel_read_ex(
                        channel.pointer,
                        0,
                        rawBuffer.bindMemory(to: Int8.self).baseAddress,
                        rawBuffer.count
                    )
                }
                if rc > 0 {
                    return .data(Data(buffer[0..<rc]))
                }
                if rc == 0 {
                    if libssh2_channel_eof(channel.pointer) != 0 {
                        return .stop
                    }
                    return .idle(fd: self.socketFD)
                }
                if rc == Int(LIBSSH2_ERROR_EAGAIN) {
                    return .idle(fd: self.socketFD)
                }
                return .stop
            }

            switch step {
            case .data(let data):
                continuation.yield(data)
            case .idle(let fd):
                await waitSocketReadable(fd: fd, timeoutMs: 50)
            case .stop:
                continuation.finish()
                return
            }
        }
        continuation.finish()
    }

    private nonisolated static func configureModernAlgorithms(session: OpaquePointer) {
        _ = libssh2_session_method_pref(
            session,
            Int32(LIBSSH2_METHOD_KEX),
            "curve25519-sha256,curve25519-sha256@libssh2.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
        )
        _ = libssh2_session_method_pref(
            session,
            Int32(LIBSSH2_METHOD_HOSTKEY),
            "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"
        )
        let modernCiphers = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
        _ = libssh2_session_method_pref(session, Int32(LIBSSH2_METHOD_CRYPT_CS), modernCiphers)
        _ = libssh2_session_method_pref(session, Int32(LIBSSH2_METHOD_CRYPT_SC), modernCiphers)
        let modernMACs = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"
        _ = libssh2_session_method_pref(session, Int32(LIBSSH2_METHOD_MAC_CS), modernMACs)
        _ = libssh2_session_method_pref(session, Int32(LIBSSH2_METHOD_MAC_SC), modernMACs)
    }

    private nonisolated static func clearSocketTimeouts(fd: Int32) {
        var zero = timeval(tv_sec: 0, tv_usec: 0)
        Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &zero, socklen_t(MemoryLayout<timeval>.size))
        Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero, socklen_t(MemoryLayout<timeval>.size))
    }

    private nonisolated static func pollSocket(
        fd: Int32,
        session: OpaquePointer,
        timeoutMs: Int32,
        forcedEvents: Int16? = nil
    ) -> Int32 {
        guard fd >= 0 else { return -1 }
        var events: Int16 = 0
        if let forcedEvents {
            events = forcedEvents
        } else {
            let dirs = libssh2_session_block_directions(session)
            if (dirs & LIBSSH2_SESSION_BLOCK_INBOUND) != 0 {
                events |= Int16(POLLIN)
            }
            if (dirs & LIBSSH2_SESSION_BLOCK_OUTBOUND) != 0 {
                events |= Int16(POLLOUT)
            }
            if events == 0 {
                events = Int16(POLLIN)
            }
        }
        var pfd = pollfd(fd: fd, events: events, revents: 0)
        while true {
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc < 0 && errno == EINTR { continue }
            if rc > 0 && (pfd.revents & Int16(POLLNVAL | POLLERR)) != 0 {
                return -1
            }
            return rc
        }
    }

    private nonisolated static func openSocket(host: String, port: Int, cancelFlag: SSHCancelFlag) throws -> Int32 {
        if cancelFlag.isCancelled { throw SSHError.cancelled }

        let normalizedHost = KnownHostsStore.normalizeHost(host)
        var hints = addrinfo(
            ai_flags: AI_ADDRCONFIG,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )

        var result: UnsafeMutablePointer<addrinfo>?
        let portString = String(port)
        let status = getaddrinfo(normalizedHost, portString, &hints, &result)
        guard status == 0, let result else {
            throw SSHError.resolutionFailed(String(cString: gai_strerror(status)))
        }
        defer { freeaddrinfo(result) }

        let totalDeadline = Date().addingTimeInterval(30)
        var current: UnsafeMutablePointer<addrinfo>? = result
        while let addrInfo = current?.pointee {
            if cancelFlag.isCancelled { throw SSHError.cancelled }
            if totalDeadline.timeIntervalSinceNow <= 0 { break }

            let fd = Darwin.socket(addrInfo.ai_family, addrInfo.ai_socktype, addrInfo.ai_protocol)
            if fd >= 0 {
                var one: Int32 = 1
                // Prevent SIGPIPE from killing the host process on broken peer sockets.
                Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                // Disable Nagle to reduce input latency for an interactive shell.
                Darwin.setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
                // Enable TCP keepalive so half-open connections get detected.
                Darwin.setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))

                // Use non-blocking connect + poll with a 15s deadline per address so
                // unreachable dual-stack hosts don't stall for the ~75s kernel timeout.
                let origFlags = Darwin.fcntl(fd, F_GETFL, 0)
                guard origFlags >= 0, Darwin.fcntl(fd, F_SETFL, origFlags | O_NONBLOCK) == 0 else {
                    Darwin.close(fd)
                    current = addrInfo.ai_next
                    continue
                }

                cancelFlag.setSocketFD(fd)
                var connected = false
                let connectResult = Darwin.connect(fd, addrInfo.ai_addr, addrInfo.ai_addrlen)
                if connectResult == 0 {
                    connected = true
                } else if errno == EINPROGRESS {
                    let perAddrDeadline = Date().addingTimeInterval(15)
                    let deadline = min(perAddrDeadline, totalDeadline)
                    while true {
                        if cancelFlag.isCancelled {
                            cancelFlag.clearSocketFD()
                            Darwin.close(fd)
                            throw SSHError.cancelled
                        }
                        let remainingMs = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                        if remainingMs <= 0 { break }

                        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                        let pollRC = Darwin.poll(&pfd, 1, min(remainingMs, 250))
                        if pollRC > 0 {
                            var soError: Int32 = 0
                            var soErrorLen = socklen_t(MemoryLayout<Int32>.size)
                            if Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen) == 0 && soError == 0 {
                                connected = true
                            }
                            break
                        } else if pollRC == 0 {
                            continue
                        } else if errno == EINTR {
                            continue
                        } else {
                            break
                        }
                    }
                }

                if connected, Darwin.fcntl(fd, F_SETFL, origFlags & ~O_NONBLOCK) == 0 {
                    // Apply a bounded handshake timeout; cleared once handshake succeeds.
                    var timeout = timeval(tv_sec: 15, tv_usec: 0)
                    Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                    Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                    return fd
                }

                cancelFlag.clearSocketFD()
                Darwin.close(fd)
            }
            current = addrInfo.ai_next
        }

        if cancelFlag.isCancelled { throw SSHError.cancelled }
        throw SSHError.connectionFailed
    }
}

public enum SSHError: LocalizedError {
    case initializationFailed
    case sessionInitFailed
    case handshakeFailed(Int32)
    case authFailed(Int32)
    case channelOpenFailed
    case ptyFailed(Int32)
    case shellFailed(Int32)
    case writeFailed(Int)
    case readFailed(Int32)
    case resolutionFailed(String)
    case connectionFailed
    case notConnected
    case knownHostsInitFailed
    case knownHostsCheckFailed(Int32)
    case knownHostsWriteFailed(Int32)
    case hostKeyUnavailable
    case hostKeyNotTrusted(HostKeyStatus)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .initializationFailed:
            return "libssh2 init failed"
        case .sessionInitFailed:
            return "libssh2 session init failed"
        case .handshakeFailed(let code):
            return "SSH handshake failed (\(code))"
        case .authFailed(let code):
            return "SSH auth failed (\(code))"
        case .channelOpenFailed:
            return "SSH channel open failed"
        case .ptyFailed(let code):
            return "SSH PTY request failed (\(code))"
        case .shellFailed(let code):
            return "SSH shell failed (\(code))"
        case .writeFailed(let code):
            return "SSH write failed (\(code))"
        case .readFailed(let code):
            return "SSH read failed (\(code))"
        case .resolutionFailed(let message):
            return "DNS resolution failed (\(message))"
        case .connectionFailed:
            return "Socket connection failed"
        case .notConnected:
            return "Not connected"
        case .knownHostsInitFailed:
            return "known_hosts init failed"
        case .knownHostsCheckFailed(let code):
            return "known_hosts check failed (\(code))"
        case .knownHostsWriteFailed(let code):
            return "known_hosts write failed (\(code))"
        case .hostKeyUnavailable:
            return "Host key unavailable"
        case .hostKeyNotTrusted(let status):
            switch status {
            case .notFound(let fingerprint):
                return "Host key not found (\(fingerprint)). Confirmation required."
            case .mismatch(let fingerprint):
                return "Host key mismatch (\(fingerprint)). Confirmation required."
            }
        case .cancelled:
            return "Operation cancelled"
        }
    }
}
