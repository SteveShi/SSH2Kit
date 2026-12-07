import Foundation
import Darwin
import CommonCrypto
import libssh2

enum HostKeyCheckResult {
    case match
    case notFound(Data, Int32)
    case mismatch(Data, Int32)
}

public struct KnownHostsStore {
    /// Strips a single enclosing `[...]` pair from bracketed IPv6 literals (e.g. `"[::1]"` -> `"::1"`).
    internal static func normalizeHost(_ host: String) -> String {
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            let inner = String(host.dropFirst().dropLast())
            if inner.contains(":") {
                return inner
            }
        }
        return host
    }

    /// Formats a host and port according to OpenSSH `known_hosts` conventions:
    /// standard port 22 uses the bare normalized host; non-standard ports use `[host]:port`.
    public static func formattedHost(_ host: String, port: Int) -> String {
        let normalized = normalizeHost(host)
        guard port != 22 else { return normalized }
        return "[\(normalized)]:\(port)"
    }

    private static func knownHostKeyMask(for hostKeyType: Int32) throws -> Int32 {
        switch hostKeyType {
        case Int32(LIBSSH2_HOSTKEY_TYPE_RSA):
            return Int32(LIBSSH2_KNOWNHOST_KEY_SSHRSA)
        case Int32(LIBSSH2_HOSTKEY_TYPE_DSS):
            return Int32(LIBSSH2_KNOWNHOST_KEY_SSHDSS)
        case Int32(LIBSSH2_HOSTKEY_TYPE_ECDSA_256):
            return Int32(LIBSSH2_KNOWNHOST_KEY_ECDSA_256)
        case Int32(LIBSSH2_HOSTKEY_TYPE_ECDSA_384):
            return Int32(LIBSSH2_KNOWNHOST_KEY_ECDSA_384)
        case Int32(LIBSSH2_HOSTKEY_TYPE_ECDSA_521):
            return Int32(LIBSSH2_KNOWNHOST_KEY_ECDSA_521)
        case Int32(LIBSSH2_HOSTKEY_TYPE_ED25519):
            return Int32(LIBSSH2_KNOWNHOST_KEY_ED25519)
        default:
            throw SSHError.hostKeyUnavailable
        }
    }

    private static func readKnownHostsIfPresent(into knownHosts: OpaquePointer, path: String) throws {
        var st = stat()
        if Darwin.lstat(path, &st) != 0 {
            if errno == ENOENT {
                return
            }
            throw SSHError.knownHostsCheckFailed(-Int32(errno))
        }
        let readRC = libssh2_knownhost_readfile(knownHosts, path, LIBSSH2_KNOWNHOST_FILE_OPENSSH)
        guard readRC >= 0 else {
            throw SSHError.knownHostsCheckFailed(readRC)
        }
    }

    public static func defaultPath() -> String {
        URL.homeDirectory.appending(path: ".ssh/known_hosts").path
    }

    static func check(
        session: OpaquePointer,
        host: String,
        port: Int,
        knownHostsPath: String = defaultPath()
    ) throws -> HostKeyCheckResult {
        guard let knownHosts = libssh2_knownhost_init(session) else {
            throw SSHError.knownHostsInitFailed
        }
        defer { libssh2_knownhost_free(knownHosts) }

        try readKnownHostsIfPresent(into: knownHosts, path: knownHostsPath)

        var hostKeyLen: Int = 0
        var hostKeyType: Int32 = 0
        guard let hostKeyPtr = libssh2_session_hostkey(session, &hostKeyLen, &hostKeyType),
              hostKeyLen > 0
        else {
            throw SSHError.hostKeyUnavailable
        }
        let keyData = Data(bytes: hostKeyPtr, count: hostKeyLen)
        let keyMask = try knownHostKeyMask(for: hostKeyType)
        let typeMask = Int32(LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW) | keyMask
        let normalized = normalizeHost(host)

        var knownHost: UnsafeMutablePointer<libssh2_knownhost>?
        let check = libssh2_knownhost_checkp(
            knownHosts,
            normalized,
            Int32(port),
            hostKeyPtr,
            hostKeyLen,
            typeMask,
            &knownHost
        )

        switch check {
        case LIBSSH2_KNOWNHOST_CHECK_MATCH:
            return .match
        case LIBSSH2_KNOWNHOST_CHECK_NOTFOUND:
            return .notFound(keyData, hostKeyType)
        case LIBSSH2_KNOWNHOST_CHECK_MISMATCH:
            return .mismatch(keyData, hostKeyType)
        default:
            throw SSHError.knownHostsCheckFailed(check)
        }
    }

    /// Formats a single OpenSSH `known_hosts` line using libssh2 without round-tripping
    /// unrelated lines, preserving comments, `@revoked`, `@cert-authority`, and `sk-*` keys.
    private static func formatOpenSSHLine(
        session: OpaquePointer,
        hostEntry: String,
        keyData: Data,
        typeMask: Int32
    ) throws -> String {
        guard let tempHosts = libssh2_knownhost_init(session) else {
            throw SSHError.knownHostsInitFailed
        }
        defer { libssh2_knownhost_free(tempHosts) }

        var addedEntry: UnsafeMutablePointer<libssh2_knownhost>?
        let addRC = keyData.withUnsafeBytes { buffer -> Int32 in
            guard let base = buffer.bindMemory(to: Int8.self).baseAddress else { return -1 }
            return libssh2_knownhost_addc(
                tempHosts,
                hostEntry,
                nil,
                base,
                buffer.count,
                nil,
                0,
                typeMask,
                &addedEntry
            )
        }
        guard addRC == 0, let addedEntry else {
            throw SSHError.knownHostsWriteFailed(addRC)
        }

        var bufferSize = 4096
        while bufferSize <= 65536 {
            var lineBuf = [CChar](repeating: 0, count: bufferSize)
            var outLen = 0
            let rc = lineBuf.withUnsafeMutableBufferPointer { buf in
                libssh2_knownhost_writeline(
                    tempHosts,
                    addedEntry,
                    buf.baseAddress,
                    buf.count,
                    &outLen,
                    LIBSSH2_KNOWNHOST_FILE_OPENSSH
                )
            }
            if rc == 0 {
                let bytes = lineBuf.prefix(outLen).map { UInt8(bitPattern: $0) }
                return String(decoding: bytes, as: UTF8.self)
            }
            if rc == LIBSSH2_ERROR_BUFFER_TOO_SMALL {
                bufferSize *= 2
                continue
            }
            throw SSHError.knownHostsWriteFailed(rc)
        }
        throw SSHError.knownHostsWriteFailed(LIBSSH2_ERROR_BUFFER_TOO_SMALL)
    }

    /// Returns whether a single comma-separated host token in a `known_hosts` line matches `targetEntry`.
    private static func hostToken(_ token: Substring, matches targetEntry: String) -> Bool {
        if token.hasPrefix("|1|") {
            let parts = token.dropFirst(3).split(separator: "|", omittingEmptySubsequences: false)
            guard parts.count == 2,
                  let salt = Data(base64Encoded: String(parts[0])),
                  let expectedHash = Data(base64Encoded: String(parts[1]))
            else {
                return false
            }
            let targetBytes = Data(targetEntry.utf8)
            var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
            salt.withUnsafeBytes { saltBuf in
                targetBytes.withUnsafeBytes { msgBuf in
                    CCHmac(
                        CCHmacAlgorithm(kCCHmacAlgSHA1),
                        saltBuf.baseAddress,
                        salt.count,
                        msgBuf.baseAddress,
                        targetBytes.count,
                        &mac
                    )
                }
            }
            return Data(mac) == expectedHash
        }
        return String(token) == targetEntry
    }

    /// Filters or updates `existingContent` in place for `targetEntry` while preserving
    /// `#` comments, blank lines, `@revoked`, `@cert-authority`, `sk-*` keys, and all other hosts.
    internal static func mergeKnownHostsContent(
        existingContent: String,
        newLine: String,
        targetEntry: String,
        replace: Bool
    ) -> String {
        let normalizedNewLine = newLine.hasSuffix("\n") ? newLine : newLine + "\n"
        if existingContent.isEmpty {
            return normalizedNewLine
        }

        if !replace {
            let separator = existingContent.hasSuffix("\n") ? "" : "\n"
            return existingContent + separator + normalizedNewLine
        }

        let hadTrailingNewline = existingContent.hasSuffix("\n")
        var rawLines = existingContent.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        if hadTrailingNewline, rawLines.last == "" {
            rawLines.removeLast()
        }

        var outputLines: [String] = []
        outputLines.reserveCapacity(rawLines.count + 1)

        for line in rawLines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            // Preserve comments, blank lines, and @marker directives verbatim.
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix("@") {
                outputLines.append(line)
                continue
            }

            guard let spaceIdx = line.firstIndex(where: { $0 == " " || $0 == "\t" }) else {
                outputLines.append(line)
                continue
            }
            let hostsField = line[..<spaceIdx]
            let restField = line[spaceIdx...]
            let tokens = hostsField.split(separator: ",", omittingEmptySubsequences: false)
            let keptTokens = tokens.filter { !hostToken($0, matches: targetEntry) }

            if keptTokens.count == tokens.count {
                outputLines.append(line)
            } else if !keptTokens.isEmpty {
                outputLines.append(keptTokens.map(String.init).joined(separator: ",") + restField)
            }
            // If keptTokens is empty, the entire line belonged to targetEntry and is dropped.
        }

        let trimmedNew = normalizedNewLine.hasSuffix("\n") ? String(normalizedNewLine.dropLast()) : normalizedNewLine
        outputLines.append(trimmedNew)
        return outputLines.joined(separator: "\n") + "\n"
    }

    static func addOrReplace(
        session: OpaquePointer,
        host: String,
        port: Int,
        keyData: Data,
        keyType: Int32,
        replace: Bool,
        knownHostsPath: String = defaultPath()
    ) throws {
        let keyMask = try knownHostKeyMask(for: keyType)
        let typeMask = Int32(LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW) | keyMask
        let hostEntry = formattedHost(host, port: port)
        let newLine = try formatOpenSSHLine(
            session: session,
            hostEntry: hostEntry,
            keyData: keyData,
            typeMask: typeMask
        )
        try writeKnownHostsLine(
            newLine: newLine,
            targetEntry: hostEntry,
            replace: replace,
            knownHostsPath: knownHostsPath
        )
    }

    internal static func writeKnownHostsLine(
        newLine: String,
        targetEntry: String,
        replace: Bool,
        knownHostsPath: String
    ) throws {
        let pathURL = URL(fileURLWithPath: knownHostsPath)
        let dirURL = pathURL.deletingLastPathComponent()

        // Ensure ~/.ssh exists with 0o700 permissions and is not a symlink.
        var dirStat = stat()
        if Darwin.lstat(dirURL.path, &dirStat) != 0 {
            if errno == ENOENT {
                do {
                    try FileManager.default.createDirectory(
                        at: dirURL,
                        withIntermediateDirectories: true,
                        attributes: [.posixPermissions: 0o700]
                    )
                } catch {
                    throw SSHError.knownHostsWriteFailed(-Int32(EACCES))
                }
            } else {
                throw SSHError.knownHostsWriteFailed(-Int32(errno))
            }
        } else if (dirStat.st_mode & S_IFMT) != S_IFDIR {
            throw SSHError.knownHostsWriteFailed(-Int32(ENOTDIR))
        }

        // Acquire advisory lock via O_EXLOCK or fcntl F_SETLKW to prevent concurrent
        // addOrReplace calls from clobbering each other (Darwin.flock collides with struct flock in Swift).
        let lockPath = dirURL.appendingPathComponent(".known_hosts.lock").path
        let lockFD = Darwin.open(lockPath, O_CREAT | O_RDWR | O_NOFOLLOW, mode_t(0o600))
        guard lockFD >= 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        defer {
            var unlock = Darwin.flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_UNLCK), l_whence: Int16(SEEK_SET))
            _ = Darwin.fcntl(lockFD, F_SETLK, &unlock)
            Darwin.close(lockFD)
        }
        var writeLock = Darwin.flock(l_start: 0, l_len: 0, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
        while Darwin.fcntl(lockFD, F_SETLKW, &writeLock) != 0 {
            if errno == EINTR { continue }
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }

        // Reject if known_hosts itself is a symlink (or non-regular file).
        var fileStat = stat()
        var existingContent = ""
        if Darwin.lstat(knownHostsPath, &fileStat) == 0 {
            if (fileStat.st_mode & S_IFMT) == S_IFLNK {
                throw SSHError.knownHostsWriteFailed(-Int32(ELOOP))
            }
            if (fileStat.st_mode & S_IFMT) != S_IFREG {
                throw SSHError.knownHostsWriteFailed(-Int32(EINVAL))
            }
            if let existingData = FileManager.default.contents(atPath: knownHostsPath) {
                existingContent = String(decoding: existingData, as: UTF8.self)
            }
        } else if errno != ENOENT {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }

        let updatedContent = mergeKnownHostsContent(
            existingContent: existingContent,
            newLine: newLine,
            targetEntry: targetEntry,
            replace: replace
        )
        let updatedData = Data(updatedContent.utf8)

        // Atomically write via a unique 0o600 temp file in the same directory.
        let tempPath = dirURL.appendingPathComponent(".known_hosts.\(UUID().uuidString).tmp").path
        let fd = Darwin.open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }

        var renamed = false
        defer {
            if !renamed {
                Darwin.unlink(tempPath)
            }
        }

        var writeError: Int32 = 0
        updatedData.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    writeError = -Int32(errno)
                    return
                }
                if written == 0 {
                    writeError = -Int32(EIO)
                    return
                }
                offset += written
            }
        }
        _ = Darwin.fsync(fd)
        let closeRC = Darwin.close(fd)
        if writeError != 0 {
            throw SSHError.knownHostsWriteFailed(writeError)
        }
        if closeRC != 0 {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        guard Darwin.chmod(tempPath, mode_t(0o600)) == 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        guard Darwin.rename(tempPath, knownHostsPath) == 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        renamed = true
    }
}
