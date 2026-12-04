import Foundation
import Darwin
import libssh2

public enum HostKeyCheckResult: Sendable {
    case match
    case notFound(Data, Int32)
    case mismatch(Data, Int32)
}

public struct KnownHostsStore {
    private static let maxReplaceIterations = 64

    /// Formats a host and port according to OpenSSH `known_hosts` conventions:
    /// standard port 22 uses the bare host; non-standard ports use `[host]:port`.
    public static func formattedHost(_ host: String, port: Int) -> String {
        guard port != 22 else { return host }
        if host.hasPrefix("[") && host.hasSuffix("]") {
            return "\(host):\(port)"
        }
        return "[\(host)]:\(port)"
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

    public static func check(session: OpaquePointer, host: String, port: Int) throws -> HostKeyCheckResult {
        guard let knownHosts = libssh2_knownhost_init(session) else {
            throw SSHError.knownHostsInitFailed
        }
        defer { libssh2_knownhost_free(knownHosts) }

        let path = defaultPath()
        try readKnownHostsIfPresent(into: knownHosts, path: path)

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

        var knownHost: UnsafeMutablePointer<libssh2_knownhost>?
        let check = libssh2_knownhost_checkp(
            knownHosts,
            host,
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

    public static func addOrReplace(session: OpaquePointer, host: String, port: Int, keyData: Data, keyType: Int32, replace: Bool) throws {
        guard let knownHosts = libssh2_knownhost_init(session) else {
            throw SSHError.knownHostsInitFailed
        }
        defer { libssh2_knownhost_free(knownHosts) }

        let path = defaultPath()
        let pathURL = URL(fileURLWithPath: path)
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

        // Reject if known_hosts itself is a symlink (or non-regular file).
        var fileStat = stat()
        if Darwin.lstat(path, &fileStat) == 0 {
            if (fileStat.st_mode & S_IFMT) == S_IFLNK {
                throw SSHError.knownHostsWriteFailed(-Int32(ELOOP))
            }
            if (fileStat.st_mode & S_IFMT) != S_IFREG {
                throw SSHError.knownHostsWriteFailed(-Int32(EINVAL))
            }
        } else if errno != ENOENT {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }

        try readKnownHostsIfPresent(into: knownHosts, path: path)

        let keyMask = try knownHostKeyMask(for: keyType)
        let typeMask = Int32(LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW) | keyMask
        let hostEntry = formattedHost(host, port: port)

        let addResult = keyData.withUnsafeBytes { buffer -> Int32 in
            guard let base = buffer.bindMemory(to: Int8.self).baseAddress else { return -1 }
            if replace {
                var iterations = 0
                while iterations < maxReplaceIterations {
                    iterations += 1
                    var existingHost: UnsafeMutablePointer<libssh2_knownhost>?
                    let checkRC = libssh2_knownhost_checkp(
                        knownHosts,
                        host,
                        Int32(port),
                        base,
                        buffer.count,
                        typeMask,
                        &existingHost
                    )
                    guard let existingHost,
                          checkRC == LIBSSH2_KNOWNHOST_CHECK_MATCH || checkRC == LIBSSH2_KNOWNHOST_CHECK_MISMATCH
                    else {
                        break
                    }
                    let delRC = libssh2_knownhost_del(knownHosts, existingHost)
                    if delRC != 0 {
                        return delRC
                    }
                }
            }
            return libssh2_knownhost_addc(
                knownHosts,
                hostEntry,
                nil,
                base,
                buffer.count,
                nil,
                0,
                typeMask,
                nil
            )
        }
        guard addResult == 0 else {
            throw SSHError.knownHostsWriteFailed(addResult)
        }

        // Atomically write via a unique 0o600 temp file in the same directory.
        let tempPath = dirURL.appendingPathComponent(".known_hosts.\(UUID().uuidString).tmp").path
        let fd = Darwin.open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        Darwin.close(fd)

        var renamed = false
        defer {
            if !renamed {
                Darwin.unlink(tempPath)
            }
        }

        let writeRC = libssh2_knownhost_writefile(knownHosts, tempPath, LIBSSH2_KNOWNHOST_FILE_OPENSSH)
        guard writeRC == 0 else {
            throw SSHError.knownHostsWriteFailed(writeRC)
        }
        guard Darwin.chmod(tempPath, mode_t(0o600)) == 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        guard Darwin.rename(tempPath, path) == 0 else {
            throw SSHError.knownHostsWriteFailed(-Int32(errno))
        }
        renamed = true
    }
}
