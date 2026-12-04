import Foundation
import Darwin
import libssh2

public actor SFTPService {
    public enum SFTPError: LocalizedError {
        case initFailed
        case openDirFailed
        case readFailed
        case openFileFailed
        case writeFailed
        case localIOFailed

        public var errorDescription: String? {
            switch self {
            case .initFailed: return "SFTP init failed"
            case .openDirFailed: return "SFTP open directory failed"
            case .readFailed: return "SFTP read failed"
            case .openFileFailed: return "SFTP open file failed"
            case .writeFailed: return "SFTP write failed"
            case .localIOFailed: return "Local IO failed"
            }
        }
    }

    private static let ioBufferSize = 128 * 1024

    private let session: SSHSession

    public init(session: SSHSession) {
        self.session = session
    }

    /// Validates that a remote directory entry name cannot traverse outside
    /// its parent directory or contain path separators / embedded NUL bytes.
    public static func isSafeEntryName(_ name: String) -> Bool {
        guard !name.isEmpty, name != ".", name != ".." else { return false }
        return !name.contains("/") && !name.contains("\\") && !name.contains("\0")
    }

    public func realPath(_ path: String = ".") async throws -> String {
        try await session.withRawSession { sessionPtr in
            guard let sftp = libssh2_sftp_init(sessionPtr) else { throw SFTPError.initFailed }
            defer { libssh2_sftp_shutdown(sftp) }

            var targetBuffer = [CChar](repeating: 0, count: 4096)
            let rc = targetBuffer.withUnsafeMutableBufferPointer { buf in
                libssh2_sftp_symlink_ex(
                    sftp,
                    path,
                    UInt32(path.utf8.count),
                    buf.baseAddress,
                    UInt32(buf.count),
                    Int32(LIBSSH2_SFTP_REALPATH)
                )
            }
            guard rc > 0 else {
                throw SFTPError.readFailed
            }
            let length = min(Int(rc), targetBuffer.count)
            let bytes = targetBuffer.prefix(length).map { UInt8(bitPattern: $0) }.prefix(while: { $0 != 0 })
            return String(decoding: bytes, as: UTF8.self)
        }
    }

    public func list(path: String) async throws -> [SFTPItem] {
        return try await session.withRawSession { sessionPtr in
            guard let sftp = libssh2_sftp_init(sessionPtr) else { throw SFTPError.initFailed }
            defer { libssh2_sftp_shutdown(sftp) }

            guard let dir = libssh2_sftp_open_ex(
                sftp,
                path,
                UInt32(path.utf8.count),
                0,
                0,
                Int32(LIBSSH2_SFTP_OPENDIR)
            ) else { throw SFTPError.openDirFailed }
            defer { libssh2_sftp_close_handle(dir) }

            var items: [SFTPItem] = []
            var nameBuffer = [Int8](repeating: 0, count: 1024)
            var longBuffer = [Int8](repeating: 0, count: 2048)
            var attrs = LIBSSH2_SFTP_ATTRIBUTES()

            while true {
                let rc = libssh2_sftp_readdir_ex(dir, &nameBuffer, nameBuffer.count, &longBuffer, longBuffer.count, &attrs)
                if rc > 0 {
                    let count = min(Int(rc), nameBuffer.count)
                    let rawBytes = nameBuffer.prefix(count).map { UInt8(bitPattern: $0) }
                    guard !rawBytes.contains(0) else { continue }
                    let name = String(decoding: rawBytes, as: UTF8.self)
                    guard Self.isSafeEntryName(name) else { continue }

                    let isDir: Bool
                    let attrPermissions = UInt(LIBSSH2_SFTP_ATTR_PERMISSIONS)
                    let permMask = UInt(LIBSSH2_SFTP_S_IFMT)
                    let permDir = UInt(LIBSSH2_SFTP_S_IFDIR)
                    if (attrs.flags & attrPermissions) != 0 {
                        isDir = (attrs.permissions & permMask) == permDir
                    } else {
                        isDir = false
                    }
                    let attrSize = UInt(LIBSSH2_SFTP_ATTR_SIZE)
                    let size: UInt64? = (attrs.flags & attrSize) != 0 ? attrs.filesize : nil
                    let fullPath = path.hasSuffix("/") ? path + name : path + "/" + name
                    items.append(SFTPItem(name: name, path: fullPath, isDirectory: isDir, size: size))
                    continue
                }
                if rc == 0 { break }
                throw SFTPError.readFailed
            }

            return items.sorted { lhs, rhs in
                if lhs.isDirectory != rhs.isDirectory {
                    return lhs.isDirectory && !rhs.isDirectory
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }
    }

    public func download(remotePath: String, localURL: URL) async throws {
        let destURL = localURL.standardizedFileURL
        let destDir = destURL.deletingLastPathComponent()

        try await session.withRawSession { sessionPtr in
            guard let sftp = libssh2_sftp_init(sessionPtr) else { throw SFTPError.initFailed }
            defer { libssh2_sftp_shutdown(sftp) }

            guard let handle = libssh2_sftp_open_ex(
                sftp,
                remotePath,
                UInt32(remotePath.utf8.count),
                UInt(LIBSSH2_FXF_READ),
                0,
                Int32(LIBSSH2_SFTP_OPENFILE)
            ) else {
                throw SFTPError.openFileFailed
            }
            defer { libssh2_sftp_close_handle(handle) }

            let tempURL = destDir.appendingPathComponent(".ssh2kit-download-\(UUID().uuidString).tmp")
            let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
            guard fd >= 0 else {
                throw SFTPError.localIOFailed
            }

            let fileHandle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            var isHandleOpen = true
            var completed = false
            defer {
                if isHandleOpen {
                    try? fileHandle.close()
                }
                if !completed {
                    try? FileManager.default.removeItem(at: tempURL)
                }
            }

            var buffer = [UInt8](repeating: 0, count: Self.ioBufferSize)
            while true {
                let rc = buffer.withUnsafeMutableBytes { rawBuffer in
                    libssh2_sftp_read(handle, rawBuffer.bindMemory(to: Int8.self).baseAddress, rawBuffer.count)
                }
                if rc > 0 {
                    do {
                        try fileHandle.write(contentsOf: buffer[0..<Int(rc)])
                    } catch {
                        throw SFTPError.localIOFailed
                    }
                    continue
                }
                if rc == 0 { break }
                throw SFTPError.readFailed
            }

            do {
                try fileHandle.close()
                isHandleOpen = false
            } catch {
                throw SFTPError.localIOFailed
            }

            guard Darwin.rename(tempURL.path, destURL.path) == 0 else {
                throw SFTPError.localIOFailed
            }
            completed = true
        }
    }

    public func upload(localURL: URL, remotePath: String) async throws {
        let srcURL = localURL.standardizedFileURL

        try await session.withRawSession { sessionPtr in
            let fileHandle: FileHandle
            do {
                fileHandle = try FileHandle(forReadingFrom: srcURL)
            } catch {
                throw SFTPError.localIOFailed
            }
            defer { try? fileHandle.close() }

            var st = stat()
            let remoteMode: Int
            if Darwin.fstat(fileHandle.fileDescriptor, &st) == 0 {
                remoteMode = Int(st.st_mode & 0o777)
            } else {
                remoteMode = 0o600
            }

            guard let sftp = libssh2_sftp_init(sessionPtr) else { throw SFTPError.initFailed }
            defer { libssh2_sftp_shutdown(sftp) }

            let flags = UInt(LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC)
            guard let handle = libssh2_sftp_open_ex(
                sftp,
                remotePath,
                UInt32(remotePath.utf8.count),
                flags,
                remoteMode,
                Int32(LIBSSH2_SFTP_OPENFILE)
            ) else {
                throw SFTPError.openFileFailed
            }
            defer { libssh2_sftp_close_handle(handle) }

            while true {
                let chunk: Data?
                do {
                    chunk = try fileHandle.read(upToCount: Self.ioBufferSize)
                } catch {
                    throw SFTPError.localIOFailed
                }
                guard let data = chunk, !data.isEmpty else { break }

                var offset = 0
                while offset < data.count {
                    let rc = data.withUnsafeBytes { buffer -> Int in
                        guard let base = buffer.bindMemory(to: Int8.self).baseAddress else { return -1 }
                        return libssh2_sftp_write(handle, base.advanced(by: offset), data.count - offset)
                    }
                    if rc <= 0 { throw SFTPError.writeFailed }
                    offset += rc
                }
            }
        }
    }
}
