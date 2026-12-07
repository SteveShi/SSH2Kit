import Testing
import Foundation
import CommonCrypto
@testable import SSH2Kit

@Test func testSessionInitialState() async throws {
    let session = SSHSession()
    let state = await session.state
    #expect(state == .disconnected)
}

@Test func testRepeatedDisconnectRefcountSafety() async throws {
    let session = SSHSession()
    for _ in 0..<5 {
        await session.disconnect()
        let state = await session.state
        #expect(state == .disconnected)
    }

    let second = SSHSession()
    second.cancelActiveOperation()
    await second.disconnect()
    await second.disconnect()
    #expect(await second.state == .disconnected)

    var sendCancelled = false
    do {
        try await second.send(Data("ls\n".utf8))
    } catch {
        sendCancelled = true
    }
    #expect(sendCancelled)
}

@Test func testKnownHostsNormalizeAndFormattedHost() {
    #expect(KnownHostsStore.normalizeHost("example.com") == "example.com")
    #expect(KnownHostsStore.normalizeHost("[::1]") == "::1")
    #expect(KnownHostsStore.normalizeHost("::1") == "::1")
    #expect(KnownHostsStore.normalizeHost("[2001:db8::1]") == "2001:db8::1")

    #expect(KnownHostsStore.formattedHost("example.com", port: 22) == "example.com")
    #expect(KnownHostsStore.formattedHost("example.com", port: 2222) == "[example.com]:2222")
    #expect(KnownHostsStore.formattedHost("192.168.1.10", port: 22) == "192.168.1.10")
    #expect(KnownHostsStore.formattedHost("192.168.1.10", port: 2200) == "[192.168.1.10]:2200")
    #expect(KnownHostsStore.formattedHost("::1", port: 22) == "::1")
    #expect(KnownHostsStore.formattedHost("[::1]", port: 22) == "::1")
    #expect(KnownHostsStore.formattedHost("::1", port: 2222) == "[::1]:2222")
    #expect(KnownHostsStore.formattedHost("[::1]", port: 2222) == "[::1]:2222")
    #expect(KnownHostsStore.formattedHost("2001:db8::1", port: 8022) == "[2001:db8::1]:8022")
    #expect(KnownHostsStore.formattedHost("[2001:db8::1]", port: 8022) == "[2001:db8::1]:8022")
}

@Test func testKnownHostsPreservesMarkersCommentsAndFiltersHashedEntries() throws {
    let salt = Data([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20])
    let target = "[target.example]:2222"
    var hmac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
    salt.withUnsafeBytes { saltBuf in
        Data(target.utf8).withUnsafeBytes { msgBuf in
            CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), saltBuf.baseAddress, salt.count, msgBuf.baseAddress, target.utf8.count, &hmac)
        }
    }
    let hashedHost = "|1|\(salt.base64EncodedString())|\(Data(hmac).base64EncodedString())"

    let existing = """
    # User comment preserved
    @revoked * ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRevokedKey
    @cert-authority *.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAKey
    sk-host.example sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t
    [target.example]:2222,alias.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldKey
    \(hashedHost) ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldHashedKey
    keep.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeepKey
    """

    let newLine = "[target.example]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewKey"
    let replaced = KnownHostsStore.mergeKnownHostsContent(
        existingContent: existing,
        newLine: newLine,
        targetEntry: target,
        replace: true
    )

    #expect(replaced.contains("# User comment preserved"))
    #expect(replaced.contains("@revoked * ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRevokedKey"))
    #expect(replaced.contains("@cert-authority *.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAKey"))
    #expect(replaced.contains("sk-host.example sk-ssh-ed25519@openssh.com"))
    #expect(replaced.contains("alias.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldKey"))
    #expect(!replaced.contains("AAAAC3NzaC1lZDI1NTE5AAAAIOldHashedKey"))
    #expect(replaced.contains("keep.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeepKey"))
    #expect(replaced.contains(newLine))

    // Atomic file write preserves 0600 permissions and rejects symlinks
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ssh2kit-kh-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let khURL = tmpDir.appendingPathComponent("known_hosts")
    try KnownHostsStore.writeKnownHostsLine(
        newLine: newLine,
        targetEntry: target,
        replace: false,
        knownHostsPath: khURL.path
    )
    let attrs = try FileManager.default.attributesOfItem(atPath: khURL.path)
    #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

    let linkPath = tmpDir.appendingPathComponent("known_hosts_link").path
    try FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: khURL.path)
    var rejectedSymlink = false
    do {
        try KnownHostsStore.writeKnownHostsLine(
            newLine: newLine,
            targetEntry: target,
            replace: false,
            knownHostsPath: linkPath
        )
    } catch {
        rejectedSymlink = true
    }
    #expect(rejectedSymlink)
}

@Test func testHostKeyFingerprintSHA256() {
    // OpenSSH format matches standard SHA256 base64 without trailing '=' padding
    let fp = HostKeyFingerprint.sha256(of: Data("abc".utf8))
    #expect(fp == "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")
    #expect(!fp.hasSuffix("="))
}

@Test func testSFTPSafeEntryNameAndPathHelpers() throws {
    #expect(SFTPService.isSafeEntryName("file.txt"))
    #expect(SFTPService.isSafeEntryName(".bashrc"))
    #expect(SFTPService.isSafeEntryName("my folder"))
    #expect(SFTPService.isSafeEntryName("a..b"))
    #expect(SFTPService.isSafeEntryName("..."))

    #expect(!SFTPService.isSafeEntryName(""))
    #expect(!SFTPService.isSafeEntryName("."))
    #expect(!SFTPService.isSafeEntryName(".."))
    #expect(!SFTPService.isSafeEntryName("../evil"))
    #expect(!SFTPService.isSafeEntryName("a/b"))
    #expect(!SFTPService.isSafeEntryName("/etc/passwd"))
    #expect(!SFTPService.isSafeEntryName("a\\b"))
    #expect(!SFTPService.isSafeEntryName("..\\evil"))
    #expect(!SFTPService.isSafeEntryName("foo\0bar"))

    #expect(SFTPService.joinChildPath(directory: "", entryName: "file.txt") == "file.txt")
    #expect(SFTPService.joinChildPath(directory: "/", entryName: "etc") == "/etc")
    #expect(SFTPService.joinChildPath(directory: "/var/log", entryName: "app.log") == "/var/log/app.log")

    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ssh2kit-sftp-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    var rejectedDirectory = false
    do {
        _ = try SFTPService.openRegularFileForUpload(at: tmpDir)
    } catch {
        rejectedDirectory = true
    }
    #expect(rejectedDirectory)

    let fileURL = tmpDir.appendingPathComponent("sample.txt")
    try Data("hello".utf8).write(to: fileURL)
    let (handle, _) = try SFTPService.openRegularFileForUpload(at: fileURL)
    try handle.close()
}

@Test func testKeychainStoreHandlesUnavailableOrWorkingKeychainGracefully() {
    let account = "ssh2kit-test-\(UUID().uuidString)"
    defer { KeychainStore.deletePassword(account: account) }
    #expect(KeychainStore.loadPassword(account: account) == nil)
    if KeychainStore.savePassword("secret-1", account: account) {
        #expect(KeychainStore.loadPassword(account: account) == "secret-1")
        #expect(KeychainStore.savePassword("secret-2", account: account))
        #expect(KeychainStore.loadPassword(account: account) == "secret-2")
        KeychainStore.deletePassword(account: account)
        #expect(KeychainStore.loadPassword(account: account) == nil)
    }
}
