import Testing
import Foundation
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
}

@Test func testKnownHostsFormattedHost() {
    #expect(KnownHostsStore.formattedHost("example.com", port: 22) == "example.com")
    #expect(KnownHostsStore.formattedHost("example.com", port: 2222) == "[example.com]:2222")
    #expect(KnownHostsStore.formattedHost("192.168.1.10", port: 22) == "192.168.1.10")
    #expect(KnownHostsStore.formattedHost("192.168.1.10", port: 2200) == "[192.168.1.10]:2200")
    #expect(KnownHostsStore.formattedHost("::1", port: 22) == "::1")
    #expect(KnownHostsStore.formattedHost("[::1]", port: 22) == "[::1]")
    #expect(KnownHostsStore.formattedHost("::1", port: 2222) == "[::1]:2222")
    #expect(KnownHostsStore.formattedHost("[::1]", port: 2222) == "[::1]:2222")
    #expect(KnownHostsStore.formattedHost("2001:db8::1", port: 8022) == "[2001:db8::1]:8022")
    #expect(KnownHostsStore.formattedHost("[2001:db8::1]", port: 8022) == "[2001:db8::1]:8022")
}

@Test func testSFTPSafeEntryName() {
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
}
