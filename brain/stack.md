---
slug: stack
title: Tech stack
role: tech-stack choices
updated: "2027-01-03T05:09:48"
---

# Tech stack

| Domain | Technology | Details |
| :--- | :--- | :--- |
| **Language & Concurrency** | Swift 6.0, C | Actor isolation, `withSessionLock`, per-session `ioQueue`, `Sendable` types |
| **Cryptography** | AWS-LC `v5.19.0` | BoringSSL-derived crypto (`libssl.a`, `libcrypto.a`) with `openssl/` header isolation |
| **Protocol** | `libssh2-1.11.1` (`Clibssh2` + `libssh2kit.xcframework`) | SSH2 sessions, channels, agent auth, and SFTP subsystem |
| **Platform & Packaging** | macOS 15+, SPM (`Package.swift`), `MITNC-1.1` | Remote `.binaryTarget` zip via GitHub Releases |
| **CI & Release** | GitHub Actions (`xcode-27` default runner) | SHA-pinned upstream checkout, preinstalled `cmake`, `swift build` + `swift test` |
