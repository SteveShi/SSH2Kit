---
slug: background
title: Project background
role: project background
updated: "2027-01-03T05:09:48"
---

# Project background

`SSH2Kit` (formerly `libssh2-swift`) is a Swift 6 Package wrapper for the **SSH2 protocol and SFTP services**, backed by **libssh2 1.11.1** and the **AWS-LC** cryptographic library (`libssh2kit.xcframework`). It powers MacSSH with actor-isolated `async/await` networking, cooperative cancellation, and hardened host/keychain/SFTP security.

## Goals
- Provide a Swift 6 strict-concurrency (`actor` + `Sendable`) interface over `libssh2` without blocking Swift's cooperative thread pool.
- Standardize cryptography on AWS-LC (`v5.19.0`) with SHA-pinned, reproducible upstream builds.
- Enforce secure host key verification (`KnownHostsStore`), device-only Keychain storage (`KeychainStore`), and traversal-safe SFTP transfers (`SFTPService`).

## License
- `MIT + No Capture License (MITNC-1.1)` (`LicenseRef-MITNC-1.1`).
