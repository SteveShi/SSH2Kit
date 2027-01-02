---
id: security-concurrency-and-io-hardening
title: "Harden SSHSession concurrency, custom IO callbacks, KnownHosts, Keychain, and SFTP"
category: decision
status: active
tags: [security, concurrency, libssh2, sftp, known-hosts, keychain]
created: "2027-01-03T05:09:15"
updated: "2027-01-03T05:09:15"
---

<!-- compiled_truth -->
Harden concurrency, C-FFI lifetime/IO handling, and filesystem/keychain security across `SSH2Kit`:

- **Custom IO Callbacks & Cooperative Cancellation (`SSHSession`)**: Registers `libssh2_session_callback_set` recv/send callbacks (`sshkitRecvCallback` / `sshkitSendCallback` -> `sshkitSocketIO`) using the passed `socketFD` directly, returning `-Int(EAGAIN)` on `EAGAIN`/`EWOULDBLOCK`, and returning `-Int(ECANCELED)` when `SSHCancelFlag` is set. `nonisolated cancelActiveOperation()` interrupts blocking libssh2 C calls immediately from any thread without awaiting the actor.
- **Actor Serialization & Non-blocking Execution**: Serializes all `LIBSSH2_SESSION*` access across `await` suspension points via a FIFO `withSessionLock` continuation queue (`acquireSessionLock`/`releaseSessionLock`), dispatches blocking C calls onto a per-session serial `ioQueue`, reference-counts `libssh2_init`/`libssh2_exit` under `NSLock`, and bounds handshake sockets (`15s` `SO_SNDTIMEO`/`SO_RCVTIMEO`, `30s` `libssh2_session_set_timeout`).
- **Auth Ordering & Passphrase Lifetime**: Prioritizes password auth before optional `allowAgentFallback` (checking `LaunchAgent` `SSH_AUTH_SOCK` via `launchctl getenv`), normalizes `.pub`/private key paths, and keeps private-key passphrase C pointers scoped strictly inside `withUnsafeBufferPointer`.
- **KnownHosts, Keychain & SFTP Hardening**:
  - `KnownHostsStore`: normalizes IPv6 brackets (`normalizeHost`), checks `lstat` before reads, guards writes with `fcntl` `F_SETLKW` advisory locking on `.known_hosts.lock`, rejects symlink targets (`ELOOP`), writes atomically via `0o600` `O_CREAT | O_EXCL | O_NOFOLLOW` temp files + `fsync` + `rename`, preserves comments/`@revoked`/`@cert-authority`/`|1|` HMAC-SHA1 entries, and exposes `HostKeyFingerprint.sha256(of:)`.
  - `KeychainStore`: enforces `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `kSecAttrSynchronizable: false` (no iCloud Keychain sync).
  - `SFTPService`: rejects unsafe entry names (`isSafeEntryName`: `.`, `..`, `/`, `\`, `\0`), verifies local regular files via `fstat` before opening/truncating remote upload targets (`openRegularFileForUpload`), downloads atomically via `0o600` `O_NOFOLLOW` temp files, and decouples Swift Task cancellation from tearing down the underlying SSH socket.

See [[aws-lc-crypto-standardization]].


## Timeline

- time: 2027-01-03T05:09:15
  kind: decision
  summary: "Document SSHSession custom IO/cancellation, actor lock, KnownHosts, Keychain, and SFTP security hardening"
  source: git log 7762d60..ebfb7be
  affects: [security-concurrency-and-io-hardening]

- time: 2027-01-03T05:09:15
  kind: decision
  summary: "Record custom IO callback EAGAIN/socketFD fixes, cooperative cancellation, actor serialization, and KnownHosts/Keychain/SFTP hardening"
  source: "Sources/SSH2Kit/SSHSession.swift, KnownHostsStore.swift, KeychainStore.swift, SFTPService.swift"
  affects: [security-concurrency-and-io-hardening]
